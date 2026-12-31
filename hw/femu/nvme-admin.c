#include "qemu/osdep.h"
#include "./nvme.h"
#include "femu-sriov.h"
#include "femu-writes.h"
#include "./femu-fsched.h"
#include "./bbssd/ftl-qemu.h"
#include "./kvssd/kvssd.h"
#include "./ocssd/oc-timing.h"
#include "./nvme-opal.h"
#include "system/qtest.h"
#include "system/tcg.h"
#include "qemu/host-utils.h"
#include "trace.h"
#include "admin-internal.h"

static uint16_t nvme_set_db_memory(FemuCtrl *n, const NvmeCmd *cmd)
{
    uint64_t dbs_addr = le64_to_cpu(cmd->dptr.prp1);
    uint64_t eis_addr = le64_to_cpu(cmd->dptr.prp2);
    NvmeDoorbellMemory mem = { 0 };

    /* Doorbell Buffer Config is valid once per enable. */
    if (n->dbs_addr || n->dbbuf_map_len || !n->sq[0] || !n->cq[0] ||
        !nvme_prepare_dbbuf(n, &mem, dbs_addr, eis_addr, n->page_size)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    nvme_install_dbbuf(n, &mem, true);
    return NVME_SUCCESS;
}

/* where slot @slot of @sq lives in host memory */
static hwaddr nvme_sq_slot_addr(FemuCtrl *n, NvmeSQueue *sq, uint32_t slot)
{
    if (sq->phys_contig) {
        return sq->dma_addr + slot * n->sqe_size;
    }
    return nvme_discontig(sq->prp_list, slot, n->page_size, n->sqe_size);
}

/*
 * Mark every I/O command for @nsid that the host has queued and the
 * pollers have not fetched (pollers paused): each completes with Sanitize
 * Namespace In Progress when fetched, and never runs (8.1.26.5).
 */
void nvme_mark_ns_queued(FemuCtrl *n, uint32_t nsid)
{
    for (uint32_t q = 1; n->sq && q <= n->nr_io_queues; q++) {
        NvmeSQueue *sq = n->sq[q];

        if (!sq || !sq->abort_cid) {
            continue;
        }
        nvme_update_sq_tail(sq);
        for (uint32_t index = 0; index < sq->size; index++) {
            uint32_t slot = (sq->head + index) % sq->size;
            NvmeCmd entry;

            if (slot == sq->tail) {
                break;
            }
            nvme_addr_read(n, nvme_sq_slot_addr(n, sq, slot), &entry,
                           sizeof(entry));
            if (le32_to_cpu(entry.nsid) == nsid && !sq->abort_cid[slot]) {
                sq->abort_cid[slot] = NVME_SANNS_MARKED | entry.cid;
                sq->nr_aborts++;
            }
        }
    }
}

/*
 * Abort commands still in the admin queue. Admin commands run one at a time,
 * so with the one running these are all the Aborts the host has submitted
 * and not yet seen complete.
 *
 * The count stops past ACL, which is all the caller needs. A full walk per
 * Abort made a queue full of Aborts cost depth squared reads under the BQL.
 */
static uint32_t nvme_aborts_queued(FemuCtrl *n)
{
    NvmeSQueue *sq = n->sq[0];
    uint32_t nr = 0;
    uint32_t index;

    for (index = 0; index < sq->size && nr <= n->acl; index++) {
        uint32_t slot = (sq->head + index) % sq->size;
        uint8_t opcode;

        if (slot == sq->tail) {
            break;
        }
        nvme_addr_read(n, nvme_sq_slot_addr(n, sq, slot), &opcode,
                       sizeof(opcode));
        nr += opcode == NVME_ADM_CMD_ABORT;
    }
    return nr;
}

/*
 * Abort (Base 2.3, 5.2.1). A command still in its submission queue is marked
 * in controller state; the fetch path then completes it with Command Abort
 * Requested without running it, so it has no effects after this completes and
 * the abort counts as immediate. The host's queue is never written. A command
 * already fetched has run or is running and is left alone.
 *
 * More than ACL + 1 Aborts outstanding at once is refused: the one running is
 * failed while more than ACL others wait behind it.
 */
static uint16_t nvme_abort_req(FemuCtrl *n, NvmeCmd *cmd, uint32_t *result)
{
    uint16_t sqid = le32_to_cpu(cmd->cdw10) & 0xffff;
    uint16_t cid = (le32_to_cpu(cmd->cdw10) >> 16) & 0xffff;
    NvmeSQueue *sq;
    uint32_t index;
    bool resume;

    *result = 1;    /* Immediate Abort Not Performed */
    if (nvme_aborts_queued(n) > n->acl) {
        return NVME_ACL_EXCEEDED;
    }
    if (nvme_check_sqid(n, sqid)) {
        return NVME_SUCCESS;
    }
    /* a held Set 14h has left the queue: it completes now, before this */
    if (!sqid && femu_plm_abort(n, cid)) {
        *result = 0;
        return NVME_SUCCESS;
    }

    sq = n->sq[sqid];

    /* a poller must not fetch from the queue while it is read and marked */
    resume = nvme_pause_pollers(n);

    /*
     * Step at most once round the ring: the modulo index below only ever takes
     * values inside it, so a tail outside it would never be reached and this
     * runs on the thread holding the big lock.
     */
    for (index = 0; index < sq->size; index++) {
        uint32_t slot = (sq->head + index) % sq->size;
        NvmeCmd entry;

        if (slot == sq->tail) {
            break;
        }
        nvme_addr_read(n, nvme_sq_slot_addr(n, sq, slot), &entry,
                       sizeof(entry));
        if (le16_to_cpu(entry.cid) == cid) {
            if (!sq->abort_cid[slot]) {
                sq->abort_cid[slot] = NVME_ABORT_MARKED | entry.cid;
                sq->nr_aborts++;
            }
            /*
             * A Sanitize Namespace marked it first: it completes with 2Ch,
             * not Command Abort Requested, so the abort was not performed.
             */
            *result = sq->abort_cid[slot] & NVME_ABORT_MARKED ? 0 : 1;
            break;
        }
    }

    nvme_resume_pollers(n, resume);
    return NVME_SUCCESS;
}

/*
 * x-fuzz-control: a heap overflow that the generic fuzzer must find. It
 * checks CDW15 of every admin command, so a mutant with another opcode or
 * field still reaches it. libFuzzer sees both memcmp() operands and can
 * copy the key into the input. The volatile pointer keeps the call.
 */
static void nvme_fuzz_control(FemuCtrl *n, const NvmeCmd *cmd)
{
    static const uint8_t key[4] = FEMU_FUZZ_CONTROL_KEY_BYTES;
    /* volatile keeps a real memcmp() call for libFuzzer to hook */
    int (*volatile cmp)(const void *, const void *, size_t) = memcmp;

    if (!cmp(&cmd->cdw15, key, sizeof(key))) {
        n->fuzz_control_buf[FEMU_FUZZ_CONTROL_LEN] = 1;
    }
}

static uint16_t nvme_admin_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    trace_femu_admin_cmd(cmd->cid, cmd->opcode);
    if (unlikely(n->fuzz_control_buf)) {
        nvme_fuzz_control(n, cmd);
    }
    if (n->sriov_vf_nsid && !nvme_vf_admin_allowed(cmd->opcode)) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    /* admin data is always moved by PRP over PCIe */
    if (cmd->psdt != NVME_PSDT_PRP) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* no fused operation is supported (FUSES 0; Base 2.3, 3.4.2) */
    if (cmd->fuse) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nvme_locked_out(n, cmd)) {
        return NVME_CMD_PROHIBITED | NVME_DNR;
    }
    if (unlikely(nvme_sanitize_busy(n)) && !nvme_sanitize_allows(cmd)) {
        return NVME_SANITIZE_IN_PROGRESS;
    }
    if (unlikely(n->sanitize_ns)) {
        uint16_t status = nvme_sanns_admin_check(n, cmd);

        if (status) {
            return status;
        }
    }
    if (n->reservations) {
        uint16_t status = nvme_resv_admin_check(n, cmd);

        if (status) {
            return status;
        }
    }

    switch (cmd->opcode) {
    case NVME_ADM_CMD_DIRECTIVE_SEND:
    case NVME_ADM_CMD_DIRECTIVE_RECV:
        if (n->streams || nvme_fdp_directive(n)) {
            return nvme_directive(n, cmd, cqe);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_ADM_CMD_NS_MGMT:
        return nvme_ns_mgmt(n, cmd, cqe);
    case NVME_ADM_CMD_NS_ATTACHMENT:
        return nvme_ns_attachment(n, cmd);
    case NVME_ADM_CMD_LOCKDOWN:
        if (!n->lockdown) {
            return NVME_INVALID_OPCODE | NVME_DNR;
        }
        return nvme_lockdown(n, cmd);
    case NVME_ADM_CMD_FEMU_DEBUG:
        /* only the Open-Channel timing model has these times; log 05h agrees */
        if (!OCSSD(n)) {
            return NVME_INVALID_OPCODE | NVME_DNR;
        }
        oc_set_latency(n, le32_to_cpu(cmd->cdw10), le32_to_cpu(cmd->cdw11),
                       le32_to_cpu(cmd->cdw12), le32_to_cpu(cmd->cdw13),
                       le32_to_cpu(cmd->cdw14), le32_to_cpu(cmd->cdw15));
        femu_log("tRu=%u, tRl=%u, tWu=%u, tWl=%u, tBERS=%u, tCHNL=%u\n",
                 le32_to_cpu(cmd->cdw10), le32_to_cpu(cmd->cdw11),
                 le32_to_cpu(cmd->cdw12), le32_to_cpu(cmd->cdw13),
                 le32_to_cpu(cmd->cdw14), le32_to_cpu(cmd->cdw15));
        return NVME_SUCCESS;
    case NVME_ADM_CMD_DELETE_SQ:
        femu_debug("admin cmd,del_sq\n");
        return nvme_del_sq(n, cmd);
    case NVME_ADM_CMD_CREATE_SQ:
        femu_debug("admin cmd,create_sq\n");
        return nvme_create_sq(n, cmd);
    case NVME_ADM_CMD_DELETE_CQ:
        femu_debug("admin cmd,del_cq\n");
        return nvme_del_cq(n, cmd);
    case NVME_ADM_CMD_CREATE_CQ:
        femu_debug("admin cmd,create_cq\n");
        return nvme_create_cq(n, cmd);
    case NVME_ADM_CMD_IDENTIFY:
        femu_debug("admin cmd,identify\n");
        return nvme_identify(n, cmd);
    case NVME_ADM_CMD_SET_FEATURES:
        femu_debug("admin cmd,set_feature\n");
        return nvme_set_feature(n, cmd, cqe);
    case NVME_ADM_CMD_GET_FEATURES:
        femu_debug("admin cmd,get_feature\n");
        return nvme_get_feature(n, cmd, cqe);
    case NVME_ADM_CMD_GET_LOG_PAGE:
        femu_debug("admin cmd,get_log_page\n");
        return nvme_get_log(n, cmd);
    case NVME_ADM_CMD_ABORT:
        femu_debug("admin cmd,abort\n");
        return nvme_abort_req(n, cmd, &cqe->n.result);
    case NVME_ADM_CMD_FORMAT_NVM:
        femu_debug("admin cmd,format_nvm\n");
        if (NVME_OACS_FORMAT & n->oacs) {
            uint16_t ana = nvme_ana_admin_check(n, cmd->opcode,
                                                le32_to_cpu(cmd->nsid));

            if (ana) {
                return ana;
            }
            return nvme_format(n, cmd);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_ADM_CMD_SET_DB_MEMORY:
        femu_debug("admin cmd,set_db_memory\n");
        return nvme_set_db_memory(n, cmd);
    case NVME_ADM_CMD_SANITIZE:
        return nvme_sanitize(n, cmd);
    case NVME_ADM_CMD_SANITIZE_NS: {
        uint16_t ana = nvme_ana_admin_check(n, cmd->opcode,
                                            le32_to_cpu(cmd->nsid));

        if (ana) {
            return ana;
        }
        return femu_sanns_cmd(n, cmd);
    }
    case NVME_ADM_CMD_GET_LBA_STATUS: {
        uint16_t ana = nvme_ana_admin_check(n, cmd->opcode,
                                            le32_to_cpu(cmd->nsid));

        if (ana) {
            return ana;
        }
        return nvme_get_lba_status(n, cmd);
    }
    case NVME_ADM_CMD_DEV_SELF_TEST:
        return nvme_dev_self_test(n, cmd);
    case NVME_ADM_CMD_ASYNC_EV_REQ:
        /*
         * Held outstanding until an event is queued for it; the fetch loop
         * records it and nvme_process_aers() completes it.
         */
        femu_debug("admin cmd,async_event_request (held pending)\n");
        if (n->outstanding_aers > n->aerl) {
            return NVME_AER_LIMIT_EXCEEDED;
        }
        return NVME_NO_COMPLETE;
    case NVME_ADM_CMD_ACTIVATE_FW:
        if (n->fw_slots > 1) {
            return femu_fw_commit(n, cmd);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_ADM_CMD_DOWNLOAD_FW:
        if (n->fw_slots > 1) {
            return femu_fw_download(n, cmd);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_ADM_CMD_VIRT_MGMT:
        return femu_sriov_virt_mgmt(n, cmd, cqe);
    case NVME_ADM_CMD_TRACK_SEND:
        if (n->nvme_live_mig) {
            return femu_nvme_cmd_track_send(n, cmd, cqe);
        }
        break;
    case NVME_ADM_CMD_TRACK_RECV:
        if (n->nvme_live_mig) {
            return femu_nvme_cmd_track_recv(n, cmd, cqe);
        }
        break;
    case NVME_ADM_CMD_CDQ:
        if (n->nvme_live_mig) {
            return femu_nvme_cmd_cdq(n, cmd, cqe);
        }
        break;
    case NVME_ADM_CMD_MIG_SEND:
        if (n->nvme_live_mig) {
            return femu_nvme_cmd_mig_send(n, cmd, cqe);
        }
        break;
    case NVME_ADM_CMD_MIG_RECV:
        if (n->nvme_live_mig) {
            return femu_nvme_cmd_mig_recv(n, cmd, cqe);
        }
        break;
    case NVME_ADM_CMD_MI_SEND:
    case NVME_ADM_CMD_MI_RECV:
        return femu_mi_admin(n, cmd, cqe);
    case NVME_ADM_CMD_SECURITY_SEND:
    case NVME_ADM_CMD_SECURITY_RECV:
        /* x-opal, kpio, or spdm_trans=nvme */
        if (!n->opal_tper && !femu_spdm_nvme(n)) {
            return NVME_INVALID_OPCODE | NVME_DNR;
        }
        return nvme_security(n, cmd,
                             cmd->opcode == NVME_ADM_CMD_SECURITY_SEND);
    default:
        break;
    }

    if (n->ext_ops.admin_cmd_cqe) {
        return n->ext_ops.admin_cmd_cqe(n, cmd, cqe);
    }
    if (n->ext_ops.admin_cmd) {
        return n->ext_ops.admin_cmd(n, cmd);
    }

    return NVME_INVALID_OPCODE | NVME_DNR;
}

static bool femu_vwc_post(FemuCtrl *n);

static void nvme_run_sq_admin(void *opaque)
{
    NvmeSQueue *sq = opaque;
    FemuCtrl *n = sq->ctrl;
    NvmeCQueue *cq = n->cq[sq->cqid];

    uint16_t status;
    hwaddr addr;
    NvmeCmd cmd;
    NvmeCqe cqe;
    bool aborted;

    /* before CSTS.RDY the doorbell value is kept; the commands run at ready */
    if (n->starting) {
        return;
    }
    /* so after an events_file cfs too, until a Controller Reset */
    if (unlikely(n->fs_cfs)) {
        return;
    }
    /* a held cache disable completes before any later admin command runs */
    if (n->vwc_held && !femu_vwc_post(n)) {
        return;
    }

    /*
     * A command is only fetched while its completion has somewhere to go. The
     * rest stay in the queue until the host frees a slot, which resumes this
     * from the completion queue head doorbell.
     */
    while (!nvme_sq_empty(sq) && !nvme_cq_full(cq)) {
        /*
         * plm: the next command may end a held Set 14h, whose completion
         * posts first. Fetch it only with room for both; the hold timer
         * runs this again once the held one has posted. A size-2 CQ never
         * has room for two, and an Abort must still end the hold, so it
         * fetches as usual: the held CQE then follows the command's own
         * (femu_plm_hold_drop()).
         */
        if (unlikely(n->plm_st.held) && cq->size > 2 &&
            (cq->tail + 2) % cq->size == cq->head) {
            break;
        }
        if (sq->phys_contig) {
            addr = sq->dma_addr + sq->head * n->sqe_size;
        } else {
            addr = nvme_discontig(sq->prp_list, sq->head, n->page_size,
                    n->sqe_size);
        }
        nvme_addr_read(n, addr, (void *)&cmd, sizeof(cmd));
        aborted = sq->nr_aborts && nvme_take_abort(sq, cmd.cid);
        nvme_inc_sq_head(sq);

        memset(&cqe, 0, sizeof(cqe));

        if (unlikely(n->wbf)) {
            femu_wbf_admin_begin(n);
        }
        status = aborted ? NVME_CMD_ABORT_REQ : nvme_admin_cmd(n, &cmd, &cqe);
        /* wb-fail: a drain met a failed write-back */
        if (unlikely(n->wbf)) {
            status = femu_wbf_admin_end(n, &cmd, status);
        }
        if (cmd.opcode == NVME_ADM_CMD_ACTIVATE_FW) {
            femu_fw_log_commit(n, &cmd, status);
        }
        if (status == NVME_NO_COMPLETE) {
            /*
             * Held pending: no completion now. An Async Event Request is
             * recorded here rather than in the handler because the entry it
             * will eventually be completed with is identified by the queue it
             * arrived on, which the handler does not see.
             */
            if (cmd.opcode == NVME_ADM_CMD_ASYNC_EV_REQ) {
                NvmeAerHold *hold = &n->aer_held[n->outstanding_aers++];

                hold->cid = cmd.cid;
                hold->sqid = sq->sqid;
                hold->cqid = sq->cqid;
                hold->sq_head = sq->head;
                if (!QSIMPLEQ_EMPTY(&n->aer_queue)) {
                    nvme_process_aers(n);
                }
            }
            /* a held Set 14h DTWIN: later admin commands still run */
            if (cmd.opcode == NVME_ADM_CMD_SET_FEATURES &&
                NVME_GETSETFEAT_FID(le32_to_cpu(cmd.cdw10)) ==
                NVME_PLM_WINDOW && n->plm_st.held) {
                n->plm_st.hold.cid = cmd.cid;
                n->plm_st.hold.sqid = sq->sqid;
                n->plm_st.hold.cqid = sq->cqid;
                n->plm_st.hold.sq_head = sq->head;
                continue;
            }
            /* a held cache disable: nothing more runs until it completes */
            if (cmd.opcode == NVME_ADM_CMD_SET_FEATURES && n->vwc_held) {
                n->vwc_hold.cid = cmd.cid;
                n->vwc_hold.sqid = sq->sqid;
                n->vwc_hold.cqid = sq->cqid;
                n->vwc_hold.sq_head = sq->head;
                return;
            }
            continue;
        }
        cqe.cid = cmd.cid;
        cqe.status = cpu_to_le16(status << 1 | cq->phase);
        cqe.sq_id = cpu_to_le16(sq->sqid);
        cqe.sq_head = cpu_to_le16(sq->head);

        nvme_write_cqe(n, cq, &cqe);
        nvme_inc_cq_tail(cq);
        nvme_isr_notify_admin(cq);
    }
}

/*
 * Post the held cache disable once its programs have ended and the admin
 * CQ has room; until then the timer tries again. Returns true when it is
 * no longer held.
 */
static bool femu_vwc_post(FemuCtrl *n)
{
    NvmeAerResult res = { 0 };
    NvmeCQueue *cq;

    if (!n->vwc_held) {
        return true;
    }
    /* after an events_file cfs no CQE posts; a reset drops the hold */
    if (unlikely(n->fs_cfs)) {
        return false;
    }
    if (femu_dev_now(n) < n->vwc_end) {
        /* early: the timer stays the one that completes it */
        timer_mod(n->vwc_timer, n->vwc_end);
        return false;
    }
    cq = n->cq[n->vwc_hold.cqid];
    if (cq && nvme_cq_full(cq)) {
        timer_mod(n->vwc_timer, femu_dev_now(n) + SCALE_MS);
        return false;
    }
    nvme_post_held_cqe(n, &n->vwc_hold, &res, 0, NVME_SUCCESS);
    n->vwc_held = false;
    return true;
}

/* the programs a cache disable waits for have ended: complete it */
void femu_vwc_timer_cb(void *opaque)
{
    FemuCtrl *n = opaque;

    if (n->vwc_held && femu_vwc_post(n) && n->sq[0]) {
        /* the commands the hold kept in the admin queue run now */
        nvme_process_sq_admin(n->sq[0]);
    }
}

/* a reset, a power cut or teardown: the held command never completes */
void femu_vwc_drop(FemuCtrl *n)
{
    n->vwc_held = false;
    if (n->vwc_timer) {
        timer_del(n->vwc_timer);
    }
}

/*
 * Every path that runs admin commands comes here: the submission and the
 * completion doorbells and the ready transition. With weighted round
 * robin the poller starts no I/O grant while this runs.
 */
void nvme_process_sq_admin(void *opaque)
{
    NvmeSQueue *sq = opaque;
    FemuCtrl *n = sq->ctrl;

    if (!n->wrr) {
        nvme_run_sq_admin(sq);
        return;
    }
    qatomic_set(&n->admin_busy, 1);
    /* the poller sees the flag before any admin command takes effect */
    smp_mb();
    nvme_run_sq_admin(sq);
    qatomic_set(&n->admin_busy, 0);
}
