#include "./nvme.h"
#include "nvme-pi.h"
#include "nvme-opal.h"
#include "csd/csd.h"
#include "kvssd/kvssd.h"
#include "trace.h"

static uint16_t nvme_io_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req);

static void nvme_post_cqe(NvmeCQueue *cq, NvmeRequest *req);
static void nvme_cq_notify(FemuCtrl *n, NvmeCQueue *cq);

static int nvme_stage_bucket(uint64_t v)
{
    return v ? MIN(63 - clz64(v), FEMU_STAGE_BUCKETS - 1) : 0;
}

/* one writer per set; atomic stores so a QMP read sees each word whole */
static void nvme_stage_add(FemuStageHist *h, int64_t ns)
{
    uint64_t v = ns > 0 ? ns : 0;
    int b = nvme_stage_bucket(v);

    qatomic_set(&h->count, h->count + 1);
    qatomic_set(&h->sum_ns, h->sum_ns + v);
    if (v > h->max_ns) {
        qatomic_set(&h->max_ns, v);
    }
    qatomic_set(&h->buckets[b], h->buckets[b] + 1);
}

/*
 * The optional host-link model moves the data of reads and writes, of
 * key-value commands, and of memory and program commands that carry data.
 */
static bool nvme_link_applies(const NvmeRequest *req)
{
    if (!req->ns) {
        return false;
    }
    if (NS_SLM(req->ns) || NS_CP(req->ns)) {
        return req->xfer_bytes != 0;
    }
    return req->cmd_opcode == NVME_CMD_READ ||
           req->cmd_opcode == NVME_CMD_WRITE;
}

/*
 * The bytes a command passes through the inline encryption engine: the data
 * it reads from or programs to the media. A Copy decrypts its source and
 * encrypts its destination. A failed command moved no data.
 */
static uint64_t nvme_crypto_bytes(const NvmeRequest *req)
{
    uint64_t blocks;

    if (!req->ns || req->status != NVME_SUCCESS) {
        return 0;
    }
    if (NS_KVSSD(req->ns) || NS_SLM(req->ns) || NS_CP(req->ns)) {
        return req->xfer_bytes;
    }
    switch (req->cmd_opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_WRITE:
    case NVME_CMD_ZONE_APPEND:
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY:
        blocks = req->nlb;
        break;
    case NVME_CMD_WRITE_ZEROES:
        blocks = req->wz_deac ? 0 : req->nlb;
        break;
    case NVME_CMD_COPY:
        blocks = 2 * (uint64_t)req->nlb;
        break;
    default:
        return 0;
    }
    return blocks << req->ns->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX(
                         req->ns->id_ns.flbas)].lbads;
}

/*
 * The bytes a command moves over the link. A key-value store and retrieve
 * share the Read and Write opcodes and carry no block count.
 */
static uint64_t nvme_link_bytes(const NvmeRequest *req)
{
    uint8_t lbads;

    if (NS_KVSSD(req->ns) || NS_SLM(req->ns) || NS_CP(req->ns)) {
        return req->xfer_bytes;
    }
    lbads = req->ns->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX(req->ns->id_ns.flbas)]
            .lbads;
    return (uint64_t)req->nlb << lbads;
}

/*
 * Whether a write books its link transfer before its media. Only where the
 * media is booked later, on the FTL thread, from req->stime: bbssd, FDP and
 * CSD block namespaces with no write buffer, and NoSSD. KV and OCSSD book
 * media inside nvme_io_cmd(), ZNS and the write buffer hold pages with no
 * arrival time, power_loss checks the command on the FTL thread, and CP
 * Execute keeps its own arrival time; all of them keep the old order.
 */
static bool nvme_link_write_first(FemuCtrl *n, const NvmeRequest *req)
{
    NvmeNamespace *ns = req->ns;

    if (req->cmd_opcode != NVME_CMD_WRITE || !ns || n->power_loss ||
        n->cxl_ssd || NS_SLM(ns) || NS_CP(ns)) {
        return false;
    }
    if (NS_NOSSD(ns)) {
        return true;
    }
    return (NS_BBSSD(ns) || NS_CSD(ns)) && n->bb_params.buffer_size == 0;
}

/*
 * Book @bytes on the link in one direction, no earlier than @ready, and
 * return when the data arrives. The link is one physical resource, so
 * transfers queue behind each other through a next-available time, kept
 * per direction: a read and a write travel opposite ways.
 */
static int64_t nvme_link_book(FemuCtrl *n, bool to_device, uint64_t bytes,
                              int64_t ready)
{
    uint64_t trans_ns = n->pcie_bandwidth_mbps ?
                        bytes * 1000 / n->pcie_bandwidth_mbps : 0;
    uint64_t *next;
    uint64_t start;

    pthread_spin_lock(&n->pcie_lock);
    next = to_device ? &n->pcie_rx_next_avail_time :
                       &n->pcie_tx_next_avail_time;
    start = MAX(*next, (uint64_t)ready);
    *next = start + trans_ns;
    pthread_spin_unlock(&n->pcie_lock);
    return (int64_t)(start + trans_ns + n->pcie_prop_delay_ns);
}

/* add a command's past-due time to the band of its total time */
static void nvme_stage_band_add(FemuStageSet *set, int64_t total,
                                int64_t past_due)
{
    uint64_t t = total > 0 ? total : 0;
    uint64_t l = past_due > 0 ? past_due : 0;
    FemuStageBand *bd = &set->bands[nvme_stage_bucket(t)];

    qatomic_set(&bd->count, bd->count + 1);
    qatomic_set(&bd->total_ns, bd->total_ns + t);
    qatomic_set(&bd->past_due_ns, bd->past_due_ns + l);
}

/*
 * io_causes: a part of 1000 ns or less is not a cause. The largest part
 * wins; on a tie the first cause in FEMU_WAIT_* order does.
 */
#define FEMU_WAIT_FLOOR_NS 1000

static void nvme_cause_add(FemuCauseTab *tab, const NvmeRequest *req,
                           int64_t total)
{
    int b = nvme_stage_bucket(total > 0 ? total : 0);
    int win = FEMU_WAIT_NCAT;
    uint64_t top = FEMU_WAIT_FLOOR_NS;

    /* a cancel can still turn the status after the FTL */
    if (!req->wait_covered || req->status != NVME_SUCCESS) {
        qatomic_set(&tab->uncovered[b], tab->uncovered[b] + 1);
        return;
    }
    for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
        uint64_t v = req->wait.ns[c];

        if (v > top) {
            top = v;
            win = c;
        }
        if (v) {
            qatomic_set(&tab->ns[c][b], tab->ns[c][b] + v);
        }
    }
    qatomic_set(&tab->win[win][b], tab->win[win][b] + 1);
}

/*
 * io_stages: add one posted command to this poller's histograms. The stages
 * meet at "ready", the later of the due time and the return from the FTL,
 * so submit, ftl, hold and post-delay add up to total. past-due, from the
 * due time to the post, is the completion-time metric and is not in the
 * sum. A command with no handoff or return stamp (it did not go through the
 * FTL ring) counts only in post-delay, past-due and total. A command that a
 * namespace retired has no due time, and is not counted.
 */
static void nvme_stages_note_set(FemuCtrl *n, FemuStageSet *set,
                                 NvmeRequest *req, int64_t post, bool hold,
                                 int cls)
{
    int64_t ready = req->expire_time;

    /* a query copies the whole set of this poller between two commands */
    seqlock_write_begin(&set->seq);
    if (req->t_handoff && req->t_return) {
        ready = MAX(req->expire_time, req->t_return);
        nvme_stage_add(&set->st[FEMU_STAGE_SUBMIT],
                       req->t_handoff - req->t_submit);
        nvme_stage_add(&set->st[FEMU_STAGE_FTL],
                       req->t_return - req->t_handoff);
        nvme_stage_add(&set->st[FEMU_STAGE_HOLD], ready - req->t_return);
        if (req->t_return > req->expire_time) {
            qatomic_set(&set->returned_after_due,
                        set->returned_after_due + 1);
        }
    }
    nvme_stage_add(&set->st[FEMU_STAGE_POST_DELAY], post - ready);
    nvme_stage_add(&set->st[FEMU_STAGE_PAST_DUE], post - req->expire_time);
    nvme_stage_add(&set->st[FEMU_STAGE_TOTAL], post - req->t_submit);
    /* qtest only: stop between the histograms and the band of a command */
    if (unlikely(hold && qatomic_read(&n->test_stage_hold_ms))) {
        g_usleep(qatomic_read(&n->test_stage_hold_ms) * 1000ULL);
    }
    nvme_stage_band_add(set, post - req->t_submit, post - req->expire_time);
    if (n->io_causes && cls >= 0) {
        nvme_cause_add(&set->causes[cls], req, post - req->t_submit);
    }
    seqlock_write_end(&set->seq);
}

/*
 * The class of @req for stage_ns: NVM and zoned namespaces only, as other
 * command sets reuse these opcodes. Copy counts at its destination.
 */
static int nvme_stage_class(NvmeRequest *req)
{
    NvmeNamespace *ns = req->ns;

    if (!ns || !(NS_BBSSD(ns) || NS_NOSSD(ns) || NS_ZNSSD(ns))) {
        return -1;
    }
    switch (req->cmd_opcode) {
    case NVME_CMD_READ:
        return FEMU_STAGE_READ;
    case NVME_CMD_WRITE:
    case NVME_CMD_WRITE_ZEROES:
    case NVME_CMD_ZONE_APPEND:
    case NVME_CMD_COPY:
        return FEMU_STAGE_WRITE;
    default:
        return -1;
    }
}

/* the cause class of @req: its stage class, or the Flush class */
static int nvme_cause_class(NvmeRequest *req, int cls)
{
    NvmeNamespace *ns = req->ns;

    if (cls < 0 && req->cmd_opcode == NVME_CMD_FLUSH && ns &&
        (NS_BBSSD(ns) || NS_NOSSD(ns) || NS_ZNSSD(ns))) {
        return FEMU_CAUSE_FLUSH;
    }
    return cls;
}

static void nvme_stages_note(FemuCtrl *n, int index_poller, NvmeRequest *req,
                             int64_t post)
{
    int cls;

    if (req->expire_time < req->t_submit) {
        return;
    }
    /* io_causes needs the class also without stage_ns */
    cls = n->io_causes || n->stage_ns_sets ? nvme_stage_class(req) : -1;
    nvme_stages_note_set(n, &n->stage_sets[index_poller], req, post, true,
                         n->io_causes ? nvme_cause_class(req, cls) : cls);
    if (unlikely(n->stage_ns_sets) && req->ns &&
        req->ns->id <= FEMU_STAGE_NS && cls >= 0) {
        nvme_stages_note_set(n, nvme_stage_ns_set(n, index_poller,
                                                  req->ns->id, cls),
                             req, post, false, cls);
    }
}

/*
 * Several submission queues may report to one completion queue, and with more
 * than one poller two of them can be posting to it at the same time.
 */
static inline void nvme_cq_lock(FemuCtrl *n, NvmeCQueue *cq)
{
    if (n->nr_pollers > 1) {
        qemu_spin_lock(&cq->post_lock);
    }
}

static inline void nvme_cq_unlock(FemuCtrl *n, NvmeCQueue *cq)
{
    if (n->nr_pollers > 1) {
        qemu_spin_unlock(&cq->post_lock);
    }
}

static inline bool *nvme_should_isr(FemuCtrl *n, int index_poller)
{
    return &n->should_isr[index_poller * (n->nr_io_queues + 1)];
}

/*
 * Post a completion unless its queue is full, and report whether it was
 * posted. A full queue takes nothing until the host frees a slot (Base 2.3,
 * 3.3.1.2.1); writing anyway overwrites entries it has not read yet.
 *
 * events_file: a slot that the host freed after a fence takes nothing.
 * The check before the lock can read the fence before it is set, and a
 * poller that stops there can then post into that slot.
 */
static bool nvme_try_post_cqe(FemuCtrl *n, NvmeCQueue *cq, NvmeRequest *req)
{
    bool full;

    nvme_cq_lock(n, cq);
    full = nvme_cq_full(cq);
    if (!full && unlikely(n->fsched)) {
        /* the head read above is before the fence read */
        smp_rmb();
        full = qatomic_read(&n->fs_fence) != 0;
    }
    if (!full) {
        nvme_post_cqe(cq, req);
    }
    nvme_cq_unlock(n, cq);

    return !full;
}

/* Retry the completions this poller is holding for a full completion queue. */
static int nvme_post_backlog(FemuCtrl *n, int index_poller, bool *should_isr)
{
    union cq_req_list *backlog = &n->cpl_backlog[index_poller];
    NvmeRequest *req, *next;
    int posted = 0;

    QTAILQ_FOREACH_SAFE(req, backlog, entry, next) {
        NvmeCQueue *cq = n->cq[req->sq->cqid];

        /* events_file: a fence set during this pass posts nothing more */
        if (unlikely(n->fsched) && qatomic_read(&n->fs_fence)) {
            break;
        }
        if (!nvme_try_post_cqe(n, cq, req)) {
            continue;
        }
        if (unlikely(n->fsched)) {
            n->poller_ctr[index_poller].nr_fs_cqes++;
        }
        QTAILQ_REMOVE(backlog, req, entry);
        if (n->stage_sets) {
            nvme_stages_note(n, index_poller, req, req->t_cqe);
        }
        QTAILQ_INSERT_TAIL(&req->sq->req_list, req, entry);
        should_isr[cq->cqid] = true;
        posted++;
    }

    return posted;
}

static void nvme_update_sq_eventidx(const NvmeSQueue *sq)
{
    /*
     * The dbbuf (shadow doorbell) eventidx is a pure MMIO-suppression hint.
     * The guest skips its SQ-tail doorbell write (a VM-exit) when
     * need_event(ei, new, old) is false, i.e. when its new tail has not
     * crossed our published eventidx `ei`. FEMU busy-polls the SQ tail from
     * the shadow doorbell every sweep (nvme_update_sq_tail at the top of
     * nvme_process_sq_io) and never blocks on a guest notification, so it
     * never needs one. Publishing ei == sq->tail (the value the guest just
     * wrote -- what upstream QEMU's trap-driven model does) is wrong for a
     * poller: the guest crosses it on its very next submission and takes a
     * doorbell exit every time. Publish an eventidx the guest cannot reach in
     * any single legal advance (max outstanding is size - 1), i.e. one slot
     * behind the current position, so need_event() stays false for all batch
     * sizes and the doorbell MMIO is suppressed.
     *
     * INVARIANT: this is correct ONLY while the poller sweeps every active
     * queue unconditionally. If FEMU ever adopts adaptive/halt polling, this
     * MUST revert to echoing the position (== upstream QEMU) or the guest will
     * suppress the only wakeup and the device will stall.
     *
     * Guard size == 0: at high queue-creation rates a poller can observe a
     * freshly published n->sq[q] pointer whose size store has not landed yet;
     * the modulo would then trap (divide error). Skipping the hint for one
     * sweep is harmless -- the next sweep republishes once size is visible.
     */
    if (sq->size == 0) {
        return;
    }
    uint32_t ei = (sq->tail + sq->size - 1) % sq->size;
    if (sq->eventidx_addr_hva) {
        *((uint32_t *)(sq->eventidx_addr_hva)) = ei;
        return;
    }

    if (sq->eventidx_addr) {
        nvme_addr_write(sq->ctrl, sq->eventidx_addr, (void *)&ei, sizeof(ei));
    }
}

static inline void nvme_copy_cmd(NvmeCmd *dst, NvmeCmd *src)
{
#if defined(__AVX__)
    __m256i *d256 = (__m256i *)dst;
    const __m256i *s256 = (const __m256i *)src;

    _mm256_store_si256(&d256[0], _mm256_load_si256(&s256[0]));
    _mm256_store_si256(&d256[1], _mm256_load_si256(&s256[1]));
#elif defined(__SSE2__)
    __m128i *d128 = (__m128i *)dst;
    const __m128i *s128 = (const __m128i *)src;

    _mm_store_si128(&d128[0], _mm_load_si128(&s128[0]));
    _mm_store_si128(&d128[1], _mm_load_si128(&s128[1]));
    _mm_store_si128(&d128[2], _mm_load_si128(&s128[2]));
    _mm_store_si128(&d128[3], _mm_load_si128(&s128[3]));
#else
    *dst = *src;
#endif
}

/*
 * The commands that change media: Write, Write Zeroes, Write Uncorrectable,
 * Copy and a deallocating Dataset Management. A failed power-loss protection
 * in ROM mode refuses these, as the end of life does.
 */
static bool nvme_media_write_class(const NvmeCmd *cmd)
{
    switch (cmd->opcode) {
    case NVME_CMD_WRITE:
    case NVME_CMD_WRITE_ZEROES:
    case NVME_CMD_COPY:
    case NVME_CMD_WRITE_UNCOR:
        return true;
    case NVME_CMD_DSM:
        return le32_to_cpu(cmd->cdw11) & NVME_DSMGMT_AD;
    default:
        return false;
    }
}

/*
 * End-of-life admission for the command at the head of @sq, before it
 * changes anything (FemuCtrl.eol_admit). Write, Write Zeroes, Write
 * Uncorrectable, Copy and a deallocating Dataset Management take credits for
 * the pages they may program; the rest take none. Returns what
 * ssd_eol_admit() says, with *pages held when admitted, or -1 when the
 * command is not one of those.
 */
static int nvme_eol_peek(FemuCtrl *n, NvmeSQueue *sq, NvmeCmd *cmd,
                         uint32_t *pages)
{
    uint32_t cdw12 = le32_to_cpu(cmd->cdw12);
    uint64_t nlb = (cdw12 & 0xffff) + 1;
    NvmeNamespace *ns;
    uint64_t bytes;

    *pages = 0;
    /*
     * A command an Abort marked completes without running. The mark must
     * name this command, as nvme_take_abort() asks; another would let it
     * run without credits.
     */
    if (sq->nr_aborts && sq->abort_cid[sq->head] &&
        (sq->abort_cid[sq->head] & 0xffff) == cmd->cid) {
        return -1;
    }
    ns = nvme_ns(n, le32_to_cpu(cmd->nsid));
    if (!ns || !ns->ssd || !(NS_BBSSD(ns) || NS_CSD(ns))) {
        return -1;
    }
    switch (cmd->opcode) {
    case NVME_CMD_WRITE:
        bytes = nlb << ns->lbaf.lbads;
        break;
    case NVME_CMD_WRITE_ZEROES:
        bytes = (cdw12 >> 16) & NVME_WZ_DEAC ? 0 : nlb << ns->lbaf.lbads;
        break;
    case NVME_CMD_COPY:
        /* its ranges are in host memory: charge the most it may write */
        bytes = (uint64_t)femu_copy_mcl(n) << ns->lbaf.lbads;
        break;
    case NVME_CMD_WRITE_UNCOR:
        bytes = 0;
        break;
    case NVME_CMD_DSM:
        if (!(le32_to_cpu(cmd->cdw11) & NVME_DSMGMT_AD)) {
            return -1;
        }
        bytes = 0;
        break;
    default:
        return -1;
    }
    *pages = ssd_eol_cost(ns->ssd, bytes);
    return ssd_eol_admit(ns->ssd, *pages);
}

/*
 * The Arbitration Burst of feature 01h: the most commands one submission
 * queue gives in a sweep before the poller moves on. AB 7 is no limit.
 */
static uint32_t nvme_arb_burst(FemuCtrl *n)
{
    uint32_t ab = NVME_ARB_AB(qatomic_read(&n->features.arbitration));

    return ab == 7 ? UINT32_MAX : 1u << ab;
}

/*
 * The ring to the FTL took no request. The ring holds every request of
 * the poller's queues (nvme_init_poller()), so this means a broken device
 * model. The host still gets its completion: the FTL does not run the
 * command, and it ends with Internal Device Error through the backlog.
 */
static void nvme_handoff_failed(FemuCtrl *n, NvmeRequest *req,
                                int index_poller)
{
    int64_t now = femu_io_now(n);

    femu_err("to_ftl[%d] is full: command %u ends with an error\n",
             index_poller, (unsigned)le16_to_cpu(req->cqe.cid));
    /* a fused pair: its Write ends with it, as a request of its own */
    if (unlikely(req->fused)) {
        NvmeRequest *w = femu_fused_drop(n, req);

        w->reqlat = 0;
        w->expire_time = MIN(w->expire_time, now);
        w->status = NVME_CMD_ABORT_FAILED_FUSE;
        QTAILQ_INSERT_TAIL(&n->cpl_backlog[index_poller], w, entry);
    }
    nvme_req_release_ranges(req);
    nvme_eol_release(req);
    g_clear_pointer(&req->write_data, g_free);
    /* it completes now, as an immediate abort does (femu-cancel.c) */
    req->reqlat = 0;
    req->expire_time = MIN(req->expire_time, now);
    if (n->stage_sets) {
        req->t_return = now;
    }
    if (req->status == NVME_SUCCESS) {
        req->status = NVME_INTERNAL_DEV_ERROR;
        req->cqe.res64 = 0;
        /* a write may have changed data that the FTL does not map */
        n->persist_torn = true;
    }
    QTAILQ_INSERT_TAIL(&n->cpl_backlog[index_poller], req, entry);
}

/*
 * Set up @req for command @cmd, fetched from @sq at @fetched. @eol and
 * @eol_pages are what nvme_eol_peek() gave, or -1 and 0.
 */
static inline void nvme_req_start(FemuCtrl *n, NvmeRequest *req,
                                  NvmeCmd *cmd, int64_t fetched, int eol,
                                  uint32_t eol_pages)
{
    /*
     * Only res64 (the result+rsvd union) is left unset per command: cid is
     * assigned below, and sq_head/sq_id/status are written by nvme_post_cqe
     * before the CQE is copied to the guest. res64 defaults to 0 (the NVMe
     * result for ordinary I/O); handlers that produce a result overwrite it.
     */
    req->cqe.res64 = 0;
    req->ns = NULL;
    req->xfer_bytes = 0;
    /* io_causes: no wait carries over from the last use of the slot */
    req->wait_covered = false;
    if (unlikely(n->io_causes)) {
        memset(&req->wait, 0, sizeof(req->wait));
    }
    req->wz_deac = false;
    req->cancel = false;
    req->dsm_ranges = NULL;
    req->dsm_nr_ranges = 0;
    req->dsm_attributes = 0;
    req->zone_resets = NULL;
    req->zone_reset_gens = NULL;
    req->nr_zone_resets = 0;
    req->zone_finishes = NULL;
    req->zone_finish_gens = NULL;
    req->nr_zone_finishes = 0;
    req->fdp_pids = NULL;
    req->nr_fdp_pids = 0;
    req->fdp_dtype = 0;
    req->fdp_dspec = 0;
    req->cxl_seq = 0;
    req->defer = NULL;
    /* wb-fail: a report left by a lost CQE is pending again */
    if (unlikely(req->wbf_tok)) {
        femu_wbf_dropped(n, req);
    }
    req->fs_lie = 0;
    req->fs_hang = 0;
    req->fs_wbf = 0;
    req->fs_delay_ms = 0;
    /* every path that frees a request slot released this first */
    assert(!req->csd_use);
    assert(!req->eol_held);
    req->eol_held = eol == FEMU_EOL_ADMITTED;
    req->eol_pages = req->eol_held ? eol_pages : 0;
    /* a failed protection in ROM mode refuses writes the same way */
    req->eol_ro = eol == FEMU_EOL_READ_ONLY ||
                  (unlikely(qatomic_read(&n->plp_ro)) &&
                   nvme_media_write_class(cmd));
    /* Coperd: record req->stime at earliest convenience */
    req->expire_time = req->stime = req->t_submit = fetched;
    /* a controller in PS3 wakes first: the command starts EXLAT later */
    req->wake_ns = 0;
    if (unlikely(n->power_states)) {
        req->wake_ns = femu_power_io(n, fetched);
        req->expire_time = req->stime = fetched + req->wake_ns;
    }
    req->link_early = false;
    req->opal_synth = false;
    req->kpio_kid = 0;
    req->t_handoff = 0;
    req->t_return = 0;
    req->cqe.cid = cmd->cid;
    req->cmd_opcode = cmd->opcode;
    memcpy(&req->cmd, cmd, sizeof(NvmeCmd));

    if (n->print_log) {
        femu_debug("%s,cid:%d\n", __func__, cmd->cid);
    }

    req->write_data = NULL;
    req->fused = NULL;
    req->fused_ran = false;
    req->fused_log = false;
    req->fused_eloc = 0;
    req->fused_bytes = 0;
}

/*
 * Pass @req, which nvme_io_cmd() or the fused path has run, on to its
 * completion: inline on NoSSD, a mode's own route, or the ring to the FTL.
 * *@did_isr is set when an inline completion was posted.
 */
static inline void nvme_req_handoff(FemuCtrl *n, NvmeSQueue *sq,
                                    NvmeRequest *req, int index_poller,
                                    bool inline_mode, bool *did_isr)
{
    if (req->status != NVME_SUCCESS) {
        /* Clean up DSM ranges on error */
        g_free(req->dsm_ranges);
        req->dsm_ranges = NULL;
        req->dsm_nr_ranges = 0;
    }

    /*
     * The host-link, encryption engine and controller-CPU models are
     * applied on the ring path, so a request that should pay them
     * cannot complete inline.
     */
    if (inline_mode && !n->pcie_enabled && !n->fw_enabled &&
        !n->crypto_mbps && req->ns && NS_NOSSD(req->ns)) {
        /*
         * Inline completion: NoSSD has zero latency, so the request is
         * ready now. Post the CQE directly here instead of bouncing it
         * through the to_ftl ring + per-poller pqueue in
         * nvme_process_cq_cpl, then return it to the SQ free list (mirrors
         * the cq_cpl path). The interrupt is fired once at sweep end.
         * Failed requests carry their error status in the same CQE, so the
         * leak hazard that the FTL-ring path guards against does not arise.
         */
        NvmeCQueue *cq = n->cq[sq->cqid];

        nvme_req_release_ranges(req);
        /*
         * The check at the top of the loop is taken without the queue
         * lock, so another poller sharing the queue may have filled it
         * since: hold the completion for the next sweep then.
         */
        if (cq && cq->is_active && !nvme_try_post_cqe(n, cq, req)) {
            n->poller_ctr[index_poller].nr_cq_full++;
            QTAILQ_INSERT_TAIL(&n->cpl_backlog[index_poller], req, entry);
        } else {
            if (cq && cq->is_active) {
                *did_isr = true;
                n->poller_ctr[index_poller].nr_tt_ios++;
                n->poller_ctr[index_poller].nr_model_ns += req->reqlat;
                if (n->stage_sets) {
                    nvme_stages_note(n, index_poller, req, req->t_cqe);
                }
            }
            QTAILQ_INSERT_TAIL(&sq->req_list, req, entry);
        }
    } else if (req->defer) {
        req->defer(n, req, index_poller);
    } else {
        /*
         * Always enqueue to FTL ring for completion. Failed requests
         * will hit the FTL default case (lat=0) and get completed
         * immediately with the error status. Without this, failed
         * requests would leak from the request list and never be
         * completed back to the guest, eventually causing the NVMe
         * driver to timeout and crash.
         */
        int rc;

        if (n->stage_sets) {
            req->t_handoff = femu_io_now(n);
        }
        rc = femu_ring_enqueue(n->to_ftl[index_poller], (void *)&req, 1);
        if (unlikely(rc != 1)) {
            nvme_handoff_failed(n, req, index_poller);
        }
    }
}

/* the command in slot @slot of @sq, as the fetch reads it */
static void nvme_sq_slot(FemuCtrl *n, NvmeSQueue *sq, uint32_t slot,
                         NvmeCmd *cmd)
{
    if (sq->phys_contig) {
        nvme_copy_cmd(cmd, (void *)&(((NvmeCmd *)sq->dma_addr_hva)[slot]));
    } else {
        nvme_addr_read(n, nvme_discontig(sq->prp_list, slot, n->page_size,
                                         n->sqe_size),
                       (void *)cmd, sizeof(*cmd));
    }
}

/* the status an Abort or Sanitize Namespace mark at @slot gives @cid */
static uint16_t nvme_mark_status(NvmeSQueue *sq, uint32_t slot, uint16_t cid)
{
    uint32_t mark = sq->nr_aborts ? sq->abort_cid[slot] : 0;

    if (!mark || (mark & 0xffff) != cid) {
        return 0;
    }
    return (mark & ~0xffffu) == NVME_SANNS_MARKED ?
           NVME_SANITIZE_NS_IN_PROGRESS : NVME_CMD_ABORT_REQ;
}

static void nvme_drop_mark(NvmeSQueue *sq, uint32_t slot)
{
    if (sq->nr_aborts && sq->abort_cid[slot]) {
        sq->abort_cid[slot] = 0;
        sq->nr_aborts--;
    }
}

/*
 * The end-of-life admission of a pair's Write, as nvme_eol_peek() gives
 * it for a Write alone. Returns -1 when the namespace takes no credits.
 */
static int nvme_fused_eol(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                          uint32_t *pages)
{
    uint64_t nlb = (le32_to_cpu(cmd->cdw12) & 0xffff) + 1;

    *pages = 0;
    if (!n->eol_admit || !ns->ssd || !NS_BBSSD(ns)) {
        return -1;
    }
    *pages = ssd_eol_cost(ns->ssd, nlb << ns->lbaf.lbads);
    return ssd_eol_admit(ns->ssd, *pages);
}

/*
 * Fused Compare and Write: @first, at the head of @sq, has FUSE 01b.
 * Returns the SQEs it took (1 or 2), or 0 to leave both in the queue for
 * a later sweep. Nothing changes before the pair is taken whole:
 *
 *   1 slots      next SQE missing or not FUSE 10b --> first: 0Ah alone
 *   2 structure  opcodes, NSID, SLBA, NLB         --> both 02h
 *   3 ACWU                                         --> 0014h, Write 09h
 *   4 marks, then the access checks of each command
 *   5 Compare fails --> Write 09h; Write fails --> Compare runs alone
 *   6 EOL of the Write: WAIT --> take nothing; read-only --> Write 82h
 *   7 two free requests and a staging slot, else take nothing
 */
static uint32_t nvme_fused_take(FemuCtrl *n, NvmeSQueue *sq, NvmeCmd *first,
                                int index_poller, int64_t fetched,
                                bool inline_mode, bool *did_isr)
{
    uint32_t next = sq->head + 1 == sq->size ? 0 : sq->head + 1;
    NvmeRwCmd *r1 = (NvmeRwCmd *)first;
    NvmeRwCmd *r2;
    NvmeCmd second;
    NvmeNamespace *ns = NULL;
    NvmeNamespace *ns2 = NULL;
    NvmeRequest *c;
    NvmeRequest *w;
    uint16_t sc = 0;
    uint16_t sw = 0;
    uint32_t pages = 0;
    int eol = -1;

    if (next == sq->tail) {
        goto alone;
    }
    nvme_sq_slot(n, sq, next, &second);
    if (second.fuse != FEMU_FUSE_SECOND) {
        goto alone;
    }
    /* the pair needs two requests; one alone is not enough */
    c = QTAILQ_FIRST(&sq->req_list);
    if (!c || !QTAILQ_NEXT(c, entry)) {
        return 0;
    }
    r2 = (NvmeRwCmd *)&second;
    if (first->opcode != NVME_CMD_COMPARE || second.opcode != NVME_CMD_WRITE ||
        first->nsid != second.nsid || r1->slba != r2->slba ||
        r1->nlb != r2->nlb) {
        sc = sw = NVME_INVALID_FIELD | NVME_DNR;
    } else if (le16_to_cpu(r1->nlb) > n->fused_acwu) {
        sc = NVME_ATOMIC_WRITE_UNIT_EXCEEDED | NVME_DNR;
        sw = NVME_CMD_ABORT_FAILED_FUSE;
    } else {
        sc = nvme_mark_status(sq, sq->head, first->cid);
        if (!sc) {
            sc = femu_fused_check_cmd(n, first, &ns);
        }
        if (sc) {
            /* a Compare that does not run fails its Write (2.1.3.1) */
            sw = NVME_CMD_ABORT_FAILED_FUSE;
        } else {
            sw = nvme_mark_status(sq, next, second.cid);
            if (!sw) {
                sw = femu_fused_check_cmd(n, &second, &ns2);
            }
            if (!sw) {
                eol = nvme_fused_eol(n, ns, &second, &pages);
                if (eol == FEMU_EOL_WAIT) {
                    return 0;
                }
                if (eol == FEMU_EOL_READ_ONLY) {
                    sw = NVME_WRITE_TO_RO | NVME_DNR;
                }
            }
            /* the Compare stages its data: it takes a slot */
            if (qatomic_fetch_inc(&n->fused_inflight) >= FEMU_FUSED_MAX) {
                qatomic_dec(&n->fused_inflight);
                if (eol == FEMU_EOL_ADMITTED) {
                    ssd_eol_release(ns->ssd, pages);
                }
                return 0;
            }
        }
    }

    /* take both */
    nvme_drop_mark(sq, sq->head);
    nvme_drop_mark(sq, next);
    nvme_inc_sq_head(sq);
    nvme_inc_sq_head(sq);
    c = QTAILQ_FIRST(&sq->req_list);
    QTAILQ_REMOVE(&sq->req_list, c, entry);
    w = QTAILQ_FIRST(&sq->req_list);
    QTAILQ_REMOVE(&sq->req_list, w, entry);
    nvme_req_start(n, c, first, fetched, -1, 0);
    nvme_req_start(n, w, &second, fetched, eol, pages);
    c->ns = nvme_ns(n, le32_to_cpu(first->nsid));
    w->ns = nvme_ns(n, le32_to_cpu(second.nsid));
    w->status = sw;

    if (!sc) {
        /*
         * The Compare runs. A Write that failed its checks keeps its
         * status only if the Compare then succeeds (femu_fused_run()).
         */
        c->status = NVME_SUCCESS;
        sc = femu_fused_stage(n, c, w);
        if (!sc) {
            /* logged once its status is final (femu_fused_account()) */
            w->fused_log = w->status != NVME_SUCCESS;
            c->fused = w;
            if (NS_NOSSD(c->ns)) {
                femu_fused_run(n, c, false);
                femu_fused_account(n, index_poller, w);
                nvme_req_handoff(n, sq, c, index_poller, inline_mode,
                                 did_isr);
                nvme_req_handoff(n, sq, w, index_poller, inline_mode,
                                 did_isr);
            } else {
                /* the Write rides on the Compare to the FTL thread */
                nvme_req_handoff(n, sq, c, index_poller, inline_mode,
                                 did_isr);
            }
            return 2;
        }
        nvme_eol_release(w);
        qatomic_dec(&n->fused_inflight);
        w->status = NVME_CMD_ABORT_FAILED_FUSE;
    }
    c->status = sc;
    femu_fused_log(n, c);
    femu_fused_log(n, w);
    nvme_req_handoff(n, sq, c, index_poller, inline_mode, did_isr);
    nvme_req_handoff(n, sq, w, index_poller, inline_mode, did_isr);
    return 2;

alone:
    /* FIRST with no SECOND after it fails alone (NVM 1.2, 2.1.3.1) */
    sc = nvme_mark_status(sq, sq->head, first->cid);
    nvme_drop_mark(sq, sq->head);
    nvme_inc_sq_head(sq);
    c = QTAILQ_FIRST(&sq->req_list);
    QTAILQ_REMOVE(&sq->req_list, c, entry);
    nvme_req_start(n, c, first, fetched, -1, 0);
    c->ns = nvme_ns(n, le32_to_cpu(first->nsid));
    c->fused = NULL;
    c->status = sc ? sc : NVME_CMD_ABORT_MISSING_FUSE | NVME_DNR;
    nvme_req_handoff(n, sq, c, index_poller, inline_mode, did_isr);
    return 1;
}

/* Take at most @burst commands of one queue; returns how many it took. */
static uint32_t nvme_process_sq_io(void *opaque, int index_poller,
                                   uint32_t burst)
{
    NvmeSQueue *sq = opaque;
    FemuCtrl *n = sq->ctrl;

    uint16_t status;
    hwaddr addr;
    NvmeCmd cmd;
    NvmeRequest *req;
    int processed = 0;
    bool aborted;
    uint32_t mark;
    int eol = -1;
    uint32_t eol_pages = 0;
    int64_t fetched = 0;
    uint32_t taken = 0;

    /*
     * Inline completion fast path (NoSSD only). NoSSD has a no-op timing model
     * (expire_time == stime), so bouncing each request through the to_ftl ring
     * + per-poller pqueue + nvme_process_cq_cpl is pure overhead and the
     * dominant serialization point. When enabled, complete each request
     * directly in this sweep and batch one interrupt at the end. Only ever
     * true for NoSSD; every other mode keeps the FTL-thread completion path
     * untouched. A namespace of another mode on a NoSSD controller is
     * checked per request below and takes the FTL path.
     */
    bool inline_mode = NOSSD(n) && n->hiops_inline;
    bool did_isr = false;

    nvme_update_sq_tail(sq);
    /*
     * One request per ring slot, handed to the FTL and only returned on
     * completion, so a guest that keeps submitting without waiting empties the
     * free list. Leave the rest of the burst unconsumed for the next sweep
     * rather than taking a request that is not there.
     */
    while (!nvme_sq_empty(sq) && !QTAILQ_EMPTY(&sq->req_list) &&
           taken < burst) {
        /*
         * Inline mode completes into the CQ within this same sweep, so unlike
         * the FTL path (which is latency-throttled and drip-feeds completions
         * across many sweeps) it can drain a whole SQ burst at once. Stop if the
         * paired CQ has no free slot, leaving the SQE unconsumed (head not yet
         * advanced, command not yet executed) to retry next sweep; otherwise a
         * deep SQ feeding a smaller, slowly-drained CQ would overwrite CQEs the
         * guest has not read and flip the phase tag early.
         */
        if (inline_mode) {
            NvmeCQueue *cq = n->cq[sq->cqid];
            if (cq && cq->is_active && nvme_cq_full(cq)) {
                break;
            }
        }
        if (sq->phys_contig) {
            addr = sq->dma_addr + sq->head * n->sqe_size;
            /*
             * Software-pipeline the SQ ring: prefetch the NEXT SQE slot into L1
             * while we decode and copy the current command. The SQ is a
             * contiguous guest-RAM ring (dma_addr_hva); at high IOPS its lines
             * are cold (the guest just wrote them on another core), so the
             * per-command SQE load is a memory-latency stall. A prefetch hint
             * one slot ahead overlaps that latency with the current command's
             * work. Pure hint -- no correctness impact, bounded to the ring.
             */
            {
                uint32_t nh = sq->head + 1;
                if (nh >= sq->size) {
                    nh = 0;
                }
                __builtin_prefetch(&((NvmeCmd *)sq->dma_addr_hva)[nh], 0, 3);
            }
            nvme_copy_cmd(&cmd, (void *)&(((NvmeCmd *)sq->dma_addr_hva)[sq->head]));
        } else {
            addr = nvme_discontig(sq->prp_list, sq->head, n->page_size,
                                  n->sqe_size);
            nvme_addr_read(n, addr, (void *)&cmd, sizeof(cmd));
        }
        /* the SQ fetch: the start of the latency a host sees */
        fetched = femu_io_now(n);
        if (unlikely(n->fused_cw) && cmd.fuse == FEMU_FUSE_FIRST) {
            uint32_t got = nvme_fused_take(n, sq, &cmd, index_poller,
                                           fetched, inline_mode, &did_isr);

            if (!got) {
                break;
            }
            /* a pair is one unit of the Arbitration Burst */
            taken++;
            processed += got;
            continue;
        }
        /*
         * A write that finds no room in the end-of-life reserve stays in the
         * queue, untouched, until the FTL gives credits back.
         */
        if (unlikely(n->eol_admit)) {
            eol = nvme_eol_peek(n, sq, &cmd, &eol_pages);
            if (eol == FEMU_EOL_WAIT) {
                break;
            }
        }
        mark = sq->nr_aborts ? nvme_take_mark(sq, cmd.cid) : 0;
        aborted = mark != 0;
        nvme_inc_sq_head(sq);
        taken++;

        req = QTAILQ_FIRST(&sq->req_list);
        QTAILQ_REMOVE(&sq->req_list, req, entry);
        nvme_req_start(n, req, &cmd, fetched, eol, eol_pages);
        eol = -1;
        if (n->power_loss && !aborted) {
            req->ns = nvme_ns(n, le32_to_cpu(cmd.nsid));
        }
        if (aborted) {
            /*
             * An Abort found it queued, or a Sanitize Namespace of its
             * namespace started with it queued: it completes without running.
             */
            status = mark == NVME_SANNS_MARKED ?
                     NVME_SANITIZE_NS_IN_PROGRESS : NVME_CMD_ABORT_REQ;
        } else if (n->power_loss && req->ns) {
            status = NVME_SUCCESS;
        } else {
            if (nvme_ns_shared(n)) {
                qemu_mutex_lock(&n->subsys->ns_lock);
            }
            status = nvme_io_cmd(n, &cmd, req);
            if (nvme_ns_shared(n)) {
                qemu_mutex_unlock(&n->subsys->ns_lock);
            }
        }
        req->status = status;
        /* a Cancel completes without the FTL (femu-cancel.c) */
        if (unlikely(req->cmd_opcode == NVME_CMD_CANCEL) && n->cancel) {
            femu_cancel_fetched(n, req, index_poller);
            processed++;
            continue;
        }

        /*
         * Host I/O totals for the SMART health log, counted here so every mode
         * is covered: this is the one point each I/O command passes through
         * before it is handed to whichever mode owns the namespace. Only
         * commands that moved host data count, and only when they succeeded.
         * Zone Append is a write that names no LBA, so it is counted as one.
         */
        /* memory and program commands move no logical blocks */
        if (!n->power_loss && status == NVME_SUCCESS && req->ns &&
            !NS_SLM(req->ns) && !NS_CP(req->ns)) {
            FemuPollerCtr *ctr = &n->poller_ctr[index_poller];
            uint64_t bytes;

            /*
             * A key-value command carries the size of its value in CDW10 and
             * never sets nlb, so the block arithmetic below yields zero for it.
             * Store and Retrieve share their opcodes with Write and Read, so
             * they are counted as commands either way; without this they were
             * counted as commands that moved no data at all.
             */
            if (NS_KVSSD(req->ns)) {
                /*
                 * The field in the command is the size of the host's buffer,
                 * not what the device put in it, so a retrieve naming a buffer
                 * of four gigabytes for a one-byte value used to add four
                 * gigabytes to the figure the health log reports.
                 */
                bytes = req->xfer_bytes;
            } else {
                bytes = (uint64_t)req->nlb <<
                    req->ns->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX(req->ns->id_ns.flbas)].lbads;
            }

            /* query-stats reads these from the main loop */
            switch (req->cmd_opcode) {
            case NVME_CMD_READ:
                qatomic_set(&ctr->nr_host_rd_cmds, ctr->nr_host_rd_cmds + 1);
                qatomic_set(&ctr->nr_host_rd_bytes,
                            ctr->nr_host_rd_bytes + bytes);
                break;
            case NVME_CMD_WRITE:
            case NVME_CMD_ZONE_APPEND:
                qatomic_set(&ctr->nr_host_wr_cmds, ctr->nr_host_wr_cmds + 1);
                qatomic_set(&ctr->nr_host_wr_bytes,
                            ctr->nr_host_wr_bytes + bytes);
                break;
            default:
                break;
            }
        }

        /*
         * A write's data crosses the host link before the media can program
         * it, so with the link model on it books the transfer now and the
         * FTL starts at its end, where nvme_link_write_first() allows it.
         * Only a command that passed its checks moves data.
         */
        if (unlikely(n->pcie_enabled) && n->pcie_write_first &&
            status == NVME_SUCCESS && nvme_link_write_first(n, req)) {
            int64_t shift = nvme_link_book(n, true, nvme_link_bytes(req),
                                           req->stime) - req->stime;

            req->stime += shift;
            req->expire_time += shift;
            req->link_early = true;
        }

        nvme_req_handoff(n, sq, req, index_poller, inline_mode, &did_isr);
        processed++;
    }

    /*
     * Inline mode batches the interrupt: one fire per sweep for this SQ's CQ,
     * plus the CQ head/eventidx publish so the guest suppresses its CQ-head
     * doorbell MMIO (see nvme_update_cq_eventidx). The FTL-ring path fires its
     * interrupt from nvme_process_cq_cpl instead.
     */
    if (inline_mode && did_isr) {
        NvmeCQueue *cq = n->cq[sq->cqid];
        if (cq && cq->is_active) {
            nvme_update_cq_eventidx(cq);
            nvme_cq_notify(n, cq);
        }
    }

    nvme_update_sq_eventidx(sq);
    sq->completed += processed;
    return taken;
}

static void nvme_post_cqe(NvmeCQueue *cq, NvmeRequest *req)
{
    FemuCtrl *n = cq->ctrl;
    NvmeSQueue *sq = req->sq;
    NvmeCqe *cqe = &req->cqe;
    uint8_t phase = cq->phase;

    if (n->print_log) {
        femu_debug("%s,req,lba:%lu,lat:%lu\n", n->devname, req->slba, req->reqlat);
    }
    trace_femu_cqe(cq->cqid, req->cqe.cid, req->cmd_opcode, req->slba,
                   req->nlb, req->status, req->reqlat);
    cqe->status = cpu_to_le16((req->status << 1) | phase);
    cqe->sq_id = cpu_to_le16(sq->sqid);
    cqe->sq_head = cpu_to_le16(sq->head);

    /*
     * An Execute keeps its program and range set in use until it completes.
     * The completion is written with the CSD lock held and the use released
     * under it, so an admin command sees either both or neither.
     */
    /*
     * One time for the CQE write, taken before any bookkeeping: the trace,
     * the OCP latency monitor and the stage histograms all count to it, so
     * none of them counts the work of another.
     */
    if (unlikely(req->csd_use)) {
        femu_csd_post_cqe(n, cq, req);
    } else {
        nvme_write_cqe(n, cq, cqe);
        femu_note_cqe_time(n, req);
    }
    nvme_inc_cq_tail(cq);
    /* wb-fail: the host now has the error, so report=once is spent */
    if (unlikely(req->wbf_tok)) {
        femu_wbf_posted(n, req);
    }
    if (unlikely(qatomic_read(&n->iotrace_on)) && cq->cqid) {
        femu_iotrace_note(n, req, req->t_cqe);
    }
    if (unlikely(req->cmd_opcode == NVME_CMD_ZONE_MGMT_SEND) && cq->cqid &&
        req->ns && req->ns->csi == NVME_CSI_ZONED) {
        const NvmeCmd *cmd = &req->cmd;
        uint32_t dw13 = le32_to_cpu(cmd->cdw13);

        trace_femu_zms_cqe(sq->sqid, le16_to_cpu(cqe->cid),
                           le32_to_cpu(cmd->nsid), ldq_le_p(&cmd->cdw10),
                           dw13 & 0xff, !!(dw13 & 0x100), req->status);
    }
    /* OCP latency monitor: SQ fetch to CQE write, I/O queues only */
    if (unlikely(n->ocp) && cq->cqid) {
        femu_ocp_lat_note(n, req, req->t_cqe);
    }
    /*
     * OCP event injection: a pending event counts the NVM Read commands
     * that complete, with any status (ERRIEDP-4).
     */
    if (unlikely(qatomic_read(&n->ocp_inj_reads)) &&
        req->cmd_opcode == NVME_CMD_READ && req->ns &&
        (req->ns->csi == NVME_CSI_NVM || req->ns->csi == NVME_CSI_ZONED)) {
        nvme_ocp_inj_read_done(n);
    }

    /*
     * Nothing to count with coalescing off, on the admin queue, or on a
     * queue that never interrupts.
     */
    if (cq->cqid && cq->irq_enabled && n->features.int_coalescing) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        qemu_spin_lock(&v->lock);
        if (!v->pending) {
            v->first_ns = femu_dev_now(n);
        }
        v->pending++;
        /* the spec recommends no coalescing for a completion with an error */
        if (req->status) {
            v->urgent = true;
        }
        v->cq = cq;
        qemu_spin_unlock(&v->lock);
    }
}

/*
 * Interrupt Coalescing (Feature 08h) for @cq: the entries and the delay that
 * may wait for one interrupt. It is off for the Admin Completion Queue, when
 * the threshold or the time is 0h, and for a vector with Coalescing Disable
 * set in Feature 09h.
 */
static bool nvme_cq_coalesces(FemuCtrl *n, NvmeCQueue *cq, uint32_t *thr,
                              int64_t *time_ns)
{
    uint32_t ic = n->features.int_coalescing;
    PCIDevice *pci = &n->parent_obj;

    if (!cq->cqid || !NVME_INTC_THR(ic) || !NVME_INTC_TIME(ic)) {
        return false;
    }
    /*
     * The pin is a level the controller recomputes from the queues, so it
     * cannot hold one; the threshold is only a recommendation.
     */
    if (!msix_enabled(pci) && !msi_enabled(pci)) {
        return false;
    }
    if (cq->vector <= n->nr_io_queues &&
        (n->features.int_vector_config[cq->vector] & (1 << 16))) {
        return false;
    }
    *thr = NVME_INTC_THR(ic) + 1;
    *time_ns = (int64_t)NVME_INTC_TIME(ic) * 100 * SCALE_US;
    return true;
}

/*
 * Interrupt the host for the entries posted to @cq, unless coalescing holds
 * them: fewer than the threshold, none with an error, and the first posted
 * less than the aggregation time ago. Without coalescing every call with an
 * entry posted interrupts, as before.
 */
static void nvme_cq_notify(FemuCtrl *n, NvmeCQueue *cq)
{
    NvmeIcVector *v;
    uint32_t thr;
    int64_t time_ns;
    bool fire = false;

    if (!cq->cqid || !n->features.int_coalescing) {
        nvme_isr_notify_io(cq);
        return;
    }
    /* it counted nothing, and must not send what other queues hold */
    if (!cq->irq_enabled) {
        return;
    }
    v = &n->features.ic_vec[cq->vector];
    qemu_spin_lock(&v->lock);
    /* another queue on the vector may have sent its interrupt already */
    if (v->pending &&
        (!nvme_cq_coalesces(n, cq, &thr, &time_ns) || v->urgent ||
         v->pending >= thr ||
         femu_dev_now(n) - v->first_ns >= time_ns)) {
        v->pending = 0;
        v->urgent = false;
        fire = true;
    }
    qemu_spin_unlock(&v->lock);
    if (fire) {
        nvme_isr_notify_io(cq);
    }
}

/* Interrupt for @cq now, and drop what its vector held. */
void nvme_cq_notify_now(FemuCtrl *n, NvmeCQueue *cq)
{
    if (!cq->irq_enabled) {
        return;
    }
    if (n->features.ic_vec && cq->vector <= n->nr_io_queues) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        qemu_spin_lock(&v->lock);
        v->pending = 0;
        v->urgent = false;
        qemu_spin_unlock(&v->lock);
    }
    nvme_isr_notify_io(cq);
}

/*
 * Send what every vector holds: Feature 08h or 09h is changing, so the
 * held entries no longer follow the rules they were held under. The
 * caller holds the BQL and has paused the pollers.
 */
void nvme_ic_flush(FemuCtrl *n)
{
    for (uint32_t i = 0; n->features.ic_vec && i <= n->nr_io_queues; i++) {
        NvmeIcVector *v = &n->features.ic_vec[i];

        if (v->pending && v->cq) {
            nvme_isr_notify_now(v->cq);
        }
        v->pending = 0;
        v->urgent = false;
    }
}


/*
 * Firmware time for one I/O command: the per-opcode figure when it is set,
 * otherwise fw_cpu_ns. fw_cpu_ns alone covers Read, Write and Zone Append, as
 * it always has; other commands pay only fw_other_ns.
 */
static uint64_t nvme_fw_cost(FemuCtrl *n, uint8_t opcode)
{
    switch (opcode) {
    case NVME_CMD_READ:
        return n->fw_read_ns ? n->fw_read_ns : n->fw_cpu_ns;
    case NVME_CMD_WRITE:
    case NVME_CMD_ZONE_APPEND:
        return n->fw_write_ns ? n->fw_write_ns : n->fw_cpu_ns;
    default:
        return n->fw_other_ns;
    }
}

static void nvme_process_cq_cpl(void *arg, int index_poller)
{
    FemuCtrl *n = (FemuCtrl *)arg;
    NvmeCQueue *cq = NULL;
    NvmeRequest *req = NULL;
    struct rte_ring *rp = n->to_ftl[index_poller];
    pqueue_t *pq = n->pq[index_poller];
    bool *should_isr = nvme_should_isr(n, index_poller);
    uint32_t hold = qatomic_read(&n->test_cpl_hold);
    bool fs = unlikely(n->fsched != NULL);
    uint64_t now;
    int processed = 0;
    int rc;
    int i;

    if (n->use_ftl_thread) {
        rp = n->to_poller[index_poller];
    }

    /*
     * events_file: a cfs or power-loss holds a command before it runs.
     * From the fence on, this poller posts no I/O CQE: the ack tells the
     * BH that no CQE after the parked command can reach the host.
     * x-cpl-hold 3 makes the last poller skip this check. Read the hook
     * after the fence: a pass that read it before the hook was set must
     * not ack a fence that came after the hook.
     */
    if (fs) {
        uint32_t fence = qatomic_load_acquire(&n->fs_fence);

        if (fence && !(index_poller == n->nr_pollers &&
                       unlikely(qatomic_read(&n->test_cpl_hold) == 3))) {
            qatomic_store_release(&n->fs_fence_ack[index_poller], fence);
            return;
        }
    }
    /* x-cpl-hold 3 holds nothing more: the checks in the pass decide */
    if (unlikely(hold == 3)) {
        hold = 0;
    }

    while (hold != 1 && femu_ring_count(rp)) {
        req = NULL;
        rc = femu_ring_dequeue(rp, (void *)&req, 1);
        if (rc != 1) {
            femu_err("dequeue from to_poller request failed\n");
        }
        assert(req);
        if (n->stage_sets) {
            req->t_return = femu_io_now(n);
        }
        /* a bbssd fused Write ran on the FTL thread: settle it here */
        if (unlikely(n->fused_cw) && n->use_ftl_thread &&
            req->cmd.fuse == FEMU_FUSE_SECOND) {
            femu_fused_account(n, index_poller, req);
        }

        /*
         * Optional host-link model: a read's data crosses the link after the
         * media, before the completion is posted. A write booked its
         * transfer at submit, unless pcie_write_first=off keeps the old
         * order.
         */
        if (unlikely(n->pcie_enabled) && !req->link_early &&
            nvme_link_applies(req)) {
            req->expire_time = nvme_link_book(n, req->is_write,
                                              nvme_link_bytes(req),
                                              req->expire_time);
        }

        /*
         * Optional inline encryption engine (crypto_mbps): the data a
         * command reads or programs passes the one engine, at its
         * throughput, so a slow engine caps the drive's bandwidth. 1 MB/s
         * is one byte per microsecond. Requests take the engine in the
         * order the poller sees them, as they take the link.
         */
        if (unlikely(n->crypto_mbps) && nvme_crypto_bytes(req)) {
            uint64_t ns = nvme_crypto_bytes(req) * 1000 / n->crypto_mbps;
            uint64_t start;

            pthread_spin_lock(&n->crypto_lock);
            start = MAX(n->crypto_next_avail_time,
                        (uint64_t)req->expire_time);
            n->crypto_next_avail_time = start + ns;
            req->expire_time = (int64_t)n->crypto_next_avail_time;
            pthread_spin_unlock(&n->crypto_lock);
        }

        /*
         * Optional controller-CPU model: charge each command its firmware
         * time on the core that is free soonest. At high rates this caps
         * throughput at about fw_cores commands per firmware time, the way a
         * real controller's CPUs do. It is a separate resource from the
         * link, so it takes its own lock.
         */
        if (unlikely(n->fw_enabled)) {
            uint64_t cost = nvme_fw_cost(n, req->cmd_opcode);

            if (cost) {
                uint64_t *core = &n->fw_core_avail[0];
                uint64_t start;

                pthread_spin_lock(&n->fw_cpu_lock);
                for (uint32_t c = 1; c < n->fw_cores; c++) {
                    if (n->fw_core_avail[c] < *core) {
                        core = &n->fw_core_avail[c];
                    }
                }
                start = MAX(*core, (uint64_t)req->expire_time);
                *core = start + cost;
                n->fw_cpu_next_avail_time = *core;
                req->expire_time = (int64_t)*core;
                pthread_spin_unlock(&n->fw_cpu_lock);
            }
        }

        /*
         * events_file delay: after the shared bookings above, so only this
         * CQE moves. nr_model_ns counts it, as the host waits for it.
         */
        if (unlikely(req->fs_delay_ms)) {
            int64_t d = (int64_t)req->fs_delay_ms * SCALE_MS;

            req->expire_time += d;
            req->reqlat += d;
        }

        /* a Cancel found it before its FTL step: a deferred abort */
        if (unlikely(req->cancel)) {
            req->cancel = false;
            if (req->status == NVME_SUCCESS) {
                req->status = NVME_CMD_ABORT_REQ;
                req->cqe.res64 = 0;
            }
        }
        /* events_file hang: held with no CQE until a reclaim */
        if (unlikely(req->fs_hang)) {
            femu_fsched_hang(n, index_poller, req);
            continue;
        }
        pqueue_insert(pq, req);
    }

    if (!QTAILQ_EMPTY(&n->cpl_backlog[index_poller])) {
        processed += nvme_post_backlog(n, index_poller, should_isr);
    }

    while (!hold && (req = pqueue_peek(pq))) {
        /* a fence set during this pass: at most the CQE in hand posted */
        if (fs && qatomic_read(&n->fs_fence)) {
            break;
        }
        now = femu_io_now(n);
        if (now < req->expire_time) {
            break;
        }
        /*
         * A linked CXL medium still caches what this command replaced. Hold
         * it, and what is due after it, until the main loop has dropped that.
         */
        if (req->cxl_seq) {
            const uint64_t *done = qatomic_read(&n->cxl_done);

            if (done && qatomic_load_acquire(done) < req->cxl_seq) {
                break;
            }
        }

        pqueue_pop(pq);
        /*
         * A submission queue names the completion queue it reports to, and the
         * two need not share a number. Indexing by the submission queue's own
         * id sends the completion to whichever queue happens to carry that
         * number -- the wrong one, with its phase tag and its interrupt -- or
         * to none at all when no such queue exists.
         */
        cq = n->cq[req->sq->cqid];
        nvme_req_release_ranges(req);
        if (!cq->is_active) {
            /* CQ inactive: return request to SQ free list to avoid leak */
            if (req->csd_use) {
                femu_csd_req_done(n, req);
            }
            /* wb-fail: the host never sees this report */
            if (unlikely(req->wbf_tok)) {
                femu_wbf_dropped(n, req);
            }
            QTAILQ_INSERT_TAIL(&req->sq->req_list, req, entry);
            continue;
        }
        if (!nvme_try_post_cqe(n, cq, req)) {
            n->poller_ctr[index_poller].nr_cq_full++;
            QTAILQ_INSERT_TAIL(&n->cpl_backlog[index_poller], req, entry);
            continue;
        }
        if (n->stage_sets) {
            /* the time the entry was written, as the host sees it */
            nvme_stages_note(n, index_poller, req, req->t_cqe);
        }
        if (fs) {
            n->poller_ctr[index_poller].nr_fs_cqes++;
        }
        QTAILQ_INSERT_TAIL(&req->sq->req_list, req, entry);
        processed++;
        /* per-poller counters: no shared cacheline on the hot path */
        n->poller_ctr[index_poller].nr_tt_ios++;
        n->poller_ctr[index_poller].nr_model_ns += req->reqlat;
        if (now - req->expire_time >= 20000) {
            n->poller_ctr[index_poller].nr_tt_late_ios++;
            if (n->print_log) {
                femu_debug("%s,diff,pq.count=%lu,%" PRId64 ", %ld/%ld\n",
                           n->devname, pqueue_size(pq), now - req->expire_time,
                           n->poller_ctr[index_poller].nr_tt_late_ios,
                           n->poller_ctr[index_poller].nr_tt_ios);
            }
        }
        should_isr[req->sq->cqid] = true;
    }

    /*
     * Coalesced entries wait for their aggregation time. Each vector is
     * checked by one poller: vector v by the poller with v % pollers equal
     * to its own index % pollers.
     */
    if (n->features.int_coalescing) {
        for (i = 0; i <= n->nr_io_queues; i++) {
            NvmeIcVector *v = &n->features.ic_vec[i];
            NvmeCQueue *vcq = qatomic_read(&v->cq);

            if (i % n->nr_pollers == index_poller % n->nr_pollers &&
                qatomic_read(&v->pending) && vcq && vcq->is_active) {
                nvme_update_cq_eventidx(vcq);
                nvme_cq_notify(n, vcq);
            }
        }
    }

    if (processed == 0)
        return;

    /*
     * One interrupt per completion queue this sweep posted to, with the CQ
     * eventidx published alongside so the guest can skip its CQ-head doorbell
     * (see nvme_update_cq_eventidx). The queue a completion went to is the one
     * its submission queue names, which need not be in this poller's shard.
     * Interrupt coalescing may hold the interrupt back.
     */
    for (i = 1; i <= n->nr_io_queues; i++) {
        if (should_isr[i]) {
            /* the host reads EventIdx once interrupted, so publish it first */
            nvme_update_cq_eventidx(n->cq[i]);
            nvme_cq_notify(n, n->cq[i]);
            should_isr[i] = false;
        }
    }
}

/* the active I/O queue @q with its completion queue, or NULL */
static NvmeSQueue *nvme_wrr_sq(FemuCtrl *n, uint32_t q)
{
    NvmeSQueue *sq = n->sq[q];
    NvmeCQueue *cq = sq ? n->cq[sq->cqid] : NULL;

    if (!sq || !sq->is_active || !cq || !cq->is_active) {
        return NULL;
    }
    /* acquire: pair with the smp_wmb() before is_active=true */
    smp_rmb();
    return sq;
}

static uint32_t nvme_sq_avail(NvmeSQueue *sq)
{
    return (sq->tail + sq->size - sq->head) % sq->size;
}

/*
 * The next queue of class @prio with commands, from the class cursor on,
 * that this grant has not found blocked.
 */
static NvmeSQueue *nvme_wrr_pick(FemuCtrl *n, uint8_t prio)
{
    uint32_t nq = n->nr_io_queues;

    for (uint32_t k = 0; k < nq; k++) {
        uint32_t q = (n->wrr_cursor[prio] + k) % nq + 1;
        NvmeSQueue *sq = nvme_wrr_sq(n, q);

        if (sq && sq->qprio == prio && !n->wrr_tried[q] &&
            nvme_sq_avail(sq)) {
            return sq;
        }
    }
    return NULL;
}

/*
 * One weighted round robin grant (CC.AMS 001b, one poller). Urgent queues
 * go first; then high, medium and low by their credits, HPW + 1, MPW + 1
 * and LPW + 1, refilled when no class with commands has credit. A grant
 * takes at most 2^AB commands and at most what the queue held at its
 * start. A queue that takes none (no free request, a full completion
 * queue, admission) is passed over without a charge and tried again in
 * the next grant.
 */
static void nvme_wrr_grant(FemuCtrl *n, int index)
{
    uint32_t arb = qatomic_read(&n->features.arbitration);
    uint32_t ab = NVME_ARB_AB(arb) == 7 ? UINT32_MAX : 1u << NVME_ARB_AB(arb);
    bool refilled = false;

    /* the admin queue goes before any I/O */
    if (qatomic_read(&n->admin_busy)) {
        return;
    }
    for (uint32_t q = 1; q <= n->nr_io_queues; q++) {
        NvmeSQueue *sq = nvme_wrr_sq(n, q);

        n->wrr_tried[q] = false;
        if (sq) {
            nvme_update_sq_tail(sq);
        }
    }
    for (;;) {
        NvmeSQueue *sq = nvme_wrr_pick(n, NVME_Q_PRIO_URGENT);
        uint8_t cls = NVME_Q_PRIO_URGENT;
        uint32_t budget;
        uint32_t taken;

        for (uint8_t c = NVME_Q_PRIO_HIGH; !sq && c <= NVME_Q_PRIO_LOW; c++) {
            if (n->wrr_credit[c]) {
                sq = nvme_wrr_pick(n, c);
                cls = c;
            }
        }
        if (!sq) {
            bool waiting = false;

            for (uint8_t c = NVME_Q_PRIO_HIGH; c <= NVME_Q_PRIO_LOW; c++) {
                waiting |= nvme_wrr_pick(n, c) != NULL;
            }
            if (!waiting || refilled) {
                return;
            }
            n->wrr_credit[NVME_Q_PRIO_HIGH] = NVME_ARB_HPW(arb) + 1;
            n->wrr_credit[NVME_Q_PRIO_NORMAL] = NVME_ARB_MPW(arb) + 1;
            n->wrr_credit[NVME_Q_PRIO_LOW] = NVME_ARB_LPW(arb) + 1;
            refilled = true;
            continue;
        }
        budget = MIN(ab, nvme_sq_avail(sq));
        if (cls != NVME_Q_PRIO_URGENT) {
            budget = MIN(budget, n->wrr_credit[cls]);
        }
        taken = nvme_process_sq_io(sq, index, budget);
        if (taken) {
            if (cls != NVME_Q_PRIO_URGENT) {
                n->wrr_credit[cls] -= taken;
            }
            /* the next grant of this class starts after this queue */
            n->wrr_cursor[cls] = sq->sqid % n->nr_io_queues;
            return;
        }
        n->wrr_tried[sq->sqid] = true;
    }
}

/* Clear the credits and cursors; the pollers must be paused. */
void nvme_wrr_reset(FemuCtrl *n)
{
    memset(n->wrr_credit, 0, sizeof(n->wrr_credit));
    memset(n->wrr_cursor, 0, sizeof(n->wrr_cursor));
}

static bool nvme_wrr_on(FemuCtrl *n)
{
    return n->wrr && NVME_CC_AMS(n->bar.cc) == 1;
}

void *nvme_poller(void *arg)
{
    FemuCtrl *n = ((NvmePollerThreadArgument *)arg)->n;
    int index = ((NvmePollerThreadArgument *)arg)->index;
    uint32_t burst;
    uint32_t fz;
    int i;

    /* the log trace backend reads its file under RCU */
    rcu_register_thread();
    switch (n->multipoller_enabled) {
    case 1:
        while (!n->poller_stopping) {
            if ((!n->dataplane_started)) {
                n->poller_in_sweep[index] = false;
                usleep(1000);
                continue;
            }

            /*
             * Quiesce handshake (Dekker-style): mark in_sweep, barrier, then
             * re-check dataplane_started. If nvme_clear_ctrl() cleared it after
             * our top check but before this barrier, we observe it here and
             * back off, so we never touch queue / dbbuf shadow memory that
             * clear_ctrl is about to free. Conversely clear_ctrl, after
             * clearing dataplane_started, waits for in_sweep==false, so it
             * never frees under an active sweep.
             */
            n->poller_in_sweep[index] = true;
            smp_mb();
            if (!n->dataplane_started) {
                n->poller_in_sweep[index] = false;
                usleep(1000);
                continue;
            }

            /*
             * Sweep this poller's round-robin shard of queues. With M:N
             * (poller_ratio > 1) one poller owns queues {index, index+M,
             * index+2M, ...} where M = nr_pollers. With ratio == 1,
             * nr_pollers == nr_io_queues and the loop runs once for q == index
             * -- identical to the original one-queue-per-poller behavior.
             */
            fz = qatomic_load_acquire(&n->adm_freeze);
            burst = fz || qatomic_read(&n->test_fetch_hold) ? 0 :
                    nvme_arb_burst(n);
            if (burst && nvme_wrr_on(n)) {
                nvme_wrr_grant(n, index);
                burst = 0;
            }
            for (int q = index; burst && q <= n->nr_io_queues;
                 q += n->nr_pollers) {
                NvmeSQueue *sq = n->sq[q];
                NvmeCQueue *cq = sq ? n->cq[sq->cqid] : NULL;
                if (sq && sq->is_active && cq && cq->is_active) {
                    /* acquire: pair with the smp_wmb() before is_active=true
                     * in nvme_create_sq so we see a fully-initialized sq/cq */
                    smp_rmb();
                    /*
                     * Pass the POLLER index, not q. to_ftl/to_poller/pq are
                     * poller-indexed (sized nr_pollers+1); every SQ in this
                     * poller's shard intentionally funnels its requests through
                     * ring `index`, and the FTL thread / completion path key off
                     * the same poller index. Using `q` here would index those
                     * poller-sized arrays out of bounds. Do NOT change to `q`.
                     */
                    nvme_process_sq_io(sq, index, burst);
                }
            }
            nvme_process_cq_cpl(n, index);
            if (unlikely(fz)) {
                /* this sweep took no SQE: the drain may count on it */
                qatomic_store_release(&n->adm_freeze_ack[index], fz);
            }
            /* release: queue / eventidx writes in this sweep must be globally
             * visible before clear_ctrl can observe in_sweep==false and free */
            smp_mb();
            n->poller_in_sweep[index] = false;
        }
        break;
    default:
        while (!n->poller_stopping) {
            if ((!n->dataplane_started)) {
                n->poller_in_sweep[index] = false;
                usleep(1000);
                continue;
            }

            n->poller_in_sweep[index] = true;
            smp_mb();
            if (!n->dataplane_started) {
                n->poller_in_sweep[index] = false;
                usleep(1000);
                continue;
            }

            /*
             * The only poller sweeps every queue; realize refuses settings
             * that would start more than one here. Several submission queues
             * may share one completion queue, so the queue to check is the one
             * this submission queue names, not the one with the same number.
             */
            fz = qatomic_load_acquire(&n->adm_freeze);
            burst = fz || qatomic_read(&n->test_fetch_hold) ? 0 :
                    nvme_arb_burst(n);
            if (burst && nvme_wrr_on(n)) {
                nvme_wrr_grant(n, index);
                burst = 0;
            }
            for (i = 1; burst && i <= n->nr_io_queues; i++) {
                NvmeSQueue *sq = n->sq[i];
                NvmeCQueue *cq = sq ? n->cq[sq->cqid] : NULL;
                if (sq && sq->is_active && cq && cq->is_active) {
                    /* acquire: pair with the smp_wmb() before is_active=true
                     * in nvme_create_sq so we see a fully-initialized sq/cq */
                    smp_rmb();
                    nvme_process_sq_io(sq, index, burst);
                }
            }
            nvme_process_cq_cpl(n, index);
            if (unlikely(fz)) {
                /* this sweep took no SQE: the drain may count on it */
                qatomic_store_release(&n->adm_freeze_ack[index], fz);
            }
            /* release: queue / eventidx writes in this sweep must be globally
             * visible before clear_ctrl can observe in_sweep==false and free */
            smp_mb();
            n->poller_in_sweep[index] = false;
        }
        break;
    }

    n->poller_in_sweep[index] = false;

    rcu_unregister_thread();
    return NULL;
}

/*
 * Map an SGL data pointer. A controller without SGLs, or a reserved PSDT, is an
 * invalid field; a malformed list reports the status the mapper chose.
 */
static uint16_t nvme_rw_map_sgl(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                NvmeRequest *req, uint64_t data_size)
{
    uint16_t status = NVME_INVALID_FIELD | NVME_DNR;

    if (n->sgl && cmd->psdt <= NVME_PSDT_SGL_MPTR_SGL) {
        status = nvme_map_sgl(&req->qsg, &req->iov, cmd->dptr.sgl, data_size,
                              true, n);
    }
    if (status) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, status & ~NVME_DNR,
                            offsetof(NvmeRwCmd, prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
    }
    return status;
}

/*
 * Extended LBAs (NVM 1.2, 2.1.4.1): each block's metadata follows its data in
 * the host buffer, so the transfer is nlb * (block + ms) bytes, split between
 * the two stores. A write takes the whole buffer before storing any of it,
 * and both directions hold the metadata lock so a block's pair stays together.
 */
static uint16_t nvme_rw_extended(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req, uint64_t slba, uint32_t nlb,
                                 uint64_t data_offset)
{
    uint16_t ms = nvme_ns_ms(ns);
    uint64_t ds = 1ULL << NVME_ID_NS_LBADS(ns);
    uint64_t unit = ds + ms;
    uint64_t len = (uint64_t)nlb * unit;
    uint8_t *data = (uint8_t *)n->mbe->logical_space + data_offset;
    g_autofree uint8_t *buf = NULL;
    uint16_t status;
    uint32_t i;

    /*
     * The data pointer is walked with a 32-bit length; without MDTS the
     * interleaved total can pass it where the data alone does not.
     */
    if (len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    buf = g_malloc(len);
    if (req->is_write) {
        status = dma_write_cmd(n, cmd, buf, len);
        if (status) {
            return status;
        }
        qemu_mutex_lock(&ns->mdata_lock);
        backend_lock_range(n->mbe, data_offset, nlb * ds);
        for (i = 0; i < nlb; i++) {
            memcpy(data + i * ds, buf + i * unit, ds);
            memcpy(ns->mdata + (slba + i) * ms, buf + i * unit + ds, ms);
        }
        backend_unlock_range(n->mbe, data_offset, nlb * ds);
        qemu_mutex_unlock(&ns->mdata_lock);
        nvme_mark_written(ns, slba, nlb);
    } else {
        qemu_mutex_lock(&ns->mdata_lock);
        backend_lock_range(n->mbe, data_offset, nlb * ds);
        for (i = 0; i < nlb; i++) {
            memcpy(buf + i * unit, data + i * ds, ds);
            memcpy(buf + i * unit + ds, ns->mdata + (slba + i) * ms, ms);
        }
        backend_unlock_range(n->mbe, data_offset, nlb * ds);
        qemu_mutex_unlock(&ns->mdata_lock);
        status = dma_read_cmd(n, cmd, buf, len);
        if (status) {
            return status;
        }
    }

    req->slba = slba;
    req->nlb = nlb;
    req->status = NVME_SUCCESS;
    return NVME_SUCCESS;
}

typedef struct NvmeMarkRange {
    NvmeNamespace *ns;
    uint64_t slba;
    uint32_t nlb;
} NvmeMarkRange;

static void nvme_mark_range_cb(void *opaque)
{
    NvmeMarkRange *m = opaque;

    nvme_mark_written(m->ns, m->slba, m->nlb);
}

uint16_t nvme_rw(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd, NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    NvmeMarkRange mark;
    uint16_t ctrl = le16_to_cpu(rw->control);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint64_t prp1 = le64_to_cpu(rw->prp1);
    uint64_t prp2 = le64_to_cpu(rw->prp2);
    const uint8_t lba_index = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    const uint16_t ms = le16_to_cpu(ns->id_ns.lbaf[lba_index].ms);
    const uint8_t data_shift = ns->id_ns.lbaf[lba_index].lbads;
    uint64_t data_size = (uint64_t)nlb << data_shift;
    /*
     * Address the backend within this namespace's slice. backend_offset is 0 for
     * the first namespace, so single-namespace addressing is unchanged; without it
     * every namespace would start at backend offset 0 and alias the others.
     */
    uint64_t data_offset = ns->backend_offset + (slba << data_shift);
    uint64_t meta_size = nlb * ms;
    /* interleaved metadata counts towards the transfer, and so MDTS */
    bool extended = meta_size && NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas);
    uint64_t mptr = le64_to_cpu(rw->mptr);
    g_autofree uint8_t *mbuf = NULL;
    uint64_t elba = slba + nlb;
    uint16_t err;
    int ret;

    req->is_write = (rw->opcode == NVME_CMD_WRITE) ? 1 : 0;
    if (req->is_write) {
        nvme_note_user_write(n);
    }

    if (n->streams && ns->streams_enabled && req->is_write &&
        ((ctrl >> 4) & 15) > 1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (req->is_write && nvme_dp_dtype_invalid(ns, (ctrl >> 4) & 15)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (femu_pi_type(ns) && ms == femu_pi_size(ns) &&
        (ctrl & NVME_RW_PRINFO_PRACT)) {
        extended = false;
    }
    err = femu_nvme_rw_check_req(n, ns, cmd, req, slba, elba, nlb, ctrl,
                                 extended ? data_size + meta_size : data_size,
                                 meta_size);
    if (err)
        return err;

    if (n->power_loss && req->is_write) {
        uint8_t *data = g_malloc(data_size);

        err = dma_write_cmd(n, cmd, data, data_size);
        if (err) {
            g_free(data);
            return err;
        }
        req->write_data = data;
        req->slba = slba;
        req->nlb = nlb;
        return NVME_SUCCESS;
    }

    if (n->power_loss) {
        req->slba = slba;
        req->nlb = nlb;
        backend_lock_range(n->mbe, data_offset, data_size);
        err = dma_read_cmd(n, cmd,
                           (uint8_t *)n->mbe->logical_space + data_offset,
                           data_size);
        backend_unlock_range(n->mbe, data_offset, data_size);
        return err;
    }

    if (femu_pi_type(ns)) {
        return femu_pi_rw(n, ns, cmd, req);
    }
    if (extended) {
        return nvme_rw_extended(n, ns, cmd, req, slba, nlb, data_offset);
    }

    /*
     * Separate metadata travels through one contiguous, dword aligned buffer
     * at MPTR, whichever way the data does; only PSDT 10b would make MPTR an
     * SGL descriptor, and that is not offered. A write's metadata is taken
     * before any data moves and stored only once the data is, so a bad MPTR
     * leaves the blocks as they were rather than new data with old metadata.
     */
    if (meta_size) {
        if (cmd->psdt == NVME_PSDT_SGL_MPTR_SGL || (mptr & 0x3)) {
            nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                                offsetof(NvmeRwCmd, mptr), 0, ns->id,
                                cmd->opcode, ns->csi);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (req->is_write) {
            /*
             * Take all of both before storing either: a transfer that fails
             * part way must leave the blocks as they were, data and metadata.
             */
            g_autofree uint8_t *dbuf = g_malloc(data_size);

            mbuf = g_malloc(meta_size);
            if (femu_dma_read(n, mptr, mbuf, meta_size)) {
                return NVME_DATA_TRAS_ERROR | NVME_DNR;
            }
            err = dma_write_cmd(n, cmd, dbuf, data_size);
            if (err) {
                return err;
            }
            qemu_mutex_lock(&ns->mdata_lock);
            backend_lock_range(n->mbe, data_offset, data_size);
            memcpy((uint8_t *)n->mbe->logical_space + data_offset, dbuf,
                   data_size);
            backend_unlock_range(n->mbe, data_offset, data_size);
            memcpy(ns->mdata + slba * ms, mbuf, meta_size);
            qemu_mutex_unlock(&ns->mdata_lock);
            req->slba = slba;
            req->nlb = nlb;
            req->status = NVME_SUCCESS;
            nvme_mark_written(ns, slba, nlb);
            return NVME_SUCCESS;
        }
    }

    /*
     * SGL data transfers map their scatter-gather list here and join the
     * shared backend path below, bypassing the PRP fast path and PRP mapper.
     */
    if (cmd->psdt) {
        err = nvme_rw_map_sgl(n, ns, cmd, req, data_size);
        if (err) {
            return err;
        }
        goto mapped;
    }

    /*
     * Single-PRP fast path (NoSSD inline only). The common 4 KiB-class
     * read/write needs at most prp1 (one page) plus optionally prp2 (a second
     * contiguous page) -- never an indirect PRP list. The generic
     * nvme_map_prp + backend_rw stack costs a per-I/O sglist g_malloc/g_free
     * and a cross-core object_ref/unref atomic on the shared PCIDevice. When
     * the whole transfer fits in one or two PRP pages, copy each page directly
     * between guest memory and the backend with dma_memory_rw, with no list.
     *
     * Falls through to the generic path for anything needing an indirect PRP
     * list (transfer spanning > 2 pages), a CMB, or any non-inline / FTL mode.
     * NoSSD does not inject uncorrectable read errors, so skipping that check
     * (done on the generic read path) is correct here.
     */
    /* the data moves from here, and a later fault keeps what moved */
    if (req->is_write) {
        nvme_note_ns_write(ns);
    }
    if (NOSSD(n) && n->hiops_inline && !n->cmbsz && prp1) {
        uint64_t pg = n->page_size;
        uint64_t off0 = prp1 & (pg - 1);
        uint64_t len0 = MIN(data_size, pg - off0);
        uint64_t rem = data_size - len0;
        /* a misaligned first entry takes the checked path below */
        if (NS_NOSSD(ns) && !meta_size && !(prp1 & 0x3) &&
            (rem == 0 || (rem <= pg && prp2 && (prp2 & (pg - 1)) == 0))) {
            uint8_t *mb = n->mbe->logical_space;
            uint64_t moff = data_offset;

            req->slba = slba;
            req->nlb = nlb;
            req->status = NVME_SUCCESS;
            if (req->is_write && n->subsys && n->subsys->endgrp.fdp.enabled) {
                req->fdp_dspec = le16_to_cpu(rw->dspec);
                req->fdp_dtype = (le16_to_cpu(rw->control) >> 4) & 0xF;
            }

            backend_lock_range(n->mbe, moff, data_size);
            if (femu_dma_rw(n, prp1, mb + moff, len0, !req->is_write)) {
                backend_unlock_range(n->mbe, moff, data_size);
                return NVME_DATA_TRAS_ERROR | NVME_DNR;
            }
            if (rem && femu_dma_rw(n, prp2, mb + moff + len0, rem,
                                   !req->is_write)) {
                backend_unlock_range(n->mbe, moff, data_size);
                /* the whole blocks of the first page are in the backend */
                if (req->is_write) {
                    nvme_fdp_host_write(n, ns, req->fdp_dtype,
                                        req->fdp_dspec, len0 >> data_shift,
                                        true);
                }
                return NVME_DATA_TRAS_ERROR | NVME_DNR;
            }
            if (req->is_write) {
                nvme_mark_written(ns, slba, nlb);
            }
            backend_unlock_range(n->mbe, moff, data_size);
            if (req->is_write) {
                nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec,
                                    nlb, true);
            }
            return NVME_SUCCESS;
        }
    }

    err = nvme_map_prp(&req->qsg, &req->iov, prp1, prp2, data_size, n);
    if (err) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, err & ~NVME_DNR,
                            offsetof(NvmeRwCmd, prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
        return err;
    }

mapped:
    /*
     * A data buffer in the controller memory buffer is described by an iovec
     * rather than a scatter list, and the media path below takes the scatter
     * list, so the transfer would move nothing. The assertion that the two
     * agree aborted the process on a guest command instead of refusing it.
     */
    if (!req->qsg.nsg) {
        qemu_iovec_destroy(&req->iov);
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                            offsetof(NvmeRwCmd, prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (((uint64_t)nlb << data_shift) != req->qsg.size) {
        qemu_sglist_destroy(&req->qsg);
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                            offsetof(NvmeRwCmd, prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    req->slba = slba;
    req->status = NVME_SUCCESS;
    req->nlb = nlb;

    /* FDP: extract placement info from write commands.
     * DTYPE is in CDW12 bits [23:20] = control bits [7:4] (fio: dtype<<20).
     * DSPEC is in CDW13 bits [31:16] = rw->dspec (fio: dspec<<16).
     */
    if (req->is_write && n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (le16_to_cpu(rw->control) >> 4) & 0xF;
    }

    /* a read takes a block's data and metadata as one snapshot */
    if (meta_size) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    /* a PRP, SGL or CMB write moves data from here, also when it then fails */
    if (req->is_write) {
        nvme_note_ns_write(ns);
    }
    /*
     * Without metadata, a write marks its blocks inside the range lock;
     * with it, they are marked once the metadata is in, under mdata_lock.
     */
    mark = (NvmeMarkRange){ .ns = ns, .slba = slba, .nlb = nlb };
    ret = backend_rw_done(n->mbe, &req->qsg, &data_offset, req->is_write,
                          req->is_write && !meta_size ? nvme_mark_range_cb :
                          NULL, &mark);
    if (!ret && meta_size &&
        femu_dma_write(n, mptr, ns->mdata + slba * ms, meta_size)) {
        ret = -EIO;
    }
    if (!ret && meta_size && req->is_write) {
        nvme_mark_written(ns, slba, nlb);
    }
    if (meta_size) {
        qemu_mutex_unlock(&ns->mdata_lock);
    }
    if (!ret) {
        if (req->is_write) {
            nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb,
                                true);
        }
        return NVME_SUCCESS;
    }

    /* a bare DNR has a status code of zero, which the host reads as success */
    return nvme_backend_status(ret);
}

/*
 * Verify (NVM 1.2, 3.3.4) checks that a range could be read, moving no data: it
 * reports the blocks a Read would fail on, uncorrectable ones and, with DULBE
 * set, unwritten ones. A zoned namespace applies its read rules first.
 */
/*
 * A read-type command found block @lba of @ns unreadable (femu_lba_bad()):
 * one Error Information entry names it, and the command fails with 81h.
 */
static uint16_t nvme_read_fail(FemuCtrl *n, NvmeRequest *req, NvmeCmd *cmd,
                               NvmeNamespace *ns, uint64_t lba)
{
    nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_UNRECOVERED_READ,
                        offsetof(NvmeRwCmd, slba), lba, ns->id, cmd->opcode,
                        ns->csi);
    return NVME_UNRECOVERED_READ | NVME_DNR;
}

static uint16_t nvme_verify(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                            NvmeRequest *req)
{
    uint64_t bad;
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb = le16_to_cpu(rw->nlb) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t elba = slba + nlb;
    uint16_t status;

    if (slba > nsze || nlb > nsze - slba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /* the FTL charges the media read, as for a Read */
    req->slba = slba;
    req->nlb = nlb;
    if (NS_ZNSSD(ns)) {
        status = zns_check_compare(ns, cmd);
        if (status) {
            return status;
        }
    }
    if (femu_lba_bad(ns, slba, elba, &bad)) {
        return nvme_read_fail(n, req, cmd, ns, bad);
    }

    status = nvme_check_dulbe(n, ns, slba, elba);
    if (!status && femu_pi_type(ns)) {
        uint16_t control = le16_to_cpu(rw->control);
        g_autofree uint8_t *data = NULL;
        g_autofree uint8_t *meta = NULL;

        if (control & NVME_RW_PRINFO_PRACT) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        data = g_malloc((size_t)nlb << NVME_ID_NS_LBADS(ns));
        meta = g_malloc((size_t)nlb * nvme_ns_ms(ns));
        femu_pi_snapshot(ns, slba, nlb, data, meta);
        status = femu_pi_check(ns, data, meta, nlb, control, slba,
                               femu_pi_ref(ns, rw),
                               le16_to_cpu(rw->apptag),
                               le16_to_cpu(rw->appmask));
    }
    return status;
}

static uint16_t nvme_dsm(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                         NvmeRequest *req)
{
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint32_t cdw11 = le32_to_cpu(cmd->cdw11);
    uint16_t nr_ranges;
    NvmeDsmRange *ranges = NULL;
    int i;
    uint16_t status;

    /* Extract number of ranges from CDW10 (bits 7:0, 0-based) */
    nr_ranges = (cdw10 & 0xFF) + 1;

    /* Validate range count - NVMe supports up to 256 ranges */
    if (nr_ranges > 256) {
        femu_err("DSM: Invalid range count %u (max 256)\n", nr_ranges);
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                            offsetof(NvmeCmd, cdw10), nr_ranges, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /* Check if any deallocate operation is requested */
    bool has_deallocate = (cdw11 & NVME_DSMGMT_AD) != 0;

    /* If no deallocate attribute, no need to process further for TRIM */
    if (!has_deallocate) {
        femu_err("DSM: No deallocate attribute set, skipping\n");
        return NVME_SUCCESS;
    }

    /* Allocate buffer for DSM ranges */
    size_t ranges_size = sizeof(NvmeDsmRange) * nr_ranges;
    ranges = g_malloc0(ranges_size);
    if (!ranges) {
        femu_err("DSM: Failed to allocate memory for %u ranges\n", nr_ranges);
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }

    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, ranges_size);
    if (status) {
        status = n->power_loss ? status : NVME_INVALID_FIELD | NVME_DNR;
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, status & ~NVME_DNR,
                            offsetof(NvmeCmd, dptr.prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
        g_free(ranges);
        return status;
    }
    /* Validate and process each range */
    uint64_t total_blocks = 0;
    uint64_t ns_size = le64_to_cpu(ns->id_ns.nsze);

    /*
     * Validate every range before mutating anything. Deallocate zeroes the
     * backing store, so it must be all-or-nothing: a later invalid range must
     * not leave earlier ranges already destroyed while the command completes
     * with an error. The bound test avoids slba + nlb overflowing past UINT64.
     */
    for (i = 0; i < nr_ranges; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le32_to_cpu(ranges[i].nlb);

        /* Validate LBA range against namespace size */
        if (slba >= ns_size || nlb > ns_size - slba) {
            femu_err("DSM: Range %d [%lu,+%u) exceeds namespace size %lu\n",
                     i, slba, nlb, ns_size);
            nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                                offsetof(NvmeCmd, cdw10), slba, ns->id,
                                cmd->opcode, ns->csi);
            g_free(ranges);
            return NVME_LBA_RANGE | NVME_DNR;
        }

        /* Check for integer overflow in block count accumulation */
        if (total_blocks > UINT64_MAX - nlb) {
            femu_err("DSM: Total block count overflow\n");
            g_free(ranges);
            return NVME_INVALID_FIELD | NVME_DNR;
        }

        total_blocks += nlb;
    }
    /* x-opal: a write-locked range refuses the whole command */
    for (i = 0; n->opal_tper && i < nr_ranges; i++) {
        uint32_t nlb = le32_to_cpu(ranges[i].nlb);

        if (nlb && femu_opal_access(n->opal_view, FEMU_OPAL_OP_WRITE,
                                    le64_to_cpu(ranges[i].slba), nlb) ==
                   FEMU_OPAL_DENY) {
            g_free(ranges);
            return NVME_ACCESS_DENIED | NVME_DNR;
        }
    }

    if (n->power_loss && !total_blocks) {
        g_free(ranges);
        return NVME_SUCCESS;
    }
    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        g_free(ranges);
        return status;
    }

    /*
     * All ranges valid: deallocate each. Clear the util bits and zero the
     * backing store so a later read returns deterministic zeros (DLFEAT
     * DRB=001b) and the Deallocated-or-Unwritten Logical Block error can apply.
     */
    for (i = 0; i < nr_ranges; i++) {
        nvme_deallocate_range(n, ns, le64_to_cpu(ranges[i].slba),
                              le32_to_cpu(ranges[i].nlb));
        bbssd_durable_patch(ns, le64_to_cpu(ranges[i].slba),
                            le32_to_cpu(ranges[i].nlb), FEMU_DURABLE_DEALLOC);
    }

    femu_debug("DSM: Total blocks to deallocate: %lu\n", total_blocks);

    /* Store ranges in request for FTL processing */
    req->dsm_ranges = ranges;
    req->dsm_nr_ranges = nr_ranges;
    req->dsm_attributes = cdw11;
    req->cmd_opcode = NVME_CMD_DSM;

    /* Don't free ranges here - FTL will handle them */
    req->status = NVME_SUCCESS;
    return NVME_SUCCESS;
}

/*
 * Copy (NVM 1.2, 3.3.2), descriptor format 0: read the source ranges in order
 * and write them as one run at the destination. The data moves through a
 * staging buffer, then the ranges go on the request so the FTL reads the
 * sources and programs the destination like a write, which is what keeps its
 * mapping, garbage collection and write amplification right.
 */
/*
 * The namespace a Copy range reads from: the command's own for descriptor
 * format 0, or the one the SNSID of a format 2 range names. Format 2 reads
 * logical blocks, so both ends have to be block namespaces; and they have to
 * have matching or corresponding PI formats (NVM 1.2, 3.3.2). A range in the
 * command's own namespace is a format 0 range, so it is allowed in every mode
 * that accepts Copy.
 */
static uint16_t nvme_copy_source(FemuCtrl *n, NvmeNamespace *ns, uint8_t fmt,
                                 const NvmeCopyRange *r, NvmeNamespace **out)
{
    uint32_t snsid = le32_to_cpu(r->snsid);
    NvmeNamespace *s;

    if (fmt == 0) {
        *out = ns;
        return NVME_SUCCESS;
    }
    s = nvme_ns(n, snsid);
    if (!s) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    if (s != ns && (!(NS_BBSSD(s) || NS_NOSSD(s)) ||
                    !(NS_BBSSD(ns) || NS_NOSSD(ns)))) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* a source being sanitized reads nothing (8.1.26.5) */
    if (qatomic_read(&s->san_busy)) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    /* a source is read: its reservation is checked as a read (Figure 703) */
    if (s != ns && nvme_resv_check(n, s, false)) {
        return NVME_NS_RESV_CONFLICT;
    }
    *out = s;
    return NVME_SUCCESS;
}

/*
 * The source of a Copy with descriptor format 4h: byte ranges of the memory
 * namespace, staged into one buffer of whole destination blocks (NVM 1.2,
 * 3.3.2). The SNSID rules are the NVM ones, which differ from Memory Copy.
 * The memory has no media, so the FTL charges only the write.
 */
static uint16_t nvme_copy_slm_source(FemuCtrl *n, NvmeNamespace *ns,
                                     NvmeCmd *cmd, uint32_t nr, uint64_t sdlba,
                                     uint8_t **out, uint64_t *blocks)
{
    uint8_t lbads = ns->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas)].lbads;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    g_autofree NvmeSlmCopyRange *ranges = NULL;
    g_autofree uint8_t *data = NULL;
    uint64_t total = 0;
    uint64_t done = 0;
    uint16_t status;
    uint32_t i;

    if (nr > FEMU_COPY_MSRC + 1) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }
    /* format 4h carries no protection information (NVM Figure 38) */
    if (femu_pi_type(ns)) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    ranges = g_new(NvmeSlmCopyRange, nr);
    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, nr * sizeof(*ranges));
    if (status) {
        return status;
    }
    for (i = 0; i < nr; i++) {
        uint32_t snsid = le32_to_cpu(ranges[i].snsid);
        uint64_t saddr = le64_to_cpu(ranges[i].saddr);
        uint32_t nbyte = le32_to_cpu(ranges[i].nbyte);
        NvmeNamespace *s;

        if (le16_to_cpu(ranges[i].sopt) & (1 << 15)) {
            return NVME_SLM_FAST_COPY_NOT_POSSIBLE | NVME_DNR;
        }
        if (!snsid || snsid == NVME_NSID_BROADCAST ||
            !nvme_nsid_valid(n, snsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        s = nvme_ns(n, snsid);
        if (!s) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (!NS_SLM(s)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        if ((saddr | nbyte) & 3) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (nbyte > (uint64_t)femu_copy_mssrl(n) << lbads) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        total += nbyte;
    }
    if (total & ((1ULL << lbads) - 1)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (total >> lbads > femu_copy_mcl(n)) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }
    if (sdlba >= nsze || total >> lbads > nsze - sdlba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    data = g_malloc(total);
    for (i = 0; i < nr; i++) {
        uint32_t nbyte = le32_to_cpu(ranges[i].nbyte);

        status = femu_csd_slm_read(n, le32_to_cpu(ranges[i].snsid),
                                   le64_to_cpu(ranges[i].saddr), nbyte,
                                   data + done);
        if (status) {
            return status;
        }
        done += nbyte;
    }
    *out = g_steal_pointer(&data);
    *blocks = total >> lbads;
    return NVME_SUCCESS;
}

static uint16_t nvme_copy(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                          NvmeRequest *req)
{
    uint64_t bad;
    uint32_t dw12 = le32_to_cpu(cmd->cdw12);
    uint64_t sdlba = ((uint64_t)le32_to_cpu(cmd->cdw11) << 32) |
                     le32_to_cpu(cmd->cdw10);
    uint32_t nr = (dw12 & 0xff) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint8_t lbaf = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t lbads = ns->id_ns.lbaf[lbaf].lbads;
    uint8_t fmt = (dw12 >> 8) & 0xf;
    uint16_t read_control = ((dw12 >> 12) & 0xf) << 10;
    uint16_t write_control = ((dw12 >> 26) & 0xf) << 10;
    uint32_t ref = le32_to_cpu(cmd->cdw14);
    uint16_t app = le32_to_cpu(cmd->cdw15);
    uint16_t mask = le32_to_cpu(cmd->cdw15) >> 16;
    g_autofree NvmeCopyRange *ranges = NULL;
    g_autofree NvmeNamespace **sns = NULL;
    g_autofree uint8_t *data = NULL;
    g_autofree uint8_t *mstage = NULL;
    uint16_t ms;
    g_autofree NvmeDsmRange *src = NULL;
    g_autofree bool *shadow = NULL;
    uint8_t *base;
    uint64_t total = 0;
    uint64_t done = 0;
    uint16_t status;
    uint32_t i;

    if (nvme_dp_dtype_invalid(ns, (dw12 >> 20) & 0xf)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    base = (uint8_t *)n->mbe->logical_space + ns->backend_offset;
    ms = nvme_ns_ms(ns);
    /* durable_at_done keeps the before-images of data bytes only */
    if (n->durable_at_done && (ms || femu_pi_type(ns))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* x-opal: formats 0h only (OCFS), one namespace */
    if (n->opal_tper && fmt) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* format 4h reads the memory namespace, once the host enabled it */
    if (fmt == 4 && CSD_SLM(n) && (n->features.host_behavior[4] & (1 << 4))) {
        status = nvme_copy_slm_source(n, ns, cmd, nr, sdlba, &data, &total);
        if (status) {
            return status;
        }
        if (ns->mdata) {
            mstage = g_malloc0(total * ms);
        }
        nr = 0;
        /* no bytes: nothing to write, and the FTL gets no block either */
        if (!total) {
            req->slba = sdlba;
            req->nlb = 0;
            return NVME_SUCCESS;
        }
        goto write;
    }
    /* format 2 works only once the host has enabled it (Figure 426) */
    if ((fmt != 0 && fmt != 2) ||
        (fmt == 2 && !(n->features.host_behavior[4] & (1 << 2)))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nr > FEMU_COPY_MSRC + 1) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }

    ranges = g_new(NvmeCopyRange, nr);
    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, nr * sizeof(*ranges));
    if (status) {
        return status;
    }

    /* every range is checked before anything moves */
    sns = g_new(NvmeNamespace *, nr);
    for (i = 0; i < nr; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint64_t snsze;

        status = nvme_copy_source(n, ns, fmt, &ranges[i], &sns[i]);
        if (status) {
            return status;
        }
        if (i && !!femu_pi_type(sns[i]) != !!femu_pi_type(sns[0])) {
            return NVME_NS_INCOMPATIBLE | NVME_DNR;
        }
        status = femu_pi_copy_compatible(sns[i], ns, read_control,
                                         write_control);
        if (status) {
            return status;
        }
        snsze = le64_to_cpu(sns[i]->id_ns.nsze);
        if (nlb > femu_copy_mssrl(n)) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        total += nlb;
        if (total > femu_copy_mcl(n)) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        if (slba >= snsze || nlb > snsze - slba) {
            return NVME_LBA_RANGE | NVME_DNR;
        }
    }
    if (sdlba >= nsze || total > nsze - sdlba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /*
     * x-opal: the destination is written and each source is read (SIIS
     * 6.7.11), checked before any media check. A source in the MBR shadow
     * reads the MBR bytes.
     */
    if (n->opal_tper) {
        if (femu_opal_access(n->opal_view, FEMU_OPAL_OP_WRITE, sdlba,
                             total) == FEMU_OPAL_DENY) {
            return NVME_ACCESS_DENIED | NVME_DNR;
        }
        shadow = g_new0(bool, nr);
        for (i = 0; i < nr; i++) {
            FemuOpalAccess a;

            a = femu_opal_access(n->opal_view, FEMU_OPAL_OP_COPY_SRC,
                                 le64_to_cpu(ranges[i].slba),
                                 le16_to_cpu(ranges[i].nlb) + 1);
            if (a == FEMU_OPAL_DENY) {
                req->cqe.n.result = cpu_to_le32(i);
                return NVME_ACCESS_DENIED | NVME_DNR;
            }
            shadow[i] = a == FEMU_OPAL_SHADOW;
        }
    }
    for (i = 0; i < nr; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint64_t elba = slba + nlb;

        /* only a range in the destination namespace can overlap it */
        if (sns[i] == ns && slba < sdlba + total && sdlba < elba) {
            return NVME_CMD_OVERLAP_IO_RANGE | NVME_DNR;
        }
        if (shadow && shadow[i]) {
            continue;
        }
        /* Dword 0 names the source range that failed */
        if (femu_lba_bad(sns[i], slba, elba, &bad)) {
            req->cqe.n.result = cpu_to_le32(i);
            return nvme_read_fail(n, req, cmd, sns[i], bad);
        }
        status = nvme_check_dulbe(n, sns[i], slba, elba);
        if (status) {
            return status;
        }
    }

    data = g_malloc(total << lbads);
    /* the blocks' metadata moves with them, staged the same way */
    if (ns->mdata) {
        mstage = g_malloc(total * ms);
    }
    src = g_new(NvmeDsmRange, nr);
    for (i = 0; i < nr; i++) {
        NvmeNamespace *s = sns[i];
        uint8_t *sbase = (uint8_t *)n->mbe->logical_space + s->backend_offset;
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint16_t sms = nvme_ns_ms(s);
        uint8_t *dbuf = data + (done << lbads);
        uint8_t *mbuf = mstage ? mstage + done * ms : NULL;
        uint32_t dref = femu_pi_type(ns) == DPS_TYPE_3 ? ref : ref + done;

        if (femu_pi_type(s)) {
            g_autofree uint8_t *smeta = g_malloc((size_t)nlb * sms);

            femu_pi_snapshot(s, slba, nlb, dbuf, smeta);
            status = femu_pi_check(s, dbuf, smeta, nlb, read_control, slba,
                                   le32_to_cpu(ranges[i].eilbrt),
                                   le16_to_cpu(ranges[i].elbat),
                                   le16_to_cpu(ranges[i].elbatm));
            if (status) {
                return status;
            }
            if (mbuf) {
                memcpy(mbuf, smeta, (size_t)nlb * ms);
            }
        } else if (shadow && shadow[i]) {
            femu_opal_mbr_read(n->opal_tper, slba << lbads, dbuf,
                               (uint64_t)nlb << lbads);
        } else {
            if (sms) {
                qemu_mutex_lock(&s->mdata_lock);
            }
            backend_lock_range(n->mbe, s->backend_offset + (slba << lbads),
                               (uint64_t)nlb << lbads);
            memcpy(dbuf, sbase + (slba << lbads), (uint64_t)nlb << lbads);
            backend_unlock_range(n->mbe, s->backend_offset + (slba << lbads),
                                 (uint64_t)nlb << lbads);
            if (sms) {
                memcpy(mbuf, s->mdata + slba * ms, (size_t)nlb * ms);
                qemu_mutex_unlock(&s->mdata_lock);
            } else if (mbuf) {
                memset(mbuf, 0, (size_t)nlb * ms);
            }
        }
        if (femu_pi_type(ns)) {
            if (write_control & NVME_RW_PRINFO_PRACT) {
                femu_pi_generate(ns, dbuf, mbuf, nlb, dref, app);
            } else {
                status = femu_pi_check(ns, dbuf, mbuf, nlb, write_control,
                                       sdlba + done, dref, app, mask);
                if (status) {
                    return status;
                }
            }
        }
        done += nlb;
        /*
         * The FTL charges each read to the namespace it comes from. A
         * source from the MBR shadow reads no NAND, so it gets no blocks.
         */
        src[i].cattr = cpu_to_le32(s->id);
        src[i].slba = cpu_to_le64(slba);
        src[i].nlb = cpu_to_le32(shadow && shadow[i] ? 0 : nlb);
    }
write:
    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }
    /*
     * durable_at_done: the gathered bytes go to the FTL as a write's
     * payload, so it takes each destination page's before-image first.
     * awupf_lbas: a short Copy is then one transaction there.
     */
    if (n->durable_at_done || n->awupf_lbas || n->sdc) {
        req->write_data = g_steal_pointer(&data);
        goto staged;
    }
    if (mstage) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    backend_lock_range(n->mbe, ns->backend_offset + (sdlba << lbads),
                       total << lbads);
    if (unlikely(qatomic_read(&n->test_copy_hold))) {
        /* as for a write: a qtest stops the copy halfway */
        uint64_t half = (total << lbads) / 2;

        memcpy(base + (sdlba << lbads), data, half);
        femu_test_copy_hold(n);
        memcpy(base + (sdlba << lbads) + half, data + half,
               (total << lbads) - half);
    } else {
        memcpy(base + (sdlba << lbads), data, total << lbads);
    }
    nvme_mark_written(ns, sdlba, total);
    backend_unlock_range(n->mbe, ns->backend_offset + (sdlba << lbads),
                         total << lbads);
    if (mstage) {
        memcpy(ns->mdata + sdlba * ms, mstage, total * ms);
    }
    if (mstage) {
        qemu_mutex_unlock(&ns->mdata_lock);
    }
staged:
    nvme_note_user_write(n);

    req->dsm_ranges = g_steal_pointer(&src);
    req->dsm_nr_ranges = nr;
    req->slba = sdlba;
    req->nlb = total;
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dtype = (dw12 >> 20) & 0xf;
        req->fdp_dspec = le32_to_cpu(cmd->cdw13) >> 16;
        nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, total,
                            true);
    }

    return NVME_SUCCESS;
}

/* Compare with extended LBAs: the interleaved buffer against both stores. */
static uint16_t nvme_compare_extended(FemuCtrl *n, NvmeNamespace *ns,
                                      NvmeCmd *cmd, uint64_t slba,
                                      uint32_t nlb, uint64_t data_offset)
{
    uint64_t bad;
    uint16_t ms = nvme_ns_ms(ns);
    uint64_t ds = 1ULL << NVME_ID_NS_LBADS(ns);
    uint64_t unit = ds + ms;
    uint64_t len = (uint64_t)nlb * unit;
    const uint8_t *data = (uint8_t *)n->mbe->logical_space + data_offset;
    g_autofree uint8_t *host = NULL;
    uint16_t status = NVME_SUCCESS;
    uint32_t i;

    /* as for Read and Write, the data pointer takes a 32-bit length */
    if (nvme_check_mdts(n, len) || len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (femu_lba_bad(ns, slba, slba + nlb, &bad)) {
        return NVME_UNRECOVERED_READ | NVME_DNR;
    }
    host = g_malloc(len);
    status = dma_write_cmd(n, cmd, host, len);
    if (status) {
        return status;
    }
    qemu_mutex_lock(&ns->mdata_lock);
    backend_lock_range(n->mbe, data_offset, nlb * ds);
    for (i = 0; i < nlb && status == NVME_SUCCESS; i++) {
        if (memcmp(host + i * unit, data + i * ds, ds) ||
            memcmp(host + i * unit + ds, ns->mdata + (slba + i) * ms, ms)) {
            status = NVME_CMP_FAILURE | NVME_DNR;
        }
    }
    backend_unlock_range(n->mbe, data_offset, nlb * ds);
    qemu_mutex_unlock(&ns->mdata_lock);
    return status;
}

static uint16_t nvme_compare(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                             NvmeRequest *req)
{
    uint64_t bad;
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint64_t prp1 = le64_to_cpu(rw->prp1);
    uint64_t prp2 = le64_to_cpu(rw->prp2);
    int i;

    uint64_t elba = slba + nlb;
    uint8_t lba_index = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t data_shift = ns->id_ns.lbaf[lba_index].lbads;
    uint64_t data_size = (uint64_t)nlb << data_shift;
    /* address the media within this namespace's slice, as nvme_rw() does */
    uint64_t offset  = ns->backend_offset + (slba << data_shift);
    uint64_t lock_off;

    if (slba > le64_to_cpu(ns->id_ns.nsze) ||
        nlb > le64_to_cpu(ns->id_ns.nsze) - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), elba, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /* the FTL charges the media read, as for a Read */
    req->slba = slba;
    req->nlb = nlb;
    uint16_t dulbe = nvme_check_dulbe(n, ns, slba, elba);
    if (dulbe) {
        return dulbe;
    }
    if (femu_pi_type(ns)) {
        return femu_pi_compare(n, ns, cmd);
    }
    if (ns->mdata && NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas)) {
        return nvme_compare_extended(n, ns, cmd, slba, nlb, offset);
    }
    /* as for Read and Write, the data pointer takes a 32-bit length */
    if (nvme_check_mdts(n, data_size) || data_size > UINT32_MAX) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                            offsetof(NvmeRwCmd, nlb), nlb, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* metadata is compared too, from the buffer at MPTR as a Write takes it */
    if (ns->mdata && (cmd->psdt == NVME_PSDT_SGL_MPTR_SGL ||
                      (le64_to_cpu(rw->mptr) & 0x3))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (n->power_loss) {
        g_autofree uint8_t *host = g_malloc(data_size);
        uint16_t status;

        if (femu_lba_bad(ns, slba, elba, &bad)) {
            return nvme_read_fail(n, req, cmd, ns, bad);
        }
        status = dma_write_cmd(n, cmd, host, data_size);
        if (status) {
            return status;
        }
        backend_lock_range(n->mbe, offset, data_size);
        status = memcmp((uint8_t *)n->mbe->logical_space + offset, host,
                        data_size) ? NVME_CMP_FAILURE | NVME_DNR :
                                     NVME_SUCCESS;
        backend_unlock_range(n->mbe, offset, data_size);
        return status;
    }
    if (cmd->psdt) {
        uint16_t sc = nvme_rw_map_sgl(n, ns, cmd, req, data_size);

        if (sc) {
            return sc;
        }
    } else {
        /* the mapper names the fault, as it does for a Read */
        uint16_t sc = nvme_map_prp(&req->qsg, &req->iov, prp1, prp2,
                                   data_size, n);

        if (sc) {
            nvme_set_error_page(n, req->sq->sqid, cmd->cid, sc & ~NVME_DNR,
                                offsetof(NvmeRwCmd, prp1), 0, ns->id,
                                cmd->opcode, ns->csi);
            return sc;
        }
    }
    /*
     * Same as the read and write path: a buffer in the controller memory buffer
     * comes back as an iovec, and the loop below walks the scatter list. With
     * none it compared nothing at all and reported a match.
     */
    if (!req->qsg.nsg) {
        qemu_iovec_destroy(&req->iov);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (femu_lba_bad(ns, slba, elba, &bad)) {
        qemu_sglist_destroy(&req->qsg);
        return nvme_read_fail(n, req, cmd, ns, bad);
    }

    /* data and metadata are compared against one snapshot of the blocks */
    if (ns->mdata) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    lock_off = offset;
    backend_lock_range(n->mbe, lock_off, data_size);
    for (i = 0; i < req->qsg.nsg; i++) {
        uint32_t len = req->qsg.sg[i].len;
        uint8_t *host = g_malloc(len);
        const uint8_t *dev = (const uint8_t *)n->mbe->logical_space + offset;
        int cmp;

        /*
         * Compare the host-supplied buffer against the device media at offset;
         * the previous code compared against a zeroed buffer, so any non-zero
         * device data spuriously failed the compare.
         */
        /* not nvme_addr_read(): its int size is negative from 2 GiB */
        if (femu_dma_read(n, req->qsg.sg[i].base, host, len)) {
            g_free(host);
            qemu_sglist_destroy(&req->qsg);
            backend_unlock_range(n->mbe, lock_off, data_size);
            if (ns->mdata) {
                qemu_mutex_unlock(&ns->mdata_lock);
            }
            return NVME_DATA_TRAS_ERROR | NVME_DNR;
        }
        cmp = memcmp(dev, host, len);
        g_free(host);
        if (cmp) {
            qemu_sglist_destroy(&req->qsg);
            backend_unlock_range(n->mbe, lock_off, data_size);
            if (ns->mdata) {
                qemu_mutex_unlock(&ns->mdata_lock);
            }
            return NVME_CMP_FAILURE | NVME_DNR;
        }
        offset += len;
    }
    backend_unlock_range(n->mbe, lock_off, data_size);

    qemu_sglist_destroy(&req->qsg);

    if (ns->mdata) {
        uint16_t ms = nvme_ns_ms(ns);
        uint64_t mlen = (uint64_t)nlb * ms;
        g_autofree uint8_t *host = g_malloc(mlen);
        uint16_t status = NVME_SUCCESS;

        if (femu_dma_read(n, le64_to_cpu(rw->mptr), host, mlen)) {
            status = NVME_DATA_TRAS_ERROR | NVME_DNR;
        } else if (memcmp(ns->mdata + slba * ms, host, mlen)) {
            status = NVME_CMP_FAILURE | NVME_DNR;
        }
        qemu_mutex_unlock(&ns->mdata_lock);
        return status;
    }

    return NVME_SUCCESS;
}

static uint16_t nvme_flush(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           NvmeRequest *req)
{
    /* a KV namespace programs the open page of packed values */
    if (NS_KVSSD(ns)) {
        return kvssd_flush(n, ns, req);
    }
    return NVME_SUCCESS;
}

static uint16_t nvme_write_zeros(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint16_t control = le16_to_cpu(rw->control);
    bool deac = (control & NVME_WZ_DEAC) != 0;
    uint16_t status;

    /* the encryption engine charges what a programming Write Zeroes writes */
    req->wz_deac = deac;
    req->nlb = nlb;
    nvme_note_user_write(n);

    /* DTYPE is bits 22:20 here; bit 23 is NSZ (NVM 1.2, Figure 82) */
    if (nvme_dp_dtype_invalid(ns, (control >> 4) & 0x7)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /*
     * End-of-life admission makes WZSL (= MDTS) a hard limit. It counts the
     * metadata too when it is interleaved with the data (NVM 1.2, Figure
     * 120): FEMU does not report CTRATT.MEM.
     */
    if (n->eol_admit) {
        uint64_t bytes = (uint64_t)nlb << ns->lbaf.lbads;

        if (NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas)) {
            bytes += (uint64_t)nlb * le16_to_cpu(ns->lbaf.ms);
        }
        if (nvme_check_mdts(n, bytes)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    /* Non-wrapping bound test: nvme_deallocate_range zeroes the backing store,
     * so slba + nlb must not overflow past the namespace and drive an
     * out-of-range memset. */
    if (slba >= ns->id_ns.nsze || nlb > ns->id_ns.nsze - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), slba, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }

    /*
     * durable_at_done keeps the before-images of data bytes only, so a
     * namespace with metadata cannot take a programming Write Zeroes.
     */
    if (!deac && n->durable_at_done && (femu_pi_type(ns) || nvme_ns_ms(ns))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (femu_pi_type(ns)) {
        return femu_pi_zeroes(n, ns, cmd);
    }

    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }

    /* Write Zeroes carries directives as Write does, with a 3-bit DTYPE */
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (control >> 4) & 0x7;
    }

    /*
     * Zero the backing store for the range either way. With the Deallocate bit
     * (and WZDS advertised) the blocks become deallocated -- clear the util bits
     * so DULBE applies and the device may reclaim them. Without it, the blocks
     * hold written zeros, so mark them allocated. nvme_deallocate_range already
     * zeroes the backend; for the non-deallocate case zero then mark written.
     */
    if (deac) {
        /*
         * The blocks read back zeros now, also ones Write Uncorrectable
         * marked (OCP NVMe-IO-6): a Write Zeroes modifies them.
         */
        nvme_zero_range(n, ns, slba, nlb, FEMU_ZERO_CLEAR_LSI);
        /* a write of zeros: the namespace no longer reads as erased */
        nvme_note_ns_write(ns);
        bbssd_durable_patch(ns, slba, nlb, FEMU_DURABLE_ZEROES_DEAC);
    } else if (n->durable_at_done || n->awupf_lbas || n->sdc) {
        /*
         * The zeros go to the FTL as a write's payload: it takes each
         * page's before-image there, before the bytes change, and
         * awupf_lbas makes a short one one transaction.
         */
        req->write_data = g_malloc0((size_t)nlb << ns->lbaf.lbads);
        req->slba = slba;
    } else {
        /* kpio: the key id the admission took (femu_kpio_io) */
        nvme_zero_range_kid(n, ns, slba, nlb, FEMU_ZERO_WRITTEN,
                            req->kpio_kid);
    }
    /* HBMW counts every Write Zeroes, the Deallocate bit or not (4.1.4.6) */
    nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb, !deac);

    return NVME_SUCCESS;
}

static uint16_t nvme_write_uncor(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint16_t control = le16_to_cpu(rw->control);
    uint16_t status;

    /* DTYPE is CDW12 bits 23:20 and DSPEC CDW13 31:16 (NVM 1.2, Fig 77, 78) */
    if (nvme_dp_dtype_invalid(ns, (control >> 4) & 0xf)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (slba > le64_to_cpu(ns->id_ns.nsze) ||
        nlb > le64_to_cpu(ns->id_ns.nsze) - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), slba + nlb, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }

    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }
    nvme_mark_uncorrectable(ns, slba, nlb);
    bbssd_durable_patch(ns, slba, nlb, FEMU_DURABLE_UNCOR);

    /* HBMW counts it (NVM 1.2, 4.1.4.6); bbssd counts in the FTL thread */
    req->slba = slba;
    req->nlb = nlb;
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (control >> 4) & 0xf;
        nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb,
                            false);
    }

    return NVME_SUCCESS;
}

/* ========== FDP IO Command Helpers ========== */

/* PHNDL is bits (15 - RGIF):0 of a placement identifier (Base 2.3, Fig 290) */
uint16_t nvme_pid2ph(NvmeNamespace *ns, uint16_t pid)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return pid;
    }

    return pid & ((1 << (16 - rgif)) - 1);
}

uint16_t nvme_pid2rg(NvmeNamespace *ns, uint16_t pid)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return 0;
    }

    return pid >> (16 - rgif);
}

static inline bool nvme_ph_valid(NvmeNamespace *ns, uint16_t ph)
{
    return ph < ns->fdp.nphs;
}

static inline bool nvme_rg_valid(NvmeEnduranceGroup *endgrp, uint16_t rg)
{
    return rg < endgrp->fdp.nrg;
}

static inline uint16_t nvme_make_pid(NvmeNamespace *ns, uint16_t rg,
                                     uint16_t ph)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return ph;
    }

    return (rg << (16 - rgif)) | ph;
}

bool nvme_parse_pid(NvmeNamespace *ns, uint16_t pid,
                    uint16_t *ph, uint16_t *rg)
{
    *rg = nvme_pid2rg(ns, pid);
    *ph = nvme_pid2ph(ns, pid);

    return nvme_ph_valid(ns, *ph) && nvme_rg_valid(ns->endgrp, *rg);
}

/*
 * Whether handle @ruh has event @type enabled. The FTL thread and the pollers
 * ask while Set Features may change the filter; a 64-bit atomic is not on
 * every host, so the ring's lock guards the filter too.
 */
bool nvme_fdp_event_enabled(NvmeEnduranceGroup *eg, NvmeRuHandle *ruh,
                            uint8_t type)
{
    bool on;

    qemu_mutex_lock(&eg->fdp.events_lock);
    on = (ruh->event_filter >> nvme_fdp_evf_shifts[type]) & 0x1;
    qemu_mutex_unlock(&eg->fdp.events_lock);
    return on;
}

/* turn the event types in @mask on or off for handle @ruh */
void nvme_fdp_event_filter_set(NvmeEnduranceGroup *eg, NvmeRuHandle *ruh,
                               uint64_t mask, bool on)
{
    qemu_mutex_lock(&eg->fdp.events_lock);
    if (on) {
        ruh->event_filter |= mask;
    } else {
        ruh->event_filter &= ~mask;
    }
    qemu_mutex_unlock(&eg->fdp.events_lock);
}

/*
 * Append one event to a ring of the endurance group. A poller and the FTL
 * thread both append and the admin path reads, and each append used to run the
 * index arithmetic unlocked: between the increment and the wrap the next index
 * briefly held the ring's length, so a second writer that read it then wrote a
 * whole event past the end of the array. The caller builds the event first, so
 * the copy under the lock never leaves a half-filled entry for the reader.
 */
void nvme_fdp_record_event(FemuCtrl *n, NvmeEnduranceGroup *eg, bool host,
                           const NvmeFdpEvent *ev)
{
    NvmeFdpEventBuffer *ebuf = host ? &eg->fdp.host_events :
                                      &eg->fdp.ctrl_events;
    unsigned int slot;

    qemu_mutex_lock(&eg->fdp.events_lock);
    slot = ebuf->next;
    ebuf->events[slot] = *ev;
    /* the Timestamp feature's current value (Base 2.3, Figure 296) */
    ebuf->events[slot].timestamp = cpu_to_le64(nvme_timestamp(n));
    ebuf->next = (slot + 1) % NVME_FDP_MAX_EVENTS;
    if (ebuf->nelems == NVME_FDP_MAX_EVENTS) {
        ebuf->start = ebuf->next;   /* full: the oldest is overwritten */
    } else {
        ebuf->nelems++;
    }
    qemu_mutex_unlock(&eg->fdp.events_lock);
}

/* Report that the unit a handle is leaving still had room for writes */
void nvme_fdp_note_ru_left(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid,
                           const NvmeReclaimUnit *ru)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;
    uint16_t ph, rg, ruhid;

    if (!ru->ruamw || !nvme_parse_pid(ns, pid, &ph, &rg)) {
        return;
    }
    ruhid = ns->fdp.phs[ph];
    if (nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                               FDP_EVT_RU_NOT_FULLY_WRITTEN)) {
        NvmeFdpEvent e = {
            .type = FDP_EVT_RU_NOT_FULLY_WRITTEN,
            .flags = FDPEF_PIV | FDPEF_NSIDV | FDPEF_LV,
            .pid = cpu_to_le16(pid),
            .nsid = cpu_to_le32(ns->id),
            .rgid = cpu_to_le16(rg),
            .ruhid = cpu_to_le16(ruhid),
        };

        nvme_fdp_record_event(n, endgrp, true, &e);
    }
}

/*
 * A write named placement identifier @pid, which @ns does not have. The
 * controller placed it through placement handle 0 in group @rg, and the
 * event names that group and handle (Base 2.3, Figure 296).
 */
void nvme_fdp_note_invalid_pid(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid,
                               uint16_t rg)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;
    uint16_t ruhid = ns->fdp.phs[0];
    NvmeFdpEvent e = {
        .type = FDP_EVT_INVALID_PID,
        .flags = FDPEF_PIV | FDPEF_NSIDV | FDPEF_LV,
        .pid = cpu_to_le16(pid),
        .nsid = cpu_to_le32(ns->id),
        .rgid = cpu_to_le16(rg),
        .ruhid = cpu_to_le16(ruhid),
    };

    if (nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                               FDP_EVT_INVALID_PID)) {
        nvme_fdp_record_event(n, endgrp, true, &e);
    }
}

/* the placement handle through which @ns reaches handle @ruhid, or -1 */
int nvme_ns_ruh_ph(NvmeNamespace *ns, uint16_t ruhid)
{
    for (uint16_t ph = 0; ns->fdp.phs && ph < ns->fdp.nphs; ph++) {
        if (ns->fdp.phs[ph] == ruhid) {
            return ph;
        }
    }
    return -1;
}

/*
 * The namespace an event about handle @ruhid names. Namespaces may share a
 * handle, so the FTL passes the one whose data the event is about, @ns, when
 * it has one. Else, or when @ns does not use the handle, the first namespace
 * that does; with none, @ns.
 */
static NvmeNamespace *nvme_fdp_event_ns(FemuCtrl *n, NvmeNamespace *ns,
                                        uint16_t ruhid)
{
    if (ns && nvme_ns_ruh_ph(ns, ruhid) >= 0) {
        return ns;
    }
    for (uint32_t i = 1; i <= n->namespace_limit; i++) {
        NvmeNamespace *o = nvme_ns(n, i);

        if (o && nvme_ns_ruh_ph(o, ruhid) >= 0) {
            return o;
        }
    }
    return ns;
}

/*
 * Fill the location of a controller event about handle @ruhid in group @rg.
 * The handle is always known; the namespace when nvme_fdp_event_ns() finds
 * one, and the placement identifier when that namespace reaches the handle
 * through one of its placement handles. Returns the namespace named.
 */
static NvmeNamespace *nvme_fdp_ctrl_event_loc(FemuCtrl *n, NvmeNamespace *ns,
                                              uint16_t rg, uint16_t ruhid,
                                              NvmeFdpEvent *e)
{
    e->flags = FDPEF_LV;
    e->rgid = cpu_to_le16(rg);
    e->ruhid = cpu_to_le16(ruhid);
    ns = nvme_fdp_event_ns(n, ns, ruhid);
    if (!ns) {
        return NULL;
    }
    e->flags |= FDPEF_NSIDV;
    e->nsid = cpu_to_le32(ns->id);
    if (nvme_ns_ruh_ph(ns, ruhid) >= 0) {
        e->flags |= FDPEF_PIV;
        e->pid = cpu_to_le16(nvme_make_pid(ns, rg, nvme_ns_ruh_ph(ns, ruhid)));
    }
    return ns;
}

/*
 * Report that collection or a refresh moved @nlb written blocks of Initially
 * Isolated data out of a unit of handle @ruhid; with @lbav, @lba is one of
 * them, in @ns. A count of 0 means none is reported.
 */
void nvme_fdp_note_media_realloc(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                 uint16_t ruhid, uint64_t nlb, bool lbav,
                                 uint64_t lba)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEventRealloc r = {
        .nlbam = cpu_to_le16(MIN(nlb, UINT16_MAX)),
    };
    NvmeFdpEvent e = { .type = FDP_EVT_MEDIA_REALLOC };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_MEDIA_REALLOC)) {
        return;
    }
    /* the LBA is one of @ns's, so only when the event names @ns */
    if (nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e) == ns && ns && lbav) {
        r.sef = FDP_REALLOC_LBAV;
        r.lba = cpu_to_le64(lba);
    }
    memcpy(e.type_specific, &r, sizeof(r));
    nvme_fdp_record_event(n, endgrp, false, &e);
}

/*
 * Report that a move, not the host, changed the unit handle @ruhid references
 * in group @rg.
 */
void nvme_fdp_note_ruh_modified(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                uint16_t ruhid)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEvent e = { .type = FDP_EVT_RUH_IMPLICIT_RU_CHANGE };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_RUH_IMPLICIT_RU_CHANGE)) {
        return;
    }
    nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e);
    nvme_fdp_record_event(n, endgrp, false, &e);
}

/*
 * Report that the controller moved handle @ruhid in group @rg to a new unit
 * because its unit stayed open too long (pd_open_close_sec): host event
 * 01h, Reclaim Unit Active Time Limit Exceeded.
 */
void nvme_fdp_note_ru_time_limit(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                 uint16_t ruhid)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEvent e = { .type = FDP_EVT_RU_ATL_EXCEEDED };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_RU_ATL_EXCEEDED)) {
        return;
    }
    nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e);
    nvme_fdp_record_event(n, endgrp, true, &e);
}

/*
 * A handle with no media behind it leaves a written unit by starting a fresh
 * one. An empty unit may stay (Base 2.3, 7.4.1.1), and the handle then does
 * not move, so no event. The caller holds stats_lock.
 */
bool nvme_update_ruh(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid)
{
    NvmeRuHandle *ruh;
    NvmeReclaimUnit *ru;
    uint16_t ph, rg;

    if (!nvme_parse_pid(ns, pid, &ph, &rg)) {
        return false;
    }

    ruh = &ns->endgrp->fdp.ruhs[ns->fdp.phs[ph]];
    ru = ruh->rus[rg];
    if (ru->ruamw != ruh->ruamw) {
        nvme_fdp_note_ru_left(n, ns, pid, ru);
        ru->ruamw = ruh->ruamw;
    }

    return true;
}

/*
 * Count a host write of @nlb blocks to NoSSD namespace @ns, placed by
 * @dtype and @dspec. HBMW counts what the host asked to write (NVM 1.2,
 * 4.1.4.6). NoSSD has no NAND model: with @media the backend keeps each
 * byte once and no controller write exists, so MBMW adds the same (Base
 * 2.3, Figure 293) and the unit of the handle fills by the blocks; a full
 * unit gives the handle a fresh one. Without @media (Write Zeroes with
 * Deallocate, Write Uncorrectable) no user data is stored, as on bbssd.
 * Nothing is erased. bbssd counts its writes in the FTL.
 */
void nvme_fdp_host_write(FemuCtrl *n, NvmeNamespace *ns, uint8_t dtype,
                         uint16_t dspec, uint64_t nlb, bool media)
{
    NvmeEnduranceGroup *eg = ns->endgrp;
    uint64_t bytes = nlb << ns->lbaf.lbads;
    NvmeRuHandle *ruh;
    NvmeReclaimUnit *ru;
    uint64_t full;
    uint16_t ph, rg;
    bool placed;

    if (!eg || !eg->fdp.enabled || !NS_NOSSD(ns) || !ns->fdp.phs || !nlb) {
        return;
    }

    qemu_mutex_lock(&eg->fdp.stats_lock);
    placed = dtype == NVME_DIRECTIVE_DATA_PLACEMENT &&
             nvme_parse_pid(ns, dspec, &ph, &rg);
    if (!placed) {
        /* placement handle 0, in a group the controller selects (8.1.11) */
        ph = 0;
        rg = eg->fdp.rg_next;
        eg->fdp.rg_next = (rg + 1) % eg->fdp.nrg;
        if (dtype == NVME_DIRECTIVE_DATA_PLACEMENT) {
            nvme_fdp_note_invalid_pid(n, ns, dspec, rg);
        }
    }
    ruh = &eg->fdp.ruhs[ns->fdp.phs[ph]];
    nvme_fdp_stat_add128(eg->fdp.hbmw, bytes);
    nvme_fdp_stat_inc(&ruh->hbmw, bytes);
    if (media) {
        nvme_fdp_stat_add128(eg->fdp.mbmw, bytes);
        nvme_fdp_stat_inc(&ruh->mbmw, bytes);

        /* realize and Format keep a unit at one block or more */
        ru = ruh->rus[rg];
        full = ruh->ruamw;
        if (nlb < ru->ruamw) {
            ru->ruamw -= nlb;
        } else {
            ru->ruamw = full - (nlb - ru->ruamw) % full;
        }
    }
    qemu_mutex_unlock(&eg->fdp.stats_lock);
}

static uint16_t nvme_io_mgmt_recv_ruhs(FemuCtrl *n, NvmeRequest *req,
                                       size_t len)
{
    NvmeNamespace *ns = req->ns;
    NvmeEnduranceGroup *endgrp;
    NvmeRuhStatus *hdr;
    NvmeRuhStatusDescr *ruhsd;
    unsigned int nruhsd;
    uint16_t rg, ph, *ruhid;
    size_t trans_len;
    g_autofree uint8_t *buf = NULL;
    NvmeCmd *cmd = &req->cmd;

    if (!n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (ns->id == 0 || ns->id == 0xffffffff) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    if (!n->subsys->endgrp.fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    if (!ns->endgrp) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    endgrp = ns->endgrp;
    nruhsd = ns->fdp.nphs * endgrp->fdp.nrg;
    trans_len = sizeof(NvmeRuhStatus) + nruhsd * sizeof(NvmeRuhStatusDescr);
    buf = g_malloc0(trans_len);
    trans_len = MIN(trans_len, len);

    hdr = (NvmeRuhStatus *)buf;
    ruhsd = (NvmeRuhStatusDescr *)(buf + sizeof(NvmeRuhStatus));
    hdr->nruhsd = cpu_to_le16(nruhsd);

    /* NoSSD writes change RUAMW on the pollers under this lock */
    qemu_mutex_lock(&endgrp->fdp.stats_lock);
    ruhid = ns->fdp.phs;
    for (ph = 0; ph < ns->fdp.nphs; ph++, ruhid++) {
        NvmeRuHandle *ruh = &endgrp->fdp.ruhs[*ruhid];

        for (rg = 0; rg < endgrp->fdp.nrg; rg++, ruhsd++) {
            uint16_t pid = nvme_make_pid(ns, rg, ph);
            /* the FTL thread publishes a handle's unit with qatomic_set */
            NvmeReclaimUnit *ru = qatomic_read(&ruh->rus[rg]);
            ruhsd->pid = cpu_to_le16(pid);
            ruhsd->ruhid = cpu_to_le16(*ruhid);
            ruhsd->earutr = 0;
            ruhsd->ruamw = cpu_to_le64(ru->ruamw);
        }
    }
    qemu_mutex_unlock(&endgrp->fdp.stats_lock);

    /* zeroes past the report (Base 2.3, 7.3.1.1) */
    return dma_read_cmd_fill(n, cmd, (uint8_t *)buf, trans_len, len);
}

static uint16_t nvme_io_mgmt_recv(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint32_t numd = le32_to_cpu(cmd->cdw11);
    uint8_t mo = (cdw10 & 0xff);
    uint64_t len = ((uint64_t)numd + 1) << 2;

    switch (mo) {
    case NVME_IOMR_MO_NOP:
        return NVME_SUCCESS;
    case NVME_IOMR_MO_RUH_STATUS:
        if (len > UINT32_MAX || nvme_check_mdts(n, len)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_io_mgmt_recv_ruhs(n, req, len);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

static uint16_t nvme_io_mgmt_send_ruh_update(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    NvmeNamespace *ns = req->ns;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    /*
     * The count of placement identifiers is the field at bits 31:16; the
     * management operation occupies bits 7:0 of the same dword, so shifting by
     * one mixed the operation into the count and every update naming more than
     * one identifier was refused.
     */
    uint32_t npid = (cdw10 >> 16) + 1;
    unsigned int i;
    g_autofree uint16_t *pids = NULL;
    uint32_t maxnpid;
    uint16_t ph, rg;
    uint16_t ret;

    if (!n->subsys || !n->subsys->endgrp.fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    maxnpid = n->subsys->endgrp.fdp.nrg * n->subsys->endgrp.fdp.nruh;
    /* MAXPIDS is 0's based in the log, and naming every handle is allowed */
    if (unlikely(npid > MIN(NVME_FDP_MAXPIDS, maxnpid))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    pids = g_new(uint16_t, npid);
    ret = dma_write_cmd(n, cmd, (uint8_t *)pids, npid * sizeof(uint16_t));
    if (ret) {
        return ret;
    }

    /* nothing changes unless every identifier is valid */
    for (i = 0; i < npid; i++) {
        pids[i] = le16_to_cpu(pids[i]);
        if (!nvme_parse_pid(ns, pids[i], &ph, &rg)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    /* units with media behind them belong to the FTL thread, CSD's too */
    if (NS_BBSSD(ns) || NS_CSD(ns)) {
        req->nr_fdp_pids = npid;
        req->fdp_pids = g_steal_pointer(&pids);
        return NVME_SUCCESS;
    }

    /* no NoSSD write of this group comes between two of the updates */
    qemu_mutex_lock(&ns->endgrp->fdp.stats_lock);
    for (i = 0; i < npid; i++) {
        nvme_update_ruh(n, ns, pids[i]);
    }
    qemu_mutex_unlock(&ns->endgrp->fdp.stats_lock);

    return NVME_SUCCESS;
}

static uint16_t nvme_io_mgmt_send(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint8_t mo = (cdw10 & 0xff);

    switch (mo) {
    case NVME_IOMS_MO_NOP:
        return NVME_SUCCESS;
    case NVME_IOMS_MO_RUH_UPDATE:
        return nvme_io_mgmt_send_ruh_update(n, req);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/* ========== End FDP IO Commands ========== */

static uint16_t nvme_io_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req)
{
    NvmeNamespace *ns;
    uint32_t nsid = le32_to_cpu(cmd->nsid);

    trace_femu_io_cmd(cmd->cid, nsid, cmd->opcode);
    /* Cancel names FFFFFFFFh or an NSID it checks itself (Figure 591) */
    if (unlikely(cmd->opcode == NVME_CMD_CANCEL) && n->cancel) {
        return femu_cancel_cmd(n, cmd, req);
    }
    req->ns = ns = nvme_ns(n, nsid);
    if (!ns) {
        if (nvme_ns_mgmt_cmds(n) && nsid && nsid <= n->namespace_limit) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        femu_err("%s, NVME_INVALID_NSID %" PRIu32 "\n", __func__, nsid);
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /*
     * FUSES is 0: no fused operation is supported, so a command that names
     * one fails (Base 2.3, 3.4.2) and does not run alone. A Compare and
     * Write pair run as two commands would write after a miscompare.
     */
    if (unlikely(cmd->fuse)) {
        /* a SECOND that no FIRST took (fused_cw); 11b is reserved */
        if (n->fused_cw && cmd->fuse == FEMU_FUSE_SECOND) {
            return NVME_CMD_ABORT_MISSING_FUSE | NVME_DNR;
        }
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /* a path that cannot reach the namespace fails its I/O (8.1.1) */
    if (unlikely(n->ana)) {
        uint16_t status = nvme_ana_io_check(n, ns);

        if (status) {
            return status;
        }
    }
    /*
     * The memory and compute command sets reuse NVM opcodes (Memory Fill is
     * 04h, Memory Write 05h), so their namespaces are served before the NVM
     * commands below are matched.
     */
    if (NS_SLM(ns) || NS_CP(ns)) {
        return ns->ext_ops.io_cmd(n, ns, cmd, req);
    }
    /*
     * CC.CSS 000b selects the NVM command set for every I/O queue, so the
     * key-value set runs only when 110b enables all sets (Base 2.3,
     * Figure 41). FEMU's one I/O Command Set combination holds KV.
     */
    if (NS_KVSSD(ns) && NVME_CC_CSS(n->bar.cc) != NVME_CC_CSS_CSI) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    /*
     * The media went read-only at its end of life, or after a failed
     * power-loss protection, before this write-class command was
     * admitted: it fails with nothing changed. Status 82h is the
     * one for media that is read-only; Namespace Is Write Protected is only
     * for the namespace write protection state (Base 2.3, Figure 102).
     */
    if (unlikely(req->eol_ro) &&
        (cmd->opcode == NVME_CMD_WRITE ||
         nvme_ns_io_effects(n, ns, cmd->opcode))) {
        return NVME_WRITE_TO_RO | NVME_DNR;
    }
    /* Namespace Write Protection (Figure 671) */
    if (unlikely(n->ns_wp)) {
        bool noop;
        uint16_t status = femu_wp_io(ns, cmd, &noop);

        if (status || noop) {
            return status;
        }
    }
    /* a Sanitize Namespace in progress on it: all but Flush (8.1.26.5) */
    if (unlikely(qatomic_read(&ns->san_busy)) &&
        cmd->opcode != NVME_CMD_FLUSH) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    /* a sanitize in progress refuses every I/O command but Flush */
    if (unlikely(nvme_sanitize_busy(n)) && cmd->opcode != NVME_CMD_FLUSH) {
        return NVME_SANITIZE_IN_PROGRESS;
    }
    /* Reservations (Base 2.3, Figure 703): the read and write groups */
    if (unlikely(n->reservations) && nvme_resv_ns(n, ns)) {
        uint16_t status;

        if (nvme_resv_opcode(cmd->opcode)) {
            return nvme_resv_io(n, ns, cmd);
        }
        status = nvme_resv_cmd_check(n, ns, cmd->opcode);
        if (status) {
            return status;
        }
    }
    /* x-opal: the locking ranges and the MBR shadow (SIIS 6.7) */
    if (unlikely(n->opal)) {
        uint16_t status;

        if (femu_opal_io(n, ns, cmd, req, &status)) {
            return status;
        }
    }
    /* kpio: the key tag of each I/O (Base 8.1.14) */
    if (unlikely(n->kpio_view)) {
        uint16_t status;

        if (femu_kpio_io(n, ns, cmd, req, &status)) {
            return status;
        }
    }

    switch (cmd->opcode) {
    case NVME_CMD_FLUSH:
        if (!n->vwc || !n->features.volatile_wc) {
            return NVME_SUCCESS;
        }
        return nvme_flush(n, ns, cmd, req);
    /*
     * The optional commands run where the registry lists them, which is also
     * what the Commands Supported and Effects log and ONCS report.
     */
    case NVME_CMD_DSM:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_dsm(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_COMPARE:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            if (NS_ZNSSD(ns)) {
                uint16_t status = zns_check_compare(ns, cmd);

                if (status) {
                    return status;
                }
            }
            return nvme_compare(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_WRITE_ZEROES:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_write_zeros(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_COPY:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_copy(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_VERIFY:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_verify(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_WRITE_UNCOR:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_write_uncor(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_IO_MGMT_RECV:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_io_mgmt_recv(n, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_IO_MGMT_SEND:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_io_mgmt_send(n, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    default:
        /* dispatch on the namespace's mode, not the controller's */
        if (ns->ext_ops.io_cmd) {
            return ns->ext_ops.io_cmd(n, ns, cmd, req);
        }

        femu_err("%s, NVME_INVALID_OPCODE\n", __func__);
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
}

void nvme_post_cqes_io(void *opaque)
{
    NvmeCQueue *cq = opaque;
    NvmeRequest *req, *next;
    int64_t cur_time, ntt = 0;
    int processed = 0;

    QTAILQ_FOREACH_SAFE(req, &cq->req_list, entry, next) {
        if (nvme_cq_full(cq)) {
            break;
        }

        cur_time = femu_dev_now(cq->ctrl);
        if (cq->cqid != 0 && cur_time < req->expire_time) {
            ntt = req->expire_time;
            break;
        }

        nvme_post_cqe(cq, req);
        processed++;
    }

    if (ntt == 0) {
        ntt = femu_dev_now(cq->ctrl) + CQ_POLLING_PERIOD_NS;
    }

    /* Only interrupt guest when we "do" complete some I/Os */
    if (processed > 0) {
        nvme_cq_notify(cq->ctrl, cq);
    }
}

/* The opt-in model accesses payloads on the same thread as its write buffer. */
uint16_t nvme_power_io(FemuCtrl *n, NvmeRequest *req)
{
    return nvme_io_cmd(n, &req->cmd, req);
}
