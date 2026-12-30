/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Sanitize execution, admission and status logs */
#include "qemu/osdep.h"
#include "nvme.h"
#include "femu-writes.h"
#include "femu-fsched.h"
#include "bbssd/ftl-qemu.h"
#include "nvme-opal.h"
#include "trace.h"
#include "admin-internal.h"

/* whether a sanitize operation is in progress (Base 2.3, 8.1.26.5) */
bool nvme_sanitize_busy(FemuCtrl *n)
{
    return qatomic_read(&nvme_sanitize_state(n)->active);
}

/*
 * The data a sanitize leaves (pollers paused). Without NDAS every action
 * deallocates all media. With NDAS a crypto erase leaves data no one can
 * read back as it was, and an overwrite leaves its last pass (Figure 705).
 */
static void nvme_sanitize_apply(FemuCtrl *n, uint32_t dw10, uint32_t dw11)
{
    uint8_t sanact = dw10 & 0x7;
    bool ndas = dw10 & (1 << 9);
    bool keep = ndas && (sanact == 0x3 || sanact == 0x4);
    /*
     * Overwrite: whatever OIPBP and the pass count, the last pass writes
     * OVRPAT (Figure 705), little endian. Crypto erase: a fixed stand-in for
     * data under a new key.
     */
    uint32_t pat = sanact == 0x3 ? dw11 : 0x5a3c96e1;
    if (!keep && n->ns_mgmt && n->mbe && n->mbe->logical_space) {
        /* The pool includes deleted extents, but excludes spare capacity. */
        backend_mark_ckpt_dirty(n->mbe, 0, n->namespace_pool_size);
        backend_zero_range(n->mbe, 0, n->namespace_pool_size, true);
    }
    for (int i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        uint8_t *data = NULL;

        if (!ns->allocated) {
            continue;
        }
        if (n->mbe && n->mbe->logical_space) {
            if (keep) {
                backend_mark_dirty(n->mbe, ns->backend_offset, ns->extent_size);
            } else {
                backend_mark_ckpt_dirty(n->mbe, ns->backend_offset,
                                        ns->extent_size);
            }
            data = (uint8_t *)n->mbe->logical_space + ns->backend_offset;
        }
        if (keep) {
            for (uint64_t b = 0; data && b + 4 <= ns->extent_size; b += 4) {
                stl_le_p(data + b, pat);
            }
            if (ns->lost) {
                nvme_bitmap_zero(ns->lost, ns->bitmap_blks);
            }
            nvme_bitmap_zero(ns->uncorrectable, ns->bitmap_blks);
            femu_lsi_zeroed(ns);
            if (ns->mdata) {
                memset(ns->mdata, 0, ns->mdata_len);
            }
            continue;
        }
        if (!n->ns_mgmt && data) {
            backend_zero_range(n->mbe, ns->backend_offset, ns->extent_size,
                               true);
        }
        nvme_bitmap_zero(ns->util, ns->bitmap_blks);
        if (ns->util_pop) {
            nvme_bitmap_zero(ns->util_pop, ns->util_pop_leaves);
        }
        if (ns->lost) {
            nvme_bitmap_zero(ns->lost, ns->bitmap_blks);
        }
        nvme_bitmap_zero(ns->uncorrectable, ns->bitmap_blks);
        femu_lsi_zeroed(ns);
        if (ns->mdata) {
            memset(ns->mdata, 0, ns->mdata_len);
        }
        if (NS_BBSSD(ns)) {
            bbssd_deallocate_all(ns);
        }
    }
}

/*
 * The operation ends: the data changes and SSTAT says completed with GDE.
 * A Block Erase with NDAS still deallocates: that is completed with
 * unexpected deallocation (100b, event 02h); otherwise 001b (event 01h).
 * An overwrite also reports its passes (OPC). With sanitize_ms the
 * starting controller sends the event.
 */
static uint16_t nvme_sanitize_finish(FemuCtrl *n)
{
    NvmeSanitizeState *sanitize = nvme_sanitize_state(n);
    uint8_t sanact = sanitize->cdw10 & 0x7;
    bool unexpected = (sanitize->cdw10 & (1 << 9)) && sanact == 0x2;
    uint16_t opc = 0;
    uint8_t ev[16] = { 0 };
    bool resume;

    if (sanact == 0x3) {
        uint8_t passes = (sanitize->cdw10 >> 4) & 0xf;

        opc = (passes ? passes : 16) << 3;      /* OWPASS 0 is 16 passes */
    }

    resume = nvme_pause_pollers(n);
    /*
     * The host may set DTWIN while a background sanitize runs. Today
     * sanitize_ms refuses a femu-subsys, which plm needs, so this call
     * finds NDWIN. It stays for when the two work together.
     */
    femu_plm_format(n);
    /* a staged fused Write must not land after the erase */
    femu_fused_retire(n, NULL, NVME_SANITIZE_IN_PROGRESS);
    /* buffered writes reach the media first, so they are sanitized too */
    if (n->power_loss) {
        uint16_t status = bbssd_flush_all(n);

        if (status) {
            nvme_resume_pollers(n, resume);
            return status;
        }
    }
    nvme_sanitize_apply(n, sanitize->cdw10, sanitize->cdw11);
    femu_sanns_subsys_done(n, sanitize->cdw10, unexpected ? 0x4 : 0x1);
    /*
     * Set before the pollers resume: a write clears GDE, and one that ran
     * first would leave the status claiming no data was written since.
     */
    qatomic_set(&sanitize->sstat,
                NVME_SSTAT_GDE | opc | (unexpected ? 0x4 : 0x1));
    qatomic_set(&sanitize->active, false);
    nvme_resume_pollers(n, resume);
    /* Sanitize Completion (Figure 248): progress FFFFh, done */
    stw_le_p(ev, 0xffff);
    stw_le_p(ev + 2, qatomic_read(&sanitize->sstat));
    stl_le_p(ev + 8, NVME_NSID_BROADCAST);
    femu_pel_log(n, NVME_PEL_SANITIZE_COMPLETION, 2, ev, 12);
    trace_femu_sanitize(sanitize->cdw10, true);
    if (n->sanitize_ms) {
        nvme_enqueue_event(n, NVME_AER_TYPE_IO_SPECIFIC,
                           unexpected ? NVME_AER_INFO_SANITIZED_DEALLOC :
                           NVME_AER_INFO_SANITIZED, NVME_LOG_SANITIZE);
    }
    return NVME_SUCCESS;
}

/*
 * The background operation ends. It cannot fail: sanitize_ms is refused
 * with power_loss, the one path whose flush can.
 */
void nvme_sanitize_timer_cb(void *opaque)
{
    FemuCtrl *n = opaque;

    /* the two kinds never run at once, so one timer serves both */
    if (femu_sanns_busy(n)) {
        femu_sanns_finish(n);
        return;
    }
    nvme_sanitize_finish(n);
}

uint16_t nvme_sanitize(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeSanitizeState *sanitize = nvme_sanitize_state(n);
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint8_t sanact = dw10 & 0x7;
    bool emvs = dw10 & (1 << 10);
    uint8_t ev[16] = { 0 };
    bool resume = false;
    bool pause;

    if (!nvme_can_sanitize(n)) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (le32_to_cpu(cmd->nsid) != 0) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* refused while the Locking SP or the KPIO SP is owned */
    if (femu_opal_owned(n)) {
        return NVME_ACCESS_DENIED | NVME_DNR;
    }
    /* only Exit Media Verification runs while one is in progress */
    if (nvme_sanitize_busy(n) && sanact != 0x5) {
        return NVME_SANITIZE_IN_PROGRESS;
    }
    /* a namespace sanitize in progress blocks this one (8.1.26.4) */
    if (femu_sanns_busy(n)) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    /*
     * Base 8.1.26.1: no sanitize starts while a firmware activation waits
     * for a reset; checked before anything changes.
     */
    if (sanact != 0x1 && femu_fw_pending(n)) {
        return NVME_FW_REQ_CLR | NVME_DNR;
    }
    switch (sanact) {
    case 0x1:   /* exit failure mode: a sanitize here never fails */
        return NVME_SUCCESS;
    case 0x2:   /* block erase */
        break;
    case 0x3:   /* overwrite */
    case 0x4:   /* crypto erase */
        if (!n->sanitize_ops) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        break;
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* no Media Verification state (VERS 0) */
    if (emvs) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* every namespace is in scope: none may be write protected */
    if (femu_wp_scope(n, NVME_NSID_BROADCAST)) {
        return NVME_NS_WRITE_PROTECTED | NVME_DNR;
    }
    /*
     * x-opal drains the I/O taken before the start, so none runs after the
     * erase; from the start on, the sanitize refuses new I/O.
     */
    if (n->opal_tper && !femu_opal_quiet(n, &resume)) {
        return NVME_CMD_SEQ_ERROR | NVME_DNR;
    }
    /* Sanitize Start (Figure 247): the whole subsystem is the target */
    stl_le_p(ev, le32_to_cpu(n->id_ctrl.sanicap));
    stl_le_p(ev + 4, dw10);
    stl_le_p(ev + 8, le32_to_cpu(cmd->cdw11));
    stl_le_p(ev + 12, NVME_NSID_BROADCAST);
    femu_pel_log(n, NVME_PEL_SANITIZE_START, 2, ev, 16);
    /* a crypto erase destroys the keys at its start */
    if (n->opal_tper && sanact == 0x4) {
        femu_opal_rekey(n->opal_tper);
    }
    /* a new operation clears the completion event of the last one */
    nvme_clear_ns_events(n, NVME_AER_TYPE_IO_SPECIFIC, NVME_LOG_SANITIZE, 0,
                         true);
    /* and those of namespace operations, each tagged with its NSID */
    for (int i = 0; n->sanitize_ns && i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated) {
            nvme_clear_ns_events(n, NVME_AER_TYPE_IO_SPECIFIC,
                                 NVME_LOG_SANITIZE, n->namespaces[i].id, true);
        }
    }
    /* plm: NDWIN before the drain, with no event (design D2) */
    femu_plm_format(n);
    trace_femu_sanitize(dw10, false);
    sanitize->cdw10 = dw10;
    sanitize->cdw11 = le32_to_cpu(cmd->cdw11);
    if (!n->sanitize_ms) {
        uint16_t status = nvme_sanitize_finish(n);

        if (n->opal_tper) {
            femu_opal_loud(n, resume);
        }
        return status;
    }
    /*
     * In the background: SSTAT 010b, I/O and most admin commands refused.
     * A fused pair that waits for the FTL ends first (8.1.26.5).
     */
    pause = nvme_pause_pollers(n);
    femu_fused_retire(n, NULL, NVME_SANITIZE_IN_PROGRESS);
    sanitize->start_ms = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL);
    qatomic_set(&sanitize->sstat,
                (qatomic_read(&sanitize->sstat) & NVME_SSTAT_GDE) | 0x2);
    qatomic_set(&sanitize->active, true);
    nvme_resume_pollers(n, pause);
    timer_mod(n->san_timer, sanitize->start_ms + n->sanitize_ms);
    if (n->opal_tper) {
        femu_opal_loud(n, resume);
    }
    return NVME_SUCCESS;
}

/* Sanitize Status (81h): progress, status and the command that ran */
uint16_t nvme_sanitize_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                           uint64_t off, bool rae)
{
    uint16_t status;
    NvmeSanitizeState *sanitize = nvme_sanitize_state(n);
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    NvmeNamespace *target = NULL;
    bool resume;
    uint8_t log[512] = {};
    uint32_t trans_len;

    if (off >= sizeof(log)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /*
     * With Sanitize Namespace, an allocated NSID names that namespace as
     * the target (5.2.12.1.36); 0 and FFFFFFFFh name the subsystem.
     */
    if (n->sanitize_ns && nsid && nsid != NVME_NSID_BROADCAST) {
        target = nvme_ns_allocated(n, nsid);
        if (!target) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        if (nvme_sanitize_busy(n)) {
            return NVME_SANITIZE_IN_PROGRESS;
        }
        /* SOS, NDE and GDE as one snapshot: no write runs meanwhile */
        resume = nvme_pause_pollers(n);
        femu_sanns_log(n, target, log);
        nvme_resume_pollers(n, resume);
        goto transfer;
    }
    if (nvme_sanitize_busy(n)) {
        int64_t done = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) -
                       sanitize->start_ms;

        /* SPROG: the fraction done, in 1/65536; FFFFh only when done */
        stw_le_p(log, MIN(MAX(done, 0) * 65536 / n->sanitize_ms, 0xfffe));
    } else {
        stw_le_p(log, 0xffff);                  /* none in progress */
    }
    stw_le_p(log + 2, qatomic_read(&sanitize->sstat));
    stl_le_p(log + 4, sanitize->cdw10);
    /*
     * Estimated times in seconds, FFFFFFFFh when not reported: overwrite,
     * block erase, crypto erase, then the same three with No-Deallocate.
     */
    for (int i = 0; i < 6; i++) {
        bool op = i % 3 == 1 || n->sanitize_ops;

        stl_le_p(log + 8 + 4 * i, n->sanitize_ms && op ?
                 DIV_ROUND_UP(n->sanitize_ms, 1000) : 0xffffffff);
    }
    /* MNSOIP: one namespace sanitize at a time; STNSID 0 */
    if (n->sanitize_ns) {
        stl_le_p(log + 32, 0xffffffff);
        stl_le_p(log + 40, 1);
    }
transfer:
    trans_len = MIN(sizeof(log) - off, buf_len);
    status = dma_read_prp(n, log + off, trans_len,
                          le64_to_cpu(cmd->dptr.prp1),
                          le64_to_cpu(cmd->dptr.prp2));
    /* a read without RAE clears Sanitize Operation Completed */
    if (!status && !rae) {
        nvme_clear_ns_events(n, NVME_AER_TYPE_IO_SPECIFIC, NVME_LOG_SANITIZE,
                             target ? target->id : 0, true);
        qemu_bh_schedule(n->aer_bh);
    }
    return status;
}

/*
 * Sanitize Namespace Status List (7Fh, Figures 299 and 300). NLT (LSP bit
 * 0) 0 lists the namespaces whose sanitize is in progress; 1 the idle ones
 * with NDE set. GENCTR counts changes of either list.
 */
uint16_t nvme_sanns_list_log(FemuCtrl *n, NvmeCmd *cmd,
                             uint32_t buf_len, uint64_t off)
{
    uint8_t lsp = (le32_to_cpu(cmd->cdw10) >> 8) & 0x7f;
    bool nlt = lsp & 0x1;
    size_t size = 16 + 4 * (size_t)n->namespace_limit;
    g_autofree uint8_t *log = g_malloc0(size);
    uint64_t num = 0;
    bool resume;

    if (lsp & ~0x1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* one snapshot of the states and NDE bits */
    resume = nvme_pause_pollers(n);
    stq_le_p(log, n->sanns_genctr);
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        bool busy = qatomic_read(&ns->san_busy);

        if (ns->allocated &&
            (nlt ? !busy && qatomic_read(&ns->nde) : busy)) {
            stl_le_p(log + 16 + 4 * num++, ns->id);
        }
    }
    nvme_resume_pollers(n, resume);
    stq_le_p(log + 8, num);
    size = 16 + 4 * num;
    if (off >= size) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    return dma_read_prp(n, log + off, MIN(size - off, buf_len),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * The admin commands an NVM subsystem sanitize in progress allows (Base
 * 2.3, Figure 143); Sanitize checks its own action.
 */
bool nvme_sanitize_allows(NvmeCmd *cmd)
{
    uint8_t lid = le32_to_cpu(cmd->cdw10) & 0xff;

    switch (cmd->opcode) {
    case NVME_ADM_CMD_ABORT:
    case NVME_ADM_CMD_ASYNC_EV_REQ:
    case NVME_ADM_CMD_CREATE_CQ:
    case NVME_ADM_CMD_CREATE_SQ:
    case NVME_ADM_CMD_DELETE_CQ:
    case NVME_ADM_CMD_DELETE_SQ:
    case NVME_ADM_CMD_GET_FEATURES:
    case NVME_ADM_CMD_IDENTIFY:
    case NVME_ADM_CMD_SANITIZE:
    case 0x18:                          /* Keep Alive */
    case NVME_ADM_CMD_MI_SEND:          /* NVMe-MI 2.1, Figure 142 */
    case NVME_ADM_CMD_MI_RECV:
        return true;
    case NVME_ADM_CMD_SET_FEATURES:
        /* not Namespace Write Protection Config */
        return (le32_to_cpu(cmd->cdw10) & 0xff) != 0x84;
    case NVME_ADM_CMD_GET_LOG_PAGE:
        return lid == NVME_LOG_ERROR_INFO || lid == NVME_LOG_SMART_INFO ||
               lid == NVME_LOG_CHANGED_NS_LIST || lid == NVME_LOG_ANA ||
               lid == NVME_LOG_RESV_NOTIFY || lid == NVME_LOG_SANITIZE;
    default:
        return false;
    }
}

/*
 * Admin commands while a Sanitize Namespace runs (Figures 144 and 145):
 * those that touch the namespace being sanitized, name it, or name every
 * namespace with an effect on it, fail with Sanitize Namespace In
 * Progress. Format NVM, Get LBA Status and 8Ch check it themselves.
 */
uint16_t nvme_sanns_admin_check(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t t = qatomic_read(&n->san_ns_target);
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    bool named = nsid == t;
    bool all = nsid == NVME_NSID_BROADCAST;
    uint8_t fid;

    if (!t) {
        return NVME_SUCCESS;
    }
    switch (cmd->opcode) {
    case NVME_ADM_CMD_ACTIVATE_FW:
    case NVME_ADM_CMD_DOWNLOAD_FW:
    case NVME_ADM_CMD_LOCKDOWN:
        return NVME_SANITIZE_NS_IN_PROGRESS;
    case NVME_ADM_CMD_DEV_SELF_TEST:
    case NVME_ADM_CMD_DIRECTIVE_SEND:
    case NVME_ADM_CMD_DIRECTIVE_RECV:
        return named || all ? NVME_SANITIZE_NS_IN_PROGRESS : NVME_SUCCESS;
    case NVME_ADM_CMD_GET_LOG_PAGE:
        /* its own Sanitize Status log stays readable */
        return named && (le32_to_cpu(cmd->cdw10) & 0xff) != NVME_LOG_SANITIZE ?
               NVME_SANITIZE_NS_IN_PROGRESS : NVME_SUCCESS;
    case NVME_ADM_CMD_GET_FEATURES:
    case NVME_ADM_CMD_SET_FEATURES:
        fid = NVME_GETSETFEAT_FID(le32_to_cpu(cmd->cdw10));
        if (!nvme_feat_uses_nsid(n, fid)) {
            return NVME_SUCCESS;
        }
        /* a Set for all namespaces would change it too */
        return named || (all && cmd->opcode == NVME_ADM_CMD_SET_FEATURES) ?
               NVME_SANITIZE_NS_IN_PROGRESS : NVME_SUCCESS;
    default:
        return NVME_SUCCESS;
    }
}
