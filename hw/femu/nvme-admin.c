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
    uint8_t stride = n->db_stride;
    uint64_t dbbuf_entry_sz;
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    void *dbs_hva, *eis_hva;
    int i;

    dma_addr_t dbs_tlen = n->page_size, eis_tlen = n->page_size;

    /* Addresses should not be NULL and should be page aligned. */
    if (dbs_addr == 0 || dbs_addr & (n->page_size - 1) || eis_addr == 0 ||
            eis_addr & (n->page_size - 1)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /*
     * The buffers are set once per controller enable; a second one is refused.
     */
    if (n->dbs_addr) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /*
     * Each buffer is one memory page and holds two entries per queue plus the
     * admin pair, with a 4-byte entry at the final slot, so a controller with
     * more queues or a wider stride than fits cannot use them.
     */
    if (stride >= 62 || n->page_size < sizeof(uint32_t)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    dbbuf_entry_sz = 1ULL << (2 + stride);
    if (2ULL * n->nr_io_queues + 1 >
        (n->page_size - sizeof(uint32_t)) / dbbuf_entry_sz) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    dbs_hva = dma_memory_map(as, dbs_addr, &dbs_tlen, DMA_DIRECTION_FROM_DEVICE,
                             MEMTXATTRS_UNSPECIFIED);
    eis_hva = dma_memory_map(as, eis_addr, &eis_tlen, DMA_DIRECTION_FROM_DEVICE,
                             MEMTXATTRS_UNSPECIFIED);
    /*
     * The host may name an address that cannot be mapped, or one backed by
     * something that does not hand out a whole page. Refuse the command in
     * that case: the pollers dereference these pointers on every sweep, so
     * accepting a short or absent mapping is a wild write from a guest
     * command. Nothing is recorded until both succeed, so the host can retry.
     */
    if (!dbs_hva || !eis_hva || dbs_tlen < n->page_size ||
        eis_tlen < n->page_size) {
        if (dbs_hva) {
            dma_memory_unmap(as, dbs_hva, dbs_tlen,
                             DMA_DIRECTION_FROM_DEVICE, 0);
        }
        if (eis_hva) {
            dma_memory_unmap(as, eis_hva, eis_tlen,
                             DMA_DIRECTION_FROM_DEVICE, 0);
        }
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    n->dbs_addr = dbs_addr;
    n->eis_addr = eis_addr;
    n->dbs_addr_hva = (uint64_t)dbs_hva;
    n->eis_addr_hva = (uint64_t)eis_hva;
    n->dbbuf_map_len = n->page_size;

    /*
     * The admin pair stays on its doorbell registers, but its EventIdx entries
     * are kept current so a host that consults them still rings (Annex B.5).
     */
    n->sq[0]->eventidx_addr_hva = n->eis_addr_hva;
    n->cq[0]->eventidx_addr_hva = n->eis_addr_hva + dbbuf_entry_sz;
    stl_le_p((void *)n->sq[0]->eventidx_addr_hva, n->sq[0]->tail);
    stl_le_p((void *)n->cq[0]->eventidx_addr_hva, n->cq[0]->head);

    for (i = 1; i <= n->nr_io_queues; i++) {
        NvmeSQueue *sq = n->sq[i];
        NvmeCQueue *cq = n->cq[i];
        uint64_t sq_off = (uint64_t)(2 * i) * dbbuf_entry_sz;
        uint64_t cq_off = (uint64_t)(2 * i + 1) * dbbuf_entry_sz;
        uint64_t db_hva, eventidx_hva;

        if (sq) {
            /* Submission queue tail pointer location, 2 * QID * stride. */
            db_hva = n->dbs_addr_hva + sq_off;
            eventidx_hva = n->eis_addr_hva + sq_off;
            /*
             * The buffers the host just handed over are zeroed, but the queue
             * may already have advanced through the doorbell registers, so
             * seed them with where the queue actually stands. Seed before
             * publishing: a poller reads the shadow from the moment
             * db_addr_hva is set, and one that sweeps in between takes the
             * zero as the tail, overwrites sq->tail with it and leaves the
             * queue stalled until the host submits again.
             */
            stl_le_p((void *)db_hva, sq->tail);
            stl_le_p((void *)eventidx_hva, sq->tail);
            qatomic_set(&sq->last_eventidx, UINT32_MAX);
            smp_wmb();  /* seed the shadow before a poller can find it */
            qatomic_store_release(&sq->eventidx_addr, eis_addr + sq_off);
            qatomic_store_release(&sq->eventidx_addr_hva, eventidx_hva);
            sq->db_addr = dbs_addr + sq_off;
            sq->db_addr_hva = db_hva;
            femu_debug("DBBUF,sq[%d]:db=%" PRIu64 ",ei=%" PRIu64 "\n", i,
                       sq->db_addr, sq->eventidx_addr);
        }
        if (cq) {
            /*
             * Completion queue head pointer location, (2 * QID + 1) * stride.
             */
            db_hva = n->dbs_addr_hva + cq_off;
            eventidx_hva = n->eis_addr_hva + cq_off;
            stl_le_p((void *)db_hva, cq->head);
            stl_le_p((void *)eventidx_hva, cq->head);
            qatomic_set(&cq->last_eventidx, UINT32_MAX);
            smp_wmb();  /* seed the shadow before a poller can find it */
            qatomic_store_release(&cq->eventidx_addr, eis_addr + cq_off);
            qatomic_store_release(&cq->eventidx_addr_hva, eventidx_hva);
            cq->db_addr = dbs_addr + cq_off;
            cq->db_addr_hva = db_hva;
            femu_debug("DBBUF,cq[%d]:db=%" PRIu64 ",ei=%" PRIu64 "\n", i,
                       cq->db_addr, cq->eventidx_addr);
        }
    }

    femu_debug("nvme_set_db_memory returns SUCCESS!\n");

    return NVME_SUCCESS;
}

uint16_t nvme_rpt_empty_id_struct(FemuCtrl *n, NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint8_t id[NVME_IDENTIFY_DATA_SIZE] = {};

    return dma_read_prp(n, id, sizeof(id), prp1, prp2);
}

/* the I/O command sets this controller can have namespaces of */
bool nvme_csi_supported(FemuCtrl *n, uint8_t csi)
{
    switch (csi) {
    case NVME_CSI_NVM:
    case NVME_CSI_ZONED:
    case NVME_CSI_KV:
        return true;
    case NVME_CSI_SLM:
        return CSD_SLM(n);
    case NVME_CSI_CP:
        return CSD_CP(n);
    default:
        return false;
    }
}

/*
 * Reachability Groups (1Ah) and Reachability Associations (1Bh), Base 2.3
 * 5.2.12.1.25-26. Every attached namespace is in group 1, and association 1
 * holds that group with no performance characteristic (RAC 01h), so every
 * namespace reaches every other one. Neither changes after realize, so both
 * change counts stay 0h. @only is RGO or RAO: list no identifiers.
 */
static uint16_t nvme_reach_log(FemuCtrl *n, NvmeCmd *cmd, uint8_t lid,
                               bool only, uint32_t len, uint64_t off)
{
    uint8_t log[16 + 32 + 4 * NVME_MAX_NUM_NAMESPACES] = { 0 };
    uint32_t count = 0;
    uint32_t size;

    stw_le_p(&log[8], 1);                   /* NRGD or NRAD */
    stl_le_p(&log[16], 1);                  /* RGID or RASID */
    if (lid == NVME_LOG_REACH_GROUPS) {
        for (uint32_t i = 1; !only && i <= n->namespace_limit; i++) {
            if (nvme_ns(n, i)) {
                stl_le_p(&log[48 + 4 * count++], i);
            }
        }
    } else {
        log[32] = 0x01;                     /* RAC */
        if (!only) {
            stl_le_p(&log[48], 1);
            count = 1;
        }
    }
    stl_le_p(&log[20], count);              /* NNID or NRID */
    size = 48 + 4 * count;
    if (off > size) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    return dma_read_prp(n, log + off, MIN(len, size - off),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * Currently Write Protected (NSATTR bit 0, CNS 00h byte 99 and CNS 08h
 * byte 8): the namespace is write protected (feature 84h), or its media
 * is read-only at its end of life, so every write to it fails.
 */
QEMU_BUILD_BUG_ON(offsetof(NvmeIdNs, nsattr) != 99);

/* Device Self-test log (06h): the current operation, then 20 results */
static uint16_t nvme_dst_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                             uint64_t off)
{
    uint8_t log[4 + sizeof(n->dst_results)] = {};
    uint32_t trans_len;

    QEMU_BUILD_BUG_ON(sizeof(log) != 564);

    if (off >= sizeof(log)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    memcpy(log + 4, n->dst_results, sizeof(n->dst_results));
    trans_len = MIN(sizeof(log) - off, buf_len);

    return dma_read_prp(n, log + off, trans_len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * Sanitize (Base 2.3, 5.2.24): a block erase of every namespace, done before
 * the command completes so no sanitize is ever in progress and none can fail.
 * Media verification, overwrite and cryptographic erase are not offered.
 */
/*
 * Get LBA Status (NVM 1.2, 4.2.1). The blocks a read would fail on here are
 * the ones a Write Uncorrectable marked, and a write clears them, so the
 * tracked list and a scan are the same thing: action types 10h and 11h both
 * report runs of the uncorrectable map (LBARS 011b), and 02h reports runs of
 * allocated blocks (010b). Runs are as long as possible; CMPC says whether
 * more remained than MNDW had room for.
 */
static uint16_t nvme_get_lba_status(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint64_t slba = (uint64_t)le32_to_cpu(cmd->cdw11) << 32 |
                    le32_to_cpu(cmd->cdw10);
    uint64_t len = ((uint64_t)le32_to_cpu(cmd->cdw12) + 1) * 4;
    uint32_t dw13 = le32_to_cpu(cmd->cdw13);
    uint8_t atype = dw13 >> 24;
    uint32_t rl = dw13 & 0xffff;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    g_autofree uint8_t *buf = NULL;
    NvmeNamespace *ns;
    unsigned long *map;
    uint64_t nsze, end, lba, cap;
    uint32_t room, nlsd = 0;
    uint8_t lbars;

    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    ns = nvme_ns(n, nsid);
    if (!ns) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* not in Figure 671 */
    if (femu_wp(ns)) {
        return NVME_NS_WRITE_PROTECTED | NVME_DNR;
    }
    /* Figure 145 */
    if (qatomic_read(&ns->san_busy)) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    switch (atype) {
    case 0x10:
    case 0x11:
        map = ns->uncorrectable;
        lbars = 0x3;
        break;
    case 0x02:
        map = ns->util;
        lbars = 0x2;
        break;
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    nsze = le64_to_cpu(ns->id_ns.nsze);
    if (slba >= nsze) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    if (!map) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nvme_check_mdts(n, len) || len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    end = rl ? MIN(slba + rl, nsze) : nsze;
    room = len < 8 ? 0 : (len - 8) / 16;

    /*
     * Without MDTS the host buffer can be gigabytes; grow ours with the
     * descriptors found and send zeroes after them. The 8-byte header is
     * built whole even when fewer bytes are asked for.
     */
    cap = MAX(8, MIN(len, 4096));
    buf = g_malloc0(cap);
    buf[4] = 0x2;                       /* COMPLETE unless a run is left out */
    for (lba = slba; lba < end; ) {
        uint64_t first = find_next_bit(map, end, lba);
        uint64_t last;
        uint8_t *d;

        if (first >= end) {
            break;
        }
        /* test: a write clears the start bit between the two searches */
        if (n->lsi_gls_race && map == ns->uncorrectable) {
            n->lsi_gls_race = false;
            femu_lsi_clear(ns, first, 1);
        }
        last = find_next_zero_bit(map, end, first);
        if (last == first) {
            /* a write cleared the bit after the first search */
            lba = first + 1;
            continue;
        }
        if (nlsd == room) {
            buf[4] = 0x1;               /* INCOMPLETE */
            break;
        }
        /* the block count is 32 bits and 0's based */
        last = MIN(last, first + ((uint64_t)UINT32_MAX + 1));
        if (8 + 16 * ((uint64_t)nlsd + 1) > cap) {
            uint64_t grown = MAX(cap, MIN(len, cap * 2));

            buf = g_realloc(buf, grown);
            memset(buf + cap, 0, grown - cap);
            cap = grown;
        }
        d = buf + 8 + 16 * (uint64_t)nlsd;
        stq_le_p(d, first);
        stl_le_p(d + 8, last - first - 1);
        /* 011b only when Write Uncorrectable was the last write of each */
        d[13] = map == ns->uncorrectable && ns->lost &&
                find_next_bit(ns->lost, last, first) < last ? 0x1 : lbars;
        nlsd++;
        lba = last;
    }
    if (len >= 4) {
        stl_le_p(buf, nlsd);
    }

    return dma_read_prp_fill(n, buf, MIN(len, 8 + 16 * (uint64_t)nlsd), len,
                             prp1, prp2);
}

static uint16_t nvme_get_log(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint32_t dw12 = le32_to_cpu(cmd->cdw12);
    uint32_t dw13 = le32_to_cpu(cmd->cdw13);
    /*
     * Command Dword 10 packs more than the identifier: bits 7:0 are the Log
     * Page Identifier, 13:8 the Log Specific Field, and bit 15 Retain
     * Asynchronous Event. Masking the whole low half made a host that set
     * Retain Asynchronous Event -- the ordinary way to read a log without
     * clearing the event behind it -- miss every identifier below and be told
     * the log page was invalid.
     */
    uint8_t lid = dw10 & 0xff;
    bool rae = (dw10 >> 15) & 0x1;   /* Retain Asynchronous Event */
    uint8_t  csi = le32_to_cpu(cmd->cdw14) >> 24;
    uint16_t lspi = (dw11 >> 16) & 0xffff;
    uint64_t len;
    uint64_t off, lpol, lpou;
    uint32_t numdl, numdu;
    int status;

    numdl = (dw10 >> 16);
    numdu = (dw11 & 0xffff);
    lpol = dw12;
    lpou = dw13;

    len = ((((uint64_t)numdu << 16) | numdl) + 1) << 2;
    off = (lpou << 32ULL) | lpol;

    /*
     * ocp=on lists two UUIDs (CNS 17h). Index 1 (OCP) answers 00h, C0h and
     * C1h; index 2 (FEMU) answers 00h and the FEMU counters at C0h. With
     * ocp=off there is no UUID selection, and the index is ignored. The
     * Lockdown log (14h) ignores it too: its lists are the same for every
     * UUID (Base 2.3, 5.2.12.1.20).
     */
    if (n->ocp && lid != NVME_LOG_LOCKDOWN) {
        uint8_t uidx = le32_to_cpu(cmd->cdw14) & 0x7f;

        if (uidx > 2 ||
            (uidx == 1 && lid != NVME_LOG_SUPPORTED &&
             lid != NVME_LOG_FEMU_STATS && lid != NVME_LOG_OCP_EREC &&
             lid != NVME_LOG_OCP_FWACT && lid != NVME_LOG_OCP_LATENCY &&
             lid != NVME_LOG_OCP_DEVCAP && lid != NVME_LOG_OCP_UNSUPP &&
             lid != NVME_LOG_OCP_HWCOMP && lid != NVME_LOG_OCP_TCG &&
             lid != NVME_LOG_OCP_TSTR) ||
            (uidx == 2 && lid != NVME_LOG_SUPPORTED &&
             lid != NVME_LOG_FEMU_STATS)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    /*
     * Releasing a Persistent Event context, or reading its header, ignores the
     * length and offset (Figure 229), so they are not checked for it.
     */
    if (lid == NVME_LOG_PERSISTENT_EVENT && ((dw10 >> 8) & 0x3) >= 2) {
        /* but not the offset type: the page has no index offsets either */
        if ((le32_to_cpu(cmd->cdw14) >> 23) & 0x1) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return femu_pel_get_log(n, cmd, 0, 0);
    }

    /* The log handlers and PRP transfer helpers take a 32-bit length. */
    if (len > UINT32_MAX || (off & 0x3)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* an index offset (OT) needs IOS, which no page here reports */
    if ((le32_to_cpu(cmd->cdw14) >> 23) & 0x1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    status = nvme_check_mdts(n, len);
    if (status) {
        return status;
    }

    /*
     * The pages that use CSI name a set this controller knows (Fig 268).
     * The Changed Zone List is one of them (ZNS 1.4, Figure 46).
     */
    if ((lid == NVME_LOG_SUPPORTED || lid == NVME_LOG_CMD_EFFECTS ||
         lid == NVME_LOG_FID_EFFECTS || lid == NVME_LOG_CHANGED_ZONE_LIST) &&
        NVME_CC_CSS(n->bar.cc) == NVME_CC_CSS_CSI &&
        !nvme_csi_supported(n, csi)) {
        return NVME_IOCS_NOT_SUPPORTED | NVME_DNR;
    }

    /* a page log 00h does not list for the command set is not answered */
    if (!nvme_log_support(n, nvme_log_csi(n, csi), lid)) {
        return NVME_INVALID_LOG_ID | NVME_DNR;
    }

    switch (lid) {
    case NVME_LOG_SUPPORTED:
        return nvme_supported_log_pages(n, cmd, len, off);
    case NVME_LOG_ERROR_INFO:
        return nvme_error_log_info(n, cmd, len, off, rae);
    case NVME_LOG_SMART_INFO:
        return nvme_smart_info(n, cmd, len, off, rae);
    case NVME_LOG_FEMU_STATS:
        /* OCP UUID-5: the OCP page also at index 0 */
        if (n->ocp && (le32_to_cpu(cmd->cdw14) & 0x7f) != 2) {
            return nvme_ocp_smart_log(n, cmd, len, off);
        }
        return nvme_femu_stats_info(n, cmd, len, off);
    case NVME_LOG_OCP_EREC:
        return nvme_ocp_erec_log(n, cmd, len, off);
    case NVME_LOG_OCP_FWACT:
        if (!nvme_ocp_nsid_ok(cmd)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_ocp_fwact_log(n, cmd, len, off);
    case NVME_LOG_OCP_LATENCY:
        if (!nvme_ocp_nsid_ok(cmd)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return femu_ocp_lat_log(n, cmd, len, off);
    case NVME_LOG_OCP_DEVCAP:
        if (!nvme_ocp_nsid_ok(cmd)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_ocp_devcap_log(n, cmd, len, off);
    case NVME_LOG_OCP_UNSUPP:
        if (!nvme_ocp_nsid_ok(cmd)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_ocp_unsupp_log(n, cmd, len, off);
    case NVME_LOG_OCP_HWCOMP:
        if (!nvme_ocp_nsid_ok(cmd)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_ocp_hwcomp_log(n, cmd, len, off);
    case NVME_LOG_OCP_TCG:
        if (!nvme_ocp_nsid_ok(cmd)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_ocp_tcg_log(n, cmd, len, off);
    case NVME_LOG_OCP_TSTR:
        if (!nvme_ocp_nsid_ok(cmd)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_ocp_tstr_log(n, cmd, len, off);
    case NVME_LOG_FW_SLOT_INFO:
        return nvme_fw_log_info(n, cmd, len, off, rae);
    case NVME_LOG_PLM_SET:
        return femu_plm_set_log(n, cmd, len, off, rae);
    case NVME_LOG_PLM_EVENTS:
        return femu_plm_event_log(n, cmd, len, off, rae);
    case NVME_LOG_CHANGED_NS_LIST:
        return nvme_changed_ns_log(n, cmd, len, off, rae);
    case NVME_LOG_CMD_EFFECTS:
        return nvme_cmd_effects(n, cmd, nvme_log_csi(n, csi), len, off);
    case NVME_LOG_DEV_SELF_TEST:
        return nvme_dst_log(n, cmd, len, off);
    case NVME_LOG_TELEMETRY_HOST:
    case NVME_LOG_TELEMETRY_CTRL:
        return nvme_telemetry_log(n, cmd, lid, len, off, rae);
    case NVME_LOG_LBA_STATUS:
        return femu_lsi_log(n, cmd, len, off, rae);
    case NVME_LOG_FID_EFFECTS:
        return nvme_fid_effects(n, cmd, csi, len, off);
    case NVME_LOG_MI_EFFECTS:
        return nvme_mi_effects(n, cmd, len, off);
    case NVME_LOG_ANA:
        if (!n->ana) {
            return NVME_INVALID_LOG_ID | NVME_DNR;
        }
        return nvme_ana_log(n, cmd, len, off, rae);
    case NVME_LOG_RESV_NOTIFY:
        if (!n->reservations) {
            return NVME_INVALID_LOG_ID | NVME_DNR;
        }
        return nvme_resv_log(n, cmd, len, off, rae);
    case NVME_LOG_SANITIZE_NS_LIST:
        return nvme_sanns_list_log(n, cmd, len, off);
    case NVME_LOG_LOCKDOWN:
        if (!n->lockdown) {
            return NVME_INVALID_LOG_ID | NVME_DNR;
        }
        return nvme_lockdown_log(n, cmd, len, off);
    case NVME_LOG_PERSISTENT_EVENT:
        return femu_pel_get_log(n, cmd, len, off);
    case NVME_LOG_SANITIZE:
        if (!nvme_can_sanitize(n)) {
            return NVME_INVALID_LOG_ID | NVME_DNR;
        }
        return nvme_sanitize_log(n, cmd, len, off, rae);
    case NVME_LOG_ENDGRP:
        return nvme_endgrp_info(n, len, off, cmd);
    case NVME_LOG_ROTATIONAL:
        return nvme_rotational_log(n, len, off, cmd);
    case NVME_LOG_POWER_MEAS:
        return femu_pmeas_log(n, cmd, len, off);
    case NVME_LOG_FDP_CONFS:
        return nvme_fdp_confs(n, lspi, len, off, cmd);
    case NVME_LOG_FDP_RUH_USAGE:
        return nvme_fdp_ruh_usage(n, lspi, len, off, cmd);
    case NVME_LOG_FDP_STATS:
        return nvme_fdp_stats(n, lspi, len, off, cmd);
    case NVME_LOG_FDP_EVENTS:
        return nvme_fdp_events(n, lspi, len, off, cmd);
    case NVME_LOG_REACH_GROUPS:
    case NVME_LOG_REACH_ASSOCS:
        return nvme_reach_log(n, cmd, lid, (dw10 >> 8) & 0x1, len, off);
    default: {
        /*
         * A namespace-specific log page belongs to the mode that namespace
         * runs, which is not necessarily the controller's once namespaces run
         * different modes. Offer the command to the named namespace's handler
         * first, then fall back to the controller's for controller-wide logs.
         */
        uint32_t nsid = le32_to_cpu(cmd->nsid);

        if (nvme_ns(n, nsid)) {
            NvmeNamespace *ns = &n->namespaces[nsid - 1];

            if (ns->ext_ops.get_log) {
                return ns->ext_ops.get_log(n, cmd);
            }
        }
        if (n->ext_ops.get_log) {
            return n->ext_ops.get_log(n, cmd);
        }
        return NVME_INVALID_LOG_ID | NVME_DNR;
    }
    }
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
