/* SPDX-License-Identifier: GPL-2.0-or-later */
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

static uint16_t nvme_error_log_info(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                    uint64_t off, bool rae)
{
    uint32_t trans_len;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint64_t log_len = sizeof(*n->elpes) * (n->elpe + 1);
    g_autofree NvmeErrorLog *log = g_new0(NvmeErrorLog, n->elpe + 1);
    uint16_t status;
    int i;

    /*
     * The offset in Get Log Page is how a host reads a page in pieces, and this
     * one ignored it: every chunk came back as the first. The other pages apply
     * it; these two were missed.
     */
    if (off >= log_len) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /* the most recent error first (Base 2.3, 5.2.12.1.2) */
    qemu_spin_lock(&n->elp_lock);
    for (i = 0; i <= n->elpe; i++) {
        log[i] = n->elpes[(n->elp_index + n->elpe - i) % (n->elpe + 1)];
        /*
         * Base 2.1 Figure 205 gives every entry log page version 1,
         * including an empty one (Error Count 0). OCSSD keeps its 1.4 page.
         */
        if (!OCSSD(n)) {
            log[i].lpver = 1;
        }
        /* a sanitize in progress hides the LBAs (Base 2.3, Figure 143) */
        if (nvme_sanitize_busy(n)) {
            log[i].lba = 0;
        }
    }
    qemu_spin_unlock(&n->elp_lock);

    trans_len = MIN(log_len - off, buf_len);
    status = dma_read_prp(n, (uint8_t *)log + off, trans_len, prp1, prp2);
    /* as for SMART, Retain Asynchronous Event keeps the event reported */
    if (!status && !rae) {
        nvme_clear_events(n, NVME_AER_TYPE_ERROR);
    }

    return status;
}

/* fields of a FID Supported and Effects entry (Base 2.3, Figure 267) */
#define NVME_FID_FSUPP          (1u << 0)
#define NVME_FID_NCC            (1u << 2)
#define NVME_FID_NIC            (1u << 3)
#define NVME_FID_CCC            (1u << 4)
#define NVME_FID_SCOPE_NS       (1u << 20)
#define NVME_FID_SCOPE_CTRL     (1u << 21)
#define NVME_FID_SCOPE_NSET     (1u << 22)
#define NVME_FID_SCOPE_ENDGRP   (1u << 23)
#define NVME_FID_SCOPE_SUBSYS   (1u << 25)

/*
 * Whether @fid belongs to command set @csi. Features an I/O command set defines
 * are listed for that set only (Base 2.3, 5.2.12.1.18); the zoned set builds
 * on the NVM one and has its features.
 */
static bool nvme_fid_in_iocs(uint8_t fid, uint8_t csi)
{
    switch (fid) {
    case NVME_LBA_RANGE_TYPE:
    case NVME_ERROR_RECOVERY:
    case NVME_WRITE_ATOMICITY:
    case NVME_LBA_STATUS_ATTR:
        return csi == NVME_CSI_NVM || csi == NVME_CSI_ZONED;
    case NVME_KV_FEAT_CONFIG:
        return csi == NVME_CSI_KV;
    default:
        return true;
    }
}

/*
 * Feature Identifiers Supported and Effects (12h): one entry per FID, built
 * from nvme_fid_supported() so it matches what Get and Set Features answer. No
 * feature here changes user data, namespaces or controller capabilities, so
 * an entry carries FSUPP and the scope Figure 403 gives the feature, where
 * Figure 267 has a bit for it.
 */
static uint16_t nvme_fid_effects(FemuCtrl *n, NvmeCmd *cmd, uint8_t csi,
                                 uint32_t buf_len, uint64_t off)
{
    uint32_t fis[256] = {};
    uint32_t trans_len;
    int fid;

    QEMU_BUILD_BUG_ON(sizeof(fis) != 1024);

    if (off >= sizeof(fis)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* the command set comes from CDW14 only when CC.CSS selects by CSI */
    if (NVME_CC_CSS(n->bar.cc) != NVME_CC_CSS_CSI) {
        csi = NVME_CSI_NVM;
    }

    for (fid = 0; fid < 256; fid++) {
        uint32_t scope;

        if (!nvme_fid_supported(n, fid) || !nvme_fid_in_iocs(fid, csi)) {
            continue;
        }
        if (fid == NVME_FDP_MODE) {
            scope = NVME_FID_SCOPE_ENDGRP;
        } else if ((fid == NVME_READ_RECOVERY && n->plm) ||
                   fid == NVME_PLM_CONFIG || fid == NVME_PLM_WINDOW) {
            scope = NVME_FID_SCOPE_NSET;
        } else if (fid == NVME_SPINUP_CONTROL || fid == NVME_POWER_MEAS ||
                   fid == NVME_READ_RECOVERY || nvme_ocp_subsys_fid(fid)) {
            scope = NVME_FID_SCOPE_SUBSYS;
        } else if (fid == NVME_FDP_EVENTS) {
            scope = 0;  /* a reclaim unit handle, which has no FSP bit */
        } else if (nvme_feat_cap(n, fid) & NVME_FEAT_CAP_NS) {
            scope = NVME_FID_SCOPE_NS;
        } else {
            scope = NVME_FID_SCOPE_CTRL;
        }
        /* a new limit changes the power states Identify reports */
        if (fid == NVME_POWER_LIMIT) {
            scope |= NVME_FID_CCC;
        }
        /* CWP of one namespace, or of several with FFFFFFFFh */
        if (fid == NVME_NS_WRITE_PROTECT) {
            scope |= NVME_FID_NCC | NVME_FID_NIC;
        }
        fis[fid] = cpu_to_le32(NVME_FID_FSUPP | scope);
    }

    trans_len = MIN(sizeof(fis) - off, buf_len);

    return dma_read_prp(n, (uint8_t *)fis + off, trans_len,
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * NVMe-MI Commands Supported and Effects (13h): one dword per NVMe-MI
 * command opcode. With nvme_mi off no command is supported and the whole
 * 4 KiB page is zero.
 */
static uint16_t nvme_mi_effects(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                uint64_t off)
{
    uint8_t page[4096] = {};
    uint32_t trans_len;

    for (int opc = 0; opc < 256; opc++) {
        stl_le_p(&page[opc * 4], femu_mi_effects(n, opc));
    }

    if (off >= sizeof(page)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    trans_len = MIN(sizeof(page) - off, buf_len);

    return dma_read_prp(n, page + off, trans_len,
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * Supported Log Pages (00h): one 32 bit LID Supported and Effects structure
 * per log page identifier, with bit 0 set for each identifier this controller
 * answers. NVMe Base 2.3 lists the page as mandatory, and it is how a host
 * finds the vendor page without being told about it out of band. Which pages
 * are listed is nvme_log_support()'s to say.
 */
static uint16_t nvme_supported_log_pages(FemuCtrl *n, NvmeCmd *cmd,
                                         uint32_t buf_len, uint64_t off)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint32_t lids[256] = {};
    uint32_t trans_len;
    uint8_t csi = nvme_log_csi(n, le32_to_cpu(cmd->cdw14) >> 24);
    int i;

    QEMU_BUILD_BUG_ON(sizeof(lids) != 1024);

    if (off >= sizeof(lids)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    for (i = 0; i < 256; i++) {
        lids[i] = cpu_to_le32(nvme_log_support(n, csi, i));
    }
    /* LID specific bit 0 of log 07h: MCDAS (Figure 219) */
    if (n->telemetry_da4 && lids[NVME_LOG_TELEMETRY_HOST]) {
        lids[NVME_LOG_TELEMETRY_HOST] |= cpu_to_le32(1u << 16);
    }
    /* ocp=on: index 1 has the OCP pages, index 2 the FEMU counter page */
    switch (n->ocp ? le32_to_cpu(cmd->cdw14) & 0x7f : 0) {
    case 1:
        memset(lids, 0, sizeof(lids));
        lids[NVME_LOG_SUPPORTED] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_FEMU_STATS] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_OCP_EREC] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_OCP_FWACT] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_OCP_LATENCY] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_OCP_DEVCAP] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_OCP_UNSUPP] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_OCP_HWCOMP] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_OCP_TCG] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_OCP_TSTR] = cpu_to_le32(NVME_LIDS_LSUPP);
        break;
    case 2:
        memset(lids, 0, sizeof(lids));
        lids[NVME_LOG_SUPPORTED] = cpu_to_le32(NVME_LIDS_LSUPP);
        lids[NVME_LOG_FEMU_STATS] = cpu_to_le32(NVME_LIDS_LSUPP);
        break;
    }

    trans_len = MIN(sizeof(lids) - off, buf_len);

    return dma_read_prp(n, (uint8_t *)lids + off, trans_len, prp1, prp2);
}

/*
 * Host and media totals, as the SMART log, the vendor counter page and the
 * endurance group log all report them. Host figures come from the per-poller
 * shards the I/O path keeps; media figures from the namespaces that have an
 * FTL, since this is device-wide.
 */
typedef struct FemuMediaStats {
    FemuHostTotals host;
    __uint128_t host_pages, gc_pages, nand_pages, map_pages;
    uint64_t map_reads;
    uint64_t rber[4];
    uint64_t read_reclaims, retention_refreshes;
    uint64_t buf_reads, buf_read_hits, buf_writes, buf_write_hits;
    uint64_t hybrid_switches;
    uint64_t hybrid_full;
    uint64_t hybrid_erases;
    uint64_t overworn_blocks;
    uint64_t grown_bad_blocks;
    uint64_t erase_fails;
    uint64_t retired_lines;
    bool media_ro;              /* some namespace's media is read-only */
    bool die_failed;            /* some namespace lost a die (rain_parity) */
    uint64_t wl_relocations;
    uint64_t wl_pages;
    uint64_t gc_copyback_pages;
    uint64_t gc_fw[2];          /* GC firmware slots and their ns */
    __uint128_t pd[3];          /* open reclaims, pad pages, pad closes */
    __uint128_t parity;         /* die parity programs */
    uint64_t pace[3];           /* copies, lines, takeovers */
    uint64_t partial_page_writes;
    uint64_t plane_ops[3];      /* read, program, erase */
    uint64_t stall_writes, stall_passes, stall_destages, cq_full;
    uint64_t media_errors;      /* summed over every namespace */
    __uint128_t media_bytes;    /* all NAND programs, in bytes */
    uint8_t  available_spare;   /* worst namespace */
    uint8_t  percentage_used;   /* most worn namespace */
} FemuMediaStats;

typedef enum FemuMediaView {
    FEMU_MEDIA_HEALTH,
    FEMU_MEDIA_ENDURANCE,
    FEMU_MEDIA_DETAIL,
} FemuMediaView;

/*
 * The media counters of namespace slot @only, or of all namespaces when
 * @only is negative. The host command counters are per controller, so a
 * namespace view leaves them zero.
 */
static void nvme_collect_media_stats(FemuCtrl *n, FemuMediaStats *st,
                                     int only, FemuMediaView view)
{
    uint32_t p;
    /* DA4 requests one slot at a time. Avoid rescanning its siblings. */
    int first = only < 0 ? 0 : only;
    int end = only < 0 ? n->namespace_limit : only + 1;

    memset(st, 0, sizeof(*st));
    st->available_spare = 100;

    if (only < 0 && view != FEMU_MEDIA_DETAIL) {
        st->host = femu_host_totals(n);
    } else if (only < 0 && n->poller_ctr) {
        for (p = 1; p <= n->nr_pollers; p++) {
            st->cq_full += qatomic_read(&n->poller_ctr[p].nr_cq_full);
        }
    }

    for (int i = first; n->namespaces && i < end; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        FemuWearHealth wh;
        uint8_t used;

        if (!nvme_ns_allocated(n, i + 1)) {
            continue;
        }
        if (view != FEMU_MEDIA_DETAIL) {
            st->media_errors += zns_media_errors(ns) +
                                qatomic_read(&ns->lost_errs);
            used = zns_percentage_used(ns);
            st->percentage_used = MAX(st->percentage_used, used);
        }

        /* FDP namespaces share the first one's FTL: count it once */
        if (!ns->ssd || ns->ssd_shared) {
            continue;
        }
        uint32_t nsh = ns->nr_ssd_shards > 1 ? ns->nr_ssd_shards : 1;
        for (uint32_t sh = 0; sh < nsh; sh++) {
            struct ssd *ssd = ns->nr_ssd_shards > 1 ? ns->ssd_shards[sh]
                                                    : ns->ssd;
            if (!ssd) {
                continue;
            }
            ssd_wear_health(ssd, &wh, view != FEMU_MEDIA_DETAIL);
            if (view != FEMU_MEDIA_DETAIL) {
                st->media_errors += ssd_media_errors(ssd);
                st->media_ro |= wh.media_ro;
                st->die_failed |= wh.die_failed;
                st->available_spare = MIN(st->available_spare, wh.spare);
                used = ssd_percentage_used(ssd);
                st->percentage_used = MAX(st->percentage_used, used);
            }

            if (!(NS_BBSSD(ns) || NS_CSD(ns) || NS_KVSSD(ns))) {
                continue;
            }
            st->overworn_blocks += wh.overworn;
            if (view == FEMU_MEDIA_HEALTH) {
                continue;
            }
            if (view == FEMU_MEDIA_ENDURANCE) {
                uint64_t reclaims, pads, closes;

                ssd_pd_stats(ssd, &reclaims, &pads, &closes);
                /* Include relocation, padding, translation and parity. */
                st->media_bytes +=
                    femu_media_pages(ssd_nand_write_pages(ssd),
                                     ssd_gc_write_pages(ssd),
                                     ssd_map_write_pages(ssd), pads,
                                     ssd->parity_pages) *
                    ssd_page_size(ssd);
                continue;
            }

            st->host_pages += ssd_host_write_pages(ssd);
            st->gc_pages   += ssd_gc_write_pages(ssd);
            st->nand_pages += ssd_nand_write_pages(ssd);
            st->map_pages += ssd_map_write_pages(ssd);
            st->map_reads += ssd_map_read_pages(ssd);
            {
                uint64_t rb[4];

                ssd_rber_counters(ssd, rb);
                for (int k = 0; k < 4; k++) {
                    st->rber[k] += rb[k];
                }
            }
            ssd_hybrid_stats(ssd, &st->hybrid_switches, &st->hybrid_full,
                             &st->hybrid_erases);
            {
                uint64_t r, pads, cl;

                ssd_pd_stats(ssd, &r, &pads, &cl);
                st->pd[0] += r;
                st->pd[1] += pads;
                st->pd[2] += cl;
                st->parity += ssd->parity_pages;
            }
            st->read_reclaims += ssd_read_reclaims(ssd);
            st->grown_bad_blocks += wh.grown_bad;
            st->erase_fails += wh.erase_fails;
            st->retired_lines += wh.retired;
            st->wl_relocations += ssd_wl_relocations(ssd);
            st->wl_pages += ssd_wl_pages(ssd);
            st->gc_copyback_pages += ssd_gc_copyback_pages(ssd);
            {
                uint64_t pages, fw_ns;

                ssd_gc_fw_stats(ssd, &pages, &fw_ns);
                st->gc_fw[0] += pages;
                st->gc_fw[1] += fw_ns;
            }
            {
                uint64_t c, l, t;

                ssd_pace_stats(ssd, &c, &l, &t);
                st->pace[0] += c;
                st->pace[1] += l;
                st->pace[2] += t;
            }
            st->partial_page_writes += ssd_partial_page_writes(ssd);
            for (int op = 0; op < 3; op++) {
                st->plane_ops[op] += ssd_plane_ops(ssd, op);
            }
            {
                uint64_t w, ps, dg;

                ssd_stall_stats(ssd, &w, &ps, &dg);
                st->stall_writes += w;
                st->stall_passes += ps;
                st->stall_destages += dg;
            }
            st->retention_refreshes += ssd_retention_refreshes(ssd);
            st->buf_reads += ssd_buffer_reads(ssd);
            st->buf_read_hits += ssd_buffer_read_hits(ssd);
        }
        st->buf_writes += ssd_buffer_writes(ns->ssd);
        st->buf_write_hits += ssd_buffer_write_hits(ns->ssd);
    }
}

/*
 * Vendor-specific log page C0h: the emulator's media counters. Read it with
 *   nvme get-log /dev/nvme0 --log-id=0xc0 --log-len=512 -b
 * and the fields sit at the offsets FemuStatsLog declares.
 * Bytes 88, 96 and 104 hold little-endian uint64_t hybrid switch merges,
 * full merges and charged merge erases, summed over namespaces. Physical
 * line GC is excluded. Other mappings leave these formerly reserved bytes
 * zero; existing fields and the 512-byte size are unchanged. Bytes 280 and
 * 288 hold the translation page programs and reads of mapping=dftl, which
 * the amplification at byte 0 includes. Bytes 352 to 495 hold the GC of
 * the last plm NDWIN, and stay zero with plm=off.
 */
static void nvme_femu_stats_fill_ns(FemuCtrl *n, FemuStatsLog *log, int only)
{
    FemuStatsLog stats;
    FemuMediaStats st;

    memset(&stats, 0x0, sizeof(stats));
    nvme_collect_media_stats(n, &st, only, FEMU_MEDIA_DETAIL);

    /*
     * Amplification needs a host write to divide by; the rest are counts and
     * are reported whether or not anything has been written, so a read-only
     * workload can still read its block read counts back.
     */
    stats.waf_x1000 = cpu_to_le32(femu_waf_milli32(
        femu_media_pages(st.nand_pages, st.gc_pages, st.map_pages,
                         st.pd[1], st.parity), st.host_pages));
    stats.host_write_pages = cpu_to_le64(femu_count64(st.host_pages));
    stats.gc_write_pages = cpu_to_le64(femu_count64(st.gc_pages));
    stats.nand_write_pages = cpu_to_le64(femu_count64(st.nand_pages));
    stats.read_reclaims = cpu_to_le64(st.read_reclaims);
    stats.retention_refreshes = cpu_to_le64(st.retention_refreshes);
    stats.buffer_reads = cpu_to_le64(st.buf_reads);
    stats.buffer_read_hits = cpu_to_le64(st.buf_read_hits);
    stats.buffer_writes = cpu_to_le64(st.buf_writes);
    stats.buffer_write_hits = cpu_to_le64(st.buf_write_hits);
    stats.hybrid_switch_merges = cpu_to_le64(st.hybrid_switches);
    stats.hybrid_full_merges = cpu_to_le64(st.hybrid_full);
    stats.hybrid_merge_erases = cpu_to_le64(st.hybrid_erases);
    stats.overworn_blocks = cpu_to_le64(st.overworn_blocks);
    stats.grown_bad_blocks = cpu_to_le64(st.grown_bad_blocks);
    stats.retired_lines = cpu_to_le64(st.retired_lines);
    stats.wl_relocations = cpu_to_le64(st.wl_relocations);
    stats.wl_pages = cpu_to_le64(st.wl_pages);
    stats.partial_page_writes = cpu_to_le64(st.partial_page_writes);
    stats.plane_reads = cpu_to_le64(st.plane_ops[NAND_MEDIA_READ]);
    stats.plane_programs = cpu_to_le64(st.plane_ops[NAND_MEDIA_PROGRAM]);
    stats.plane_erases = cpu_to_le64(st.plane_ops[NAND_MEDIA_ERASE]);
    stats.energy_uj = cpu_to_le64(
        (st.plane_ops[NAND_MEDIA_READ] * n->energy_read_nj +
         st.plane_ops[NAND_MEDIA_PROGRAM] * n->energy_prog_nj +
         st.plane_ops[NAND_MEDIA_ERASE] * n->energy_erase_nj) / 1000);
    stats.gc_stalled_writes = cpu_to_le64(st.stall_writes);
    stats.gc_stall_passes = cpu_to_le64(st.stall_passes);
    stats.buffer_full_destages = cpu_to_le64(st.stall_destages);
    stats.cq_full_completions = cpu_to_le64(st.cq_full);
    stats.pace_copies = cpu_to_le64(st.pace[0]);
    stats.pace_lines = cpu_to_le64(st.pace[1]);
    stats.pace_takeovers = cpu_to_le64(st.pace[2]);
    stats.gc_copyback_pages = cpu_to_le64(st.gc_copyback_pages);
    stats.pd_open_reclaims = cpu_to_le64(femu_count64(st.pd[0]));
    stats.pd_pad_pages = cpu_to_le64(femu_count64(st.pd[1]));
    stats.pd_pad_closes = cpu_to_le64(femu_count64(st.pd[2]));
    stats.map_write_pages = cpu_to_le64(femu_count64(st.map_pages));
    stats.map_read_pages = cpu_to_le64(st.map_reads);
    stats.rber_retry_reads = cpu_to_le64(st.rber[0]);
    stats.rber_retry_passes = cpu_to_le64(st.rber[1]);
    stats.rber_soft_reads = cpu_to_le64(st.rber[2]);
    stats.rber_limit_reads = cpu_to_le64(st.rber[3]);
    stats.erase_failures = cpu_to_le64(st.erase_fails);
    stats.gc_fw_pages = cpu_to_le64(st.gc_fw[0]);
    stats.gc_fw_ns = cpu_to_le64(st.gc_fw[1]);
    /* plm=on: the GC of the last NDWIN; namespace 1 is NVM Set 1 */
    if (n->plm && only <= 0) {
        femu_plm_stats(n, &stats);
    }
    *log = stats;
}

/*
 * This field alone walks every flash block. Feed both areas of a capture
 * from the same walk, including FTLs outside the requested slot range in
 * the controller maximum. Shared media belongs to its owner slot.
 */
static void nvme_stats_block_reads(FemuCtrl *n, FemuStatsLog *ctrl,
                                   FemuStatsLog *slots, uint32_t nn)
{
    uint64_t most = 0;

    for (uint32_t i = 0; n->namespaces && i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        uint64_t reads;

        if (!nvme_ns_allocated(n, i + 1) || !ns->ssd || ns->ssd_shared ||
            !(NS_BBSSD(ns) || NS_CSD(ns) || NS_KVSSD(ns))) {
            continue;
        }
        reads = ssd_max_block_reads(ns->ssd);
        most = MAX(most, reads);
        if (i < nn) {
            slots[i].max_block_reads = cpu_to_le64(reads);
        }
    }
    ctrl->max_block_reads = cpu_to_le64(most);
}

/*
 * Data Area 4 of a telemetry capture: with telemetry_da4 and ETDAS set by
 * the host, the counters of each namespace slot, one 512-byte block each,
 * after the controller block of Data Area 1. Returns the last block of
 * Data Area 4, or 0 when the capture has none.
 *
 *   block 0       1            2         3              1 + NN
 *        [header][controller][nsid 1][nsid 2] ... [nsid NN]
 *                 DA1..DA3 ---+
 *                 DA4 ---------------------------------------+
 */
static uint32_t nvme_tel_capture(FemuCtrl *n, FemuStatsLog *ctrl,
                                 uint8_t **buf, bool include_da4)
{
    FemuStatsLog *slots = NULL;
    uint32_t nn = 0;

    nvme_femu_stats_fill_ns(n, ctrl, -1);
    if (include_da4 && n->telemetry_da4 && n->features.host_behavior[1] == 1 &&
        n->namespaces) {
        /* One block for each NSID up to NN, which ns_mgmt raises. */
        nn = MIN(le32_to_cpu(n->id_ctrl.nn), n->namespace_limit);
        slots = g_new0(FemuStatsLog, nn);
        for (uint32_t i = 0; i < nn; i++) {
            if (nvme_ns_allocated(n, i + 1)) {
                nvme_femu_stats_fill_ns(n, &slots[i], i);
            }
        }
    }
    nvme_stats_block_reads(n, ctrl, slots, nn);
    g_free(*buf);
    *buf = (uint8_t *)slots;
    return nn ? 1 + nn : 0;
}

static uint16_t nvme_femu_stats_info(FemuCtrl *n, NvmeCmd *cmd,
                                     uint32_t buf_len, uint64_t off)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    FemuStatsLog stats;
    uint32_t trans_len;

    if (off >= sizeof(stats)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    trans_len = MIN(sizeof(stats) - off, buf_len);
    nvme_femu_stats_fill_ns(n, &stats, -1);
    if (off < offsetof(FemuStatsLog, max_block_reads) +
              sizeof(stats.max_block_reads) &&
        off + trans_len > offsetof(FemuStatsLog, max_block_reads)) {
        nvme_stats_block_reads(n, &stats, NULL, 0);
    }

    return dma_read_prp(n, (uint8_t *)&stats + off, trans_len, prp1, prp2);
}

/* store @v in @n bytes, little endian, at most the largest value they hold */
static void nvme_ocp_put(uint8_t *p, int n, uint64_t v)
{
    if (n < 8 && v >> (8 * n)) {
        v = (1ULL << (8 * n)) - 1;
    }
    for (int i = 0; i < n; i++) {
        p[i] = i < 8 ? v >> (8 * i) : 0;
    }
}

/* @a + @b, held at UINT64_MAX */
static uint64_t nvme_ocp_add(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

/* @a * @b, held at UINT64_MAX */
static uint64_t nvme_ocp_mul(uint64_t a, uint64_t b)
{
    uint64_t lo, hi;

    mulu64(&lo, &hi, a, b);
    return hi ? UINT64_MAX : lo;
}

/* NVMe logs store a 128-bit counter with its low word first. */
static void nvme_put_count128(void *ptr, __uint128_t value)
{
    uint8_t *p = ptr;

    stq_le_p(p, (uint64_t)value);
    stq_le_p(p + 8, value >> 64);
}

/*
 * The OCP pages have controller (C0h) or NVM subsystem (C1h) scope: NSID 0
 * or FFFFFFFFh only.
 */
static bool nvme_ocp_nsid_ok(NvmeCmd *cmd)
{
    uint32_t nsid = le32_to_cpu(cmd->nsid);

    return nsid == 0 || nsid == NVME_NSID_BROADCAST;
}

/* the version and the GUID that end each OCP page (bytes 494 to 511) */
static void nvme_ocp_trailer(uint8_t *log, uint16_t ver, const uint8_t *guid)
{
    stw_le_p(&log[494], ver);
    memcpy(&log[496], guid, 16);
}

static const uint8_t nvme_ocp_smart_guid[16] = {
    0xc5, 0xaf, 0x10, 0x28, 0xea, 0xbf, 0xf2, 0xa4,
    0x9c, 0x4f, 0x6f, 0x7c, 0xc9, 0x14, 0xd5, 0xaf,
};
static const uint8_t nvme_ocp_erec_guid[16] = {
    0x44, 0xd9, 0x31, 0x21, 0xfe, 0x30, 0x34, 0xae,
    0xab, 0x4d, 0xfd, 0x3d, 0xba, 0x83, 0x19, 0x5a,
};

/*
 * OCP 2.7 SMART / Health Information Extended (C0h, version 6). Every FTL
 * namespace adds its media figures. A field FEMU does not model is 0, or
 * the value OCP gives for "not present" (capacitor health FFFFh: no PLP).
 */
static uint16_t nvme_ocp_smart_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                   uint64_t off)
{
    uint8_t log[512] = {};
    __uint128_t wr_pages = 0, rd_pages = 0;
    uint64_t bad = 0, uncorr = 0, soft = 0;
    uint64_t refresh = 0, free_lines = 0, empty_lines = 0, nuse = 0;
    uint64_t erase_sum = 0, blocks = 0, dies = 0, unaligned = 0, xor = 0;
    uint32_t max_pe = 0, min_pe = UINT32_MAX, page_size = 0;
    uint16_t max_temp_k = MAX(n->ocp_max_temp_k, n->temperature);
    uint8_t spare = 100;

    if (off >= sizeof(log) || !nvme_ocp_nsid_ok(cmd)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    for (int i = 0; n->namespaces && i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        uint64_t r, pads, cl, rr;
        FemuOcpBlocks ob;

        if (!nvme_ns_allocated(n, i + 1)) {
            continue;
        }
        nuse += nvme_ns_nuse(n, ns);
        if (!ns->ssd || ns->ssd_shared) {
            continue;
        }
        spare = MIN(spare, ssd_available_spare(ns->ssd));
        if (!(NS_BBSSD(ns) || NS_CSD(ns))) {
            continue;
        }
        /* every FTL namespace of one controller shares one page size */
        page_size = ssd_page_size(ns->ssd);
        ssd_pd_stats(ns->ssd, &r, &pads, &cl);
        wr_pages += femu_media_pages(ssd_nand_write_pages(ns->ssd),
                                     ssd_gc_write_pages(ns->ssd),
                                     ssd_map_write_pages(ns->ssd), pads,
                                     ns->ssd->parity_pages);
        rd_pages += ssd_media_read_pages(ns->ssd);
        uncorr = nvme_ocp_add(uncorr, ssd_read_errors(ns->ssd));
        soft = nvme_ocp_add(soft, ssd_recovered_reads(ns->ssd));
        xor = nvme_ocp_add(xor, ssd_degraded_reads(ns->ssd));
        ssd_ocp_blocks(ns->ssd, &ob);
        bad = nvme_ocp_add(bad, ob.bad);
        unaligned = nvme_ocp_add(unaligned, ssd_unaligned_writes(ns->ssd));
        free_lines = nvme_ocp_add(free_lines, ob.free_lines);
        empty_lines = nvme_ocp_add(empty_lines, ob.empty_lines);
        erase_sum = nvme_ocp_add(erase_sum, ob.erase_sum);
        blocks = nvme_ocp_add(blocks, ob.blocks);
        dies = nvme_ocp_add(dies, ob.dies);
        max_pe = MAX(max_pe, ob.max_pe);
        min_pe = MIN(min_pe, ob.min_pe);
        /* integrity rewrites, in blocks: read, retention, open block */
        rr = nvme_ocp_add(nvme_ocp_add(ssd_read_reclaims(ns->ssd),
                                       ssd_retention_refreshes(ns->ssd)), r);
        refresh = nvme_ocp_add(refresh, nvme_ocp_mul(rr, ob.blocks_per_line));
    }

    nvme_put_count128(&log[0], wr_pages * page_size);   /* PMUW */
    nvme_put_count128(&log[16], rd_pages * page_size);  /* PMUR */
    nvme_ocp_put(&log[32], 6, bad);                 /* bad user blocks */
    stw_le_p(&log[38], spare);
    nvme_ocp_put(&log[40], 6, UINT64_MAX);          /* in the user field */
    stw_le_p(&log[46], 0xffff);
    nvme_ocp_put(&log[48], 8, xor);                 /* XOR recoveries */
    nvme_ocp_put(&log[56], 8, uncorr);
    nvme_ocp_put(&log[64], 8, soft);
    /* SMART-8: end-to-end Detected Errors; FEMU corrects none (79:76) */
    stl_le_p(&log[72], qatomic_read(&n->e2e_detected));
    nvme_ocp_put(&log[81], 7, refresh);
    stl_le_p(&log[88], max_pe);
    stl_le_p(&log[92], min_pe == UINT32_MAX ? 0 : min_pe);
    log[96] = n->ocp_throttle_events;   /* throttle episodes, saturating */
    log[97] = n->throttle_level;        /* 0 none, 1 light, 2 heavy */
    stw_le_p(&log[101], 7);                         /* DSSD 2.7 */
    log[103] = 2;
    stl_le_p(&log[112], n->ocp_incomplete_shutdowns);
    /* erased lines over erased and emptied lines that wait for an erase */
    log[120] = free_lines + empty_lines ?
               free_lines * 100 / (free_lines + empty_lines) : 0;
    /* SMART-19 Capacitor Health, FFFFh without PLP; SMART-24 PLP starts */
    stw_le_p(&log[128], n->plp ? qatomic_read(&n->plp_health) : 0xffff);
    stq_le_p(&log[160], n->plp_starts);
    nvme_ocp_put(&log[136], 8, unaligned);
    /* SMART-22 the running security version, SMART-33 the rollback floor */
    stq_le_p(&log[144], n->fw.running.svn);
    memcpy(&log[208], n->fw.floor_fr, 8);
    stq_le_p(&log[152], nuse);
    stw_le_p(&log[216], MIN(dies, UINT16_MAX));     /* Total Media Dies */
    /* highest composite temperature since realize, in degrees Celsius */
    log[222] = max_temp_k > 273 ? MIN(max_temp_k - 273, 255) : 0;
    nvme_ocp_put(&log[224], 8, blocks ? erase_sum / blocks : 0);
    /* Dies In Use Bad NAND Blocks: 6-byte count, then spare percentage */
    nvme_ocp_put(&log[358], 6, bad);
    stw_le_p(&log[364], spare);
    nvme_ocp_trailer(log, 6, nvme_ocp_smart_guid);

    buf_len = MIN(sizeof(log) - off, buf_len);
    return dma_read_prp(n, log + off, buf_len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/* the OCP Hardware Component log GUID BCB6821F30CD4ED0B76B31B99F0F57DCh */
static const uint8_t nvme_ocp_hwcomp_guid[16] = {
    0xdc, 0x57, 0x0f, 0x9f, 0xb9, 0x31, 0x6b, 0xb7,
    0xd0, 0x4e, 0xcd, 0x30, 0x1f, 0x82, 0xb6, 0xbc,
};

/*
 * One component descriptor (OCP 2.7, 4.8.13.1): no date/lot code; the
 * identifier; manufacturer and revision as 8 ASCII bytes; a manufacturer
 * code; then @info, if any, as additional information in whole dwords.
 */
static void hwcomp_add(GByteArray *log, uint32_t id, const char *mfr,
                       const char *rev, uint64_t code, const char *info)
{
    size_t len = info ? strlen(info) : 0;
    uint64_t dws = DIV_ROUND_UP(len, 4);
    uint8_t d[44] = { 0 };
    g_autofree uint8_t *add = g_malloc0(dws * 4 + 1);

    stq_le_p(&d[8], dws);
    stl_le_p(&d[16], id);
    if (mfr) {
        strpadcpy((char *)&d[20], 8, mfr, ' ');
    }
    if (rev) {
        strpadcpy((char *)&d[28], 8, rev, ' ');
    }
    stq_le_p(&d[36], code);
    g_byte_array_append(log, d, sizeof(d));
    memcpy(add, info ? info : "", len);
    g_byte_array_append(log, add, dws * 4);
}

/*
 * Hardware Component log (C6h, OCP 2.7 4.8.13): the emulated controller,
 * NAND, DRAM, PMIC and board, then the serial number, the country of
 * origin (not available, so no text), the hardware revision and the born-on
 * date (the day the device was realized). Descriptors start at byte 64 and
 * follow each other with no gap.
 */
static uint16_t nvme_ocp_hwcomp_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                                    uint64_t off)
{
    g_autoptr(GByteArray) log = g_byte_array_sized_new(1024);
    g_autofree char *nand = g_strdup_printf("%d ch x %d LUN x %d plane",
                                            n->bb_params.nchs,
                                            n->bb_params.luns_per_ch,
                                            n->bb_params.pls_per_lun);
    g_autofree char *dram = g_strdup_printf("%" PRIu64 " MiB",
                                            (uint64_t)n->memsz);
    char fr[9] = { 0 };
    uint8_t hdr[64] = { 0 };

    memcpy(fr, n->id_ctrl.fr, 8);
    g_byte_array_append(log, hdr, sizeof(hdr));
    hwcomp_add(log, 0x0001, "FEMU", fr, n->vid, "emulated controller");
    hwcomp_add(log, 0x0002, "FEMU", "NAND", 0, nand);
    hwcomp_add(log, 0x0003, "FEMU", "DRAM", 0, dram);
    hwcomp_add(log, 0x0004, "FEMU", "PMIC", 0, "emulated");
    hwcomp_add(log, 0x0005, "FEMU", "PCB", 0, "emulated");
    hwcomp_add(log, 0x0009, NULL, NULL, 0, n->serial);
    hwcomp_add(log, 0x000a, NULL, NULL, 0, NULL);
    hwcomp_add(log, 0x000b, NULL, NULL, 0, fr);
    hwcomp_add(log, 0x000c, NULL, NULL, 0, n->born_on);
    stw_le_p(&log->data[0], 2);                 /* version 0002h */
    memcpy(&log->data[16], nvme_ocp_hwcomp_guid, 16);
    stq_le_p(&log->data[32], log->len);         /* size, bytes 47:32 */
    if (off >= log->len) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    return dma_read_prp_fill(n, log->data + off, MIN(log->len - off, len),
                             len, le64_to_cpu(cmd->dptr.prp1),
                             le64_to_cpu(cmd->dptr.prp2));
}

static const uint8_t nvme_ocp_devcap_guid[16] = {
    0x97, 0x42, 0x05, 0x0d, 0xd1, 0xe1, 0xc9, 0x98,
    0x5d, 0x49, 0x58, 0x4b, 0x91, 0x3c, 0x05, 0xb7,
};

/*
 * OCP 2.7 Device Capabilities (C4h, version 2, 4096 bytes). Each support
 * bit follows the command registry; bit 15 ("tested and complies") stays
 * clear, as FEMU claims no compliance test.
 *
 *   1:0 ports  3:2 OOB  5:4 WZ  7:6 Sanitize  9:8 DSM  11:10 WU  13:12 fused
 *   15:14 lowest valid DSSD state   16+k descriptor of DSSD state k
 */
static uint16_t nvme_ocp_devcap_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                                    uint64_t off)
{
    g_autofree uint8_t *log = g_malloc0(4096);
    bool wz = nvme_io_effects(n, NVME_CSI_NVM, NVME_CMD_WRITE_ZEROES) &
              NVME_CMD_EFF_CSUPP;
    bool dsm = nvme_io_effects(n, NVME_CSI_NVM, NVME_CMD_DSM) &
               NVME_CMD_EFF_CSUPP;
    bool wu = nvme_io_effects(n, NVME_CSI_NVM, NVME_CMD_WRITE_UNCOR) &
              NVME_CMD_EFF_CSUPP;

    if (off >= 4096) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    stw_le_p(&log[0], 1);                       /* one PCIe port */
    /* Write Zeroes, DEAC, FUA; NVMe-IO-6 (zeros after DEAC) */
    stw_le_p(&log[4], wz ? 0x0017 : 0);
    /* Sanitize, Block Erase, deallocation after it; crypto, overwrite */
    stw_le_p(&log[6], nvme_can_sanitize(n) ?
                      0x0015 | (n->sanitize_ops ? 0x000a : 0) : 0);
    stw_le_p(&log[8], dsm ? 0x0003 : 0);        /* DSM with Deallocate */
    /* single LBA, the maximum range, SMART not counting induced errors */
    stw_le_p(&log[10], wu ? 0x000f : 0);
    stw_le_p(&log[14], n->ps_max_watts);        /* DCLP-8 */
    for (int k = 1; k <= 127; k++) {
        log[16 + k] = k >= n->ps_max_watts ? 0x80 : 0;   /* valid, PS0 */
    }
    stw_le_p(&log[4078], 2);
    memcpy(&log[4080], nvme_ocp_devcap_guid, 16);

    len = MIN(4096 - off, len);
    return dma_read_prp(n, log + off, len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * OCP 2.5 Error Recovery (C1h, version 3). FEMU has no device panic, so the
 * page says no action is needed and names no panic.
 */
static uint16_t nvme_ocp_erec_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                  uint64_t off)
{
    uint8_t log[512] = {};

    if (off >= sizeof(log) || !nvme_ocp_nsid_ok(cmd)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    log[3] = 0x01;                  /* Device Recovery Action 1: none needed */
    nvme_ocp_trailer(log, 3, nvme_ocp_erec_guid);

    buf_len = MIN(sizeof(log) - off, buf_len);
    return dma_read_prp(n, log + off, buf_len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/* OCP 2.7 Firmware Activation History (C2h, 4096 B, version 1). */
static const uint8_t nvme_ocp_fwact_guid[16] = {
    0x6d, 0xcb, 0xa7, 0x3b, 0xdf, 0xf0, 0x4c, 0x41,
    0x9b, 0x46, 0x4e, 0x52, 0x0e, 0x10, 0x06, 0x76,
};

static uint16_t nvme_ocp_fwact_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                                   uint64_t off)
{
    g_autofree uint8_t *log = g_malloc0(4096);

    if (off >= 4096) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    log[0] = NVME_LOG_OCP_FWACT;
    stl_le_p(&log[4], 0);
    stw_le_p(&log[4078], 1);
    memcpy(&log[4080], nvme_ocp_fwact_guid, 16);

    len = MIN(4096 - off, len);
    return dma_read_prp(n, log + off, len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/* OCP 2.7 Unsupported Requirements (C5h, 4096 B, version 1). */
static const uint8_t nvme_ocp_unsupp_guid[16] = {
    0xd3, 0x26, 0xd4, 0xc7, 0x1e, 0x4f, 0x4d, 0x04,
    0x9d, 0x3e, 0xb0, 0xe8, 0x7e, 0x9b, 0x10, 0xc7,
};

static uint16_t nvme_ocp_unsupp_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                                    uint64_t off)
{
    g_autofree uint8_t *log = g_malloc0(4096);

    if (off >= 4096) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    stw_le_p(&log[0], 0);
    stw_le_p(&log[4078], 1);
    memcpy(&log[4080], nvme_ocp_unsupp_guid, 16);

    len = MIN(4096 - off, len);
    return dma_read_prp(n, log + off, len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/* OCP 2.7 TCG Configuration (C7h, 512 B, version 1). */
static const uint8_t nvme_ocp_tcg_guid[16] = {
    0x17, 0x11, 0x97, 0x9b, 0x28, 0x66, 0x9d, 0xa6,
    0x09, 0x42, 0x44, 0xd0, 0x59, 0x01, 0x1d, 0xf5,
};

static uint16_t nvme_ocp_tcg_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                                 uint64_t off)
{
    uint8_t log[512] = {};

    if (off >= sizeof(log)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    log[0] = (n->opal ? 0x01 : 0) | (n->kpio ? 0x02 : 0);
    nvme_ocp_trailer(log, 1, nvme_ocp_tcg_guid);

    len = MIN(sizeof(log) - off, len);
    return dma_read_prp(n, log + off, len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/* OCP 2.7 Telemetry String Log (C9h, 4096 B, version 1). */
static const uint8_t nvme_ocp_tstr_guid[16] = {
    0x38, 0x63, 0x7d, 0x2d, 0x28, 0x4e, 0x43, 0x8d,
    0x7c, 0x4f, 0xc9, 0xf5, 0x8e, 0xa5, 0xa6, 0xb1,
};

static uint16_t nvme_ocp_tstr_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                                  uint64_t off)
{
    g_autofree uint8_t *log = g_malloc0(4096);

    if (off >= 4096) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    log[0] = 1;
    memcpy(&log[16], nvme_ocp_tstr_guid, 16);
    stq_le_p(&log[32], 1);
    memcpy(&log[4080], nvme_ocp_tstr_guid, 16);

    len = MIN(4096 - off, len);
    return dma_read_prp(n, log + off, len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * Controller-initiated telemetry (Base 2.3, Figure 220): capture the FEMU
 * statistics once for @reasons, with the pollers paused for a coherent
 * copy. A held capture (TCDA 1) is kept until a read without RAE clears
 * it. With ocp the OCP layout is not built yet, so nothing is captured.
 */
void femu_tel_capture(FemuCtrl *n, uint32_t reasons)
{
    static const struct {
        uint32_t bit;
        const char *name;
    } names[] = {
        { FEMU_TEL_SPARE, "spare" },
        { FEMU_TEL_TEMPERATURE, "temperature" },
        { FEMU_TEL_RELIABILITY, "reliability" },
        { FEMU_TEL_READ_ONLY, "read-only" },
        { FEMU_TEL_PROTECTION, "thermal-protection" },
        { FEMU_TEL_TEST, "test" },
    };
    GString *rid;
    bool resume;

    if (!reasons || n->ocp || n->tel_tcda) {
        return;
    }
    resume = nvme_pause_pollers(n);
    n->tel_ctrl_da4lb = nvme_tel_capture(n, &n->tel_ctrl_data,
                                        &n->tel_ctrl_da4, true);
    nvme_resume_pollers(n, resume);
    rid = g_string_new("FEMU");
    for (int i = 0; i < ARRAY_SIZE(names); i++) {
        if (reasons & names[i].bit) {
            g_string_append_printf(rid, " %s", names[i].name);
        }
    }
    memset(n->tel_rid, 0, sizeof(n->tel_rid));
    memcpy(n->tel_rid, rid->str, MIN(rid->len, sizeof(n->tel_rid)));
    g_string_free(rid, true);
    n->tel_tcdgn++;                     /* FFh rolls over to 0 */
    if (!n->tel_tcda) {
        femu_mi_latch(n, FEMU_MI_TCIDA);
    }
    n->tel_tcda = true;
    if (n->features.async_config & NVME_AEC_TELEMETRY) {
        nvme_enqueue_event(n, NVME_AER_TYPE_NOTICE, NVME_AER_INFO_TELEMETRY,
                           NVME_LOG_TELEMETRY_CTRL);
    }
}

/*
 * Telemetry Host-Initiated (07h) and Controller-Initiated (08h) logs (Base
 * 2.3, 5.2.12.1.8-9). Each capture takes the media counters of the vendor
 * page as Data Area 1, one block; Data Areas 2 and 3 end where it does. A
 * host capture stays until the next one; a controller capture stays until
 * a read of 08h without RAE. Both are read in whole blocks, and a block
 * past the last one reads as zeroes.
 */
static uint16_t nvme_telemetry_log(FemuCtrl *n, NvmeCmd *cmd, uint8_t lid,
                                   uint32_t buf_len, uint64_t off, bool rae)
{
    uint16_t status;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    bool create = (cdw10 >> 8) & 0x1;
    uint8_t mcda = (cdw10 >> 9) & 0x7;
    const FemuStatsLog *data = NULL;
    const uint8_t *da4 = NULL;
    uint32_t da4lb = 0;
    g_autofree uint8_t *page = NULL;
    NvmeTelemetryLog *hdr;
    uint64_t have = sizeof(*hdr);

    QEMU_BUILD_BUG_ON(sizeof(NvmeTelemetryLog) != 512);

    if ((off | buf_len) & 511) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* MCDA is defined only where log 00h reports MCDAS (telemetry_da4) */
    if (lid == NVME_LOG_TELEMETRY_HOST && create && n->telemetry_da4 &&
        mcda > 4) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (lid == NVME_LOG_TELEMETRY_HOST) {
        if (create) {
            /* both areas of one capture come from one moment */
            bool resume = n->telemetry_da4 && nvme_pause_pollers(n);

            /* MCDA 1 to 3 asks for no Data Area 4. */
            n->tel_host_da4lb = nvme_tel_capture(n, &n->telemetry_data,
                                                &n->tel_host_da4,
                                                !mcda || mcda == 4);
            n->telemetry_captured = true;
            n->telemetry_dgn++;
            if (n->telemetry_da4) {
                nvme_resume_pollers(n, resume);
            }
        }
        if (n->telemetry_captured) {
            data = &n->telemetry_data;
            da4 = n->tel_host_da4;
            da4lb = n->tel_host_da4lb;
        }
    } else if (n->tel_tcda) {
        data = &n->tel_ctrl_data;
        da4 = n->tel_ctrl_da4;
        da4lb = n->tel_ctrl_da4lb;
    }

    page = g_malloc0(sizeof(*hdr) + sizeof(FemuStatsLog) * MAX(da4lb, 1));
    hdr = (NvmeTelemetryLog *)page;
    hdr->lid = lid;
    /*
     * Host log (Figure 218): byte 380 is the scope, 381 the generation.
     * Controller log (Figure 220): byte 380 is reserved, 381 the scope.
     */
    if (lid == NVME_LOG_TELEMETRY_CTRL) {
        hdr->dgn = 0x1;                 /* TCS: the controller */
    } else {
        hdr->scope = 0x1;
        hdr->dgn = n->telemetry_dgn;
    }
    if (data) {
        hdr->da1lb = cpu_to_le16(1);
        hdr->da2lb = cpu_to_le16(1);
        hdr->da3lb = cpu_to_le16(1);
        memcpy(page + sizeof(*hdr), data, sizeof(*data));
        have = sizeof(*hdr) + sizeof(*data);
        /* with DA4S, Data Area 4 is at least Data Area 3 */
        if (n->telemetry_da4) {
            hdr->da4lb = cpu_to_le32(MAX(da4lb, 1));
        }
        if (da4) {
            memcpy(page + sizeof(*hdr) + sizeof(*data), da4,
                   (size_t)(da4lb - 1) * sizeof(*data));
            have = sizeof(*hdr) + (uint64_t)da4lb * sizeof(*data);
        }
        if (lid == NVME_LOG_TELEMETRY_CTRL) {
            memcpy(hdr->rid, n->tel_rid, sizeof(hdr->rid));
        }
    }
    /* both logs show the controller-initiated state (bytes 382, 383) */
    hdr->tcda = n->tel_tcda;
    hdr->tcdgn = n->tel_tcdgn;
    /* a capture is an event, carrying the header it made (Figure 251) */
    if (lid == NVME_LOG_TELEMETRY_HOST && create) {
        femu_pel_log(n, NVME_PEL_TELEMETRY_CREATED, 1, hdr, sizeof(*hdr));
    }

    /* every block asked for is sent; those past the page as zeroes */
    status = dma_read_prp_fill(n, page + MIN(off, have),
                               MIN(have - MIN(off, have), buf_len), buf_len,
                               prp1, prp2);
    /*
     * A read of log 08h without RAE that worked hands the capture over:
     * the log is header only from then, and the notice clears. The next
     * event is posted from the bottom half, after this completion.
     */
    if (!status && !rae && lid == NVME_LOG_TELEMETRY_CTRL && n->tel_tcda) {
        n->tel_tcda = false;
        nvme_clear_ns_events(n, NVME_AER_TYPE_NOTICE, NVME_LOG_TELEMETRY_CTRL,
                             0, true);
        qemu_bh_schedule(n->aer_bh);
    }
    return status;
}

/* The same media warnings feed SMART, EGCWS and the endurance log. */
static uint8_t nvme_media_warnings(const FemuMediaStats *st)
{
    uint8_t warnings = 0;

    if (st->available_spare < NVME_SPARE_THRESHOLD) {
        warnings |= NVME_SMART_SPARE;
    }
    if (st->overworn_blocks || st->die_failed) {
        warnings |= NVME_SMART_RELIABILITY;
    }
    if (st->media_ro) {
        warnings |= NVME_SMART_MEDIA_READ_ONLY;
    }
    return warnings;
}

/* Round once in bytes, including partial KV sectors, without overflow. */
static __uint128_t nvme_data_units(__uint128_t bytes, uint32_t unit)
{
    return bytes ? 1 + (bytes - 1) / unit : 0;
}

/*
 * The SMART / Health Information page (Base 2.3, Figure 210) as it stands,
 * without transferring it or touching the events behind it, so the
 * Persistent Event log can take a snapshot.
 */
void nvme_smart_fill(FemuCtrl *n, NvmeSmartLog *smart_out)
{
    NvmeSmartLog smart;
    FemuMediaStats st;

    memset(&smart, 0x0, sizeof(smart));
    nvme_collect_media_stats(n, &st, -1, FEMU_MEDIA_HEALTH);

    /*
     * The log reports data units in thousands of 512 byte units, rounded up,
     * so a workload that moved anything at all reports at least one unit
     * rather than the zero these fields used to carry.
     */
    nvme_put_count128(smart.data_units_read,
                      nvme_data_units(st.host.rd_bytes, 512000));
    nvme_put_count128(smart.data_units_written,
                      nvme_data_units(st.host.wr_bytes, 512000));
    nvme_put_count128(smart.host_read_commands, st.host.rd_cmds);
    nvme_put_count128(smart.host_write_commands, st.host.wr_cmds);

    smart.number_of_error_log_entries[0] = cpu_to_le64(n->num_errors);
    /* Include blocks refused by the internal LBA check. */
    smart.media_errors[0] = cpu_to_le64(st.media_errors +
                                        qatomic_read(&n->e2e_detected_all));
    smart.temperature[0] = n->temperature & 0xff;
    smart.temperature[1] = (n->temperature >> 8) & 0xff;

    /* both are controller-wide, so the worst namespace speaks for the device */
    smart.available_spare = st.available_spare;
    smart.percentage_used = st.percentage_used;

    if (n->pel_file) {
        smart.power_cycles[0] = cpu_to_le64(n->pel_power_cycles);
    }
    smart.power_on_hours[0] = cpu_to_le64(nvme_power_on_ms(n) / 3600000);
    smart.unsafe_shutdowns[0] = cpu_to_le64(n->unsafe_shutdowns[0]);
    smart.unsafe_shutdowns[1] = cpu_to_le64(n->unsafe_shutdowns[1]);

    smart.available_spare_threshold = NVME_SPARE_THRESHOLD;
    smart.critical_warning = nvme_media_warnings(&st);
    if (n->subsys) {
        smart.egcws = smart.critical_warning;
    }
    /* Power-loss protection is controller-local and excludes subsystems. */
    if (qatomic_read(&n->plp_ro)) {
        smart.critical_warning |= NVME_SMART_MEDIA_READ_ONLY;
    }
    if (qatomic_read(&n->plp_failed)) {
        smart.critical_warning |= NVME_SMART_FAILED_VOLATILE_MEDIA;
    }
    if (femu_temp_condition(n)) {
        smart.critical_warning |= NVME_SMART_TEMPERATURE;
    }
    /* bytes 216 to 231: HCTM transitions and seconds in each level */
    if (n->throttle) {
        stl_le_p(&smart.reserved2[24], n->hctm_count[0]);
        stl_le_p(&smart.reserved2[28], n->hctm_count[1]);
        stl_le_p(&smart.reserved2[32], n->hctm_ms[0] / 1000);
        stl_le_p(&smart.reserved2[36], n->hctm_ms[1] / 1000);
    }

    *smart_out = smart;
}

static uint16_t nvme_smart_info(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                uint64_t off, bool rae)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint32_t trans_len;
    NvmeSmartLog smart;
    uint16_t status;

    /*
     * Per-namespace SMART is advertised, and the page holds nothing namespace
     * specific, so a namespace gets the controller's page; one that does not
     * exist gets an error (Base 2.3, 5.2.12.1.3).
     */
    if (nsid && nsid != NVME_NSID_BROADCAST && !nvme_ns(n, nsid)) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* with ocp, LPA bit 0 is clear: the page is the controller's only */
    if (n->ocp && nsid && nsid != NVME_NSID_BROADCAST) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /*
     * A host may read a log page in pieces, from the offset in the command.
     * Both of these used to hand back the start of the page whatever was
     * asked for, so a second read returned the first bytes again.
     */
    if (off >= sizeof(smart)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    trans_len = MIN(sizeof(smart) - off, buf_len);
    nvme_smart_fill(n, &smart);
    femu_pel_warning(n, smart.critical_warning);

    status = dma_read_prp(n, (uint8_t *)&smart + off, trans_len, prp1, prp2);

    /*
     * Reading this log without Retain Asynchronous Event is what clears a
     * SMART event, once the host really has the state it pointed at. With
     * RAE set the event stays reported and its type stays masked.
     */
    if (!status && !rae) {
        nvme_clear_events(n, NVME_AER_TYPE_SMART);
    }

    return status;
}

/* ========== FDP Log Pages ========== */

static size_t sizeof_fdp_conf_descr(size_t nruh, size_t vss)
{
    size_t entry_siz = sizeof(NvmeFdpDescrHdr) + nruh * sizeof(NvmeRuhDescr)
                       + vss;
    return ROUND_UP(entry_siz, 8);
}

static uint16_t nvme_endgrp_info(FemuCtrl *n, uint32_t buf_len,
                                 uint64_t off, NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint16_t endgrpid = (dw11 >> 16) & 0xffff;
    NvmeEndGrpLog info = {};
    FemuMediaStats st;

    if (!n->subsys || endgrpid != 0x1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (off >= sizeof(info)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /*
     * One endurance group covers the whole device here, so it reports the
     * same totals the SMART log does. The page used to come back as zeroes.
     * Media units written is what actually reached the flash, relocations
     * included, which is the difference this log is for.
     */
    nvme_collect_media_stats(n, &st, -1, FEMU_MEDIA_ENDURANCE);
    info.egfeat = nvme_subsys_rotational(n->subsys) ? 1 : 0;
    info.avail_spare = st.available_spare;
    info.avail_spare_thres = NVME_SPARE_THRESHOLD;
    info.percet_used = st.percentage_used;
    info.critical_warning = nvme_media_warnings(&st);
    /*
     * This log counts bytes in billions, rounded up -- not the thousands of
     * 512 byte units the SMART log uses. Media units written covers what the
     * device actually programmed, relocations included.
     */
    nvme_put_count128(info.data_units_read,
                      nvme_data_units(st.host.rd_bytes, 1000000000));
    nvme_put_count128(info.data_units_written,
                      nvme_data_units(st.host.wr_bytes, 1000000000));
    nvme_put_count128(info.media_units_written,
                      nvme_data_units(st.media_bytes, 1000000000));
    nvme_put_count128(info.host_read_commands, st.host.rd_cmds);
    nvme_put_count128(info.host_write_commands, st.host.wr_cmds);
    info.media_integrity_errors[0] = cpu_to_le64(st.media_errors);
    info.no_err_info_log_entries[0] = cpu_to_le64(n->num_errors);

    buf_len = MIN(sizeof(info) - off, buf_len);
    return dma_read_prp(n, (uint8_t *)&info + off, buf_len, prp1, prp2);
}

/*
 * Rotational Media Information (16h, Base 2.1, 5.1.12.1.22) of endurance
 * group 1. Each QEMU run builds a new group, which spins up and loads its
 * one actuator once when it is created. FEMU has only power state 0, so no
 * later spinup or load occurs, and the counters stay at that one event.
 */
static uint16_t nvme_rotational_log(FemuCtrl *n, uint32_t buf_len,
                                    uint64_t off, NvmeCmd *cmd)
{
    uint16_t endgrpid = le32_to_cpu(cmd->cdw11) >> 16;
    uint8_t log[512] = {};

    if (endgrpid != 1 || off >= sizeof(log)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    stw_le_p(&log[0], 1);       /* ENDGID */
    stw_le_p(&log[2], 1);       /* NUMA: one actuator */
    stw_le_p(&log[4], 0);       /* NRS: the speed is not reported */
    stl_le_p(&log[8], 1);       /* SPINC */
    stl_le_p(&log[12], 0);      /* FSPINC */
    stl_le_p(&log[16], 1);      /* LDC */
    stl_le_p(&log[20], 0);      /* FLDC */

    buf_len = MIN(sizeof(log) - off, buf_len);
    return dma_read_prp(n, log + off, buf_len, le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_fdp_confs(FemuCtrl *n, uint32_t endgrpid,
                               uint32_t buf_len, uint64_t off, NvmeCmd *cmd)
{
    uint32_t log_size, trans_len;
    g_autofree uint8_t *buf = NULL;
    NvmeFdpDescrHdr *hdr;
    NvmeRuhDescr *ruhd;
    NvmeEnduranceGroup *endgrp;
    NvmeFdpConfsHdr *log;
    size_t nruh, fdp_descr_size;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    int i;

    if (endgrpid != 1 || !n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    endgrp = &n->subsys->endgrp;

    if (endgrp->fdp.enabled) {
        nruh = endgrp->fdp.nruh;
    } else {
        nruh = 1;
    }

    fdp_descr_size = sizeof_fdp_conf_descr(nruh, FDPVSS);
    log_size = sizeof(NvmeFdpConfsHdr) + fdp_descr_size;

    if (off >= log_size) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    trans_len = MIN(log_size - off, buf_len);

    buf = g_malloc0(log_size);
    log = (NvmeFdpConfsHdr *)buf;
    hdr = (NvmeFdpDescrHdr *)(log + 1);
    ruhd = (NvmeRuhDescr *)(buf + sizeof(*log) + sizeof(*hdr));

    log->num_confs = cpu_to_le16(0);
    log->size = cpu_to_le32(log_size);

    hdr->descr_size = cpu_to_le16(fdp_descr_size);
    if (endgrp->fdp.enabled) {
        hdr->fdpa = FIELD_DP8(hdr->fdpa, FDPA, VALID, 1);
        hdr->fdpa = FIELD_DP8(hdr->fdpa, FDPA, RGIF, endgrp->fdp.rgif);
        hdr->nrg = cpu_to_le32(endgrp->fdp.nrg);
        hdr->nruh = cpu_to_le16(endgrp->fdp.nruh);
        /* 0's based, and below NRG x NRUH (Base 2.3, Figure 287) */
        hdr->maxpids = cpu_to_le16(MIN(NVME_FDP_MAXPIDS,
                                       endgrp->fdp.nrg * endgrp->fdp.nruh) - 1);
        hdr->nnss = cpu_to_le32(NVME_MAX_NAMESPACES);
        hdr->runs = cpu_to_le64(endgrp->fdp.runs);

        for (i = 0; i < (int)nruh; i++) {
            ruhd->ruht = endgrp->fdp.ruhs[i].ruht;
            ruhd++;
        }
    } else {
        hdr->nrg = cpu_to_le32(1);
        hdr->nruh = cpu_to_le16(1);
        hdr->maxpids = cpu_to_le16(0);
        hdr->nnss = cpu_to_le32(1);
        hdr->runs = cpu_to_le64(96 * MiB);
        ruhd->ruht = NVME_RUHT_INITIALLY_ISOLATED;
    }

    return dma_read_prp(n, (uint8_t *)buf + off, trans_len, prp1, prp2);
}

static uint16_t nvme_fdp_ruh_usage(FemuCtrl *n, uint32_t endgrpid,
                                   uint32_t buf_len, uint64_t off,
                                   NvmeCmd *cmd)
{
    NvmeRuHandle *ruh;
    NvmeRuhuLog *hdr;
    NvmeRuhuDescr *ruhud;
    NvmeEnduranceGroup *endgrp;
    g_autofree uint8_t *buf = NULL;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint32_t log_size, trans_len;
    uint16_t i;

    if (endgrpid != 1 || !n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    endgrp = &n->subsys->endgrp;

    if (!endgrp->fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    log_size = sizeof(NvmeRuhuLog) + endgrp->fdp.nruh * sizeof(NvmeRuhuDescr);

    if (off >= log_size) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    trans_len = MIN(log_size - off, buf_len);

    buf = g_malloc0(log_size);
    hdr = (NvmeRuhuLog *)buf;
    ruhud = (NvmeRuhuDescr *)(hdr + 1);

    ruh = endgrp->fdp.ruhs;
    hdr->nruh = cpu_to_le16(endgrp->fdp.nruh);

    for (i = 0; i < endgrp->fdp.nruh; i++, ruhud++, ruh++) {
        ruhud->ruha = ruh->ruha;
    }

    return dma_read_prp(n, (uint8_t *)buf + off, trans_len, prp1, prp2);
}

static uint16_t nvme_fdp_stats(FemuCtrl *n, uint32_t endgrpid,
                               uint32_t buf_len, uint64_t off, NvmeCmd *cmd)
{
    NvmeEnduranceGroup *endgrp;
    NvmeFdpStatsLog log = {};
    uint32_t trans_len;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (off >= sizeof(NvmeFdpStatsLog)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (endgrpid != 1 || !n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (!n->subsys->endgrp.fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    endgrp = &n->subsys->endgrp;
    trans_len = MIN(sizeof(log) - off, buf_len);

    qemu_mutex_lock(&endgrp->fdp.stats_lock);
    for (int i = 0; i < 2; i++) {
        log.hbmw[i] = cpu_to_le64(endgrp->fdp.hbmw[i]);
        log.mbmw[i] = cpu_to_le64(endgrp->fdp.mbmw[i]);
        log.mbe[i] = cpu_to_le64(endgrp->fdp.mbe[i]);
    }
    qemu_mutex_unlock(&endgrp->fdp.stats_lock);

    return dma_read_prp(n, (uint8_t *)&log + off, trans_len, prp1, prp2);
}

static uint16_t nvme_fdp_events(FemuCtrl *n, uint32_t endgrpid,
                                uint32_t buf_len, uint64_t off, NvmeCmd *cmd)
{
    NvmeEnduranceGroup *endgrp;
    bool host_events = (le32_to_cpu(cmd->cdw10) >> 8) & 0x1;
    uint32_t log_size, trans_len;
    unsigned int nelems, start, next;
    NvmeFdpEventBuffer *ebuf;
    g_autofree NvmeFdpEventsLog *elog = NULL;
    NvmeFdpEvent *event;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (endgrpid != 1 || !n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    endgrp = &n->subsys->endgrp;

    if (!endgrp->fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    if (host_events) {
        ebuf = &endgrp->fdp.host_events;
    } else {
        ebuf = &endgrp->fdp.ctrl_events;
    }

    /*
     * A poller and the FTL thread append to the ring, so the indices and the
     * events they describe are read under the lock the appenders hold.
     */
    qemu_mutex_lock(&endgrp->fdp.events_lock);
    nelems = ebuf->nelems;
    start = ebuf->start;
    next = ebuf->next;
    if (nelems > NVME_FDP_MAX_EVENTS) {
        nelems = NVME_FDP_MAX_EVENTS;
    }
    if (start >= NVME_FDP_MAX_EVENTS || next > NVME_FDP_MAX_EVENTS) {
        qemu_mutex_unlock(&endgrp->fdp.events_lock);
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }

    log_size = sizeof(NvmeFdpEventsLog) + nelems * sizeof(NvmeFdpEvent);
    if (off >= log_size) {
        qemu_mutex_unlock(&endgrp->fdp.events_lock);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    trans_len = MIN(log_size - off, buf_len);
    elog = g_malloc0(log_size);
    elog->num_events = cpu_to_le32(nelems);
    event = (NvmeFdpEvent *)(elog + 1);

    /* every copy below is bounded by the nelems the buffer was sized for */
    if (nelems && start == next) {
        unsigned int first = MIN(NVME_FDP_MAX_EVENTS - start, nelems);

        memcpy(event, &ebuf->events[start], sizeof(NvmeFdpEvent) * first);
        if (nelems > first) {
            memcpy(event + first, ebuf->events,
                   sizeof(NvmeFdpEvent) * (nelems - first));
        }
    } else if (start < next) {
        unsigned int cnt = MIN(next - start, nelems);

        memcpy(event, &ebuf->events[start], sizeof(NvmeFdpEvent) * cnt);
    }
    qemu_mutex_unlock(&endgrp->fdp.events_lock);

    return dma_read_prp(n, (uint8_t *)elog + off, trans_len, prp1, prp2);
}

/* ========== End FDP Log Pages ========== */

static uint16_t nvme_cmd_effects(FemuCtrl *n, NvmeCmd *cmd, uint8_t csi,
                                 uint32_t buf_len, uint64_t off)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    NvmeEffectsLog log = {};
    uint32_t trans_len;
    int i;

    if (off >= sizeof(log)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    for (i = 0; i < 256; i++) {
        log.acs[i] = cpu_to_le32(nvme_admin_effects(n, i));
        log.iocs[i] = cpu_to_le32(nvme_io_effects(n, csi, i));
    }

    trans_len = MIN(sizeof(log) - off, buf_len);

    return dma_read_prp(n, ((uint8_t *)&log) + off, trans_len, prp1, prp2);
}

/*
 * Device Self-test (Base 2.3, 5.2.8). A short or extended test of the
 * controller and the named namespaces finishes before the command completes,
 * which the specification allows, so none is ever in progress and an abort has
 * nothing to stop. Each test leaves a result at the head of the log.
 */
uint16_t nvme_dev_self_test(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint8_t stc = le32_to_cpu(cmd->cdw10) & 0xf;
    NvmeDstResult *r = n->dst_results;

    if (nsid && nsid != NVME_NSID_BROADCAST) {
        if (!nvme_nsid_valid(n, nsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        if (!nvme_ns(n, nsid)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    switch (stc) {
    case 0x1:   /* short */
    case 0x2:   /* extended */
        break;
    case 0xf:   /* abort: nothing is ever running */
        return NVME_SUCCESS;
    default:    /* host-initiated refresh and vendor tests are not offered */
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    memmove(&r[1], &r[0], sizeof(*r) * (NVME_DST_RESULTS - 1));
    memset(&r[0], 0, sizeof(*r));
    r[0].status = stc << 4;                 /* completed without error */
    r[0].poh = cpu_to_le64(nvme_power_on_ms(n) / 3600000);
    r[0].nsid = cpu_to_le32(nsid);

    return NVME_SUCCESS;
}

static uint16_t nvme_fw_log_info(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                 uint64_t off, bool rae)
{
    uint32_t trans_len;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    NvmeFwSlotInfoLog fw_log = {0};
    char *frs[7] = {
        (char *)fw_log.frs1, (char *)fw_log.frs2, (char *)fw_log.frs3,
        (char *)fw_log.frs4, (char *)fw_log.frs5, (char *)fw_log.frs6,
        (char *)fw_log.frs7,
    };
    uint16_t status;

    if (off >= sizeof(fw_log)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /* the running slot and the one for the next reset (nvme-fw.c) */
    fw_log.afi = femu_fw_afi(n);
    for (int s = 1; s <= 7; s++) {
        femu_fw_frs(n, s, frs[s - 1]);
    }
    trans_len = MIN(sizeof(fw_log) - off, buf_len);

    status = dma_read_prp(n, (uint8_t *)&fw_log + off, trans_len, prp1, prp2);
    /* a read without RAE acknowledges Firmware Activation Starting */
    if (!status && !rae) {
        nvme_clear_ns_events(n, NVME_AER_TYPE_NOTICE, NVME_LOG_FW_SLOT_INFO,
                             0, true);
        /* posted after this command's own completion, from the bottom half */
        qemu_bh_schedule(n->aer_bh);
    }
    return status;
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

uint16_t nvme_get_log(FemuCtrl *n, NvmeCmd *cmd)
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
