/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include <math.h>
#ifdef CONFIG_LINUX
#include <sys/prctl.h>
#endif
#ifdef CONFIG_NUMA
#include <numa.h>
#endif
#include "qemu/bitmap.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "system/qtest.h"
#include "system/system.h"
#include "system/hostmem.h"
#include "hw/core/qdev-properties.h"
#include "hw/pci/pcie_aer.h"
#include "hw/pci/pcie_sriov.h"
#include "qom/qom-qobject.h"
#include "qapi/visitor.h"
#include "qobject/qobject.h"
#include "qobject/qstring.h"

#include "./nvme.h"
#include "./dsa-copy.h"
#include "trace.h"
#include "./kvssd/kvssd.h"
#include "./bbssd/ftl-qemu.h"
#include "./nand/onfi.h"
#include "./nand/nand-profile.h"
#include "./femu-props.h"
#include "./femu-sriov.h"
#include "./femu-fsched.h"
#include "./femu-query.h"
#include "./femu-plugin-loader.h"
#include "./nvme-opal.h"
#include "femu-internal.h"

bool nvme_check_constraints(FemuCtrl *n, Error **errp)
{
    /*
     * A mode no extension registers for realized a controller with no command
     * handlers. FEMU_SMARTSSD_MODE has none either, so the bound is the last
     * mode that does, not FEMU_NR_MODES.
     */
    if (n->femu_mode > FEMU_KVSSD_MODE) {
        error_setg(errp, "femu_mode must be 0 (OpenChannel), 1 (black-box), "
                   "2 (no-SSD), 3 (zoned), 4 (computational storage) or "
                   "5 (key-value)");
        return false;
    }
    /* the planted bug is for the fuzzer control, which runs with x-fuzz */
    if (n->fuzz_control_buf && !n->test_fuzz) {
        error_setg(errp, "x-fuzz-control needs x-fuzz");
        return false;
    }
    if ((n->controller_iops_limit || n->controller_mbps_limit) &&
        !n->rate_per_ns) {
        error_setg(errp, "controller_iops_limit and controller_mbps_limit "
                   "require rate_per_ns=on");
        return false;
    }
    /* each core keeps its own busy-until time */
    if (n->fw_cores < 1 || n->fw_cores > 64) {
        error_setg(errp, "fw_cores must be 1 to 64, got %u", n->fw_cores);
        return false;
    }
    if (!n->fw_stage || !*n->fw_stage || !strcmp(n->fw_stage, "complete")) {
        n->fw_stage_mode = FEMU_FW_STAGE_COMPLETE;
    } else if (!strcmp(n->fw_stage, "submit")) {
        n->fw_stage_mode = FEMU_FW_STAGE_SUBMIT;
    } else if (!strcmp(n->fw_stage, "split")) {
        n->fw_stage_mode = FEMU_FW_STAGE_SPLIT;
    } else {
        error_setg(errp, "fw_stage must be complete, submit or split");
        return false;
    }
    if (n->fw_stage_mode == FEMU_FW_STAGE_COMPLETE && n->fw_submit_ns) {
        error_setg(errp, "fw_submit_ns needs fw_stage=submit or split");
        return false;
    }
    if (!n->fw_gc_mode || !*n->fw_gc_mode ||
        !strcmp(n->fw_gc_mode, "dedicated")) {
        n->fw_gc_shared = false;
    } else if (!strcmp(n->fw_gc_mode, "shared")) {
        if (!n->bb_params.fw_gc_page_ns) {
            error_setg(errp, "fw_gc_mode=shared needs a nonzero "
                       "fw_gc_page_ns");
            return false;
        }
        n->fw_gc_shared = true;
    } else {
        error_setg(errp, "fw_gc_mode must be dedicated or shared");
        return false;
    }
    if (n->zns_params.zns_reset_cmd_ns && !n->zns_params.zns_async_reset) {
        error_setg(errp, "zns_reset_cmd_ns needs zns_async_reset=on");
        return false;
    }
    if ((n->zns_params.zns_wl_align || n->zns_params.zns_async_reset ||
         n->zns_params.zns_wear_level) &&
        n->femu_mode != FEMU_ZNSSD_MODE && !n->namespace_modes) {
        error_setg(errp, "zns_wl_align, zns_async_reset and zns_wear_level "
                   "need a ZNS namespace");
        return false;
    }
    /* any other version registered no Open-Channel handlers */
    if (n->femu_mode == FEMU_OCSSD_MODE && n->lver != OCSSD12 &&
        n->lver != OCSSD20) {
        error_setg(errp, "lver must be 1 (Open-Channel 1.2) or "
                   "2 (Open-Channel 2.0)");
        return false;
    }
    /*
     * The timing code indexes its per-cell-type tables with this value, and
     * only SLC to QLC have entries in them.
     */
    if (n->femu_mode == FEMU_OCSSD_MODE &&
        (n->flash_type < SLC || n->flash_type > QLC)) {
        error_setg(errp, "flash_type must be 1 (SLC), 2 (MLC), 3 (TLC) or "
                   "4 (QLC)");
        return false;
    }
    if (n->num_namespaces == 0 ||
        n->num_namespaces > NVME_MAX_NUM_NAMESPACES) {
        error_setg(errp, "namespaces must be in [1, %d]",
                   NVME_MAX_NUM_NAMESPACES);
        return false;
    }
    if (n->nr_io_queues < 1 || n->nr_io_queues > NVME_MAX_QS) {
        error_setg(errp, "queues must be in [1, %d]", NVME_MAX_QS);
        return false;
    }
    if (n->db_stride > NVME_MAX_STRIDE) {
        error_setg(errp, "stride must not exceed %d", NVME_MAX_STRIDE);
        return false;
    }
    /*
     * A poller fetches commands without a lock, so every queue needs a single
     * owner. Values above 1 started one poller per shard but had each sweep
     * every queue, and two pollers then ran and completed the same command.
     */
    if (n->multipoller_enabled > 1) {
        error_setg(errp, "multipoller_enabled must be 0 (one poller for all "
                   "queues) or 1 (each poller owns poller_ratio queues)");
        return false;
    }
    /* one poller arbitrates all queues: the count dataplane start uses */
    if (n->wrr && femu_poller_count(n) != 1) {
        error_setg(errp, "wrr needs one poller: multipoller_enabled=0, or "
                   "poller_ratio of at least queues");
        return false;
    }
    /*
     * CAP.MQES is 0's based and a queue's size is kept in 16 bits, so a queue
     * of MQES + 1 entries has to fit in them.
     */
    if (n->max_q_ents < 1 || n->max_q_ents > 0xfffe) {
        error_setg(errp, "entries must be in [1, 65534]");
        return false;
    }
    /*
     * The controller memory buffer becomes a PCI base address register, which
     * has to be a non-zero power of two, and the register field the size comes
     * from is a count of units rather than a size. A cmbsz whose count field
     * is zero or is not a power of two tripped an assertion inside
     * pci_register_bar() and killed the process at realize.
     */
    if (n->cmbsz) {
        uint64_t cmb_size = NVME_CMBSZ_GETSIZE(n->cmbsz);
        uint8_t bir = NVME_CMBLOC_BIR(n->cmbloc);

        if (!cmb_size || !is_power_of_2(cmb_size)) {
            error_setg(errp, "cmbsz describes a %" PRIu64 " byte buffer; the "
                       "size field (bits 31:12) times the unit (bits 11:8) "
                       "must come to a non-zero power of two", cmb_size);
            return false;
        }
        /* the CMB address checks in dma.c take the buffer at its start */
        if (NVME_CMBLOC_OFST(n->cmbloc)) {
            error_setg(errp, "cmbloc sets an offset of %u units; the buffer "
                       "must start at the base of its register",
                       (unsigned)NVME_CMBLOC_OFST(n->cmbloc));
            return false;
        }
        /*
         * The buffer is a 64-bit BAR, so it takes two slots. The registers
         * hold 0 and 1 and the MSI-X table 4 and 5, which leaves 2: BAR 4
         * tripped an assertion in pci_register_bar(), and 3 and 5 overlap the
         * MSI-X BAR's halves.
         */
        if (bir != 2) {
            error_setg(errp, "cmbloc selects base address register %u; the "
                       "controller registers use 0 and 1 and the MSI-X "
                       "table 4 and 5, so it must be 2", bir);
            return false;
        }
    }
    /*
     * Queues are indexed as 64- and 16-byte entries throughout, and admin
     * queues were addressed with the I/O sizes, so larger entries misplaced
     * completions.
     */
    if (n->max_sqes != NVME_MIN_SQUEUE_ES ||
        n->max_cqes != NVME_MIN_CQUEUE_ES) {
        error_setg(errp, "max_sqes must be %d and max_cqes %d, the entry sizes "
                   "of the NVM command set", NVME_MIN_SQUEUE_ES,
                   NVME_MIN_CQUEUE_ES);
        return false;
    }
    if (n->power_loss && (n->femu_mode != FEMU_BBSSD_MODE ||
        n->namespace_modes || n->ns_mgmt || n->bb_params.buffer_size <= 0 ||
        (n->subsys && !n->subsys->params.fdp.enabled))) {
        error_setg(errp, "power_loss requires bbssd, buffer_size > 0, "
                   "no namespace management and no non-FDP subsystem");
        return false;
    }
    /* FDP has a single controller but shares one buffer across namespaces. */
    if (n->power_loss && n->subsys &&
        (n->num_namespaces != 1 || n->durable_at_done || n->awupf_lbas ||
         n->plp || n->sdc || n->events_file)) {
        error_setg(errp, "power_loss with FDP requires one namespace and "
                   "excludes durable_at_done, awupf_lbas, plp, sdc and "
                   "events_file");
        return false;
    }
    /*
     * Each namespace has its own FTL and dies, and "<ch>:<lun>" names no
     * namespace, so the table serves one namespace only.
     */
    if (n->die_slow && ((n->femu_mode != FEMU_BBSSD_MODE &&
                         n->femu_mode != FEMU_CSD_MODE) ||
                        n->num_namespaces != 1 || n->ns_mgmt ||
                        n->namespace_modes || n->subsys || n->cxl_dev)) {
        error_setg(errp, "die_slow requires bbssd or CSD with one namespace, "
                   "and no ns_mgmt, namespace_modes, subsystem or cxl_ssd");
        return false;
    }
    /*
     * The idle maintenance rides on idle collection, whose own checks then
     * name what it does not support.
     */
    if (n->bb_params.gc_adaptive && !n->bb_params.gc_idle_ms &&
        !n->bb_params.gc_pace) {
        error_setg(errp, "gc_adaptive needs gc_idle_ms or gc_pace");
        return false;
    }
    if (n->bb_params.buffer_reuse || n->bb_params.shared_data_cache) {
        const BbCtrlParams *p = &n->bb_params;
        uint64_t bytes = (uint64_t)p->secs_per_pg * p->secsz;

        if (n->femu_mode != FEMU_BBSSD_MODE || n->namespace_modes ||
            p->buffer_size <= 0 || n->subsys || n->cxl_dev) {
            error_setg(errp, "buffer_reuse and shared_data_cache require "
                       "standalone BBSSD with buffer_size");
            return false;
        }
        if (p->shared_data_cache &&
            (!p->cache_evict || (strcmp(p->cache_evict, "lru") &&
             strcmp(p->cache_evict, "arc")) || !bytes ||
             (uint64_t)n->read_cache_mb * MiB / bytes < p->buffer_size)) {
            error_setg(errp, "shared_data_cache needs cache_evict=lru or "
                       "arc and read_cache_mb covering buffer_size");
            return false;
        }
    }
    if (n->streams_lru && !n->streams) {
        error_setg(errp, "streams_lru needs streams");
        return false;
    }
    if (n->fdp_wear_scan &&
        (n->fdp_wear_scan > 64 || !n->subsys ||
         !n->subsys->params.fdp.enabled)) {
        error_setg(errp, "fdp_wear_scan needs FDP and at most 64 units");
        return false;
    }
    if (n->bb_params.coordinated_idle &&
        (!n->bb_params.gc_idle_ms || n->bb_params.maint_idle || n->plm)) {
        error_setg(errp, "coordinated_idle needs gc_idle_ms without "
                   "maint_idle or plm");
        return false;
    }
    if (n->bb_params.maint_idle && !n->bb_params.gc_idle_ms) {
        error_setg(errp, "maint_idle needs gc_idle_ms");
        return false;
    }
    /* a share of the pages of a victim, in percent */
    if (n->bb_params.gc_bg_invalid_pcent > 100) {
        error_setg(errp, "gc_bg_invalid_pcent must be 0 to 100, got %d",
                   n->bb_params.gc_bg_invalid_pcent);
        return false;
    }
    if (!bb_gc_base_valid(n->bb_params.gc_thres_base)) {
        error_setg(errp, "gc_thres_base must be auto, raw or spare, got %s",
                   n->bb_params.gc_thres_base);
        return false;
    }
    /* bb_init() refuses the media timing settings it cannot count yet */
    if (n->die_stats && (n->femu_mode != FEMU_BBSSD_MODE ||
                         n->namespace_modes || n->subsys || n->cxl_dev)) {
        error_setg(errp, "die_stats requires bbssd, with no namespace_modes, "
                   "subsystem or cxl_ssd");
        return false;
    }
    /* CAP.TO and CRTO.CRWMT give the host 7500 ms */
    if (n->ready_ms >= 7500 || n->recovery_ms >= 7500) {
        error_setg(errp, "ready_ms and recovery_ms must be below 7500, "
                   "the CAP.TO the host reads");
        return false;
    }
    if (n->recovery_ms && n->recovery_ms < n->ready_ms) {
        error_setg(errp, "recovery_ms must be 0 or at least ready_ms");
        return false;
    }
    /* Linux waits 5 s for SHST by default, and FEMU sets no RTD3E */
    if (n->shutdown_ms >= 5000) {
        error_setg(errp, "shutdown_ms must be below 5000, the time a Linux "
                   "host waits for a shutdown by default");
        return false;
    }
    /* the table is sized before the FTL checks its geometry */
    if (n->die_slow &&
        (n->bb_params.nchs <= 0 || n->bb_params.nchs > (1 << CH_BITS) ||
         n->bb_params.luns_per_ch <= 0 ||
         n->bb_params.luns_per_ch > (1 << LUN_BITS))) {
        error_setg(errp, "die_slow: nchs must be 1 to %d and luns_per_ch "
                   "1 to %d", 1 << CH_BITS, 1 << LUN_BITS);
        return false;
    }
    if (n->vwc > 1 || n->intc > 1 || n->cqr > 1 || n->extended > 1) {
        error_setg(errp, "vwc, intc, cqr and extended are single bits");
        return false;
    }
    if (n->nlbaf > 16 || n->lba_index >= n->nlbaf) {
        error_setg(errp, "nlbaf must be in [1, 16] and lba_index below it");
        return false;
    }
    /*
     * With blocks of 64 KiB (nlbaf 8 or more), one Read or Write can move
     * 4 GiB, and the data path refuses that. Cap MDTS at 2 GiB, so that
     * Identify agrees with the refusal. The limit is 2^(12 + mpsmin + mdts).
     */
    if (n->nlbaf >= 8 && n->mpsmin <= 15 &&
        (!n->mdts || 12 + n->mpsmin + n->mdts >= 32)) {
        uint8_t cap = 19 - n->mpsmin;

        warn_report("femu: mdts %u allows 4 GiB or more with nlbaf %u; "
                    "using mdts %u (2 GiB)", n->mdts, n->nlbaf, cap);
        n->mdts = cap;
    }
    /*
     * Metadata is kept in a store of its own and moved either through MPTR
     * or interleaved with the data, as mc allows (checked below). Each block
     * size is offered with and without it; metadata formats take the second
     * half of the list.
     */
    if (n->meta && (n->dpc || n->dps)) {
        error_setg(errp, "meta: protection information (dpc, dps) is not "
                   "supported");
        return false;
    }
    if (n->meta && n->nlbaf > 8) {
        error_setg(errp, "meta: at most 8 block sizes (nlbaf), each is also "
                   "offered with metadata");
        return false;
    }
    if ((n->meta && !n->mc) ||
        (n->extended && !NVME_ID_NS_MC_EXTENDED(n->mc)) ||
        (!n->extended && n->meta && !NVME_ID_NS_MC_SEPARATE(n->mc))) {
        error_setg(errp, "meta/extended need a matching metadata capability (mc)");
        return false;
    }
    /*
     * The namespace atomic write unit holds because one range lock covers
     * each whole command. A power loss can still tear a buffered write, so
     * the power-fail unit stays one block and power_loss is refused.
     */
    if (n->atomic_write_lbas) {
        uint32_t na = n->atomic_write_lbas;
        uint32_t max_lbads = BDRV_SECTOR_BITS + MAX(n->nlbaf, 1) - 1;
        const char *why = NULL;

        if (na < 2 || na > 65536 || (na & (na - 1))) {
            why = "it must be 0, or a power of two from 2 to 65536";
        } else if (n->femu_mode != FEMU_BBSSD_MODE &&
                   n->femu_mode != FEMU_NOSSD_MODE) {
            why = "it needs femu_mode 1 (bbssd) or 2 (nossd)";
        } else if ((n->namespace_modes && n->namespace_modes[0]) ||
                   n->ns_mgmt || n->subsys) {
            why = "it is not supported with namespace_modes, ns_mgmt or a "
                  "subsystem";
        } else if (n->power_loss) {
            why = "it is not supported with power_loss";
        } else if (n->mdts && 12 + n->mpsmin + n->mdts < 48 &&
                   ((uint64_t)na << max_lbads) >
                   (1ULL << (12 + n->mpsmin + n->mdts))) {
            why = "N blocks of the largest block size exceed MDTS";
        }
        if (why) {
            error_setg(errp, "atomic_write_lbas: %s", why);
            return false;
        }
    }
    /*
     * awupf_lbas: a Write, Write Zeroes or Copy of at most N blocks over
     * more than one page runs as one transaction in the FTL, so a cut finds
     * it all old or all new. Its pages each take a program before the end.
     */
    if (n->awupf_lbas) {
        uint32_t na = n->awupf_lbas;
        uint32_t max_lbads = BDRV_SECTOR_BITS + MAX(n->nlbaf, 1) - 1;
        const char *why = NULL;

        if (na < 2 || na > 65536 || (na & (na - 1))) {
            why = "it must be 0, or a power of two from 2 to 65536";
        } else if (!n->power_loss) {
            why = "it needs power_loss=on";
        } else if (n->durable_at_done) {
            why = "it is not supported with durable_at_done";
        } else if (n->err_write_fail_ppm) {
            why = "it is not supported with err_write_fail_ppm";
        } else if (n->mdts && 12 + n->mpsmin + n->mdts < 48 &&
                   ((uint64_t)na << max_lbads) >
                   (1ULL << (12 + n->mpsmin + n->mdts))) {
            why = "N blocks of the largest block size exceed MDTS";
        }
        if (why) {
            error_setg(errp, "awupf_lbas: %s", why);
            return false;
        }
    }
    /* the hints come from the bbssd geometry, for the format in use */
    if (n->perf_hints) {
        const char *why = NULL;

        if (n->femu_mode != FEMU_BBSSD_MODE && n->femu_mode != FEMU_CSD_MODE) {
            why = "it needs femu_mode 1 (bbssd) or 4 (CSD)";
        } else if (n->ns_mgmt) {
            why = "it is not supported with ns_mgmt";
        } else if (n->subsys && n->subsys->params.fdp.enabled) {
            why = "it is not supported with FDP: a write covers one reclaim "
                  "group";
        }
        if (why) {
            error_setg(errp, "perf_hints: %s", why);
            return false;
        }
    }
    if (!OCSSD(n) && NVME_ID_NS_DPC_FIRST_EIGHT(n->dpc)) {
        error_setg(errp, "dpc: bit 3 (protection information in the first "
                   "eight bytes of metadata) is not allowed by NVM 1.1");
        return false;
    }
    if ((n->dps && n->meta < 8) ||
        (n->dps && (n->dps & DPS_FIRST_EIGHT) &&
         !NVME_ID_NS_DPC_FIRST_EIGHT(n->dpc)) ||
        (n->dps && !(n->dps & DPS_FIRST_EIGHT) &&
         !NVME_ID_NS_DPC_LAST_EIGHT(n->dpc)) ||
        ((n->dps & DPS_TYPE_MASK) &&
         !((n->dpc & NVME_ID_NS_DPC_TYPE_MASK) &
           (1 << ((n->dps & DPS_TYPE_MASK) - 1))))) {
        error_setg(errp, "dps needs 8 bytes of metadata and a matching dpc");
        return false;
    }
    /* the 32-bit and 64-bit guard tuples are 16 bytes (NVM 1.2, PIF 01b/10b) */
    if (n->pif > 2 || (n->pif && (!n->pi || n->meta < 16))) {
        error_setg(errp, "pif is 0, 1 or 2; 1 and 2 need pi=on and meta of "
                   "16 or more");
        return false;
    }
    if (n->nvme_spec_profile && *n->nvme_spec_profile &&
        strcmp(n->nvme_spec_profile, "2.3") &&
        strcmp(n->nvme_spec_profile, "2.4")) {
        error_setg(errp, "nvme_spec_profile must be '2.3' or '2.4', got '%s'",
                   n->nvme_spec_profile);
        return false;
    }
    if (n->nvme_spec_profile && !strcmp(n->nvme_spec_profile, "2.4") &&
        OCSSD(n)) {
        error_setg(errp, "nvme_spec_profile '2.4' is not supported with OCSSD");
        return false;
    }
    if (n->mpsmax > 0xf || n->mpsmax < n->mpsmin) {
        error_setg(errp, "mpsmax must be in [mpsmin, 15]");
        return false;
    }
    if (n->streams && (!n->streams_max || n->streams_max > 32)) {
        error_setg(errp, "streams.max must be between 1 and 32");
        return false;
    }
    if (n->streams && ((!BBSSD(n) && !NOSSD(n)) ||
        (n->subsys && n->subsys->params.fdp.enabled))) {
        error_setg(errp, "streams requires bbssd or NoSSD with FDP disabled");
        return false;
    }
    if (n->oacs & ~NVME_OACS_FORMAT) {
        error_setg(errp, "oacs may only set Format NVM (0x%x)", NVME_OACS_FORMAT);
        return false;
    }
    if (n->oncs & ~(NVME_ONCS_COMPARE | NVME_ONCS_WRITE_UNCORR |
                    NVME_ONCS_DSM | NVME_ONCS_WRITE_ZEROS |
                    NVME_ONCS_FEATURES | NVME_ONCS_VERIFY | NVME_ONCS_COPY)) {
        error_setg(errp, "oncs may only set Compare, Write Uncorrectable, "
                   "DSM, Write Zeroes, Save/Select Feature Support, "
                   "Verify and Copy");
        return false;
    }

    return true;
}

/*
 * The optimal write and deallocate hints (NPWG, NPWA, NPDG, NPDA) of a
 * bbssd or CSD namespace are one flash page, and NOWS is the largest
 * multiple of that within one stripe, MDTS and 65536 blocks. They need a
 * page that holds whole blocks and a namespace that starts on a page;
 * otherwise, or with perf_hints off, every hint is 0 (one block).
 */
void nvme_ns_refresh_hints(FemuCtrl *n, NvmeNamespace *ns)
{
    NvmeIdNs *id = &ns->id_ns;
    const BbCtrlParams *p = &n->bb_params;
    uint64_t page_b = (uint64_t)p->secs_per_pg * p->secsz;
    uint64_t iu = p->iu_pages > 1 ? (uint64_t)p->iu_pages : 1;
    uint64_t unit_b = page_b * iu;
    uint8_t lbads = id->lbaf[NVME_ID_NS_FLBAS_INDEX(id->flbas)].lbads;
    uint64_t lba_b = 1ULL << lbads;
    uint64_t pg;
    uint64_t cap;

    id->npwg = id->npwa = id->npdg = id->npda = id->nows = 0;
    if (!n->perf_hints || !(NS_BBSSD(ns) || NS_CSD(ns)) || !unit_b ||
        lba_b > unit_b || unit_b % lba_b || ns->backend_offset % unit_b) {
        return;
    }
    pg = unit_b / lba_b;
    cap = unit_b * p->nchs * p->luns_per_ch * p->pls_per_lun / lba_b;
    if (n->mdts && 12 + n->mpsmin + n->mdts < 48) {
        cap = MIN(cap, (1ULL << (12 + n->mpsmin + n->mdts)) / lba_b);
    }
    cap = MIN(cap, 65536);
    if (cap < pg) {
        return;
    }
    id->npwg = id->npwa = id->npdg = id->npda = cpu_to_le16(pg - 1);
    id->nows = cpu_to_le16(cap / pg * pg - 1);
}

/* the LSM index, or one of its knobs other than the default, is set */
bool femu_kv_index_set(FemuCtrl *n)
{
    return (n->kv_index && strcmp(n->kv_index, "hash")) ||
           n->kv_lsm_memtable_keys != FEMU_KV_LSM_MEMTABLE_DEF ||
           n->kv_lsm_size_ratio != FEMU_KV_LSM_RATIO_DEF ||
           n->kv_lsm_paced || n->kv_lsm_admit ||
           n->kv_lsm_bloom || n->kv_lsm_cache ||
           n->kv_lsm_pinned_levels != FEMU_KV_LSM_PINNED_DEF;
}

/* kv_pack=off, the one KV knob that is set by turning it off */
bool femu_kv_pack_set(FemuCtrl *n)
{
    return !n->kv_pack;
}

/* kv_index and its knobs, checked in every mode */
int femu_kv_index_check(FemuCtrl *n, Error **errp)
{
    bool lsm = n->kv_index && !strcmp(n->kv_index, "lsm");

    if (n->kv_index && !lsm && strcmp(n->kv_index, "hash")) {
        error_setg(errp, "kv_index=%s is not hash or lsm", n->kv_index);
        return -1;
    }
    if (n->kv_lsm_admit && !n->kv_lsm_paced) {
        error_setg(errp, "kv_lsm_admit needs kv_lsm_paced");
        return -1;
    }
    if (!lsm && femu_kv_index_set(n)) {
        error_setg(errp, "kv_lsm_memtable_keys, kv_lsm_size_ratio, "
                   "kv_lsm_paced, kv_lsm_admit, kv_lsm_bloom, kv_lsm_cache "
                   "and kv_lsm_pinned_levels need kv_index=lsm");
        return -1;
    }
    if (n->kv_lsm_memtable_keys < FEMU_KV_LSM_MEMTABLE_MIN ||
        n->kv_lsm_memtable_keys > FEMU_KV_LSM_MEMTABLE_MAX) {
        error_setg(errp, "kv_lsm_memtable_keys=%u is not %d to %d",
                   n->kv_lsm_memtable_keys, FEMU_KV_LSM_MEMTABLE_MIN,
                   FEMU_KV_LSM_MEMTABLE_MAX);
        return -1;
    }
    if (n->kv_lsm_size_ratio < FEMU_KV_LSM_RATIO_MIN ||
        n->kv_lsm_size_ratio > FEMU_KV_LSM_RATIO_MAX) {
        error_setg(errp, "kv_lsm_size_ratio=%u is not %d to %d",
                   n->kv_lsm_size_ratio, FEMU_KV_LSM_RATIO_MIN,
                   FEMU_KV_LSM_RATIO_MAX);
        return -1;
    }
    if (n->kv_lsm_pinned_levels > FEMU_KV_LSM_PINNED_MAX) {
        error_setg(errp, "kv_lsm_pinned_levels=%u is not 0 to %d",
                   n->kv_lsm_pinned_levels, FEMU_KV_LSM_PINNED_MAX);
        return -1;
    }
    if (n->kv_max_keys > FEMU_KV_MAX_KEYS_MAX) {
        error_setg(errp, "kv_max_keys=%u is not 0 to %u", n->kv_max_keys,
                   FEMU_KV_MAX_KEYS_MAX);
        return -1;
    }
    return 0;
}

int nvme_resolve_ns_modes(FemuCtrl *n, uint8_t *out_modes, Error **errp)
{
    char *dup, *saveptr = NULL, *tok;
    int i;

    if (!n->namespace_modes || !n->namespace_modes[0]) {
        for (i = 0; i < n->num_namespaces; i++) {
            out_modes[i] = n->femu_mode;
        }
        return 0;
    }

    dup = g_strdup(n->namespace_modes);
    tok = strtok_r(dup, ",", &saveptr);
    i = 0;
    while (tok && i < n->num_namespaces) {
        int m = nvme_mode_from_token(tok);

        if (m < 0) {
            error_setg(errp, "namespace_modes: unknown mode '%s'", tok);
            g_free(dup);
            return -1;
        }
        out_modes[i++] = (uint8_t)m;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    if (i != n->num_namespaces || tok) {
        error_setg(errp, "namespace_modes count must equal namespaces=%u",
                   n->num_namespaces);
        g_free(dup);
        return -1;
    }
    g_free(dup);

    return 0;
}

/*
 * Resolve each namespace's byte size. With namespace_sizes unset the exposed
 * capacity is split equally, which for a single namespace hands it the whole
 * of it. When set, it is a comma-separated per-namespace list (e.g. "8G,4G")
 * whose count must equal namespaces, each entry at least one sector, and whose
 * sum must fit the exposed capacity. Each size is then rounded down to whole
 * logical blocks, so no slice ends in part of a block the host cannot address
 * and every slice starts on a block boundary. A key-value namespace is sized
 * in bytes, so it is rounded to a sector only. A size below one block leaves
 * an empty namespace. Capacity no namespace takes stays unused.
 */
static uint64_t nvme_ns_size_align(FemuCtrl *n, uint8_t mode)
{
    if (mode == FEMU_KVSSD_MODE) {
        return 1ULL << BDRV_SECTOR_BITS;
    }
    return 1ULL << (BDRV_SECTOR_BITS + n->lba_index);
}

int nvme_resolve_ns_sizes(FemuCtrl *n, uint64_t total,
                                 const uint8_t *modes, uint64_t *out_sizes,
                                 Error **errp)
{
    char *dup, *saveptr = NULL, *tok;
    uint64_t sum = 0;
    int i;

    if (!n->namespace_sizes || !n->namespace_sizes[0]) {
        uint64_t each = total / n->num_namespaces;

        each &= ~((uint64_t)(1 << BDRV_SECTOR_BITS) - 1);
        if (each == 0) {
            error_setg(errp, "backend capacity %" PRIu64 " B is too small for %u "
                       "namespaces", total, n->num_namespaces);
            return -1;
        }
        for (i = 0; i < n->num_namespaces; i++) {
            out_sizes[i] = QEMU_ALIGN_DOWN(each,
                                           nvme_ns_size_align(n, modes[i]));
        }
        return 0;
    }

    dup = g_strdup(n->namespace_sizes);
    tok = strtok_r(dup, ",", &saveptr);
    i = 0;
    while (tok && i < n->num_namespaces) {
        uint64_t sz;

        if (qemu_strtosz(tok, NULL, &sz) < 0 || sz == 0) {
            error_setg(errp, "namespace_sizes: invalid size '%s'", tok);
            g_free(dup);
            return -1;
        }
        if (sz < (1ULL << BDRV_SECTOR_BITS)) {
            error_setg(errp, "namespace_sizes: '%s' is smaller than a sector", tok);
            g_free(dup);
            return -1;
        }
        sz = QEMU_ALIGN_DOWN(sz, nvme_ns_size_align(n, modes[i]));
        out_sizes[i++] = sz;
        sum = sz > UINT64_MAX - sum ? UINT64_MAX : sum + sz;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    if (i != n->num_namespaces || tok) {
        error_setg(errp, "namespace_sizes count must equal namespaces=%u",
                   n->num_namespaces);
        g_free(dup);
        return -1;
    }
    g_free(dup);

    if (sum > total) {
        error_setg(errp, "namespace_sizes sum (%" PRIu64 " B) exceeds the backend "
                   "capacity (%" PRIu64 " B)", sum, total);
        return -1;
    }

    return 0;
}

/*
 * Report the total and unallocated NVM capacity, in bytes, as Identify
 * Controller asks for them: 128-bit little-endian. Called once the namespaces
 * are sized, since nvme_init_ctrl() runs before that and would only ever see
 * zero -- which is what `nvme id-ctrl` used to print.
 *
 * The exposed boot pool stays fixed as extents are returned and reused.
 */
void nvme_set_ctrl_capacity(FemuCtrl *n)
{
    uint64_t total = 0;
    int i;

    for (i = 0; i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated) {
            total += n->namespaces[i].extent_size;
        }
    }

    memset(n->id_ctrl.tnvmcap, 0, sizeof(n->id_ctrl.tnvmcap));
    memset(n->id_ctrl.unvmcap, 0, sizeof(n->id_ctrl.unvmcap));
    stq_le_p(n->id_ctrl.tnvmcap, n->namespace_pool_size);
    stq_le_p(n->id_ctrl.unvmcap, n->namespace_pool_size - total);
    if (nvme_ns_shared(n)) {
        for (i = 0; i < NVME_MAX_CONTROLLERS; i++) {
            FemuCtrl *ctrl = nvme_subsys_ctrl(n->subsys, i);

            if (ctrl) {
                memcpy(ctrl->id_ctrl.tnvmcap, n->id_ctrl.tnvmcap, 16);
                memcpy(ctrl->id_ctrl.unvmcap, n->id_ctrl.unvmcap, 16);
            }
        }
    }
}

/*
 * Namespace Management and Attachment as commands. kpio keeps its KPIO
 * rows fixed, so a kpio controller of shared namespaces has neither; it
 * sees every namespace from the start.
 */
bool nvme_ns_mgmt_cmds(FemuCtrl *n)
{
    return !n->kpio && nvme_ns_mgmt_supported(n);
}

bool nvme_ns_mgmt_supported(FemuCtrl *n)
{
    uint32_t i;

    if (!n->ns_mgmt || (!NOSSD(n) && !BBSSD(n)) || n->dps ||
        (n->subsys && !n->subsys->ns_mgmt)) {
        return false;
    }
    for (i = 0; i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated &&
            n->namespaces[i].femu_mode != n->femu_mode) {
            return false;
        }
    }
    return true;
}

/*
 * The ONFI profile asked for, a bad mode included. onfi_mode -1 with no
 * parameter page is off.
 */
bool femu_onfi_on(FemuCtrl *n)
{
    const char *page = n->bb_params.onfi_param_page;

    return n->bb_params.onfi_mode != -1 || (page && *page);
}

/* a program disturb read term set, a negative one included */
static bool femu_pd_terms_on(FemuCtrl *n)
{
    const BbCtrlParams *bp = &n->bb_params;

    return bp->pd_edge_wls || bp->pd_edge_tiers || bp->pd_open_tiers ||
           bp->pd_open_age;
}

/* a program disturb action set: the open-block read limit or the pad */
bool femu_pd_actions_on(FemuCtrl *n)
{
    const BbCtrlParams *bp = &n->bb_params;

    return bp->pd_open_read_limit || bp->pd_open_close_sec;
}

/* any program disturb property set, a negative one included */
bool femu_pd_on(FemuCtrl *n)
{
    return femu_pd_terms_on(n) || femu_pd_actions_on(n);
}

/*
 * FDP with more than one namespace. The endurance group owns the reclaim
 * units and handles, so every bbssd namespace places into one FTL, each in
 * its own slice of the logical pages. A NAND page must then hold blocks of
 * one namespace only, or a trim of one would drop blocks of the next. Only
 * the NVM command set may live in an FDP endurance group (Base 2.3, 8.1.11),
 * and only bbssd and NoSSD carry its placement; mixing the two would let a
 * namespace with no media reset the units the FTL counts.
 */
int nvme_check_fdp_namespaces(FemuCtrl *n, const uint8_t *modes,
                                     const uint64_t *sizes, Error **errp)
{
    uint64_t page = (uint64_t)n->bb_params.secsz * n->bb_params.secs_per_pg;

    if (!n->subsys || !n->subsys->params.fdp.enabled) {
        return 0;
    }
    /*
     * Base 2.3, 8.1.11: every namespace of an FDP endurance group uses the
     * NVM command set. Zoned and open-channel namespaces do not. The memory
     * and compute namespaces of a CSD controller are in no endurance group
     * (SLM 1.2, 2.1.2; CP 1.2, 2.1.1), so FDP does not see them.
     */
    if (n->num_namespaces < 2 && (modes[0] == FEMU_ZNSSD_MODE ||
                                  modes[0] == FEMU_OCSSD_MODE)) {
        error_setg(errp, "FDP needs namespaces of the NVM command set; "
                   "namespace 1 is %s", modes[0] == FEMU_ZNSSD_MODE ?
                   "zoned (znssd)" : "open-channel (ocssd)");
        return -1;
    }
    if (n->num_namespaces < 2) {
        return 0;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] != modes[0] || (modes[i] != FEMU_BBSSD_MODE &&
                                     modes[i] != FEMU_NOSSD_MODE)) {
            error_setg(errp, "FDP with more than one namespace needs every "
                       "namespace in bbssd mode or every one in nossd mode");
            return -1;
        }
        if (modes[i] == FEMU_BBSSD_MODE && (!page || sizes[i] % page)) {
            error_setg(errp, "FDP with more than one namespace needs "
                       "namespace sizes in whole NAND pages (%" PRIu64
                       " bytes); namespace %d has %" PRIu64 " bytes", page,
                       i + 1, sizes[i]);
            return -1;
        }
    }
    if (n->bb_params.fdp_trim_erase_all) {
        error_setg(errp, "fdp_trim_erase_all erases every namespace; it needs "
                   "a single namespace");
        return -1;
    }
    return 0;
}

/*
 * Base 2.1, 8.1.23: a rotational namespace is in a rotational endurance
 * group. Zoned, key-value and open-channel namespaces are not offered as
 * rotational, and Linux reads RMEDIA only from CNS 08h, which an OC 2.0
 * controller (NVMe 1.4) does not get asked for.
 */
int nvme_check_rotational_namespaces(FemuCtrl *n,
                                            const uint8_t *modes,
                                            Error **errp)
{
    if (!n->subsys || !n->subsys->params.rotational) {
        return 0;
    }
    if (n->subsys->params.fdp.enabled) {
        error_setg(errp, "a rotational subsystem does not offer FDP");
        return -1;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] == FEMU_ZNSSD_MODE || modes[i] == FEMU_KVSSD_MODE ||
            modes[i] == FEMU_OCSSD_MODE) {
            error_setg(errp, "a rotational subsystem needs NVM namespaces; "
                       "namespace %d is %s", i + 1,
                       modes[i] == FEMU_ZNSSD_MODE ? "zoned (znssd)" :
                       modes[i] == FEMU_KVSSD_MODE ? "key-value (kvssd)" :
                       "open-channel (ocssd)");
            return -1;
        }
    }
    return 0;
}

/*
 * ocp=on reports media counters of an FTL, so every namespace is bbssd or the
 * NVM namespace of a CSD controller. C1h has NVM subsystem scope, so a
 * controller in a femu-subsys, which shares it, does not take the property.
 */
/*
 * telemetry_da4 reports each namespace's media counters. FDP namespaces
 * share one FTL, whose counters belong to no single namespace.
 */
/* hmb_mb stands in for a DFTL cache, which only a bbssd or CSD FTL has */
int nvme_check_hmb_namespaces(FemuCtrl *n, const uint8_t *modes,
                                     Error **errp)
{
    if (!n->hmb_mb) {
        return 0;
    }
    if (n->cxl_dev) {
        error_setg(errp, "hmb_mb is not supported with cxl_ssd");
        return -1;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] != FEMU_BBSSD_MODE && modes[i] != FEMU_CSD_MODE) {
            error_setg(errp, "hmb_mb needs bbssd or CSD namespaces; "
                       "namespace %d is not", i + 1);
            return -1;
        }
    }
    return 0;
}

/*
 * durable_at_done keeps the end time of each booked host program. The
 * refused options book a program later (mp_program), move its end after
 * it is booked (pe_suspend, read_prio), split it in two passes
 * (prog_pass2_ns) or program parity beside it (die_parity). ns_wp and
 * sanitize_ns change pages the history holds.
 */
bool femu_durable_check(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *why = NULL;

    if (!n->durable_at_done) {
        return true;
    }
    if (!n->power_loss) {
        error_setg(errp, "durable_at_done needs power_loss=on");
        return false;
    }
    if (bp->mp_program > 0) {
        why = "mp_program";
    } else if (bp->pe_suspend > 0) {
        why = "pe_suspend";
    } else if (bp->read_prio > 0) {
        why = "read_prio";
    } else if (bp->prog_pass2_ns > 0) {
        why = "prog_pass2_ns";
    } else if (bp->prog_mode && *bp->prog_mode &&
               strcmp(bp->prog_mode, "page")) {
        why = "prog_mode";
    } else if (bp->die_parity > 0) {
        why = "die_parity";
    } else if (bp->rain_parity > 0) {
        why = "rain_parity";
    } else if (n->ns_wp) {
        why = "ns_wp";
    } else if (n->sanitize_ns) {
        why = "sanitize_ns";
    }
    if (why) {
        error_setg(errp, "durable_at_done is not supported with %s", why);
        return false;
    }
    return true;
}

/*
 * shared_ftl at realize, also for a controller that joins a subsystem and
 * skips the namespace checks below.
 */
bool femu_shared_ftl_check(FemuCtrl *n, Error **errp)
{
    if (n->shared_ftl && n->subsys) {
        error_setg(errp, "shared_ftl is not supported with a femu-subsys "
                   "(FDP shares its FTL already)");
        return false;
    }
    /*
     * stage_ns keeps the histograms of an NSID for the controller's life,
     * so a namespace that management deletes could pass its counts on.
     */
    if (n->stage_ns && !n->io_stages) {
        error_setg(errp, "stage_ns needs io_stages=on");
        return false;
    }
    if (n->io_causes && !n->io_stages) {
        error_setg(errp, "io_causes needs io_stages=on");
        return false;
    }
    if (n->io_causes_detail && !n->io_causes) {
        error_setg(errp, "io_causes_detail needs io_causes=on");
        return false;
    }
    /* the FTL that follows the causes is bbssd's; ZNS and NoSSD have none */
    if (n->io_causes &&
        (n->femu_mode != FEMU_BBSSD_MODE || n->namespace_modes)) {
        error_setg(errp, "io_causes needs femu_mode=1 and no namespace_modes");
        return false;
    }
    /* the media of a subsystem, CXL or shared FTL may track no owners */
    if (n->io_causes && (n->subsys || n->cxl_dev || n->shared_ftl)) {
        error_setg(errp, "io_causes is not supported with a femu-subsys "
                   "(FDP), a CXL link or shared_ftl");
        return false;
    }
    if (n->stage_ns && n->ns_mgmt) {
        error_setg(errp, "stage_ns is not supported with ns_mgmt");
        return false;
    }
    return true;
}

/*
 * shared_ftl: the bbssd namespaces place into the FTL of namespace 1, each
 * in its own slice of the logical pages, so they share the NAND array, the
 * write buffer and GC. A NAND page must hold blocks of one namespace only.
 * The refused options keep state for one namespace per FTL: the power cut
 * recovery and the FTL file walk one namespace, the write protection and
 * namespace sanitize act on a whole FTL, and DFTL sizes its translation
 * pages by namespace 1. FDP shares its FTL already.
 */
int nvme_check_shared_ftl(FemuCtrl *n, const uint8_t *modes,
                                 const uint64_t *sizes, Error **errp)
{
    uint64_t page = (uint64_t)n->bb_params.secsz * n->bb_params.secs_per_pg;
    const char *map = n->bb_params.mapping_scheme;
    const char *why = NULL;

    if (!n->shared_ftl) {
        return 0;
    }
    if (n->subsys) {
        why = "a femu-subsys (FDP shares its FTL already)";
    } else if (n->ns_mgmt) {
        why = "ns_mgmt";
    } else if (n->power_loss) {
        why = "power_loss";
    } else if (n->persist_ftl) {
        why = "persist_ftl";
    } else if (map && *map && strcmp(map, "page")) {
        why = "a mapping other than page";
    } else if (n->ns_wp) {
        why = "ns_wp";
    } else if (n->sanitize_ns) {
        why = "sanitize_ns";
    } else if (n->telemetry_da4) {
        why = "telemetry_da4";
    }
    if (why) {
        error_setg(errp, "shared_ftl is not supported with %s", why);
        return -1;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] != FEMU_BBSSD_MODE) {
            error_setg(errp, "shared_ftl needs every namespace in bbssd "
                       "mode; namespace %d is not", i + 1);
            return -1;
        }
        if (!page || sizes[i] % page) {
            error_setg(errp, "shared_ftl needs namespace sizes in whole NAND "
                       "pages (%" PRIu64 " bytes); namespace %d has %" PRIu64
                       " bytes", page, i + 1, sizes[i]);
            return -1;
        }
    }
    return 0;
}

int nvme_check_da4_namespaces(FemuCtrl *n, Error **errp)
{
    if (n->telemetry_da4 && n->subsys && n->subsys->params.fdp.enabled) {
        error_setg(errp, "telemetry_da4 is not supported with FDP");
        return -1;
    }
    return 0;
}

int nvme_check_ocp_namespaces(FemuCtrl *n, const uint8_t *modes,
                                     Error **errp)
{
    if (!n->ocp) {
        return 0;
    }
    if (n->subsys) {
        error_setg(errp, "ocp is not supported with a femu-subsys");
        return -1;
    }
    /* CAP.CSS has the NVM command set only, so no CSI-selected namespace */
    if (CSD_SLM(n) || CSD_CP(n)) {
        error_setg(errp, "ocp is not supported with the CSD memory or "
                   "program namespaces (csd_slm_size, csd_cp)");
        return -1;
    }
    /* a deleted namespace would take its media history out of C0h */
    if (n->ns_mgmt) {
        error_setg(errp, "ocp is not supported with ns_mgmt");
        return -1;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] != FEMU_BBSSD_MODE && modes[i] != FEMU_CSD_MODE) {
            error_setg(errp, "ocp needs bbssd or CSD namespaces; namespace %d "
                       "is mode %u", i + 1, modes[i]);
            return -1;
        }
    }
    return 0;
}

/* a NAND profile times the media of an FTL or of ZNS: not NoSSD or OCSSD */
int nvme_check_profile_namespaces(FemuCtrl *n, const uint8_t *modes,
                                         Error **errp)
{
    if (!n->nand_profile) {
        return 0;
    }
    for (int i = 0; i < n->num_namespaces; i++) {
        if (modes[i] == FEMU_NOSSD_MODE || modes[i] == FEMU_OCSSD_MODE) {
            error_setg(errp, "nand_profile needs bbssd, CSD, KV or ZNS "
                       "namespaces; namespace %d is %s", i + 1,
                       modes[i] == FEMU_NOSSD_MODE ? "nossd" : "ocssd");
            return -1;
        }
    }
    return 0;
}

/*
 * Properties that nothing reads. They stay accepted so old command lines
 * still start, but a value other than the default changes nothing, and the
 * user should hear that once rather than trust it.
 */
static const struct {
    const char *name;
    const char *instead;
} femu_ignored_props[] = {
    { "ms", "meta sets the metadata size" },
    { "ms_max", NULL },
    { "dlfeat", NULL },
    { "nr_thread", NULL },
    { "time_slice", NULL },
    { "context_switch_time", NULL },
};

void femu_warn_ignored_props(FemuCtrl *n)
{
    Object *obj = OBJECT(n);

    for (int i = 0; i < ARRAY_SIZE(femu_ignored_props); i++) {
        const char *name = femu_ignored_props[i].name;
        const char *instead = femu_ignored_props[i].instead;
        if (n->csd_params.preempt &&
            (!strcmp(name, "time_slice") ||
             !strcmp(name, "context_switch_time"))) {
            continue;
        }
        ObjectProperty *op = object_property_find(obj, name);
        QObject *val = object_property_get_qobject(obj, name, &error_abort);
        QString *str = qobject_to(QString, val);
        bool set;

        /* A string property has no default; unset reads back as "". */
        if (op->defval) {
            set = !qobject_is_equal(val, op->defval);
        } else {
            set = str && *qstring_get_str(str);
        }
        qobject_unref(val);
        if (set) {
            warn_report("femu: %s has no effect and is accepted only for "
                        "compatibility%s%s", name,
                        instead ? "; " : "", instead ? instead : "");
        }
    }
}

/*
 * Multi-plane program and read run only in the bbssd datapath (bbssd and CSD,
 * not FDP) with more than one plane per LUN, and the busy times only inside
 * such a command. Refuse a negative busy time, and say when a setting
 * changes nothing rather than let it look as if it changed the timing.
 */
bool femu_check_multiplane_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    bool fdp = n->subsys && n->subsys->params.fdp.enabled;
    bool supported = (BBSSD(n) || CSD(n)) && !fdp && bp->pls_per_lun > 1;
    const struct {
        const char *name;
        int value;
    } set[] = {
        { "mp_program", bp->mp_program },
        { "mp_read", bp->mp_read },
        { "plane_first", bp->plane_first },
        { "tplpbsy", bp->tplpbsy },
        { "tplrbsy", bp->tplrbsy },
    };
    int i;

    if (bp->tplpbsy < 0 || bp->tplrbsy < 0) {
        error_setg(errp, "femu: %s must not be negative",
                   bp->tplpbsy < 0 ? "tplpbsy" : "tplrbsy");
        return false;
    }
    if (!supported) {
        for (i = 0; i < ARRAY_SIZE(set); i++) {
            if (set[i].value) {
                warn_report("femu: %s has no effect; multi-plane program and "
                            "read need bbssd or CSD without FDP and "
                            "pls_per_lun > 1", set[i].name);
            }
        }
        return true;
    }
    if (bp->tplpbsy && !bp->mp_program) {
        warn_report("femu: tplpbsy has no effect unless mp_program is set");
    }
    if (bp->tplrbsy && !bp->mp_read) {
        warn_report("femu: tplrbsy has no effect unless mp_read is set");
    }
    return true;
}

/* bytes the largest LBA format holds; formats run from 512 bytes up */
static unsigned femu_max_lbads(FemuCtrl *n)
{
    return BDRV_SECTOR_BITS + MAX(n->nlbaf, 1) - 1;
}

/*
 * Copy limits. With end-of-life admission a Copy may write no more than one
 * Write may, at any LBA format, since its cost is charged before its source
 * ranges are read.
 */
uint32_t femu_copy_mcl(FemuCtrl *n)
{
    uint64_t mdts;

    if (!n->eol_admit) {
        return FEMU_COPY_MCL;
    }
    /* realize bounded the exponent before it set eol_admit */
    mdts = 1ULL << (12 + n->mpsmin + n->mdts);
    return MAX(MIN(mdts >> femu_max_lbads(n), FEMU_COPY_MCL), 1);
}

uint16_t femu_copy_mssrl(FemuCtrl *n)
{
    return MIN(FEMU_COPY_MSSRL, femu_copy_mcl(n));
}

/*
 * The most bytes one write-class command may program under end-of-life
 * admission: MDTS bounds Write, WZSL (set to MDTS) bounds Write Zeroes, and
 * MCL in the largest LBA format bounds Copy.
 */
uint64_t femu_eol_max_bytes(FemuCtrl *n)
{
    uint64_t mdts = 1ULL << (12 + n->mpsmin + n->mdts);

    return MAX(mdts, (uint64_t)femu_copy_mcl(n) << femu_max_lbads(n));
}

/*
 * Read-only end of life holds back erased space for every write in flight,
 * so one write needs a bound. The rings take every request of the queues
 * (nvme_ring_slots()), and the admission word counts up to 2^31 requests,
 * so the queue count and size need no bound. @who names the property that
 * asks for the end of life.
 */
static bool femu_check_eol_bounds(FemuCtrl *n, const char *who, Error **errp)
{
    if (!n->mdts || 12 + n->mpsmin + n->mdts >= 48) {
        error_setg(errp, "femu: %s needs mdts 1 to %d", who,
                   47 - 12 - n->mpsmin);
        return false;
    }
    n->eol_admit = true;
    return true;
}

/*
 * Block wear-out and wear levelling run only in the plain line FTL of one
 * bbssd or CSD namespace, and block wear-out also in the reclaim units of
 * FDP. Each refused setting has its own write path or allocator that the
 * wear model does not cover yet.
 */
bool femu_check_wear_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *map = bp->mapping_scheme;
    const char *why = NULL;
    bool fdp = n->subsys && n->subsys->params.fdp.enabled;

    if (!n->blk_pe_limit) {
        if (n->spare_lines) {
            error_setg(errp, "femu: spare_lines needs blk_pe_limit");
            return false;
        }
        if (n->blk_early_ppm || n->erase_fail_ppm) {
            error_setg(errp, "femu: %s needs blk_pe_limit",
                       n->blk_early_ppm ? "blk_early_ppm" : "erase_fail_ppm");
            return false;
        }
        if (n->blk_pe_spread || n->blk_pe_seed) {
            warn_report("femu: blk_pe_spread and blk_pe_seed have no effect "
                        "unless blk_pe_limit is set");
        }
        if (!bp->wl_spread && !bp->gc_pace) {
            return true;
        }
    } else if (n->spare_lines >= (uint32_t)MAX(bp->blks_per_pl, 0)) {
        error_setg(errp, "femu: spare_lines (%u) must be below blks_per_pl "
                   "(%d)", n->spare_lines, bp->blks_per_pl);
        return false;
    }
    if (n->blk_pe_spread > 90) {
        error_setg(errp, "femu: blk_pe_spread must be 0 to 90, got %u",
                   n->blk_pe_spread);
        return false;
    }
    if (n->blk_early_ppm > 1000000 || n->erase_fail_ppm > 1000000) {
        error_setg(errp, "femu: blk_early_ppm and erase_fail_ppm must be at "
                   "most 1000000");
        return false;
    }
    if (n->blk_early_ppm && !n->blk_early_pe) {
        error_setg(errp, "femu: blk_early_ppm needs blk_early_pe of 1 or more");
        return false;
    }
    if (n->blk_early_pe && !n->blk_early_ppm) {
        warn_report("femu: blk_early_pe has no effect unless blk_early_ppm "
                    "is set");
    }
    /*
     * A failed block must leave service: with no spare left, only the
     * read-only end of life retires it whatever room is left. FDP retires
     * reclaim units on a path this model does not cover yet.
     */
    if (n->erase_fail_ppm && !n->eol_read_only) {
        error_setg(errp, "femu: erase_fail_ppm needs eol_read_only=on");
        return false;
    }
    if (n->erase_fail_ppm && fdp) {
        error_setg(errp, "femu: erase_fail_ppm is not supported with FDP");
        return false;
    }
    if (!BBSSD(n) && !CSD(n)) {
        why = "a mode other than bbssd or CSD";
    } else if (fdp && (bp->wl_spread || bp->gc_pace)) {
        /* levelling and pacing move lines, and FDP has no line pointer */
        error_setg(errp, "femu: %s is not supported with FDP",
                   bp->wl_spread ? "wl_spread" : "gc_pace");
        return false;
    } else if (n->cxl_dev) {
        why = "cxl_ssd";
    } else if (bp->buffer_size > 0) {
        /* power_loss needs a buffer, so this refuses it too */
        why = "buffer_size";
    } else if (n->streams) {
        why = "Streams";
    } else if (bp->hot_cold_sep) {
        why = "hot_cold_sep";
    } else if (map && *map && strcmp(map, "page") && strcmp(map, "dftl")) {
        why = "a mapping other than page or dftl";
    } else if (bp->pls_per_lun > 1 && !fdp) {
        /* a spare swap moves one plane's block; FDP has no spare lines */
        why = "pls_per_lun > 1";
    } else if ((n->num_namespaces > 1 && !fdp) || n->namespace_modes) {
        /* FDP namespaces share one FTL, which counts them all */
        why = "more than one namespace";
    } else if (nvme_ns_shared(n) || n->ns_mgmt) {
        why = "namespace management or shared namespaces";
    } else if (n->nand_bad_blocks) {
        why = "nand_bad_blocks";
    }
    if (why) {
        error_setg(errp, "femu: %s is not supported with %s",
                   n->blk_pe_limit ? "blk_pe_limit" :
                   bp->wl_spread ? "wl_spread" : "gc_pace", why);
        return false;
    }
    /*
     * Under FDP a worn-out block retires its reclaim unit. A spare block
     * would change a unit's blocks, and the whole-device trim erases every
     * block outside the wear check.
     */
    if (fdp && n->blk_pe_limit) {
        if (n->spare_lines) {
            why = "spare_lines";
        } else if (bp->fdp_trim_erase_all) {
            why = "fdp_trim_erase_all";
        }
        if (why) {
            error_setg(errp, "femu: %s is not supported with FDP and "
                       "blk_pe_limit", why);
            return false;
        }
    }
    if (!n->blk_pe_limit || !n->eol_read_only) {
        return true;
    }
    return femu_check_eol_bounds(n, "eol_read_only", errp);
}

/*
 * rain_read_only: a die failure past the spare ends the life of the media.
 * It takes the end-of-life admission, so it refuses what that refuses
 * outside the wear model: the buffer and IU writes program pages the
 * admission does not count.
 */
bool femu_check_rain_ro_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *why = NULL;

    if (bp->rain_loss && (!bp->rain_read_only || !BBSSD(n))) {
        error_setg(errp, "femu: rain_loss needs rain_read_only and bbssd");
        return false;
    }
    if (bp->rain_loss && n->persist_file) {
        /* the file keeps no lost map, so a loss would read as a WU */
        error_setg(errp, "femu: rain_loss is not supported with persist_file");
        return false;
    }
    if (!bp->rain_read_only) {
        return true;
    }
    if (bp->rain_parity != 1 || !n->eol_read_only) {
        error_setg(errp, "femu: rain_read_only needs rain_parity=1 and "
                   "eol_read_only=on");
        return false;
    }
    if (!BBSSD(n) && !CSD(n)) {
        why = "a mode other than bbssd or CSD";
    } else if (n->cxl_dev) {
        /* the linked device made the FTL, without the reserve */
        why = "cxl_ssd";
    } else if (bp->buffer_size > 0) {
        /* power_loss needs a buffer, so this refuses it too */
        why = "buffer_size";
    } else if (bp->iu_pages > 1) {
        why = "iu_pages above 1";
    } else if (n->nand_bad_blocks) {
        why = "nand_bad_blocks";
    } else if (n->num_namespaces > 1 || n->namespace_modes ||
               nvme_ns_shared(n) || n->ns_mgmt) {
        why = "more than one namespace";
    }
    if (why) {
        error_setg(errp, "femu: rain_read_only is not supported with %s", why);
        return false;
    }
    return femu_check_eol_bounds(n, "rain_read_only", errp);
}

/*
 * Program disturb adds ECC tiers to reads in the FTL this controller builds.
 * A term needs the ECC step to cost anything, and the age term needs the age
 * step. A cxl_ssd link or a shared namespace uses an FTL another device made,
 * with that device's settings, so the terms are refused there. The namespace
 * modes are checked in nvme_init_namespaces().
 */
bool femu_check_pd_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    int wls;

    if (!femu_pd_on(n)) {
        return true;
    }
    if (bp->pd_edge_wls < 0 || bp->pd_edge_tiers < 0 || bp->pd_open_tiers < 0) {
        error_setg(errp, "femu: pd_edge_wls, pd_edge_tiers and pd_open_tiers "
                   "must not be negative");
        return false;
    }
    if (bp->pd_open_read_limit < 0 || bp->pd_open_close_sec < 0) {
        error_setg(errp, "femu: pd_open_read_limit and pd_open_close_sec "
                   "must not be negative");
        return false;
    }
    if (bp->read_reclaim_limit > 0 &&
        bp->pd_open_read_limit > bp->read_reclaim_limit) {
        error_setg(errp, "femu: pd_open_read_limit must not be above "
                   "read_reclaim_limit");
        return false;
    }
    /* a log-block scheme keeps state of its own on the LOG pointer's line */
    if (femu_pd_actions_on(n) && bp->mapping_scheme &&
        femu_mapping_name_uses_log_class(bp->mapping_scheme)) {
        error_setg(errp, "femu: pd_open_read_limit and pd_open_close_sec "
                   "are not supported with mapping=%s", bp->mapping_scheme);
        return false;
    }
    if (bp->pd_edge_tiers > FEMU_ECC_MAX_TIERS ||
        bp->pd_open_tiers > FEMU_ECC_MAX_TIERS) {
        error_setg(errp, "femu: pd_edge_tiers and pd_open_tiers must be at "
                   "most %d, the ECC tier cap", FEMU_ECC_MAX_TIERS);
        return false;
    }
    if (!bp->pd_edge_wls != !bp->pd_edge_tiers) {
        error_setg(errp, "femu: pd_edge_wls and pd_edge_tiers must be set "
                   "together");
        return false;
    }
    /* the raw bit error model reads pd_open_age without ECC tiers */
    if (femu_pd_terms_on(n) && bp->ecc_step_ns <= 0 &&
        !(bp->rber_ppb && bp->pd_open_age && !bp->pd_edge_wls &&
          !bp->pd_edge_tiers && !bp->pd_open_tiers)) {
        error_setg(errp, "femu: the pd_* program disturb read terms need "
                   "ecc_step_ns above 0");
        return false;
    }
    if (bp->pd_open_age && bp->ecc_retention_sec <= 0 && !bp->rber_ppb) {
        error_setg(errp, "femu: pd_open_age needs ecc_retention_sec above 0");
        return false;
    }
    if (bp->pd_edge_wls && bp->pgs_per_blk > 0) {
        wls = DIV_ROUND_UP(bp->pgs_per_blk, bb_pd_wl_pages(n));
        if (bp->pd_edge_wls >= wls) {
            error_setg(errp, "femu: pd_edge_wls must be below %d, the "
                       "wordlines of a block", wls);
            return false;
        }
    }
    if (n->cxl_dev) {
        error_setg(errp, "femu: the pd_* properties are not supported with "
                   "cxl_ssd");
        return false;
    }
    if (nvme_ns_shared(n) || n->ns_mgmt) {
        error_setg(errp, "femu: the pd_* properties are not supported with "
                   "ns_mgmt or shared namespaces");
        return false;
    }
    return true;
}

/*
 * The ONFI profile derives the channel bus phases of the FTL this controller
 * builds from a timing mode, so the hand-set phase knobs cannot join it. A
 * cxl_ssd link or a shared namespace uses an FTL another device made. The
 * namespace modes are checked in nvme_init_namespaces().
 */
/*
 * Read the parameter page image named by onfi_param_page, find a good copy
 * and check it against the device settings. On success the page's mode,
 * spare bytes and address cycles are kept for the FTL.
 */
static bool femu_load_onfi_page(FemuCtrl *n, Error **errp)
{
    BbCtrlParams *bp = &n->bb_params;
    g_autofree gchar *buf = NULL;
    g_autoptr(GError) gerr = NULL;
    OnfiParamPage page;
    OnfiGeometry geo = {
        .data_bytes = (uint64_t)bp->secsz * bp->secs_per_pg,
        .spare_bytes = bp->onfi_spare_bytes,
        .pages_per_block = bp->pgs_per_blk,
        .blocks_per_lun = (uint32_t)bp->blks_per_pl * bp->pls_per_lun,
        .luns_per_ch = bp->luns_per_ch,
        .planes_per_lun = bp->pls_per_lun,
        .bits_per_entry = n->nand_cell_type,
        .mode = bp->onfi_mode,
        .mp_program = bp->mp_program && bp->pls_per_lun > 1,
        .mp_read = bp->mp_read && bp->pls_per_lun > 1,
        .copyback = bp->gc_copyback,
        .sca = bp->onfi_sca != 0,
        .cache_read = bp->onfi_cache_read != 0,
    };
    const char *why;
    char msg[256];
    gsize len;

    if (!g_file_get_contents(bp->onfi_param_page, &buf, &len, &gerr)) {
        error_setg(errp, "femu: onfi_param_page: %s", gerr->message);
        return false;
    }
    if (onfi_param_parse((const uint8_t *)buf, len, &page, &why)) {
        error_setg(errp, "femu: onfi_param_page %s: %s",
                   bp->onfi_param_page, why);
        return false;
    }
    if (onfi_param_check(&page, &geo, msg, sizeof(msg))) {
        error_setg(errp, "femu: onfi_param_page %s: %s",
                   bp->onfi_param_page, msg);
        return false;
    }
    bp->onfi_page_mode = onfi_param_max_mode(&page);
    bp->onfi_page_spare = page.spare_bytes;
    bp->onfi_page_col = page.col_cycles;
    bp->onfi_page_row = page.row_cycles;
    bp->onfi_page_luns = page.luns;
    bp->onfi_page_parity = !(page.features & ONFI_FEAT_ODD_EVEN_CB);
    bp->onfi_page_loaded = true;
    return true;
}

/*
 * A read cache sequence starts every page at the command's start time.
 * Each refused setting can make a page ready later than that, or serves a
 * page the media is still reading: a DFTL mapping miss, a DRAM read cache
 * hit, or a multi-plane read, whose cache form FEMU does not model.
 */
static bool femu_check_cache_read(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *map = bp->mapping_scheme;
    const char *why = NULL;

    if (bp->trcbsy < 0) {
        error_setg(errp, "femu: trcbsy must not be negative");
        return false;
    }
    if (bp->mp_read && bp->pls_per_lun > 1) {
        why = "mp_read";
    } else if (map && !strcmp(map, "dftl")) {
        why = "mapping=dftl";
    } else if (n->read_cache_mb) {
        why = "read_cache_mb";
    }
    if (why) {
        error_setg(errp, "femu: onfi_cache_read is refused with %s", why);
        return false;
    }
    return true;
}

bool femu_check_onfi_props(FemuCtrl *n, Error **errp)
{
    BbCtrlParams *bp = &n->bb_params;
    const char *page = bp->onfi_param_page;
    const char *knob = NULL;

    bp->onfi_page_loaded = false;
    /* tRCBSY is read only inside a read cache sequence */
    if (bp->trcbsy && (!femu_onfi_on(n) || !bp->onfi_cache_read)) {
        warn_report("femu: trcbsy has no effect unless onfi_cache_read is "
                    "set with the ONFI profile");
    }
    if (!femu_onfi_on(n)) {
        if (bp->onfi_bus_guards) {
            error_setg(errp, "femu: onfi_bus_guards needs onfi_mode or "
                       "onfi_param_page");
            return false;
        }
        if (bp->onfi_mts || bp->onfi_spare_bytes || bp->onfi_tccs_ns ||
            bp->onfi_sca || bp->onfi_cache_read) {
            warn_report("femu: onfi_mts, onfi_spare_bytes, onfi_tccs_ns, "
                        "onfi_sca and onfi_cache_read have no effect without "
                        "onfi_mode");
        }
        return true;
    }
    if (bp->onfi_mode < -1 || bp->onfi_mode >= ONFI_NUM_MODES) {
        error_setg(errp, "femu: onfi_mode must be -1 (off) or 0 to %d",
                   ONFI_NUM_MODES - 1);
        return false;
    }
    if (bp->onfi_mts < 0 || bp->onfi_mts > ONFI_MAX_MTS) {
        error_setg(errp, "femu: onfi_mts must be 0 to %d", ONFI_MAX_MTS);
        return false;
    }
    if (bp->onfi_spare_bytes < 0 || bp->onfi_tccs_ns < 0) {
        error_setg(errp, "femu: onfi_spare_bytes and onfi_tccs_ns must not "
                   "be negative");
        return false;
    }
    /* the page checks the even size with its own spare bytes */
    if (page && *page && !femu_load_onfi_page(n, errp)) {
        return false;
    }
    /* a DDR burst moves bytes in pairs */
    if (!bp->onfi_page_loaded &&
        ((uint64_t)bp->secsz * bp->secs_per_pg + bp->onfi_spare_bytes) % 2) {
        error_setg(errp, "femu: onfi_mode needs an even page size on the bus "
                   "(secsz * secs_per_pg + onfi_spare_bytes)");
        return false;
    }
    if (bp->cmd_addr_lat) {
        knob = "cmd_addr_lat";
    } else if (bp->pg_xfer_lat) {
        knob = "pg_xfer_lat";
    } else if (bp->ch_xfer_lat) {
        knob = "ch_xfer_lat";
    } else if (bp->status_lat) {
        knob = "status_lat";
    }
    if (knob) {
        error_setg(errp, "femu: %s is refused with onfi_mode, which sets the "
                   "channel bus phases", knob);
        return false;
    }
    /* ONFI 6.0 has no suspend, and a held page register has no suspend rule */
    if (bp->pe_suspend) {
        error_setg(errp, "femu: pe_suspend is refused with onfi_mode");
        return false;
    }
    if (bp->read_prio) {
        error_setg(errp, "femu: read_prio is refused with onfi_mode");
        return false;
    }
    if (bp->onfi_cache_read && !femu_check_cache_read(n, errp)) {
        return false;
    }
    if (n->cxl_dev) {
        error_setg(errp, "femu: onfi_mode is not supported with cxl_ssd");
        return false;
    }
    if (nvme_ns_shared(n) || n->ns_mgmt) {
        error_setg(errp, "femu: onfi_mode is not supported with ns_mgmt or "
                   "shared namespaces");
        return false;
    }
    return true;
}

/*
 * Copyback runs in line and reclaim unit collection of the bbssd and CSD FTL
 * this controller builds. Each refused setting moves pages some other way, or
 * runs an FTL built from other settings: paced steps keep a cursor in reclaim
 * order, the other mappings merge, and a cxl_ssd link or a shared namespace
 * uses an FTL another device made.
 */
bool femu_check_copyback_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *map = bp->mapping_scheme;
    const char *why = NULL;

    if (!bp->gc_copyback) {
        return true;
    }
    if (!BBSSD(n) && !CSD(n)) {
        why = "a mode other than bbssd or CSD";
    } else if (n->namespace_modes) {
        why = "namespace_modes";
    } else if (nvme_ns_shared(n) || n->ns_mgmt) {
        why = "ns_mgmt or shared namespaces";
    } else if (n->cxl_dev) {
        /* a linked controller borrows the medium's FTL and its settings */
        why = "cxl_ssd";
    } else if (bp->gc_pace) {
        why = "gc_pace";
    } else if (bp->pe_suspend) {
        /* a suspend would move the array, not the booked program command */
        why = "pe_suspend";
    } else if (bp->read_prio) {
        why = "read_prio";
    } else if (map && *map && strcmp(map, "page") && strcmp(map, "dftl")) {
        why = "a mapping other than page or dftl";
    }
    if (why) {
        error_setg(errp, "femu: gc_copyback is not supported with %s", why);
        return false;
    }
    return true;
}

/*
 * fw_gc_page_ns runs where line and reclaim unit collection, the merges of
 * the hybrid and FAST mappings, the pSLC tier folds and key-value
 * collection move pages, in the FTL this controller builds. The refused
 * settings use an FTL another device made, or let a read suspend or pass
 * a program whose firmware slot has not ended. Key-value collection does
 * not seal the LUN of a copy, so read_prio is refused there.
 */
bool femu_check_gc_fw_props(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;
    const char *why = NULL;

    if (bp->fw_gc_page_ns < 0) {
        error_setg(errp, "femu: fw_gc_page_ns must not be negative");
        return false;
    }
    if (!bp->fw_gc_page_ns) {
        return true;
    }
    if (!BBSSD(n) && !CSD(n) && !KVSSD(n)) {
        why = "a mode other than bbssd, CSD or key-value";
    } else if (KVSSD(n) && bp->read_prio) {
        why = "read_prio in key-value mode";
    } else if (!bp->gc_erase_order) {
        /* a delayed copy program must end before its victim erases */
        why = "gc_erase_order=off";
    } else if (n->namespace_modes && n->namespace_modes[0]) {
        why = "namespace_modes";
    } else if (nvme_ns_shared(n) || n->ns_mgmt) {
        why = "ns_mgmt or shared namespaces";
    } else if (n->cxl_dev) {
        /* a linked controller borrows the medium's FTL and its settings */
        why = "cxl_ssd";
    } else if (bp->pe_suspend) {
        why = "pe_suspend";
    }
    if (why) {
        error_setg(errp, "femu: fw_gc_page_ns is not supported with %s", why);
        return false;
    }
    return true;
}

static bool femu_read_profile(const char *file, NandProfile *p, Error **errp)
{
    g_autofree char *buf = NULL;
    g_autofree char *err = NULL;
    g_autoptr(GError) gerr = NULL;
    gsize len;

    if (!g_file_get_contents(file, &buf, &len, &gerr)) {
        error_setg(errp, "nand_profile: %s", gerr->message);
        return false;
    }
    /* a NUL byte would hide the rest of the file from the key checks */
    if (strlen(buf) != len) {
        error_setg(errp, "nand_profile: %s holds a NUL byte",
                   file);
        return false;
    }
    if (!nand_profile_parse(file, buf, p, &err)) {
        error_setg(errp, "nand_profile: %s", err);
        return false;
    }

    return true;
}

/* Future namespace creation and Format use the same values as live FTLs. */
static void femu_install_profile(FemuCtrl *n, const NandProfile *p)
{
    int64_t wordline;

    n->bb_params.pg_rd_lat = p->read_ns;
    n->bb_params.pg_wr_lat = p->program_ns;
    n->bb_params.blk_er_lat = p->erase_ns;
    n->bb_params.cmd_addr_lat = p->cmd_addr_ns;
    n->bb_params.pg_xfer_lat = p->xfer_ns;
    n->bb_params.status_lat = p->status_ns;
    /* a ZNS program covers a wordline: one page per bit each NAND site holds */
    wordline = MAX(n->zns_params.zns_flash_type, 1);
    n->zns_params.zns_pg_rd_lat = p->read_ns;
    n->zns_params.zns_pg_wr_lat = p->program_ns * wordline;
    n->zns_params.zns_blk_er_lat = p->erase_ns;
    n->zns_params.zns_cmd_addr_lat = p->cmd_addr_ns;
    n->zns_params.zns_pg_xfer_lat = p->xfer_ns;
    n->zns_params.zns_status_lat = p->status_ns;
    n->pe_cycles_rated = p->pe_cycles_rated ? p->pe_cycles_rated :
                         (p->nand_type ? get_rated_pe_cycles(p->nand_type) : 0);
    if (p->onfi_mode >= 0 && n->bb_params.onfi_mode < 0) {
        n->bb_params.onfi_mode = p->onfi_mode;
    }
    g_free(n->nand_profile_name);
    n->nand_profile_name = g_strdup(p->name);
    g_free(n->nand_profile_data);
    n->nand_profile_data = g_memdup2(p, sizeof(*p));
}

static bool femu_profile_staged(const NandProfile *p)
{
    return p->cmd_addr_ns || p->xfer_ns || p->status_ns;
}

/* Preserve every outstanding reservation and the active array geometry. */
static void femu_refresh_profile(struct ssd *ssd, const NandProfile *p)
{
    struct ssdparams *sp = &ssd->sp;
    NandMediaTiming *t = &ssd->media.cfg.timing;

    sp->pg_rd_lat = p->read_ns;
    sp->pg_wr_lat = p->program_ns;
    sp->blk_er_lat = p->erase_ns;
    bb_nand_media_refresh_timing(ssd);
    if (!sp->dram_hit_ns) {
        ssd->rcache.hit_lat = MAX(1, sp->pg_rd_lat / 16);
    }
    if (sp->onfi_mode < 0) {
        sp->cmd_addr_lat = t->cmd_addr_ns = p->cmd_addr_ns;
        sp->pg_xfer_lat = t->page_xfer_ns = p->xfer_ns;
        sp->status_lat = t->status_ns = p->status_ns;
    }
}

void femu_reload_nand(FemuCtrl *n, const char *file, Error **errp)
{
    const NandProfile *old = n->nand_profile_data;
    NandProfile p;
    bool resume;

    if (!old) {
        error_setg(errp, "femu-reload-nand needs nand_profile at startup");
        return;
    }
    if (!femu_read_profile(file ? file : n->nand_profile, &p, errp)) {
        return;
    }
    if (p.nand_type != old->nand_type ||
        femu_profile_staged(&p) != femu_profile_staged(old)) {
        error_setg(errp, "keep the NAND type and staged bus setting "
                   "when reloading a profile");
        return;
    }

    /*
     * No file I/O or fallible validation in the pause. A KV worker can
     * finish an idle collection outside the poller and FTL sweeps.
     */
    resume = nvme_pause_pollers(n);
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && NS_KVSSD(ns) && ns->ext_ops.state) {
            FemuKvssdState *kv = ns->ext_ops.state;

            qemu_mutex_lock(&kv->lock);
        }
    }
    if (file) {
        g_free(n->nand_profile);
        n->nand_profile = g_strdup(file);
    }
    femu_install_profile(n, &p);
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (!ns->allocated) {
            continue;
        }
        if (NS_ZNSSD(ns) && ns->zns) {
            zns_refresh_profile(ns);
        } else if (ns->ssd && !ns->ssd_shared) {
            femu_refresh_profile(ns->ssd, &p);
        }
    }
    for (uint32_t i = n->namespace_limit; i > 0; i--) {
        NvmeNamespace *ns = &n->namespaces[i - 1];

        if (ns->allocated && NS_KVSSD(ns) && ns->ext_ops.state) {
            FemuKvssdState *kv = ns->ext_ops.state;

            qemu_mutex_unlock(&kv->lock);
        }
    }
    qatomic_set(&n->config_generation,
                qatomic_read(&n->config_generation) + 1);
    nvme_resume_pollers(n, resume);
}

/*
 * nand_profile: read the file and write its base timing into the timing
 * properties of each mode, before any check reads them. Every property a
 * profile sets, or that would change the same times another way, must hold
 * its default, so a profile never silently overrides a property.
 */
bool femu_apply_nand_profile(FemuCtrl *n, Error **errp)
{
    const struct {
        const char *name;
        bool is_default;
    } native[] = {
        { "pg_rd_lat", n->bb_params.pg_rd_lat == 40000 },
        { "pg_wr_lat", n->bb_params.pg_wr_lat == 200000 },
        { "blk_er_lat", n->bb_params.blk_er_lat == 2000000 },
        { "ch_xfer_lat", !n->bb_params.ch_xfer_lat },
        { "cmd_addr_lat", !n->bb_params.cmd_addr_lat },
        { "pg_xfer_lat", !n->bb_params.pg_xfer_lat },
        { "status_lat", !n->bb_params.status_lat },
        { "nand_cell_type", !n->nand_cell_type },
        { "cell_pages", !n->bb_params.cell_pages },
        { "pgtype_lat", !n->bb_params.pgtype_lat },
        { "onfi_param_page", !n->bb_params.onfi_param_page },
        { "pe_cycles_rated", !n->pe_cycles_rated },
        { "zns_pg_rd_lat", !n->zns_params.zns_pg_rd_lat },
        { "zns_pg_wr_lat", !n->zns_params.zns_pg_wr_lat },
        { "zns_blk_er_lat", !n->zns_params.zns_blk_er_lat },
        { "zns_cmd_addr_lat", !n->zns_params.zns_cmd_addr_lat },
        { "zns_pg_xfer_lat", !n->zns_params.zns_pg_xfer_lat },
        { "zns_status_lat", !n->zns_params.zns_status_lat },
        { "zns_page_types", !n->zns_params.zns_page_types },
    };
    NandProfile p;

    if (!n->nand_profile) {
        return true;
    }
    if (nvme_ns_shared(n) || n->cxl_dev) {
        error_setg(errp, "nand_profile needs a controller that owns its "
                   "media; a shared or CXL linked FTL takes its timing "
                   "elsewhere");
        return false;
    }
    for (int i = 0; i < ARRAY_SIZE(native); i++) {
        if (!native[i].is_default) {
            error_setg(errp, "nand_profile sets the base timing, so %s must "
                       "keep its default", native[i].name);
            return false;
        }
    }
    if (!femu_read_profile(n->nand_profile, &p, errp)) {
        return false;
    }
    femu_install_profile(n, &p);
    return true;
}

/*
 * OCP phase 1: the effective OCP configuration, before any check or
 * allocation reads it. Section 13 of OCP 2.7 lets a buyer pick A or B per
 * setting; the profile holds those picks.
 */
/*
 * fw_slots 0 means 1, or 3 with ocp: OCP asks for two writable slots and
 * a read-only slot 1 (FWUP-6, FWUP-20). Firmware shared by several
 * controllers, or by a CXL device, is not modelled yet.
 */
/*
 * plane_reads: reads on different planes of one die overlap. The first
 * release covers the plain channel model of bbssd and CSD: the bus phases,
 * ONFI ordering and read suspend keep state per LUN, so they are refused.
 */
bool femu_plane_reads_check(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *bp = &n->bb_params;

    g_autofree uint8_t *modes = NULL;

    if (n->impr_max_planes > 8) {
        error_setg(errp, "impr_max_planes must be 0 to 8");
        return false;
    }
    if ((n->die_icc_max_ma != 0) != (n->plane_read_ma != 0)) {
        error_setg(errp, "die_icc_max_ma and plane_read_ma must be set "
                   "together");
        return false;
    }
    if ((n->impr_max_planes || n->impr_same_pgtype ||
         n->die_icc_max_ma || n->plane_read_ma) && !n->plane_reads) {
        error_setg(errp, "impr_max_planes, impr_same_pgtype, die_icc_max_ma "
                   "and plane_read_ma require plane_reads=on");
        return false;
    }
    if (bp->rber_write_temp_c > 125 || bp->rber_read_temp_c > 125) {
        error_setg(errp, "rber_write_temp_c and rber_read_temp_c must be "
                   "0 to 125");
        return false;
    }
    if (bp->ldpc_soft_steps > 8) {
        error_setg(errp, "ldpc_soft_steps must be 0 to 8");
        return false;
    }
    if (bp->ldpc_soft_step_ns > 10000000) {
        error_setg(errp, "ldpc_soft_step_ns must be 0 to 10000000");
        return false;
    }
    if (n->inline_compress && *n->inline_compress &&
        strcmp(n->inline_compress, "off") &&
        strcmp(n->inline_compress, "fixed") &&
        strcmp(n->inline_compress, "lz4")) {
        error_setg(errp, "inline_compress must be off, fixed or lz4");
        return false;
    }
    if (n->compress_ratio_pct < 10 || n->compress_ratio_pct > 100) {
        error_setg(errp, "compress_ratio_pct must be 10 to 100");
        return false;
    }
    if (((n->inline_compress && *n->inline_compress &&
          strcmp(n->inline_compress, "off")) || n->inline_dedup) &&
        (n->power_loss || n->persist_ftl || n->migratable ||
         n->ftl_shards > 1)) {
        error_setg(errp, "inline_compress and inline_dedup are not supported "
                   "with power_loss, persist_ftl, migratable or ftl_shards > 1");
        return false;
    }
    if (!n->plane_reads) {
        return true;
    }
    /*
     * The policy is per media owner: bbssd and CSD namespaces take it, a KV
     * namespace keeps the LUN rule; other modes have no such media.
     */
    modes = g_new0(uint8_t, MAX(n->num_namespaces, 1));
    if (nvme_resolve_ns_modes(n, modes, errp)) {
        return false;
    }
    for (int i = 0; i < MAX(n->num_namespaces, 1); i++) {
        if (modes[i] != FEMU_BBSSD_MODE && modes[i] != FEMU_CSD_MODE &&
            modes[i] != FEMU_KVSSD_MODE) {
            error_setg(errp, "plane_reads works with bbssd, CSD or KV "
                       "namespaces only (KV keeps the LUN rule)");
            return false;
        }
    }
    if (femu_onfi_on(n) || bp->onfi_cache_read || bp->cmd_addr_lat ||
        bp->pg_xfer_lat || bp->ch_xfer_lat || bp->status_lat ||
        bp->pe_suspend || bp->read_prio) {
        error_setg(errp, "plane_reads needs the plain channel model: no ONFI "
                   "profile, onfi_cache_read, bus phases, pe_suspend or "
                   "read_prio");
        return false;
    }
    return true;
}

bool femu_fw_resolve(FemuCtrl *n, Error **errp)
{
    /*
     * Power state 0 and the OCP DSSD power states (C7h) start here: DSSD
     * states 1 to 127 exist, so a valid one needs a whole watt from 1 up.
     */
    if (n->ps_max_watts < 1 || n->ps_max_watts > 127) {
        error_setg(errp, "ps_max_watts must be 1 to 127");
        return false;
    }
    n->ocp_dssd_ps_saved = n->ps_max_watts;
    n->power_mgmt_saved = 0;
    if (!femu_plp_init(n, errp) || !femu_sdc_init(n, errp)) {
        return false;
    }
    nvme_ocp_val_init(n);
    if (n->fw_slots > 7) {
        error_setg(errp, "fw_slots must be 0 (auto) to 7");
        return false;
    }
    if (!n->fw_slots) {
        n->fw_slots = n->ocp ? 3 : 1;
    }
    if (n->ocp && n->fw_slots < 3) {
        error_setg(errp, "ocp needs fw_slots of 3 or more (FWUP-6)");
        return false;
    }
    /* the background timer lives on the controller that starts it */
    if (n->sanitize_ms && n->subsys) {
        error_setg(errp, "sanitize_ms does not work with a femu-subsys yet");
        return false;
    }
    /* power_loss admits I/O apart from the checks, and keeps undo copies */
    if ((n->sanitize_ms || n->sanitize_ops) && n->power_loss) {
        error_setg(errp, "sanitize_ms and sanitize_ops do not work with "
                   "power_loss yet");
        return false;
    }
    if (n->sanitize_ms > 3600000) {
        error_setg(errp, "sanitize_ms is at most 3600000 (one hour)");
        return false;
    }
    /* the lockdown state is per controller, so not across a subsystem */
    if (n->lockdown && n->subsys) {
        error_setg(errp, "lockdown does not work with a femu-subsys yet");
        return false;
    }
    /* one TPer per controller; a subsystem would need one per subsystem */
    if (n->opal && (n->subsys || n->cxl_dev)) {
        error_setg(errp, "x-opal does not work with a femu-subsys or a CXL "
                   "device yet");
        return false;
    }
    if (n->opal_mpa && !n->opal) {
        error_setg(errp, "x-opal-mpa needs x-opal");
        return false;
    }
    /* one TCG SP family per device */
    if (n->kpio && n->opal) {
        error_setg(errp, "kpio does not work with x-opal");
        return false;
    }
    /*
     * kpio keeps plaintext and a key ID per block, and CXL.mem reaches the
     * same bytes with no key tag. A kpio controller beside an unlinked
     * femu-cxl-ssd has a backend of its own and works.
     */
    if (n->kpio && n->cxl_dev) {
        error_setg(errp, "kpio does not work with cxl_ssd: CXL.mem loads "
                   "and stores skip the key checks");
        return false;
    }
    if (n->kpio && n->subsys && n->subsys->params.fdp.enabled) {
        error_setg(errp, "kpio does not work with FDP");
        return false;
    }
    if (n->kpio && (!n->kpio_tags || n->kpio_tags > FEMU_OPAL_KPIO_TAGS)) {
        error_setg(errp, "kpio_tags must be between 1 and %d",
                   FEMU_OPAL_KPIO_TAGS);
        return false;
    }
    if (n->fw_slots > 1 && (n->subsys || n->cxl_dev)) {
        error_setg(errp, "fw_slots above 1%s does not work with a femu-subsys "
                   "or a CXL device yet", n->ocp ? " (ocp needs 3)" : "");
        return false;
    }
    return true;
}

bool femu_ocp_resolve(FemuCtrl *n, Error **errp)
{
    if (!n->ocp) {
        if (n->ocp_profile) {
            error_setg(errp, "ocp_profile needs ocp=on");
            return false;
        }
        return true;
    }
    if (n->ocp_profile) {
        if (strlen(n->ocp_profile) != NVME_OCP_PROFILE_LEN ||
            strspn(n->ocp_profile, "AB") != NVME_OCP_PROFILE_LEN) {
            error_setg(errp, "ocp_profile must be %d letters, each A or B "
                       "(DP-CFG-1 to DP-CFG-%d)", NVME_OCP_PROFILE_LEN,
                       NVME_OCP_PROFILE_LEN);
            return false;
        }
    }
    /*
     * DP-CFG-1 B: the factory sector size is 512 bytes, and NSM-3 puts it
     * in LBA format 0, so namespaces boot in format 0. FEMU lists 512 bytes
     * first, so A (4096 bytes in format 0) is not possible yet.
     */
    if (n->lba_index != 0) {
        error_setg(errp, "ocp needs lba_index 0: the factory sector size is "
                   "LBA format 0 (DP-CFG-1 B, NSM-3)");
        return false;
    }
    /* the A choices that need a function FEMU does not have yet */
    static const struct {
        int cfg;
        const char *what;
    } missing[] = {
        { 1, "a 4096-byte LBA format 0" },
        { 4, "NVMe Basic Management" },
        { 11, "in-band Lockdown" },
        { 13, "Max PCIe Interface Configuration (CBh)" },
    };
    for (int i = 0; i < ARRAY_SIZE(missing); i++) {
        if (nvme_ocp_choice(n->ocp_profile, missing[i].cfg) == 'A') {
            error_setg(errp, "ocp_profile DP-CFG-%d A needs %s, which FEMU "
                       "does not support; use B", missing[i].cfg,
                       missing[i].what);
            return false;
        }
    }
    /* DP-CFG-7: B requires Write Uncorrectable, A leaves it optional */
    if (nvme_ocp_choice(n->ocp_profile, 7) == 'B') {
        n->oncs |= NVME_ONCS_WRITE_UNCORR;
    }
    return true;
}

/*
 * The configurations Opal supports: one NoSSD or page-mapped bbssd
 * namespace with no metadata, and no feature with its own path to the
 * media or its own copy of the map. Checked on the resolved namespaces,
 * after namespace_modes; plp, sdc and awupf_lbas need power_loss.
 */
/* C_PIN_MSID and C_PIN_PSID derive from the serial, as a label would */
void femu_opal_pin(FemuOpalPin *pin, const char *tag,
                          const char *serial)
{
    g_autofree char *s = g_strdup_printf("FEMU-%s-%s", tag,
                                         serial ? serial : "");

    pin->len = MIN(strlen(s), FEMU_OPAL_PIN_MAX);
    memcpy(pin->v, s, pin->len);
}

/*
 * Key Per I/O: one KPIO row per namespace (KPIO 4.3.5.2), so 1 to
 * FEMU_OPAL_KPIO_ROWS namespaces, each NoSSD, with no metadata.
 */
static const char *femu_kpio_ns_why(FemuCtrl *n)
{
    if (n->num_namespaces < 1 || n->num_namespaces > FEMU_OPAL_KPIO_ROWS) {
        return "more than 4 namespaces";
    }
    for (uint32_t i = 1; i <= n->num_namespaces; i++) {
        NvmeNamespace *ns = nvme_ns_allocated(n, i);

        if (!ns) {
            return "a namespace that is not allocated";
        }
        if (CSD(n) || ns->femu_mode != FEMU_NOSSD_MODE) {
            return "a mode other than NoSSD";
        }
        if (NVME_ID_NS_MS(ns)) {
            return "metadata or protection information";
        }
    }
    return NULL;
}

bool femu_opal_config_check(FemuCtrl *n, Error **errp)
{
    const char *map = n->bb_params.mapping_scheme;
    NvmeNamespace *ns = nvme_ns_allocated(n, 1);
    const char *why = NULL;

    if (n->kpio && !n->shared_storage) {
        why = femu_kpio_ns_why(n);
    } else if (n->kpio) {
        /* the first controller checked the shared namespaces */
    } else if (n->num_namespaces != 1 || !ns) {
        why = "more than one namespace";
    } else if (n->namespace_modes) {
        why = "namespace_modes";
    }
    if (why) {
        /* the namespace checks above give the reason */
    } else if (CSD(n) || (ns->femu_mode != FEMU_NOSSD_MODE &&
                          ns->femu_mode != FEMU_BBSSD_MODE)) {
        why = "a mode other than NoSSD or bbssd";
    } else if (ns->femu_mode == FEMU_BBSSD_MODE && map &&
               strcmp(map, "page")) {
        why = "a bbssd mapping other than page";
    } else if ((!n->kpio && NVME_ID_NS_MS(ns)) || n->pi) {
        /* kpio checks the metadata of every namespace above */
        why = "metadata or protection information";
    } else if (n->ns_mgmt && !(n->kpio && nvme_ns_shared(n))) {
        /* kpio shares fixed namespaces; it takes no Namespace Management */
        why = "ns_mgmt";
    } else if (n->power_loss || n->durable_at_done) {
        why = "power_loss";
    } else if (!n->kpio && n->sanitize_ns) {
        why = "sanitize_ns";
    } else if (n->ns_wp) {
        why = "ns_wp";
    } else if (n->kpio && n->fused_cw) {
        why = "fused_cw";
    } else if (n->kpio && n->streams) {
        why = "streams";
    }
    if (why) {
        error_setg(errp, "%s does not work with %s yet",
                   n->kpio ? "kpio" : "x-opal", why);
        return false;
    }
    return true;
}

/*
 * A key-value namespace keeps its values in its own arena, so a controller
 * whose namespaces are all key-value needs no data backend. One block
 * namespace among them still needs it.
 */
int femu_all_ns_kv(FemuCtrl *n, bool *all_kv, Error **errp)
{
    g_autofree uint8_t *modes = g_new0(uint8_t, MAX(1, n->num_namespaces));

    if (nvme_resolve_ns_modes(n, modes, errp)) {
        return -1;
    }
    *all_kv = n->num_namespaces > 0;
    for (int i = 0; i < n->num_namespaces; i++) {
        *all_kv &= modes[i] == FEMU_KVSSD_MODE;
    }
    return 0;
}

/*
 * mem_limit covers the modes whose build can refuse an allocation. ZNS
 * and open-channel still abort on one, so a limit refuses them at once.
 */
bool femu_mem_limit_check(FemuCtrl *n, Error **errp)
{
    g_autofree uint8_t *modes = NULL;

    if (!n->mem_limit) {
        return true;
    }
    if (n->cxl_dev) {
        error_setg(errp, "mem_limit is not available with cxl_ssd");
        return false;
    }
    modes = g_new0(uint8_t, MAX(1, n->num_namespaces));
    if (nvme_resolve_ns_modes(n, modes, errp)) {
        return false;
    }
    /* namespaces at boot, or the mode Namespace Management creates */
    for (uint32_t i = 0; i < MAX(1, n->num_namespaces); i++) {
        uint8_t m = n->num_namespaces ? modes[i] : n->femu_mode;

        if (m == FEMU_ZNSSD_MODE || m == FEMU_OCSSD_MODE) {
            error_setg(errp, "mem_limit is not available in %s mode",
                       m == FEMU_ZNSSD_MODE ? "ZNS" : "open-channel");
            return false;
        }
    }
    return true;
}

/*
 * Snapshot the allowed CPUs before the first worker starts. A later CC.EN
 * may create pollers from a vCPU thread with a different affinity.
 */
bool femu_io_cpus_init(FemuCtrl *n, Error **errp)
{
    int node = n->io_numa_node;
#ifdef CONFIG_NUMA
    g_autofree unsigned long *allowed = NULL;
    struct bitmask *cpus;
    unsigned long nbits;
    QemuThread self;
    int ret;
#endif

    g_clear_pointer(&n->io_cpus, g_free);
    n->nr_io_cpus = 0;
    if (node == -1 && n->numa_local_memory) {
        error_setg(errp, "numa_local_memory requires io_numa_node");
        return false;
    }
    if (node == -1) {
        return true;
    }
    if (node < 0) {
        error_setg(errp, "io_numa_node must be -1 or a host NUMA node");
        return false;
    }
#ifdef CONFIG_NUMA
    if (numa_available() < 0 || node > numa_max_node() ||
        !numa_bitmask_isbitset(numa_all_nodes_ptr, node)) {
        error_setg(errp, "io_numa_node=%d is unavailable", node);
        return false;
    }
    qemu_thread_get_self(&self);
    ret = qemu_thread_get_affinity(&self, &allowed, &nbits);
    if (ret) {
        error_setg_errno(errp, ABS(ret),
                         "io_numa_node cannot read CPU affinity");
        return false;
    }
    cpus = numa_allocate_cpumask();
    if (!cpus || numa_node_to_cpus(node, cpus)) {
        if (cpus) {
            numa_free_cpumask(cpus);
        }
        error_setg(errp, "io_numa_node=%d cannot enumerate CPUs", node);
        return false;
    }
    n->io_cpus = g_new(unsigned, MIN(nbits, cpus->size));
    for (unsigned i = 0; i < MIN(nbits, cpus->size); i++) {
        if (test_bit(i, allowed) && numa_bitmask_isbitset(cpus, i)) {
            n->io_cpus[n->nr_io_cpus++] = i;
        }
    }
    numa_free_cpumask(cpus);
    if (!n->nr_io_cpus) {
        error_setg(errp, "io_numa_node=%d has no allowed CPUs", node);
        return false;
    }
    return true;
#else
    error_setg(errp, "io_numa_node requires a NUMA-enabled build");
    return false;
#endif
}

void femu_place_worker(FemuCtrl *n, unsigned worker)
{
    g_autofree unsigned long *mask = NULL;
    QemuThread self;
    unsigned cpu;
    int ret;

    if (!n->nr_io_cpus) {
        return;
    }
    cpu = n->io_cpus[worker % n->nr_io_cpus];
    mask = bitmap_new(cpu + 1);
    set_bit(cpu, mask);
    qemu_thread_get_self(&self);
    ret = qemu_thread_set_affinity(&self, mask, cpu + 1);
    if (ret) {
        warn_report("femu: cannot place worker %u on CPU %u: %s",
                    worker, cpu, strerror(ABS(ret)));
    }
}

bool femu_nand_tiers(FemuCtrl *n, Error **errp)
{
    static const char *const names[] = {
        [SLC] = "slc", [MLC] = "mlc", [TLC] = "tlc", [QLC] = "qlc",
    };
    BbCtrlParams *p = &n->bb_params;
    g_auto(GStrv) parts = NULL;
    uint64_t total = 0;
    int last = 0;

    memset(p->tier_lines, 0, sizeof(p->tier_lines));
    if (!p->nand_tiers) {
        return true;
    }
    if (!BBSSD(n) || n->namespace_modes || n->cxl_ssd ||
        nvme_ns_shared(n) || (n->subsys && n->subsys->params.fdp.enabled) ||
        n->nand_cell_type || n->nand_profile || p->tier_mode ||
        p->wl_spread || n->spare_lines ||
        p->pgs_per_blk > MAX_SUPPORTED_PAGES_PER_BLOCK) {
        error_setg(errp, "nand_tiers needs independent bbssd with at most "
                   "%d pages per block and no namespace_modes, FDP, "
                   "nand_cell_type, nand_profile, tier_mode, wl_spread "
                   "or spare_lines", MAX_SUPPORTED_PAGES_PER_BLOCK);
        return false;
    }
    parts = g_strsplit(p->nand_tiers, "+", -1);
    for (int i = 0; parts[i]; i++) {
        g_auto(GStrv) pair = g_strsplit(parts[i], ":", 2);
        uint64_t count;
        int ft;

        for (ft = last + 1; ft <= QLC; ft++) {
            if (pair[0] && !strcmp(pair[0], names[ft])) {
                break;
            }
        }
        if (ft > QLC || !pair[1] || !g_ascii_isdigit(pair[1][0]) ||
            qemu_strtou64(pair[1], NULL, 10, &count) || !count ||
            count > INT_MAX) {
            error_setg(errp, "nand_tiers expects increasing cell types and "
                       "positive counts, for example slc:16+tlc:240");
            return false;
        }
        p->tier_lines[ft] = count;
        total += count;
        last = ft;
    }
    if (!parts[0] || !parts[1] || total != p->blks_per_pl) {
        error_setg(errp, "nand_tiers needs at least two types totaling "
                   "blks_per_pl (%d)", p->blks_per_pl);
        return false;
    }
    return true;
}

/*
 * Keep the QOM dimensions controller-wide. The capacity checks, FTL,
 * timing tables and queries all use the same namespace-local geometry.
 */
bool femu_partition_nand(FemuCtrl *n, Error **errp)
{
    unsigned groups = n->ns_channel_groups;
    unsigned count = n->num_namespaces;
    BbCtrlParams *p = &n->bb_params;

    if (n->parallel_read_kib &&
        (count < 2 || groups != count || n->plm || n->power_loss ||
         n->events_file || n->streams || n->fused_cw || n->power_states ||
         p->gc_idle_ms)) {
        error_setg(errp, "parallel_read_kib needs at least two private "
                   "channel groups, one per namespace, without plm, "
                   "power_loss, events_file, streams, fused_cw, "
                   "power_states or idle GC");
        return false;
    }
    p->nchs = n->configured_nchs;
    p->luns_per_ch = n->configured_luns;
    if (n->shared_nand_bus && (groups || n->shared_ftl || n->ns_mgmt ||
        nvme_ns_shared(n) || n->csd_params.pause || n->precon_fill_pct)) {
        error_setg(errp, "shared_nand_bus needs static independent FTLs "
                   "without ns_channel_groups, csd_pause or precon_fill_pct");
        return false;
    }
    if (!groups) {
        return true;
    }
    if (!BBSSD(n) || n->ns_mgmt || n->subsys || n->shared_ftl ||
        n->cxl_dev || (n->namespace_modes && *n->namespace_modes)) {
        error_setg(errp, "ns_channel_groups needs static bbssd namespaces "
                   "without namespace_modes, shared_ftl, cxl_ssd or a subsystem");
        return false;
    }
    if (p->nchs > (1 << CH_BITS) || p->luns_per_ch > (1 << LUN_BITS)) {
        error_setg(errp, "ns_channel_groups needs nchs <= %d and "
                   "luns_per_ch <= %d", 1 << CH_BITS, 1 << LUN_BITS);
        return false;
    }
    if (!count || count % groups || p->nchs <= 0 || p->nchs % groups ||
        p->luns_per_ch <= 0 || p->luns_per_ch % (count / groups)) {
        error_setg(errp, "ns_channel_groups must divide namespaces and nchs, "
                   "and namespaces per group must divide luns_per_ch");
        return false;
    }
    p->nchs /= groups;
    p->luns_per_ch /= count / groups;
    return true;
}

/*
 * The takes of mem_limit count only while realize runs. A namespace that
 * Namespace Management creates later takes nothing.
 */
void femu_realize(PCIDevice *pci_dev, Error **errp)
{
    FemuCtrl *n = FEMU(pci_dev);
    Error *local_err = NULL;

    n->budget = (FemuMemBudget) { .limit = n->mem_limit, .active = true };
    femu_realize_steps(pci_dev, &local_err);
    n->budget.active = false;
    if (local_err) {
        /*
         * Inheritance and CXL preparation publish references before the
         * controller has queues. Early refusals bypass the full teardown.
         * Both detach operations check ownership after a later rollback.
         */
        if (n->sriov_is_vf) {
            femu_sriov_detach_vf(n);
        }
        if (n->cxl_dev && n->cxl_ssd && femu_cxl_nvme_ops) {
            femu_cxl_nvme_ops->detach(n);
        }
        error_propagate(errp, local_err);
    }
}
