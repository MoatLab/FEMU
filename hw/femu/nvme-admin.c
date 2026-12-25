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

static uint64_t femu_compute_slow_path_mask(FemuCtrl *n)
{
    uint64_t m = 0;

    if (n->stage_sets) {
        m |= FEMU_SLOW_STAGE_SETS;
    }
    if (n->io_trace) {
        m |= FEMU_SLOW_IO_TRACE;
    }
    if (n->rate) {
        m |= FEMU_SLOW_RATE;
    }
    if (n->pcie_enabled) {
        m |= FEMU_SLOW_PCIE;
    }
    if (n->fw_enabled) {
        m |= FEMU_SLOW_FW;
    }
    if (n->dram_mbps || n->dram_banks) {
        m |= FEMU_SLOW_DRAM;
    }
    if (n->crypto_mbps) {
        m |= FEMU_SLOW_CRYPTO;
    }
    if (n->power_loss) {
        m |= FEMU_SLOW_POWER_LOSS;
    }
    if (n->fused_cw) {
        m |= FEMU_SLOW_FUSED_CW;
    }
    if (n->eol_admit || n->eol_read_only) {
        m |= FEMU_SLOW_EOL;
    }
    if (n->ana) {
        m |= FEMU_SLOW_ANA;
    }
    if (n->reservations) {
        m |= FEMU_SLOW_RESERVATIONS;
    }
    if (n->opal || n->kpio) {
        m |= FEMU_SLOW_OPAL_KPIO;
    }
    if (n->cancel) {
        m |= FEMU_SLOW_CANCEL;
    }
    if (n->ns_wp) {
        m |= FEMU_SLOW_NS_WP;
    }
    if (n->power_states) {
        m |= FEMU_SLOW_POWER_STATES;
    }
    if (n->subsys) {
        m |= FEMU_SLOW_SUBSYS;
    }
    if (n->cxl_dev) {
        m |= FEMU_SLOW_CXL_DEV;
    }
    if (n->meta) {
        m |= FEMU_SLOW_META;
    }
    if (n->persist_file) {
        m |= FEMU_SLOW_PERSIST;
    }
    if (n->sriov_max_vfs || n->sriov_is_vf) {
        m |= FEMU_SLOW_SRIOV;
    }
    if (n->ocp) {
        m |= FEMU_SLOW_OCP;
    }
    if (n->fsched) {
        m |= FEMU_SLOW_FSCHED;
    }
    if (n->sdc) {
        m |= FEMU_SLOW_SDC;
    }
    if (n->err_read_unc_ppm || n->err_write_fail_ppm) {
        m |= FEMU_SLOW_ERR_INJECT;
    }
    if (n->nvme_live_mig) {
        m |= FEMU_SLOW_NVME_MIG;
    }
    if (n->hiops_dsa) {
        m |= FEMU_SLOW_HIOPS_DSA;
    }
    if (n->io_causes) {
        m |= FEMU_SLOW_IO_CAUSES;
    }
    if (n->streams) {
        m |= FEMU_SLOW_STREAMS;
    }
    if (n->plp) {
        m |= FEMU_SLOW_PLP;
    }
    if (nvme_ns_shared(n)) {
        m |= FEMU_SLOW_NS_SHARED;
    }
    return m;
}

/*
 * Scan guest-RAM GPA->HVA sections and refresh fast-path predicates from
 * slow_path_mask. Must run under BQL while pollers are stopped or paused.
 */
static void hiops_rammap_scan(FemuCtrl *n)
{
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    unsigned mdts_shift = 12 + NVME_CAP_MPSMIN(n->bar.cap) + n->mdts;
    uint64_t gpa = 0;
    const uint64_t gpa_max = 1ULL << 46;
    int gaps = 0;
    uint64_t slow;
    bool has_mbe = n->mbe && n->mbe->logical_space;

    n->hiops_nram = 0;
    if (n->hiops_rawmap && !n->migratable && !n->test_fuzz && !tcg_enabled() &&
        has_mbe && n->mbe->mode != FEMU_STORE_HOST_SYNC &&
        pci_device_iommu_address_space(&n->parent_obj) ==
        &address_space_memory) {
        RCU_READ_LOCK_GUARD();
        while (gpa < gpa_max &&
               n->hiops_nram < (int)ARRAY_SIZE(n->hiops_ram)) {
            hwaddr xlat = 0, len = gpa_max - gpa;
            MemoryRegion *mr;

            mr = address_space_translate(as, gpa, &xlat, &len, false,
                                         MEMTXATTRS_UNSPECIFIED);
            if (!len) {
                break;
            }
            if (memory_region_is_ram(mr) && !memory_region_is_ram_device(mr) &&
                !memory_region_is_rom(mr) && !mr->rom_device &&
                !memory_region_has_ram_discard_manager(mr)) {
                n->hiops_ram[n->hiops_nram].gpa_base = gpa;
                n->hiops_ram[n->hiops_nram].size = len;
                n->hiops_ram[n->hiops_nram].hva_base =
                    memory_region_get_ram_ptr(mr) + xlat;
                n->hiops_nram++;
                gaps = 0;
                gpa += len;
            } else {
                if (++gaps > (4 << 10)) {
                    break;
                }
                gpa += MIN(len, 16ULL << 20);
            }
        }
        /* Put the largest guest-RAM section first for a 1st-iteration hit. */
        for (int i = 1; i < n->hiops_nram; i++) {
            struct HiopsRamEnt tmp = n->hiops_ram[i];
            int j = i - 1;

            while (j >= 0 && n->hiops_ram[j].size < tmp.size) {
                n->hiops_ram[j + 1] = n->hiops_ram[j];
                j--;
            }
            n->hiops_ram[j + 1] = tmp;
        }
    }

    slow = femu_compute_slow_path_mask(n);
    n->slow_path_mask = slow;
    n->mdts_max_bytes = (n->mdts && mdts_shift < 64) ?
                        (UINT64_C(1) << mdts_shift) : UINT64_MAX;
    n->fast_skip_clock_cfg = NOSSD(n) && n->hiops_inline &&
                             !(slow & (FEMU_SLOW_OBS_MASK |
                                       FEMU_SLOW_TIMING_MASK));
    n->fast_batch_clock_cfg = !(slow & FEMU_SLOW_OBS_MASK);
    n->fast_nossd_cfg = n->fast_skip_clock_cfg && n->hiops_nram > 0 &&
                        has_mbe && !(slow & FEMU_SLOW_COMMON_MASK);
    n->fast_bbssd_cfg = BBSSD(n) && n->fast_batch_clock_cfg &&
                        n->hiops_nram > 0 && has_mbe &&
                        !(slow & (FEMU_SLOW_COMMON_MASK |
                                  FEMU_SLOW_TIMING_MASK |
                                  FEMU_SLOW_BBSSD_ONLY_MASK));
    n->fast_cpl_cfg = !(slow & (FEMU_SLOW_STAGE_SETS | FEMU_SLOW_FUSED_CW |
                                FEMU_SLOW_TIMING_MASK | FEMU_SLOW_CANCEL |
                                FEMU_SLOW_CXL_DEV | FEMU_SLOW_HIOPS_DSA |
                                FEMU_SLOW_RESERVATIONS | FEMU_SLOW_OCP)) &&
                      n->cqe_size == sizeof(NvmeCqe);
    /*
     * Inline FTL steps need the same isolation the domain workers have,
     * and no controller-wide state that only the FTL thread may touch:
     * the power broker, power states, end-of-life credits, SR-IOV, and
     * the idle work the FTL thread runs over every namespace.
     */
    n->ftl_inline_cfg = n->ftl_inline && n->n_ftl_workers > 1 &&
                        n->ns_ftl_spin && !n->device_mw &&
                        !n->power_states && !n->eol_admit &&
                        !n->sriov_max_vfs && !n->sriov_is_vf &&
                        !n->tier_idle && !n->gc_idle && !n->buffer_bg &&
                        !n->oneshot_idle && !n->tier_upkeep &&
                        !n->durable_at_done && !n->plm;
}

static void hiops_mem_region_add(MemoryListener *listener,
                                 MemoryRegionSection *section)
{
    FemuCtrl *n = container_of(listener, FemuCtrl, hiops_mem_listener);

    if (!n->hiops_listener_registered) {
        return;
    }
    if (memory_region_is_ram(section->mr) &&
        !memory_region_is_ram_device(section->mr) &&
        !memory_region_is_rom(section->mr) &&
        !section->mr->rom_device &&
        !memory_region_has_ram_discard_manager(section->mr)) {
        n->hiops_ram_dirty = true;
    }
}

static void hiops_mem_region_del(MemoryListener *listener,
                                 MemoryRegionSection *section)
{
    FemuCtrl *n = container_of(listener, FemuCtrl, hiops_mem_listener);

    if (!n->hiops_listener_registered || !n->hiops_nram) {
        return;
    }
    if (memory_region_is_ram(section->mr)) {
        bool resume = nvme_pause_pollers(n);

        n->hiops_nram = 0;
        n->fast_nossd_cfg = false;
        n->fast_bbssd_cfg = false;
        n->hiops_ram_dirty = true;
        nvme_resume_pollers(n, resume);
    }
}

static void hiops_mem_commit(MemoryListener *listener)
{
    FemuCtrl *n = container_of(listener, FemuCtrl, hiops_mem_listener);

    if (!n->hiops_listener_registered || !n->hiops_ram_dirty) {
        return;
    }
    if (n->dataplane_started) {
        bool resume = nvme_pause_pollers(n);

        n->hiops_ram_dirty = false;
        hiops_rammap_scan(n);
        nvme_resume_pollers(n, resume);
    }
    /*
     * If pollers are currently paused, keep hiops_ram_dirty=true so
     * nvme_resume_controller() rescans before pollers re-enter the fast path.
     */
}

void hiops_rammap_rescan(FemuCtrl *n)
{
    hiops_rammap_scan(n);
}

void hiops_rammap_build(FemuCtrl *n)
{
    hiops_rammap_scan(n);
    if (n->hiops_nram > 0 && !n->hiops_listener_registered) {
        n->hiops_mem_listener = (MemoryListener) {
            .name = "femu-hiops-ram",
            .region_add = hiops_mem_region_add,
            .region_del = hiops_mem_region_del,
            .commit = hiops_mem_commit,
        };
        memory_listener_register(&n->hiops_mem_listener,
                                 pci_get_address_space(&n->parent_obj));
        n->hiops_ram_dirty = false;
        n->hiops_listener_registered = true;
    }
}

void hiops_rammap_teardown(FemuCtrl *n)
{
    if (n->hiops_listener_registered) {
        n->hiops_listener_registered = false;
        n->hiops_ram_dirty = false;
        memory_listener_unregister(&n->hiops_mem_listener);
    }
    n->hiops_nram = 0;
    n->fast_nossd_cfg = false;
    n->fast_bbssd_cfg = false;
}

/*
 * Which features the controller answers, and what a host may do with each.
 * Nothing is saveable: there is no persistent store behind Set Features, so
 * Select = Saved reads the defaults, as it does in hw/nvme.
 */
static const bool nvme_feature_support[NVME_FID_MAX] = {
    [NVME_ARBITRATION]              = true,
    [NVME_POWER_MANAGEMENT]         = true,
    [NVME_LBA_RANGE_TYPE]           = true,
    [NVME_TEMPERATURE_THRESHOLD]    = true,
    [NVME_ERROR_RECOVERY]           = true,
    [NVME_VOLATILE_WRITE_CACHE]     = true,
    [NVME_NUMBER_OF_QUEUES]         = true,
    [NVME_INTERRUPT_COALESCING]     = true,
    [NVME_INTERRUPT_VECTOR_CONF]    = true,
    [NVME_WRITE_ATOMICITY]          = true,
    [NVME_ASYNCHRONOUS_EVENT_CONF]  = true,
    [NVME_FDP_MODE]                 = true,
    [NVME_FDP_EVENTS]               = true,
    [NVME_POWER_MEAS]               = true,
    [NVME_POWER_LIMIT]              = true,
    [NVME_NS_WRITE_PROTECT]         = true,
    [NVME_KV_FEAT_CONFIG]           = true,
    [NVME_COMMAND_SET_PROFILE]      = true,
    [NVME_SOFTWARE_PROGRESS_MARKER] = true,
    [NVME_HOST_BEHAVIOR_SUPPORT]    = true,
    [NVME_LBA_STATUS_ATTR]          = true,
    [NVME_TIMESTAMP]                = true,
    [NVME_HOST_MEM_BUFFER]          = true,
    [NVME_SPINUP_CONTROL]           = true,
    [NVME_READ_RECOVERY]            = true,
    [NVME_PLM_CONFIG]               = true,
    [NVME_PLM_WINDOW]               = true,
    [NVME_HCTM]                     = true,
    [NVME_OCP_DSSD_AEN_CONFIG]      = true,
    [NVME_OCP_LATENCY_MONITOR]      = true,
    [NVME_OCP_DSSD_POWER_STATE]     = true,
    [NVME_OCP_EVENT_INJECTION]      = true,
    [NVME_OCP_CLEAR_PCIE_ERRORS]    = true,
    [NVME_OCP_PLP_FAIL_MODE]        = true,
    [NVME_OCP_PLP_HEALTH_INTERVAL]  = true,
    [NVME_OCP_TELEMETRY_PROFILE]    = true,
    [NVME_OCP_IDLE_WAKE_UP]         = true,
    [NVME_HOST_IDENTIFIER]          = true,
    [NVME_AUTO_PST]                 = true,
    [NVME_RESV_NOTIFY_MASK]         = true,
    [NVME_RESV_PERSISTENCE]         = true,
};

static const uint32_t nvme_feature_cap[NVME_FID_MAX] = {
    [NVME_ARBITRATION]              = NVME_FEAT_CAP_CHANGE,
    [NVME_POWER_MANAGEMENT]         = NVME_FEAT_CAP_CHANGE,
    [NVME_LBA_RANGE_TYPE]           = NVME_FEAT_CAP_CHANGE | NVME_FEAT_CAP_NS,
    [NVME_TEMPERATURE_THRESHOLD]    = NVME_FEAT_CAP_CHANGE,
    [NVME_ERROR_RECOVERY]           = NVME_FEAT_CAP_CHANGE | NVME_FEAT_CAP_NS,
    [NVME_VOLATILE_WRITE_CACHE]     = NVME_FEAT_CAP_CHANGE,
    [NVME_COMMAND_SET_PROFILE]      = NVME_FEAT_CAP_CHANGE,
    [NVME_NUMBER_OF_QUEUES]         = NVME_FEAT_CAP_CHANGE,
    [NVME_INTERRUPT_COALESCING]     = NVME_FEAT_CAP_CHANGE,
    [NVME_INTERRUPT_VECTOR_CONF]    = NVME_FEAT_CAP_CHANGE,
    [NVME_WRITE_ATOMICITY]          = NVME_FEAT_CAP_CHANGE,
    [NVME_HOST_BEHAVIOR_SUPPORT]    = NVME_FEAT_CAP_CHANGE,
    [NVME_LBA_STATUS_ATTR]          = NVME_FEAT_CAP_CHANGE,
    [NVME_TIMESTAMP]                = NVME_FEAT_CAP_CHANGE,
    [NVME_HOST_MEM_BUFFER]          = NVME_FEAT_CAP_CHANGE,
    [NVME_HCTM]                     = NVME_FEAT_CAP_CHANGE,
    [NVME_HOST_IDENTIFIER]          = NVME_FEAT_CAP_CHANGE,
    [NVME_AUTO_PST]                 = NVME_FEAT_CAP_CHANGE,
    [NVME_RESV_NOTIFY_MASK]         = NVME_FEAT_CAP_CHANGE | NVME_FEAT_CAP_NS,
    [NVME_RESV_PERSISTENCE]         = NVME_FEAT_CAP_CHANGE | NVME_FEAT_CAP_NS,
    [NVME_ASYNCHRONOUS_EVENT_CONF]  = NVME_FEAT_CAP_CHANGE,
    [NVME_POWER_MEAS]               = NVME_FEAT_CAP_CHANGE,
    [NVME_POWER_LIMIT]              = NVME_FEAT_CAP_SAVE | NVME_FEAT_CAP_CHANGE,
    [NVME_NS_WRITE_PROTECT]         = NVME_FEAT_CAP_NS | NVME_FEAT_CAP_CHANGE,
    /* configured at realize, which makes it the saved value as well */
    [NVME_FDP_MODE]                 = NVME_FEAT_CAP_SAVE | NVME_FEAT_CAP_CHANGE,
    [NVME_FDP_EVENTS]               = NVME_FEAT_CAP_SAVE | NVME_FEAT_CAP_CHANGE,
    [NVME_KV_FEAT_CONFIG]           = NVME_FEAT_CAP_CHANGE | NVME_FEAT_CAP_NS,
    [NVME_SOFTWARE_PROGRESS_MARKER] = NVME_FEAT_CAP_CHANGE,
    /* OCP GETF-5: changeable, controller scope, not saveable */
    [NVME_OCP_DSSD_AEN_CONFIG]      = NVME_FEAT_CAP_CHANGE,
    /* OCP GETF-5: changeable, saveable, controller scope */
    [NVME_OCP_LATENCY_MONITOR]      = NVME_FEAT_CAP_CHANGE |
                                      NVME_FEAT_CAP_SAVE,
    /* OCP GDSSDPS-2: changeable, saveable, NVM subsystem scope */
    [NVME_OCP_DSSD_POWER_STATE]     = NVME_FEAT_CAP_CHANGE |
                                      NVME_FEAT_CAP_SAVE,
    /*
     * OCP 4.15: C3h is not saveable; the others are saveable values.
     * C2h exists with DP-CFG-6 A only; DP-CFG-13 prohibits CBh.
     */
    [NVME_OCP_PLP_FAIL_MODE]        = NVME_FEAT_CAP_CHANGE |
                                      NVME_FEAT_CAP_SAVE,
    [NVME_OCP_CLEAR_PCIE_ERRORS]    = NVME_FEAT_CAP_CHANGE,
    /* Read Recovery Level: changeable, not saveable here */
    [NVME_READ_RECOVERY]            = NVME_FEAT_CAP_CHANGE,
    /* PLM Config and Window: not kept over a reset (Figure 403) */
    [NVME_PLM_CONFIG]               = NVME_FEAT_CAP_CHANGE,
    [NVME_PLM_WINDOW]               = NVME_FEAT_CAP_CHANGE,
    /* SERRI-10: Event Injection is not saveable */
    [NVME_OCP_EVENT_INJECTION]      = NVME_FEAT_CAP_CHANGE,
    [NVME_OCP_PLP_HEALTH_INTERVAL]  = NVME_FEAT_CAP_CHANGE |
                                      NVME_FEAT_CAP_SAVE,
    [NVME_OCP_TELEMETRY_PROFILE]    = NVME_FEAT_CAP_CHANGE |
                                      NVME_FEAT_CAP_SAVE,
    [NVME_OCP_IDLE_WAKE_UP]         = NVME_FEAT_CAP_CHANGE |
                                      NVME_FEAT_CAP_SAVE,
};

/*
 * OCP 2.7 features that hold one value (4.15.13 to 4.15.22): the Set
 * Features CDW11 bits that carry it, where Get Features returns it, and
 * the factory default in that layout.
 *
 *   C2h  set 31:30 -> get 2:0    PLP failure mode, 1 ROM to 3 normal
 *   C6h  set 31:16 -> get 15:0   PLP health check interval, minutes
 *   C8h  set  7:0  -> get 7:0    telemetry profile, saved always
 *   CAh  set 15:0  -> get 15:0   idle wake up time, ms
 */
static const NvmeOcpValFeat nvme_ocp_val_feats[] = {
    { NVME_OCP_PLP_FAIL_MODE,       30, 0x3,    1 },
    { NVME_OCP_PLP_HEALTH_INTERVAL, 16, 0xffff, 0 },
    { NVME_OCP_TELEMETRY_PROFILE,    0, 0xff,   0 },
    { NVME_OCP_IDLE_WAKE_UP,         0, 0xffff, 0 },
};

const NvmeOcpValFeat *nvme_ocp_val_feat(uint8_t fid)
{
    for (int i = 0; i < ARRAY_SIZE(nvme_ocp_val_feats); i++) {
        if (nvme_ocp_val_feats[i].fid == fid) {
            return &nvme_ocp_val_feats[i];
        }
    }
    return NULL;
}

/* the OCP features of NVM subsystem scope (OCP 4.15, the feature table) */
bool nvme_ocp_subsys_fid(uint8_t fid)
{
    return fid == NVME_OCP_DSSD_POWER_STATE ||
           fid == NVME_OCP_EVENT_INJECTION || nvme_ocp_val_feat(fid);
}

/*
 * The factory value: plp_fail_mode picks C2h's (ROWTM-1 makes it ROM), and
 * with plp the check runs every 15 minutes (PLP-7).
 */
uint32_t nvme_ocp_val_def(FemuCtrl *n, const NvmeOcpValFeat *f)
{
    if (f->fid == NVME_OCP_PLP_FAIL_MODE) {
        return n->plp_mode_def;
    }
    if (f->fid == NVME_OCP_PLP_HEALTH_INTERVAL && n->plp) {
        return 15;
    }
    return f->def;
}

/* back to the factory defaults: realize; a reset restores the saved ones */
void nvme_ocp_val_init(FemuCtrl *n)
{
    for (int i = 0; i < ARRAY_SIZE(nvme_ocp_val_feats); i++) {
        const NvmeOcpValFeat *f = &nvme_ocp_val_feats[i];

        n->ocp_val[f->fid - 0xc0] = nvme_ocp_val_def(n, f);
        n->ocp_val_saved[f->fid - 0xc0] = nvme_ocp_val_def(n, f);
    }
}

void nvme_ocp_val_reset(FemuCtrl *n)
{
    memcpy(n->ocp_val, n->ocp_val_saved, sizeof(n->ocp_val));
}

/*
 * Set Features for a value feature: reserved bits are an invalid field.
 * C8h is saved as if SV were set (TEL-CFG-SF-10).
 */
uint16_t nvme_ocp_val_set(FemuCtrl *n, const NvmeOcpValFeat *f,
                                 uint32_t dw11, bool save)
{
    uint32_t v = (dw11 >> f->shift) & f->mask;

    /* C2h: 00b is reserved (SROWTM-13) */
    if ((dw11 & ~(f->mask << f->shift)) ||
        (f->fid == NVME_OCP_PLP_FAIL_MODE && !v)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    n->ocp_val[f->fid - 0xc0] = v;
    if (save || f->fid == NVME_OCP_TELEMETRY_PROFILE) {
        n->ocp_val_saved[f->fid - 0xc0] = v;
    }
    return NVME_SUCCESS;
}

/* the capabilities of @fid here: with ocp, Power Management saves (PWR-5) */
uint32_t nvme_feat_cap(FemuCtrl *n, uint8_t fid)
{
    if (fid == NVME_POWER_MANAGEMENT && n->ocp) {
        return nvme_feature_cap[fid] | NVME_FEAT_CAP_SAVE;
    }
    return nvme_feature_cap[fid];
}

/*
 * Base 2.1, Figures 195 and 385. NSID and PH select a reclaim unit
 * handle for FDP Events. This routing need does not set NSSPEC.
 */
bool nvme_feat_uses_nsid(FemuCtrl *n, uint8_t fid)
{
    return fid == NVME_FDP_EVENTS || (nvme_feat_cap(n, fid) & NVME_FEAT_CAP_NS);
}

/*
 * Whether the controller answers Get and Set Features for @fid: the table says
 * which identifiers are implemented, and some only exist alongside what they
 * configure. Both commands and the FID Supported and Effects log ask here, so
 * the log cannot claim a feature the commands refuse.
 */
/*
 * OCP UUID-2 and UUID-3: with ocp=on, Get and Set Features take a UUID
 * index. Index 0 or 1 (the OCP UUID) reaches the OCP features; the FEMU
 * UUID (index 2) has no features, and an index past the list is invalid.
 * With ocp off there is no UUID selection, and the index is ignored.
 */
bool nvme_feature_uidx_ok(FemuCtrl *n, NvmeCmd *cmd, uint8_t fid)
{
    uint8_t uidx = le32_to_cpu(cmd->cdw14) & 0x7f;

    /* Host Memory Buffer: CDW14 holds the descriptor list address */
    if (fid == NVME_HOST_MEM_BUFFER) {
        return true;
    }

    if (!n->ocp || !uidx) {
        return true;
    }
    return uidx == 1 && fid >= 0xc0 && fid <= 0xcb;
}

/*
 * Host Memory Buffer (Base 2.3, 5.2.26.2.4). With hmb_mb the controller
 * is DRAM-less: while the host has the buffer enabled, the mapping table
 * lives there, and a lookup costs one PCIe round trip (hmb_ns) instead of
 * translation page reads. The buffer must hold HMMIN, the whole table.
 *
 *   Set 0Dh EHM=1, HSIZE, descriptor list --> hmb_active, lookups in host
 *   Set 0Dh EHM=0, or a reset              --> lookups through the CMT
 */
#define NVME_HMB_MAX_DESC 4096

uint16_t nvme_hmb_set(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint32_t hsize = le32_to_cpu(cmd->cdw12);
    uint64_t dla = (uint64_t)le32_to_cpu(cmd->cdw14) << 32 |
                   (le32_to_cpu(cmd->cdw13) & ~0xfu);
    uint32_t dlec = le32_to_cpu(cmd->cdw15);
    uint64_t mps = 1ull << (12 + NVME_CC_MPS(n->bar.cc));
    uint64_t total = 0;
    g_autofree uint8_t *list = NULL;

    /* HMNARE needs CTRATT.HMBR, which FEMU leaves clear; bits 31:3 reserved */
    if (dw11 & ~0x3u) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!(dw11 & 0x1)) {
        /*
         * Disabling a disabled buffer succeeds and does nothing. Otherwise
         * the FTL thread takes the table back at its next request.
         */
        femu_hmb_off(n);
        return NVME_SUCCESS;
    }
    if (qatomic_read(&n->hmb_active)) {
        return NVME_CMD_SEQ_ERROR;
    }
    if (!dlec || dlec > NVME_HMB_MAX_DESC) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    list = g_malloc((size_t)dlec * 16);
    /* memory only: a list address on a device's registers reads nothing */
    if (femu_dma_read(n, dla, list, (size_t)dlec * 16)) {
        return NVME_DATA_TRAS_ERROR;
    }
    for (uint32_t i = 0; i < dlec; i++) {
        uint64_t badd = ldq_le_p(list + i * 16);
        uint32_t bsize = ldl_le_p(list + i * 16 + 8);

        /* a descriptor of size 0 is ignored (Figure 482) */
        if (!bsize) {
            continue;
        }
        if (badd & (mps - 1)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        total += bsize;
    }
    /* the descriptors hold HSIZE pages, and HSIZE holds HMMIN */
    if (total != hsize || (uint64_t)hsize * mps <
        (uint64_t)le32_to_cpu(n->id_ctrl.hmmin) * 4096) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    n->hmb_hsize = hsize;
    n->hmb_dla = dla;
    n->hmb_dlec = dlec;
    qatomic_set(&n->hmb_active, true);
    return NVME_SUCCESS;
}

/*
 * Get Features 0Dh: EHM in Dword 0, the attributes (Figure 484) as data.
 * The default (and saved, as nothing is saveable) is a disabled buffer.
 */
uint16_t nvme_hmb_get(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe,
                             bool current)
{
    uint8_t attr[4096] = { 0 };

    if (current) {
        stl_le_p(attr, n->hmb_hsize);
        stl_le_p(attr + 4, (uint32_t)n->hmb_dla);
        stl_le_p(attr + 8, (uint32_t)(n->hmb_dla >> 32));
        stl_le_p(attr + 12, n->hmb_dlec);
    }
    cqe->n.result = cpu_to_le32(current && qatomic_read(&n->hmb_active));
    return dma_read_prp(n, attr, sizeof(attr), le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

bool nvme_fid_supported(FemuCtrl *n, uint8_t fid)
{
    if (!nvme_feature_support[fid]) {
        return false;
    }

    switch (fid) {
    case NVME_VOLATILE_WRITE_CACHE:
        return n->vwc;
    case NVME_FDP_MODE:
    case NVME_FDP_EVENTS:
        /*
         * FDP is fixed at realize, so a subsystem with FDP off has no FDP
         * capability (CTRATT.FDPS clear) and no FDP features.
         */
        return n->subsys && n->subsys->endgrp.fdp.enabled;
    case NVME_HCTM:
        return femu_hctm_supported(n);
    case NVME_POWER_MEAS:
        return n->power_meas;
    case NVME_POWER_LIMIT:
        return n->power_limit;
    case NVME_NS_WRITE_PROTECT:
        return n->ns_wp;
    case NVME_HOST_IDENTIFIER:
    case NVME_RESV_NOTIFY_MASK:
    case NVME_RESV_PERSISTENCE:
        return n->reservations;
    case NVME_AUTO_PST:
        return n->power_states;
    case NVME_HOST_MEM_BUFFER:
        return n->hmb_mb != 0;
    case NVME_READ_RECOVERY:
        return n->rrl;
    case NVME_PLM_CONFIG:
    case NVME_PLM_WINDOW:
        return n->plm;
    case NVME_LBA_STATUS_ATTR:
        return nvme_admin_effects(n, NVME_ADM_CMD_GET_LBA_STATUS);
    case NVME_SPINUP_CONTROL:
        /* mandatory with rotational media (Base 2.1, 8.1.23), and only then */
        return nvme_subsys_rotational(n->subsys);
    case NVME_OCP_DSSD_AEN_CONFIG:
    case NVME_OCP_LATENCY_MONITOR:
    case NVME_OCP_DSSD_POWER_STATE:
    case NVME_OCP_EVENT_INJECTION:
    case NVME_OCP_CLEAR_PCIE_ERRORS:
    case NVME_OCP_PLP_HEALTH_INTERVAL:
    case NVME_OCP_TELEMETRY_PROFILE:
    case NVME_OCP_IDLE_WAKE_UP:
        return n->ocp;
    case NVME_OCP_PLP_FAIL_MODE:
        return n->ocp && nvme_ocp_choice(n->ocp_profile, 6) == 'A';
    case NVME_KV_FEAT_CONFIG:
        for (int i = 0; n->namespaces && i < n->namespace_limit; i++) {
            if (n->namespaces[i].allocated && NS_KVSSD(&n->namespaces[i])) {
                return true;
            }
        }
        return false;
    default:
        return true;
    }
}

static uint16_t nvme_del_sq(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeDeleteQ *c = (NvmeDeleteQ *)cmd;
    NvmeRequest *req, *next;
    NvmeSQueue *sq;
    NvmeCQueue *cq;
    uint16_t qid = le16_to_cpu(c->qid);
    bool resume;

    if (!qid || nvme_check_sqid(n, qid)) {
        return NVME_INVALID_QID | NVME_DNR;
    }

    sq = n->sq[qid];

    /*
     * Stop the dataplane before taking the queue apart. The request array
     * about to be freed is reachable from the rings and from the poller's
     * pending completions, and the FTL thread may be holding one of its
     * requests right now.
     */
    resume = nvme_pause_pollers(n);
    if (!nvme_check_cqid(n, sq->cqid)) {
        cq = n->cq[sq->cqid];
        QTAILQ_REMOVE(&cq->sq_list, sq, entry);

        nvme_post_cqes_io(cq);
        QTAILQ_FOREACH_SAFE(req, &cq->req_list, entry, next) {
            if (req->sq == sq) {
                QTAILQ_REMOVE(&cq->req_list, req, entry);
                QTAILQ_INSERT_TAIL(&sq->req_list, req, entry);
            }
        }
    }

    /* a hung or parked command of the queue is in no ring */
    if (unlikely(n->fsched)) {
        femu_fsched_reclaim(n, sq, FEMU_FS_WHY_SQ_DELETED);
    }
    nvme_drain_sq(n, sq);
    nvme_free_sq(sq, n);
    nvme_resume_pollers(n, resume);

    return NVME_SUCCESS;
}

static uint16_t nvme_create_sq(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeSQueue *sq;
    NvmeCreateSq *c = (NvmeCreateSq *)cmd;

    uint16_t cqid = le16_to_cpu(c->cqid);
    uint16_t sqid = le16_to_cpu(c->sqid);
    uint16_t qsize = le16_to_cpu(c->qsize);
    uint16_t qflags = le16_to_cpu(c->sq_flags);
    uint64_t prp1 = le64_to_cpu(c->prp1);

    if (!cqid || nvme_check_cqid(n, cqid)) {
        return NVME_INVALID_CQID | NVME_DNR;
    }
    /*
     * n->sq is sized nr_io_queues + 1. nvme_check_sqid() returns nonzero both
     * for an out-of-range id and for an id with no live queue, so it cannot by
     * itself reject an out-of-range id here; bound sqid explicitly before it is
     * used to index n->sq in nvme_init_sq().
     */
    if (!sqid || sqid > n->nr_io_queues || !nvme_check_sqid(n, sqid)) {
        return NVME_INVALID_QID | NVME_DNR;
    }
    if (n->sriov_is_vf) {
        FemuSriovSecState *sec = femu_sriov_vf_sec(n);

        if (!sec || sec->nvq < 2 || sqid >= sec->nvq) {
            return NVME_INVALID_QID | NVME_DNR;
        }
    }
    /* also before the host has set the entry size (Base 2.3, Figure 510) */
    if (!qsize || qsize > NVME_CAP_MQES(n->bar.cap) ||
        !NVME_CC_IOSQES(n->bar.cc)) {
        return NVME_MAX_QSIZE_EXCEEDED | NVME_DNR;
    }
    if (!prp1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* the ring or its list starts on a page (Base 2.3, Figure 506) */
    if (prp1 & (n->page_size - 1)) {
        return NVME_INVALID_PRP_OFFSET | NVME_DNR;
    }
    if (!(NVME_SQ_FLAGS_PC(qflags)) && NVME_CAP_CQR(n->bar.cap)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    sq = qemu_memalign(64, sizeof(*sq));
    memset(sq, 0, sizeof(*sq));
    if (nvme_init_sq(sq, n, prp1, sqid, cqid, qsize + 1,
                NVME_SQ_FLAGS_QPRIO(qflags),
                NVME_SQ_FLAGS_PC(qflags))) {
        qemu_vfree(sq);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    nvme_wake_all_pollers(n, true);
    return NVME_SUCCESS;
}

static uint16_t nvme_create_cq(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeCQueue *cq;
    NvmeCreateCq *c = (NvmeCreateCq *)cmd;
    uint16_t cqid = le16_to_cpu(c->cqid);
    uint16_t vector = le16_to_cpu(c->irq_vector);
    uint16_t qsize = le16_to_cpu(c->qsize);
    uint16_t qflags = le16_to_cpu(c->cq_flags);
    uint64_t prp1 = le64_to_cpu(c->prp1);

    /*
     * Bound cqid before it indexes n->cq (sized nr_io_queues + 1); see the
     * matching note in nvme_create_sq(). nvme_check_cqid() returns 0 when the
     * queue already exists, so this also rejects a duplicate identifier, and
     * the slot is guaranteed free below.
     */
    if (!cqid || cqid > n->nr_io_queues || !nvme_check_cqid(n, cqid)) {
        return NVME_INVALID_QID | NVME_DNR;
    }
    if (n->sriov_is_vf) {
        FemuSriovSecState *sec = femu_sriov_vf_sec(n);

        if (!sec || sec->nvq < 2 || cqid >= sec->nvq) {
            return NVME_INVALID_QID | NVME_DNR;
        }
        if (vector >= sec->nvi) {
            return NVME_INVALID_IRQ_VECTOR | NVME_DNR;
        }
    }
    if (!qsize || qsize > NVME_CAP_MQES(n->bar.cap) ||
        !NVME_CC_IOCQES(n->bar.cc)) {
        return NVME_MAX_QSIZE_EXCEEDED | NVME_DNR;
    }
    if (!prp1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (prp1 & (n->page_size - 1)) {
        return NVME_INVALID_PRP_OFFSET | NVME_DNR;
    }
    if (vector > n->nr_io_queues) {
        return NVME_INVALID_IRQ_VECTOR | NVME_DNR;
    }
    /*
     * MSI is limited to the number of vectors the guest has enabled (at most
     * 32). If MSI is active, a completion-queue vector at or beyond that count
     * has no MSI vector and would make msi_notify() assert when the queue
     * fires; reject it as an invalid interrupt vector instead.
     */
    if (msi_enabled(&n->parent_obj) &&
        vector >= msi_nr_vectors_allocated(&n->parent_obj)) {
        return NVME_INVALID_IRQ_VECTOR | NVME_DNR;
    }
    if (msix_enabled(&n->parent_obj) &&
        vector >= msix_nr_vectors_allocated(&n->parent_obj)) {
        return NVME_INVALID_IRQ_VECTOR | NVME_DNR;
    }
    if (!(NVME_CQ_FLAGS_PC(qflags)) && NVME_CAP_CQR(n->bar.cap)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    cq = qemu_memalign(64, sizeof(*cq));
    assert(cq != NULL);
    memset(cq, 0, sizeof(*cq));
    if (nvme_init_cq(cq, n, prp1, cqid, vector, qsize + 1,
                     NVME_CQ_FLAGS_IEN(qflags), NVME_CQ_FLAGS_PC(qflags))) {
        qemu_vfree(cq);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /*
     * A failure here means no interrupt route of its own: without KVM there is
     * none to take, and the completion path then notifies through MSI-X
     * directly. The queue is still usable, so the command is not refused.
     */
    nvme_setup_virq(n, cq);

    assert(cq->is_active == false);
    cq->is_active = true;

    return NVME_SUCCESS;
}

static uint16_t nvme_del_cq(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeDeleteQ *c = (NvmeDeleteQ *)cmd;
    NvmeCQueue *cq;
    uint16_t qid = le16_to_cpu(c->qid);
    bool resume;

    if (!qid || nvme_check_cqid(n, qid)) {
        return NVME_INVALID_QID | NVME_DNR;
    }

    cq = n->cq[qid];
    assert(cq->is_active == true);
    /* refused while a submission queue still uses it, and then left as it was */
    if (!QTAILQ_EMPTY(&cq->sq_list)) {
        return NVME_INVALID_QUEUE_DEL;
    }
    /*
     * The pollers reach this queue through n->cq[], so take the dataplane down
     * before it goes, exactly as deleting a submission queue does. Without it
     * a poller can load the pointer and read through it after the free.
     */
    resume = nvme_pause_pollers(n);
    cq->is_active = false;
    nvme_free_cq(cq, n);
    nvme_resume_pollers(n, resume);

    return NVME_SUCCESS;
}

/*
 * The slots of each request ring of a poller. A request is one of the
 * objects of a submission queue, and it is in one place at a time, so a
 * ring that holds the objects of all queues of a poller is never full:
 *
 *   queues of a poller  <=  ceil(queues / pollers)
 *   objects of a queue  <=  entries + 1           (QSIZE <= MQES)
 *   slots  =  pow2ceil(product + 1), a ring keeps one slot empty
 *
 * FEMU_MAX_INF_REQS is the least, so a default device keeps its rings.
 */
static uint32_t nvme_ring_slots(FemuCtrl *n)
{
    uint64_t sqs = 1 + (n->nr_io_queues - 1) / n->nr_pollers;
    uint64_t reqs = sqs * ((uint64_t)n->max_q_ents + 1);

    /* qtest only: a small ring that the queues can fill, 4 to 65536 */
    if (n->test_ring_slots) {
        return pow2ceil(MIN(MAX(n->test_ring_slots, 4), FEMU_MAX_INF_REQS));
    }
    return MAX((uint64_t)FEMU_MAX_INF_REQS, pow2ceil(reqs + 1));
}

static void nvme_init_poller(FemuCtrl *n)
{
    uint32_t slots;
    int i;

    /*
     * M:N poller<->queue mapping. With multipoller enabled, spawn
     * nr_pollers = ceil(nr_io_queues / poller_ratio) threads; each poller
     * sweeps a round-robin shard of the queues (see nvme_poller). ratio == 1
     * (the default) gives nr_pollers == nr_io_queues, i.e. one poller per
     * queue -- bit-identical to the original 1:1 behavior. ratio > 1 trades
     * fewer busy-spinning poller threads (less core oversubscription) for more
     * queues per poller.
     */
    if (n->multipoller_enabled) {
        uint32_t r = n->poller_ratio ? n->poller_ratio : 1;
        /* ceil(queues / r) with no overflow; realize checks wrr with it */
        n->nr_pollers = n->nr_io_queues ? 1 + (n->nr_io_queues - 1) / r : 1;
    } else {
        n->nr_pollers = 1;
    }

    /*
     * Vector i belongs to poller i % nr_pollers (zero is the last).
     * Pack each owner's strided vectors together for the deadline scan.
     */
    n->ic_words = BITS_TO_LONGS(n->nr_io_queues / n->nr_pollers + 1);
    n->ic_held = g_new0(unsigned long, n->ic_words * n->nr_pollers);
    for (i = 0; i <= n->nr_io_queues; i++) {
        NvmeIcVector *v = &n->features.ic_vec[i];
        unsigned slot = i / n->nr_pollers;

        v->held_word = (i % n->nr_pollers) * n->ic_words + BIT_WORD(slot);
        v->held_bit = slot % BITS_PER_LONG;
    }

    n->cpl_backlog = g_new0(NvmeCplBacklog, n->nr_pollers + 1);
    for (i = 1; i <= n->nr_pollers; i++) {
        QTAILQ_INIT(&n->cpl_backlog[i]);
    }
    /* events_file hang: per poller, the requests it holds with no CQE */
    if (n->fsched) {
        size_t fbytes = sizeof(FemuPollerAck) * (n->nr_pollers + 1);

        n->fs_hung = g_new0(union cq_req_list, n->nr_pollers + 1);
        n->fs_fence_ack = qemu_memalign(64, fbytes);
        memset(n->fs_fence_ack, 0, fbytes);
        for (i = 1; i <= n->nr_pollers; i++) {
            QTAILQ_INIT(&n->fs_hung[i]);
        }
    }

    /* poller quiesce flags (1-based poller indices); see poller_in_sweep */
    if (!n->poller_in_sweep) {
        size_t bytes = sizeof(FemuSweep) * (n->nr_pollers + 1);

        n->poller_in_sweep = qemu_memalign(64, bytes);
        memset(n->poller_in_sweep, 0, bytes);
    }
    if (n->poll_adaptive && !n->poller_sleep) {
        size_t bytes = sizeof(FemuPollSleep) * (n->nr_pollers + 1);

        n->poller_sleep = qemu_memalign(64, bytes);
        for (i = 0; i <= n->nr_pollers; i++) {
            femu_poll_sleep_init(&n->poller_sleep[i]);
        }
    }
    if (!n->adm_freeze_ack) {
        size_t abytes = sizeof(FemuPollerAck) * (n->nr_pollers + 1);

        n->adm_freeze_ack = qemu_memalign(64, abytes);
        memset(n->adm_freeze_ack, 0, abytes);
    }

    /*
     * per-poller I/O counters, cacheline-isolated (1-based); see FemuPollerCtr.
     * qemu_memalign(64) so each slot's QEMU_ALIGNED(64) padding actually lands
     * on its own cacheline (g_malloc0 would not guarantee 64-byte alignment).
     */
    if (!n->poller_ctr) {
        size_t ctr_sz = sizeof(FemuPollerCtr) * (n->nr_pollers + 1);
        n->poller_ctr = qemu_memalign(64, ctr_sz);
        memset(n->poller_ctr, 0, ctr_sz);
        if (n->hiops_dsa && !n->dsa_ctx) {
            n->dsa_ctx = g_new0(struct DsaCopyCtx *, n->nr_pollers + 1);
        }
    }
    if (n->io_stages && !n->stage_sets) {
        n->stage_sets = g_new0(FemuStageSet, n->nr_pollers + 1);
    }
    if (n->stage_ns && !n->stage_ns_sets) {
        n->stage_ns_sets = g_new0(FemuStageSet, (n->nr_pollers + 1) *
                                  FEMU_STAGE_NS * FEMU_STAGE_CLASSES);
    }
    if (n->io_causes_detail && !n->dep_ring.entries) {
        qemu_spin_init(&n->dep_ring_lock);
        if (!femu_dep_ring_init(&n->dep_ring, 4096)) {
            femu_err("Failed to allocate causal dependency ring\n");
            abort();
        }
    }

    /* Coperd: we put NvmeRequest into these rings */
    slots = nvme_ring_slots(n);
    n->to_ftl = g_malloc0(sizeof(struct rte_ring *) * (n->nr_pollers + 1));
    for (i = 1; i <= n->nr_pollers; i++) {
        n->to_ftl[i] = femu_ring_create(FEMU_RING_TYPE_MP_SC, slots);
        if (!n->to_ftl[i]) {
            femu_err("Failed to create ring (n->to_ftl) ...\n");
            abort();
        }
        assert(rte_ring_empty(n->to_ftl[i]));
    }
    if (n->n_ftl_workers > 1) {
        uint64_t total_reqs = (uint64_t)n->nr_io_queues *
                              ((uint64_t)n->max_q_ents + 1);
        uint32_t wslots = MAX(slots, (uint32_t)pow2ceil(total_reqs + 1));

        n->to_ftl_w = g_malloc0(sizeof(struct rte_ring *) * n->n_ftl_workers);
        for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
            n->to_ftl_w[s] = femu_ring_create(FEMU_RING_TYPE_MP_SC, wslots);
            if (!n->to_ftl_w[s]) {
                femu_err("Failed to create ring (n->to_ftl_w) ...\n");
                abort();
            }
            assert(rte_ring_empty(n->to_ftl_w[s]));
        }
    }

    n->to_poller = g_malloc0(sizeof(struct rte_ring *) * (n->nr_pollers + 1));
    for (i = 1; i <= n->nr_pollers; i++) {
        n->to_poller[i] = femu_ring_create(FEMU_RING_TYPE_MP_SC, slots);
        if (!n->to_poller[i]) {
            femu_err("Failed to create ring (n->to_poller) ...\n");
            abort();
        }
        assert(rte_ring_empty(n->to_poller[i]));
    }

    n->pq = g_malloc0(sizeof(FemuCplQueue *) * (n->nr_pollers + 1));
    for (i = 1; i <= n->nr_pollers; i++) {
        n->pq[i] = femu_cplq_init(slots);
        if (!n->pq[i]) {
            femu_err("Failed to create completion queue (n->pq) ...\n");
            abort();
        }
    }

    /*
     * x-fuzz: the rings and queues above exist, but no thread serves them,
     * so every path the generic fuzzer reaches runs on its own thread.
     */
    if (n->test_fuzz) {
        return;
    }

    n->poller = g_malloc0(sizeof(QemuThread) * (n->nr_pollers + 1));
    /*
     * The threads read this for as long as they run, so it is released with
     * them rather than here; it used to be released nowhere.
     */
    NvmePollerThreadArgument *args = g_malloc0(
        sizeof(NvmePollerThreadArgument) * (n->nr_pollers + 1));
    uint32_t base = 0;

    n->poller_args = args;
    for (i = 1; i <= n->nr_pollers; i++) {
        args[i].n = n;
        args[i].index = i;
        /* Pack each stride contiguously, one bit per configured SQ. */
        args[i].sq_base = base;
        base += 1 + (n->nr_io_queues - i) / n->nr_pollers;
        /*
         * Thread name must fit the kernel's 15-char TASK_COMM_LEN limit
         * (incl. NUL), or pthread_setname_np() silently fails and the poller
         * inherits its creator's comm (e.g. "CPU N/KVM"). That misnames the
         * pollers, breaking per-thread identification and CPU pinning. Keep
         * "femu-poller" (11 chars) rather than the 16-char "femu-nvme-poller".
         */
        qemu_thread_create(&n->poller[i], "femu-poller", nvme_poller,
                &args[i], QEMU_THREAD_JOINABLE);
        femu_debug("femu-poller [%d] created ...\n", i - 1);
    }
}

/*
 * Start serving the I/O queues. Called when the host enables the controller:
 * the shadow doorbell buffer is an optional host optimisation, and a host that
 * never configures one drives the doorbell registers instead. The poller
 * threads are created once and survive a reset, which only clears
 * dataplane_started until the next enable.
 */
void nvme_start_dataplane(FemuCtrl *n)
{
    if (!n->poller_on) {
        nvme_init_poller(n);
        n->poller_on = true;
    }
    hiops_rammap_build(n);
    /* the FTL thread publishes the query-stats copies again */
    qatomic_inc(&n->stats_epoch);
    smp_mb();   /* the epoch lands before the flag */
    /* x-fuzz: no poller runs, so the I/O path stays stopped */
    if (!n->test_fuzz) {
        n->dataplane_started = true;
        if (n->ftl_thread_running) {
            qemu_event_set(&n->ftl_start);
        }
        nvme_wake_all_workers(n, true);
    }
}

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

static bool nvme_is_ns_notice(const NvmeAsyncEvent *event)
{
    return event->result.event_type == NVME_AER_TYPE_NOTICE &&
           event->result.event_info == 0 &&
           event->result.log_page == NVME_LOG_CHANGED_NS_LIST;
}

/*
 * The OCP 2.7 Media Ready event (DSSD-AEN-2): vendor type, information
 * 01h, log 00h. It is a One-Shot event, so posting it masks nothing.
 */
static bool nvme_is_one_shot(const NvmeAsyncEvent *event)
{
    return event->result.event_type == NVME_AER_TYPE_VENDOR_SPECIFIC &&
           event->result.event_info == 0x01 && event->result.log_page == 0;
}

static void nvme_ns_changed(FemuCtrl *n, uint32_t nsid, bool notify)
{
    uint32_t i;

    /* NVMe-MI NAC: any condition that can cause the event (Figure 97) */
    femu_mi_latch(n, FEMU_MI_NAC);
    if (!nvme_ns_mgmt_cmds(n)) {
        return;
    }
    if (n->changed_nsids[0] != NVME_NSID_BROADCAST) {
        for (i = 0; i < n->changed_ns_count; i++) {
            if (n->changed_nsids[i] >= nsid) {
                break;
            }
        }
        if (i == n->changed_ns_count || n->changed_nsids[i] != nsid) {
            if (n->changed_ns_count == ARRAY_SIZE(n->changed_nsids)) {
                memset(n->changed_nsids, 0, sizeof(n->changed_nsids));
                n->changed_nsids[0] = NVME_NSID_BROADCAST;
                n->changed_ns_count = 1;
            } else {
                memmove(&n->changed_nsids[i + 1], &n->changed_nsids[i],
                        (n->changed_ns_count - i) * sizeof(uint32_t));
                n->changed_nsids[i] = nsid;
                n->changed_ns_count++;
            }
        }
    }
    if (notify && (n->features.async_config & NVME_AEC_NS_ATTR) &&
        !n->ns_notice_pending) {
        n->ns_notice_pending = true;
        nvme_enqueue_event(n, NVME_AER_TYPE_NOTICE, 0,
                            NVME_LOG_CHANGED_NS_LIST);
    }
}

/* Acknowledging this log must leave unrelated Notice events alone. */
static void nvme_ns_format_changed(FemuCtrl *n, NvmeNamespace *ns)
{
    /* an allocated namespace changed for every controller (MI NAC) */
    femu_mi_latch_all(n, FEMU_MI_NAC);
    if (!nvme_ns_shared(n)) {
        nvme_ns_changed(n, ns->id, true);
        return;
    }
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *ctrl = nvme_subsys_ctrl(n->subsys, i);

        if (ctrl && nvme_ns_attached(ctrl, ns)) {
            nvme_ns_changed(ctrl, ns->id, true);
        }
    }
}

static void nvme_clear_ns_notice(FemuCtrl *n)
{
    NvmeAsyncEvent *event;
    NvmeAsyncEvent *next;

    n->ns_notice_pending = false;
    n->ns_notice_masked = false;
    qemu_mutex_lock(&n->aer_lock);
    QSIMPLEQ_FOREACH_SAFE(event, &n->aer_queue, entry, next) {
        if (nvme_is_ns_notice(event)) {
            QSIMPLEQ_REMOVE(&n->aer_queue, event, NvmeAsyncEvent, entry);
            n->aer_queued--;
            g_free(event);
        }
    }
    qemu_mutex_unlock(&n->aer_lock);
    femu_lsi_room(n);
}

static uint16_t nvme_changed_ns_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                                    uint64_t off, bool rae)
{
    uint32_t list[1024] = { 0 };
    uint16_t status;

    if (!nvme_ns_mgmt_cmds(n)) {
        return NVME_INVALID_LOG_ID | NVME_DNR;
    }
    if (off >= sizeof(list)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    for (uint32_t i = 0; i < n->changed_ns_count; i++) {
        list[i] = cpu_to_le32(n->changed_nsids[i]);
    }
    status = dma_read_prp(n, (uint8_t *)list + off,
                          MIN(len, sizeof(list) - off),
                          le64_to_cpu(cmd->dptr.prp1),
                          le64_to_cpu(cmd->dptr.prp2));
    if (!status) {
        /* The list is since the last successful read; RAE retains the event. */
        memset(n->changed_nsids, 0, sizeof(n->changed_nsids));
        n->changed_ns_count = 0;
        if (!rae) {
            nvme_clear_ns_notice(n);
        }
    }
    return status;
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

static uint16_t nvme_sanitize(FemuCtrl *n, NvmeCmd *cmd)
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
static uint16_t nvme_sanitize_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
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

static uint16_t nvme_lockdown_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                  uint64_t off);

/*
 * Sanitize Namespace Status List (7Fh, Figures 299 and 300). NLT (LSP bit
 * 0) 0 lists the namespaces whose sanitize is in progress; 1 the idle ones
 * with NDE set. GENCTR counts changes of either list.
 */
static uint16_t nvme_sanns_list_log(FemuCtrl *n, NvmeCmd *cmd,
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
 * A format changes how many logical blocks the namespace has, so everything
 * sized in blocks has to be rebuilt: the per-block bitmaps are indexed by LBA
 * on every read and write, and a format from a large block size to a small one
 * used to leave them sized for the smaller count, which the next write walked
 * past.
 */
/*
 * Give @ns bitmaps for @blks blocks: @prep, taken before any namespace
 * changed, or new ones.
 */
/* the per-block maps of a namespace: util, uncorrectable, lost */
#define NVME_FMT_MAPS   3

static uint16_t nvme_format_resize(NvmeNamespace *ns, uint64_t blks,
                                   unsigned long **prep)
{
    bool loss = ns->ctrl->bb_params.rain_loss;
    unsigned long *util, *uncorrectable, *lost;
    unsigned long *sdc = NULL;
    unsigned long *util_pop = NULL;
    uint64_t pop_leaves = DIV_ROUND_UP(blks, NVME_BM_LEAF_BITS);
    uint64_t *kid = NULL;

    /* fallible, so Format and Create refuse rather than abort on no memory */
    util = prep ? prep[0] : nvme_bitmap_try_new(blks);
    uncorrectable = prep ? prep[1] : nvme_bitmap_try_new(blks);
    lost = prep ? prep[2] : (loss ? nvme_bitmap_try_new(blks) : NULL);
    util_pop = nvme_bitmap_try_new(pop_leaves);
    if (prep) {
        prep[0] = prep[1] = prep[2] = NULL;
    }
    /* a new format holds no spoiled block (sdc) */
    if (ns->ctrl->sdc) {
        sdc = nvme_bitmap_try_new(blks);
    }
    /* a format leaves every LBA deallocated: key id 0 */
    if (ns->kpio_kid) {
        kid = g_try_new0(uint64_t, blks);
    }
    if (!util || !uncorrectable || (pop_leaves && !util_pop) ||
        (loss && blks && !lost) ||
        (ns->ctrl->sdc && blks && !sdc) || (ns->kpio_kid && blks && !kid)) {
        nvme_bitmap_free(util, blks);
        nvme_bitmap_free(uncorrectable, blks);
        nvme_bitmap_free(util_pop, pop_leaves);
        nvme_bitmap_free(lost, blks);
        nvme_bitmap_free(sdc, blks);
        g_free(kid);
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    g_free(ns->kpio_kid);
    ns->kpio_kid = kid;

    nvme_bitmap_free(ns->util, ns->bitmap_blks);
    nvme_bitmap_free(ns->uncorrectable, ns->bitmap_blks);
    nvme_bitmap_free(ns->util_pop, ns->util_pop_leaves);
    nvme_bitmap_free(ns->lost, ns->bitmap_blks);
    nvme_bitmap_free(ns->sdc, ns->bitmap_blks);
    ns->util = util;
    ns->uncorrectable = uncorrectable;
    ns->util_pop = util_pop;
    ns->util_pop_leaves = pop_leaves;
    ns->lost = lost;
    ns->sdc = sdc;
    ns->bitmap_blks = blks;
    femu_lsi_zeroed(ns);

    return NVME_SUCCESS;
}

/*
 * Whether this namespace can be formatted as asked, decided without changing
 * anything. Every namespace a command names is put through this before any of
 * them is touched, so a refusal cannot leave some already reformatted.
 */
static uint16_t nvme_format_check(FemuCtrl *n, const NvmeIdNs *id_ns,
                                  uint8_t mode, uint8_t lba_idx,
                                  uint8_t meta_loc, uint8_t pil, uint8_t pi)
{
    uint16_t ms;

    /*
     * A format redefines the namespace in terms of logical blocks, which only
     * a plain block namespace is described by. Every other mode derives its
     * capacity from a geometry of its own -- zones, key space, or the physical
     * addresses an open-channel host manages itself -- and reformatting it
     * would leave the two disagreeing, or hand the host a size its own address
     * space does not have.
     */
    if (mode != FEMU_BBSSD_MODE && mode != FEMU_NOSSD_MODE) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }

    if (lba_idx > id_ns->nlbaf) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }

    ms = le16_to_cpu(id_ns->lbaf[lba_idx].ms);
    if (n->power_loss && (ms || pi ||
        ((uint64_t)n->bb_params.secsz * n->bb_params.secs_per_pg) %
        (1ULL << id_ns->lbaf[lba_idx].lbads))) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    if (pi) {
        /* the protection information is eight bytes of the metadata */
        if (!n->pi || pi > DPS_TYPE_3 || ms < 8) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
        /* PIL set puts it in the first eight bytes, clear in the last */
        if (pil && !NVME_ID_NS_DPC_FIRST_EIGHT(id_ns->dpc)) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
        if (!pil && !NVME_ID_NS_DPC_LAST_EIGHT(id_ns->dpc)) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
        if (!((id_ns->dpc & 0x7) & (1 << (pi - 1)))) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
    }
    if (meta_loc && ms && !NVME_ID_NS_MC_EXTENDED(id_ns->mc)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    if (!meta_loc && ms && !NVME_ID_NS_MC_SEPARATE(id_ns->mc)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }

    return NVME_SUCCESS;
}

/*
 * Namespaces that share a reclaim unit handle share the format, which RUAMW
 * counts in (NVM Command Set 1.2, 5.2.5): a Format of @ns to another index
 * while it shares a handle with a namespace that keeps its own is refused.
 */
static bool nvme_fdp_format_conflict(FemuCtrl *n, NvmeNamespace *ns,
                                     uint8_t lba_idx)
{
    if (!n->subsys || !n->subsys->endgrp.fdp.enabled || !ns->fdp.phs) {
        return false;
    }
    for (uint32_t i = 1; i <= n->namespace_limit; i++) {
        NvmeNamespace *o = nvme_ns_allocated(n, i);

        if (!o || o == ns || !o->fdp.phs ||
            NVME_ID_NS_FLBAS_INDEX(o->id_ns.flbas) == lba_idx) {
            continue;
        }
        for (uint16_t a = 0; a < ns->fdp.nphs; a++) {
            for (uint16_t b = 0; b < o->fdp.nphs; b++) {
                if (ns->fdp.phs[a] == o->fdp.phs[b]) {
                    return true;
                }
            }
        }
    }
    return false;
}

/*
 * A compute namespace has no format: a Format naming it is refused, and a
 * broadcast one passes it by (CP 4.1.2). A memory namespace has one format,
 * index 0, with no metadata or protection information (SLM 4.1.3).
 */
/*
 * Under FDP, the blocks of LBA format @lba_idx that @ns cannot take: a
 * reclaim unit holds at least one block, so RUAMW is never 0. With more
 * than one reclaim group, a block of an FTL namespace is whole NAND pages,
 * or a write of part of a page would move the rest of it into another
 * group (see bb_check_fdp_block()). The namespace's own mode decides, not
 * the controller's.
 */
static bool nvme_fdp_format_block_bad(FemuCtrl *n, NvmeNamespace *ns,
                                      uint8_t lba_idx)
{
    NvmeEnduranceGroup *eg = n->subsys ? &n->subsys->endgrp : NULL;
    uint64_t bs;

    if (!eg || !eg->fdp.enabled || lba_idx >= ARRAY_SIZE(ns->id_ns.lbaf)) {
        return false;
    }
    bs = 1ULL << ns->id_ns.lbaf[lba_idx].lbads;
    if (bs > eg->fdp.runs) {
        return true;
    }
    /* a pSLC unit (tier_mode=static) must hold a block too */
    if (bb_fdp_slc_blk_pgs(n) &&
        bs > eg->fdp.runs / n->bb_params.pgs_per_blk * bb_fdp_slc_blk_pgs(n)) {
        return true;
    }
    return eg->fdp.nrg > 1 && (NS_BBSSD(ns) || NS_CSD(ns)) &&
           bs % ((uint64_t)n->bb_params.secs_per_pg * n->bb_params.secsz);
}

static uint16_t nvme_format_check_ns(FemuCtrl *n, NvmeNamespace *ns,
                                     bool broadcast, uint8_t lba_idx,
                                     uint8_t meta_loc, uint8_t pil, uint8_t pi)
{
    uint16_t status;

    if (NS_CP(ns)) {
        return broadcast ? NVME_SUCCESS : NVME_INVALID_NSID | NVME_DNR;
    }
    if (NS_SLM(ns)) {
        return lba_idx || meta_loc || pil || pi ?
               NVME_INVALID_FORMAT | NVME_DNR : NVME_SUCCESS;
    }
    /* persist_file keeps the data in the LBA format the device started with */
    if (n->persist_file &&
        lba_idx != NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    status = nvme_format_check(n, &ns->id_ns, ns->femu_mode, lba_idx,
                               meta_loc, pil, pi);
    if (status == NVME_SUCCESS && nvme_fdp_format_block_bad(n, ns, lba_idx)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    return status;
}

static uint16_t nvme_format_namespace(NvmeNamespace *ns, uint8_t lba_idx,
                                      uint8_t meta_loc, uint8_t pil, uint8_t pi,
                                      uint8_t sec_erase, unsigned long **prep)
{
    NvmeIdNs *id_ns = &ns->id_ns;
    FemuCtrl *n = ns->ctrl;
    uint64_t blks;
    uint64_t mlen;
    uint8_t *mdata = NULL;
    uint16_t status;

    /* the memory of a memory namespace is cleared to zero (SLM 4.1.3) */
    if (NS_SLM(ns)) {
        femu_csd_slm_clear(n);
        return NVME_SUCCESS;
    }

    blks = ns->size / (1 << id_ns->lbaf[lba_idx].lbads);
    /*
     * The metadata store is sized to the new format and taken before anything
     * changes, so a format that cannot have it leaves the namespace as it was.
     */
    mlen = blks * le16_to_cpu(id_ns->lbaf[lba_idx].ms);
    if (mlen) {
        mdata = g_try_malloc0(mlen);
        if (!mdata) {
            return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        }
    }
    status = bbssd_drain_namespace(ns, femu_dev_now(n), NULL);
    if (status) {
        g_free(mdata);
        return status;
    }
    status = nvme_format_resize(ns, blks, prep);
    if (status != NVME_SUCCESS) {
        g_free(mdata);
        return status;
    }
    g_free(ns->mdata);
    ns->mdata = mdata;
    ns->mdata_len = mlen;
    nvme_ns_mem_maps(ns, blks);

    /*
     * The block count and the state sized to it are changed together. Nothing
     * observes them half-updated because the caller holds the pollers off for
     * the whole of this; without that, a shrinking format would expose a window
     * where the host still reads the old count against the new bitmaps.
     */
    id_ns->nuse = id_ns->ncap = id_ns->nsze = cpu_to_le64(blks);
    ns->id_ns.flbas = lba_idx | meta_loc;
    /*
     * PIL is never stored: with PI on, a set PIL was refused above (DPC bit
     * 3 is clear), and with PI off NVM 1.1 Figure 114 requires DPS 00h.
     */
    ns->id_ns.dps = pi;
    /* the copy the FTL and Flexible Data Placement size units by */
    ns->lbaf = id_ns->lbaf[lba_idx];
    ns->ns_blks = ns_blks(ns, lba_idx);
    nvme_ns_refresh_fdp(ns);
    nvme_ns_refresh_hints(ns->ctrl, ns);

    /*
     * A format ends the life of the data whatever the erase settings say, so
     * a read of any block must not return what was written before it. The
     * bitmaps above are already clear, which makes every block deallocated;
     * clear the backing store with them so a controller with the
     * deallocated-block error disabled reads zeros rather than stale data.
     */
    if (backend_has_payload(n->mbe)) {
        backend_mark_ckpt_dirty(n->mbe, ns->backend_offset, ns->size);
        backend_zero_range(n->mbe, ns->backend_offset, ns->size, true);
    }
    nvme_streams_release(ns, false);

    /* and the FTL must stop treating the old pages as live */
    if (NS_BBSSD(ns)) {
        bbssd_deallocate_all(ns);
    }

    return NVME_SUCCESS;
}

/*
 * The bitmaps a Format of every namespace gives each one, taken before any
 * namespace changes, or NULL when one cannot be had. Namespaces that share a
 * reclaim unit handle must not part with their common format (NVM Command
 * Set 1.2, 5.2.5), so under FDP a broadcast Format either changes them all
 * or none.
 */
static void nvme_format_prep_free(FemuCtrl *n, uint8_t lba_idx,
                                  unsigned long **prep)
{
    if (!prep) {
        return;
    }
    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = nvme_ns(n, i + 1);
        uint64_t blks = ns ? (ns->size >> ns->id_ns.lbaf[lba_idx].lbads) : 0;

        for (uint32_t m = 0; m < NVME_FMT_MAPS; m++) {
            nvme_bitmap_free(prep[NVME_FMT_MAPS * i + m], blks);
        }
    }
    g_free(prep);
}

static unsigned long **nvme_format_prepare(FemuCtrl *n, uint8_t lba_idx)
{
    unsigned long **prep = g_new0(unsigned long *,
                                  NVME_FMT_MAPS * n->namespace_limit);

    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = nvme_ns(n, i + 1);
        uint64_t blks;

        if (!ns) {
            continue;
        }
        blks = ns->size >> ns->id_ns.lbaf[lba_idx].lbads;
        unsigned long **p = prep + NVME_FMT_MAPS * i;

        p[0] = nvme_bitmap_try_new(blks);
        p[1] = nvme_bitmap_try_new(blks);
        if (n->bb_params.rain_loss) {
            p[2] = nvme_bitmap_try_new(blks);
        }
        if (!p[0] || !p[1] || (n->bb_params.rain_loss && blks && !p[2])) {
            nvme_format_prep_free(n, lba_idx, prep);
            return NULL;
        }
    }
    return prep;
}

/* an end-of-life admitted write the FTL has not finished, on any namespace */
static bool nvme_eol_busy(FemuCtrl *n)
{
    for (int i = 0; n->eol_admit && i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && ns->ssd && (NS_BBSSD(ns) || NS_CSD(ns)) &&
            ssd_eol_requests(ns->ssd)) {
            return true;
        }
    }
    return false;
}

static uint16_t nvme_format(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeNamespace *ns;
    unsigned long **prep = NULL;
    uint16_t status = NVME_SUCCESS;
    bool resume;
    bool modified = false;
    uint8_t ev[12] = { 0 };
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t nsid = le32_to_cpu(cmd->nsid);

    uint8_t lba_idx = dw10 & 0xf;
    uint8_t meta_loc = dw10 & 0x10;
    uint8_t pil = (dw10 >> 5) & 0x8;
    uint8_t pi = (dw10 >> 5) & 0x7;
    /* SES is bits 11:9; bit 8 is PIL, which used to be read as an erase */
    uint8_t sec_erase = (dw10 >> 9) & 0x7;

    if (nsid != NVME_NSID_BROADCAST) {
        if (!nvme_nsid_valid(n, nsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        if (!nvme_ns_allocated(n, nsid)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }
    /* Only legacy LBA formats with 16-bit guards; no ELBAF or 64-bit PI. */
    if (n->pi && (dw10 & (3 << 12))) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    /*
     * No erase, a user data erase, or a cryptographic erase when FNA has
     * CRYES; 011b and above are reserved (Base 2.3, Figure 193).
     */
    if (sec_erase > 2 ||
        (sec_erase == 2 && !(n->id_ctrl.fna & NVME_FNA_CRYES))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* FNA 0: a Format changes only the namespaces it names */
    status = femu_wp_scope(n, nsid);
    if (status) {
        return status;
    }
    /* Figure 145: not the namespace being sanitized, nor all of them */
    if (femu_sanns_busy(n) &&
        (nsid == NVME_NSID_BROADCAST || nsid == n->san_ns_target)) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }

    /*
     * Decide on every namespace before touching any of them. This used to
     * format each in turn and return on the first refusal, so a controller
     * mixing command sets could lose the data of the namespaces already done
     * and still report that the command failed.
     */
    if (nsid == 0xffffffff) {
        for (uint32_t i = 0; i < n->namespace_limit; ++i) {
            if (!nvme_ns(n, i + 1)) {
                continue;
            }
            status = nvme_format_check_ns(n, &n->namespaces[i], true,
                                          lba_idx, meta_loc, pil, pi);
            if (status != NVME_SUCCESS) {
                return status;
            }
        }
    } else {
        status = nvme_format_check_ns(n, &n->namespaces[nsid - 1], false,
                                      lba_idx, meta_loc, pil, pi);
        if (status != NVME_SUCCESS) {
            return status;
        }
        if (nvme_fdp_format_conflict(n, &n->namespaces[nsid - 1], lba_idx)) {
            return NVME_INVALID_FORMAT | NVME_DNR;
        }
    }

    /* x-opal: no write-locked LBA is formatted (SIIS 6.7.3) */
    if (n->opal_tper && !femu_opal_format_ok(n)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    /*
     * kpio: no cryptographic erase of a managed namespace (KPIO SSC 5.8);
     * a broadcast checks every namespace before any changes.
     */
    if (sec_erase == 2 && !femu_kpio_format_ok(n, nsid)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }

    if (nsid == NVME_NSID_BROADCAST && n->subsys &&
        n->subsys->endgrp.fdp.enabled) {
        prep = nvme_format_prepare(n, lba_idx);
        if (!prep) {
            return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        }
    }

    /*
     * The bitmaps about to be replaced are indexed by every read and write, so
     * no poller may be inside a sweep while they are swapped and the backing
     * store is cleared. x-opal also drains the I/O taken, so none runs in
     * the new format, and publishes the new geometry before I/O resumes.
     */
    if (n->opal_tper) {
        if (!femu_opal_quiet(n, &resume)) {
            nvme_format_prep_free(n, lba_idx, prep);
            return NVME_CMD_SEQ_ERROR | NVME_DNR;
        }
    } else {
        resume = nvme_pause_pollers(n);
    }

    /*
     * A staged fused Write must not land in the new format. NULL names all
     * namespaces, so a detached one is passed as allocated.
     */
    femu_fused_retire(n, nsid == 0xffffffff ? NULL :
                      &n->namespaces[nsid - 1], NVME_FORMAT_IN_PROGRESS);

    /*
     * A write admitted against the end-of-life reserve was costed in the LBA
     * format it came in, and a Write Zeroes or deallocation still queued for
     * the FTL would run in the new one. Base 2.3 lets a Format abort with
     * Command Sequence Error while I/O is processed for the namespace.
     */
    if (nvme_eol_busy(n)) {
        if (n->opal_tper) {
            femu_opal_loud(n, resume);
        } else {
            nvme_resume_pollers(n, resume);
        }
        nvme_format_prep_free(n, lba_idx, prep);
        return NVME_CMD_SEQ_ERROR | NVME_DNR;
    }

    /*
     * plm: NDWIN before the drain, with no event (design D2). A Format
     * that fails after this point stays in NDWIN, by design: the window
     * moved before any media work, and a failed Format may have done
     * some. The host selects DTWIN again.
     */
    femu_plm_format(n);

    /* validated, and nothing changed yet: Format NVM Start (Figure 245) */
    stl_le_p(ev, nsid);
    ev[4] = n->id_ctrl.fna;
    stl_le_p(ev + 8, dw10);
    femu_pel_log(n, NVME_PEL_FORMAT_START, 1, ev, 12);

    if (nsid == 0xffffffff) {
        for (uint32_t i = 0; i < n->namespace_limit; ++i) {
            ns = nvme_ns(n, i + 1);
            /* a format has no effect on a compute namespace (CP 4.1.2) */
            if (!ns || NS_CP(ns)) {
                continue;
            }
            status = nvme_format_namespace(ns, lba_idx, meta_loc, pil, pi,
                                           sec_erase, prep ?
                                           prep + NVME_FMT_MAPS * i : NULL);
            if (status != NVME_SUCCESS) {
                break;
            }
            nvme_ns_format_changed(n, ns);
            modified = true;
        }
    } else {
        ns = &n->namespaces[nsid - 1];
        status = nvme_format_namespace(ns, lba_idx, meta_loc, pil, pi,
                                       sec_erase, NULL);
        modified = status == NVME_SUCCESS;
        if (modified) {
            nvme_ns_format_changed(n, ns);
        }
    }

    /*
     * Format NVM Completion (Figure 246), only if something changed. A
     * namespace that refuses changes nothing, so a failure after one did is
     * an incomplete format. The status is the completion's, without phase.
     */
    if (modified) {
        memset(ev, 0, sizeof(ev));
        stl_le_p(ev, nsid);
        ev[5] = status == NVME_SUCCESS ? 0 : 0x3;
        stw_le_p(ev + 8, status << 1);
        femu_pel_log(n, NVME_PEL_FORMAT_COMPLETION, 2, ev, 12);
    }

    if (n->opal_tper) {
        /* the data is gone, so the keys go too (x-opal has one namespace) */
        if (modified && sec_erase == 2) {
            femu_opal_rekey(n->opal_tper);
        }
        femu_opal_publish(n);
        femu_opal_loud(n, resume);
    } else {
        nvme_resume_pollers(n, resume);
    }

    /* what a namespace that failed first did not take */
    nvme_format_prep_free(n, lba_idx, prep);

    return status;
}

/*
 * Only qtest can seed otherwise transient queue states. Use SQ-owned requests
 * so completion, CQ pressure and recycling follow the normal dataplane paths.
 */
static void nvme_qtest_seed_ns_requests(FemuCtrl *n)
{
    NvmeRequest *held[9];
    NvmeRequest *req;
    NvmeSQueue *sq;
    int i;
    int p;

    assert(!n->dataplane_started);
    assert(n->sq[1] && n->sq[2] && n->cpl_backlog);
    for (i = 0; i < ARRAY_SIZE(held); i++) {
        sq = n->sq[1 + (i + 1) % 2];
        req = QTAILQ_FIRST(&sq->req_list);
        assert(req);
        QTAILQ_REMOVE(&sq->req_list, req, entry);
        memset(req, 0, sizeof(*req));
        req->sq = sq;
        req->ns = &n->namespaces[i < 5 ? 0 : 1];
        req->cmd_opcode = NVME_CMD_FLUSH;
        req->cqe.cid = cpu_to_le16(0x8000 + i);
        req->expire_time = i < 5 ? INT64_MAX : 0;
        req->status = i == 3 ? NVME_LBA_RANGE : NVME_SUCCESS;
        req->cqe.n.result = cpu_to_le32(0x100 + i);
        /* Completed survivor backlogs have already released their payloads. */
        if (i < 8) {
            req->dsm_ranges = g_new0(NvmeDsmRange, 1);
            req->dsm_nr_ranges = 1;
        }
        p = nvme_sq_poller(n, sq);
        switch (i < 5 ? i : i - 5) {
        case 0:
            femu_ring_enqueue(n->to_ftl[p], (void **)&req, 1);
            break;
        case 1:
            femu_ring_enqueue(n->use_ftl_thread || i < 5 ?
                              n->to_poller[p] : n->to_ftl[p],
                              (void **)&req, 1);
            break;
        case 2:
            femu_cplq_insert_mode(n->pq[p], req, req->expire_time,
                                  femu_io_exact_clock(n));
            break;
        case 3:
            nvme_backlog_push(req);
            break;
        case 4:
            QTAILQ_INSERT_TAIL(&n->cq[sq->cqid]->req_list, req, entry);
            break;
        }
    }
}

static uint16_t nvme_ns_cmd_error(FemuCtrl *n, NvmeCmd *cmd, uint16_t status,
                                  uint64_t info)
{
    status |= NVME_DNR;
    nvme_set_error_info(n, 0, cmd->cid, status, 0xffff, 0,
                        le32_to_cpu(cmd->nsid), info,
                        cmd->opcode, NVME_CSI_NVM);
    return status;
}

/* Figure 244: reserved fields stay zero, including delete-all attributes. */
static void nvme_pel_ns_change(FemuCtrl *n, NvmeCmd *cmd, const NvmeIdNs *id,
                                uint32_t nsid)
{
    uint8_t ev[48] = { 0 };

    stl_le_p(ev, le32_to_cpu(cmd->cdw10));
    if (id) {
        memcpy(ev + 8, &id->nsze, 8);
        memcpy(ev + 24, &id->ncap, 8);
        ev[32] = id->flbas;
        ev[33] = id->dps;
        ev[34] = id->nmic;
        memcpy(ev + 40, &id->nvmsetid, 2);
        memcpy(ev + 42, &id->endgid, 2);
    }
    stl_le_p(ev + 44, nsid);
    femu_pel_log(n, NVME_PEL_CHANGE_NS, 2, ev, sizeof(ev));
}

static uint16_t nvme_ns_mgmt(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    FemuCtrl *storage = nvme_ns_shared(n) ? n->subsys->storage : n;
    uint32_t sel = le32_to_cpu(cmd->cdw10) & 0xf;
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint32_t allocated = 0;
    NvmeIdNs id;
    NvmeIdNs caps;
    uint8_t idx;
    uint64_t bytes;
    uint64_t unit = 4096;
    NvmeNamespace *ns;
    Error *err = NULL;
    uint64_t nsze;
    uint16_t status;
    bool resume;
    int ret;

    if (!nvme_ns_mgmt_cmds(n)) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (sel == 1) {
        bool all = nsid == NVME_NSID_BROADCAST;
        uint32_t first = all ? 1 : nsid;
        uint32_t last = all ? n->namespace_limit : nsid;
        uint32_t ctrls = nvme_ns_shared(n) ? NVME_MAX_CONTROLLERS : 1;

        if (!nvme_nsid_valid(n, nsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        ns = all ? NULL : nvme_ns_allocated(n, nsid);
        if (!all) {
            if (!ns) {
                return NVME_INVALID_FIELD | NVME_DNR;
            }
            id = ns->id_ns;
        } else {
            while (first <= last && !nvme_ns_allocated(n, first)) {
                first++;
            }
        }
        resume = nvme_pause_pollers(n);
        /*
         * Detach requests while all namespace objects are still live.
         * A broadcast visits each controller's pending work just once.
         */
        for (uint32_t c = 0; first <= last && c < ctrls; c++) {
            FemuCtrl *ctrl = nvme_ns_shared(n) ?
                             nvme_subsys_ctrl(n->subsys, c) : n;

            if (!ctrl) {
                continue;
            }
            if (qtest_enabled() && ctrl->test_ns_seed) {
                ctrl->test_ns_seed = false;
                nvme_qtest_seed_ns_requests(ctrl);
            }
            nvme_retire_ns_requests(ctrl, ns);
            for (uint32_t i = first; i <= last; i++) {
                NvmeNamespace *slot = nvme_ns_allocated(n, i);

                if (!slot) {
                    continue;
                }
                if (nvme_ns_attached(ctrl, slot)) {
                    /* No notice to the controller issuing Delete. */
                    nvme_ns_changed(ctrl, i, ctrl != n);
                    nvme_ana_ns_change(ctrl, i);
                }
                if (nvme_ns_shared(n)) {
                    clear_bit(i - 1, ctrl->attached_ns);
                }
            }
        }
        /* A successful broadcast can leave an empty list unchanged. */
        if (first <= last) {
            nvme_ns_destroy(n, ns);
            femu_mi_latch_all(n, FEMU_MI_NAC);
        }
        nvme_pel_ns_change(n, cmd, all ? NULL : &id, nsid);
        nvme_resume_pollers(n, resume);
        return NVME_SUCCESS;
    }
    if (sel || nsid) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (le32_to_cpu(cmd->cdw11) >> 24 != NVME_CSI_NVM) {
        return NVME_IOCS_NOT_SUPPORTED | NVME_DNR;
    }
    status = dma_write_prp(n, (uint8_t *)&id, sizeof(id),
                           le64_to_cpu(cmd->dptr.prp1),
                           le64_to_cpu(cmd->dptr.prp2));
    if (status) {
        return status;
    }
    nsze = le64_to_cpu(id.nsze);
    if (!nsze || !id.ncap || le64_to_cpu(id.ncap) > nsze) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (le64_to_cpu(id.ncap) != nsze) {
        return NVME_NS_THIN_PROVISION | NVME_DNR;
    }
    nvme_ns_common_identify(n, &caps);
    idx = NVME_ID_NS_FLBAS_INDEX(id.flbas);
    if ((id.flbas & 0xe0) || (id.dps & ~0xf) || (!n->pi && id.dps)) {
        return NVME_INVALID_FORMAT | NVME_DNR;
    }
    status = nvme_format_check(n, &caps, n->femu_mode, idx, id.flbas & 0x10,
                               id.dps & DPS_FIRST_EIGHT,
                               id.dps & DPS_TYPE_MASK);
    if (status) {
        /* Base 2.3 Figure 386 uses Format's Invalid Format status (10Ah). */
        return status;
    }
    if ((id.nmic & ~(nvme_ns_shared(n) ? 1 : 0)) ||
        id.nvmsetid || id.endgid) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (ldl_le_p((uint8_t *)&id + 92)) {
        return NVME_ANA_GROUP_INVALID | NVME_DNR;
    }
    if (nsze > (UINT64_MAX >> caps.lbaf[idx].lbads)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    bytes = nsze << caps.lbaf[idx].lbads;
    if (BBSSD(n)) {
        unit = (uint64_t)storage->bb_params.secs_per_pg *
               storage->bb_params.secsz;
    }
    if (bytes > UINT64_MAX - (unit - 1)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    bytes = DIV_ROUND_UP(bytes, unit) * unit;
    for (nsid = 1; nsid <= n->namespace_limit; nsid++) {
        if (!nvme_ns_allocated(n, nsid)) {
            break;
        }
    }
    if (nsid > n->namespace_limit) {
        return NVME_NS_ID_UNAVAILABLE | NVME_DNR;
    }
    if (BBSSD(n)) {
        NvmeNamespace candidate = { .id = nsid, .size = bytes };

        for (uint32_t i = 0; i < n->namespace_limit; i++) {
            allocated += n->namespaces[i].allocated;
        }
        if (allocated >= storage->bbssd_ns_limit) {
            return NVME_NS_ID_UNAVAILABLE | NVME_DNR;
        }
        /* A free backend extent may still exceed one FTL's usable capacity. */
        if (bb_check_capacity(storage, &candidate, &err)) {
            error_free(err);
            return nvme_ns_cmd_error(n, cmd, NVME_NS_INSUFFICIENT_CAP, bytes);
        }
    }
    resume = nvme_pause_pollers(n);
    ret = nvme_ns_create(n, nsid, nsze, id.flbas, n->femu_mode, false,
                         &err);
    if (!ret && nvme_ns_shared(n)) {
        nvme_ns_allocated(n, nsid)->id_ns.nmic = id.nmic;
    }
    if (!ret && n->pi) {
        ns = nvme_ns_allocated(n, nsid);
        status = nvme_format_namespace(ns, idx, id.flbas & 0x10,
                                       id.dps & DPS_FIRST_EIGHT,
                                       id.dps & DPS_TYPE_MASK, 0, NULL);
        if (status) {
            nvme_ns_destroy(n, ns);
        }
    }
    nvme_resume_pollers(n, resume);
    error_free(err);
    if (ret == -ENOSPC) {
        return nvme_ns_cmd_error(n, cmd, NVME_NS_INSUFFICIENT_CAP, bytes);
    }
    if (ret) {
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    if (status) {
        return status;
    }
    femu_mi_latch_all(n, FEMU_MI_NAC);
    nvme_pel_ns_change(n, cmd, &id, nsid);
    cqe->n.result = cpu_to_le32(nsid);
    return NVME_SUCCESS;
}

static uint16_t nvme_ns_attachment(FemuCtrl *n, NvmeCmd *cmd)
{
    uint16_t list[2048];
    uint32_t sel = le32_to_cpu(cmd->cdw10) & 0xf;
    NvmeNamespace *ns;
    uint16_t status;
    uint16_t count;
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    bool resume;

    if (!nvme_ns_mgmt_cmds(n)) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (sel > 1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    ns = nvme_ns_allocated(n, nsid);
    if (!ns) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    status = dma_write_prp(n, (uint8_t *)list, sizeof(list),
                           le64_to_cpu(cmd->dptr.prp1),
                           le64_to_cpu(cmd->dptr.prp2));
    if (status) {
        return status;
    }
    count = le16_to_cpu(list[0]);
    if (!count || count >= ARRAY_SIZE(list)) {
        return nvme_ns_cmd_error(n, cmd, NVME_CTRL_LIST_INVALID, 0);
    }
    /* Validate every target before mutating the attachment set. */
    for (uint16_t i = 1; i <= count; i++) {
        uint16_t id = le16_to_cpu(list[i]);
        FemuCtrl *ctrl = nvme_ns_shared(n) ? nvme_subsys_ctrl(n->subsys, id) :
                         id == n->cntlid ? n : NULL;

        if (!ctrl || (i > 1 && id <= le16_to_cpu(list[i - 1]))) {
            return nvme_ns_cmd_error(n, cmd, NVME_CTRL_LIST_INVALID, 2 * i);
        }
        if (nvme_ns_attached(ctrl, ns) == !sel) {
            return nvme_ns_cmd_error(n, cmd,
                                    sel ? NVME_NS_NOT_ATTACHED :
                                    NVME_NS_ALREADY_ATTACHED, 2 * i);
        }
    }
    if (!sel && nvme_ns_shared(n) && !(ns->id_ns.nmic & 1)) {
        if (count > 1) {
            return nvme_ns_cmd_error(n, cmd, NVME_NS_PRIVATE, 2);
        }
        for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
            FemuCtrl *ctrl = nvme_subsys_ctrl(n->subsys, i);

            if (ctrl && nvme_ns_attached(ctrl, ns)) {
                return nvme_ns_cmd_error(n, cmd, NVME_NS_PRIVATE, 2);
            }
        }
    }
    resume = nvme_pause_pollers(n);
    for (uint16_t i = 1; i <= count; i++) {
        FemuCtrl *ctrl = nvme_ns_shared(n) ?
                        nvme_subsys_ctrl(n->subsys, le16_to_cpu(list[i])) : n;

        if (sel) {
            nvme_retire_ns_requests(ctrl, ns);
        }
        if (nvme_ns_shared(n)) {
            if (sel) {
                clear_bit(nsid - 1, ctrl->attached_ns);
            } else {
                set_bit(nsid - 1, ctrl->attached_ns);
            }
        } else {
            ns->attached = !sel;
        }
        nvme_ns_changed(ctrl, ns->id, true);
        nvme_ana_ns_change(ctrl, ns->id);
    }
    nvme_resume_pollers(n, resume);
    femu_lsi_topology();
    return NVME_SUCCESS;
}

/*
 * Command and Feature Lockdown (Base 2.3, 8.1.5). Which commands can be
 * prohibited is vendor specific. FEMU keeps the commands a host needs to
 * see and undo a lockdown: queues, Identify, Get Log Page, Get Features,
 * Abort, AER, Doorbell Buffer Config and Lockdown itself. Vendor opcodes
 * (C0h and up) stay out too. Every other supported admin command can be
 * prohibited, and so can every changeable Feature Identifier.
 */
static bool nvme_lockable_opc(FemuCtrl *n, uint8_t opc)
{
    switch (opc) {
    case NVME_ADM_CMD_DELETE_SQ:
    case NVME_ADM_CMD_CREATE_SQ:
    case NVME_ADM_CMD_GET_LOG_PAGE:
    case NVME_ADM_CMD_DELETE_CQ:
    case NVME_ADM_CMD_CREATE_CQ:
    case NVME_ADM_CMD_IDENTIFY:
    case NVME_ADM_CMD_ABORT:
    case NVME_ADM_CMD_GET_FEATURES:
    case NVME_ADM_CMD_ASYNC_EV_REQ:
    case NVME_ADM_CMD_SET_DB_MEMORY:
    case NVME_ADM_CMD_LOCKDOWN:
        return false;
    }
    return opc < 0xc0 && (nvme_admin_effects(n, opc) & NVME_CMD_EFF_CSUPP);
}

static bool nvme_lockable_fid(FemuCtrl *n, uint8_t fid)
{
    return nvme_fid_supported(n, fid) &&
           (nvme_feat_cap(n, fid) & NVME_FEAT_CAP_CHANGE);
}

/* the Admin Submission Queue refuses a prohibited command or FID */
static bool nvme_locked_out(FemuCtrl *n, NvmeCmd *cmd)
{
    if (!n->lockdown) {
        return false;
    }
    if (test_bit(cmd->opcode, n->lock_opc)) {
        return true;
    }
    return cmd->opcode == NVME_ADM_CMD_SET_FEATURES &&
           test_bit(le32_to_cpu(cmd->cdw10) & 0xff, n->lock_fid);
}

/*
 * Lockdown (Base 2.3, 5.2.15). FEMU has no Management Endpoint, so only
 * IFC 00b (the Admin Submission Queue) is valid. Scope 0h names an admin
 * opcode, 2h a Feature Identifier; an MI opcode (3h) cannot be prohibited
 * on the admin queue. CDW14 (UUID Index) is not used: the effects log does
 * not claim UUID selection for this command.
 */
static uint16_t nvme_lockdown(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint8_t scp = dw10 & 0xf;
    bool prhbt = dw10 & (1 << 4);
    uint8_t ifc = (dw10 >> 5) & 0x3;
    uint8_t ofi = (dw10 >> 8) & 0xff;
    unsigned long *map;

    if (ifc != 0 || scp == 1 || scp > 4 || scp == 4) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (scp == 3) {
        return NVME_PROHIBIT_NOT_SUPPORTED | NVME_DNR;
    }
    if (scp == 0 ? !nvme_lockable_opc(n, ofi) : !nvme_lockable_fid(n, ofi)) {
        return NVME_PROHIBIT_NOT_SUPPORTED | NVME_DNR;
    }
    map = scp == 0 ? n->lock_opc : n->lock_fid;
    if (prhbt) {
        set_bit(ofi, map);
    } else {
        clear_bit(ofi, map);
    }
    return NVME_SUCCESS;
}

/*
 * Command and Feature Lockdown log (14h, Base 2.3 Figure 271). LSP bits
 * 3:0 are the Scope, bits 5:4 the Contents: 00b what can be prohibited,
 * 01b what the admin queue refuses now. Contents 10b asks about a
 * Management Endpoint, which FEMU does not have. The list is in order.
 */
static uint16_t nvme_lockdown_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                  uint64_t off)
{
    uint8_t lsp = (le32_to_cpu(cmd->cdw10) >> 8) & 0x7f;
    uint8_t scp = lsp & 0xf;
    uint8_t cnt = (lsp >> 4) & 0x3;
    uint8_t log[512] = { 0 };
    int len = 0;

    if (cnt > 1 || scp == 1 || scp > 4 || off >= sizeof(log)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    log[0] = cnt << 4 | scp;
    for (int v = 0; v < 256 && (scp == 0 || scp == 2); v++) {
        bool in;

        if (scp == 0) {
            in = cnt ? test_bit(v, n->lock_opc) : nvme_lockable_opc(n, v);
        } else {
            in = cnt ? test_bit(v, n->lock_fid) : nvme_lockable_fid(n, v);
        }
        if (in) {
            log[4 + len++] = v;
        }
    }
    log[3] = len;
    return dma_read_prp(n, log + off, MIN(sizeof(log) - off, buf_len),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * The admin commands an NVM subsystem sanitize in progress allows (Base
 * 2.3, Figure 143); Sanitize checks its own action.
 */
static bool nvme_sanitize_allows(NvmeCmd *cmd)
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
static uint16_t nvme_sanns_admin_check(FemuCtrl *n, NvmeCmd *cmd)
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

/* the longest Security Send or Receive transfer the controller takes */
#define FEMU_OPAL_XFER_MAX  (64 * 1024)

static uint16_t nvme_security_status(FemuOpalIf r)
{
    switch (r) {
    case FEMU_OPAL_IF_GOOD:
        return NVME_SUCCESS;
    case FEMU_OPAL_IF_SEQUENCE:
        return NVME_CMD_SEQ_ERROR | NVME_DNR;
    case FEMU_OPAL_IF_DENIED:
        return NVME_OPERATION_DENIED | NVME_DNR;
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/* SPDM over the storage binding, DSP0286 */
#define FEMU_SPDM_SECP      0xe8

/*
 * Protocol E8h, DSP0286 7.1.2: the command goes to the SPDM responder
 * and never to the TPer, so no TCG response is lost or paused. NSSF and
 * NSID are reserved and not checked; SPSP goes out with all 16 bits. A
 * Receive maps the host buffer first, so a bad PRP list fails before
 * the responder gives up its reply; the rest of the buffer gets zeros.
 */
static uint16_t nvme_security_spdm(FemuCtrl *n, NvmeCmd *cmd, bool send)
{
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint16_t spsp = (dw10 >> 8) & 0xffff;
    uint32_t len = le32_to_cpu(cmd->cdw11);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    const uint8_t *data;
    uint32_t dlen;
    QEMUSGList qsg;
    QEMUIOVector iov;
    uint16_t status;

    if (!femu_spdm_nvme(n)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (send) {
        g_autofree uint8_t *buf = NULL;

        /* refused with no data transfer (DSP0286 Table 16) */
        if (len > SPDM_SOCKET_MAX_MESSAGE_BUFFER_SIZE - 7) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        buf = g_malloc0(MAX(len, 1));

        if (len) {
            status = dma_write_prp(n, buf, len, prp1, prp2);
            if (status) {
                return status;
            }
        }
        return femu_spdm_nvme_send(n, spsp, buf, len);
    }
    if (len) {
        status = nvme_map_prp(&qsg, &iov, prp1, prp2, len, n);
        if (status) {
            return status;
        }
    }
    status = femu_spdm_nvme_recv(n, spsp, len, &data, &dlen);
    if (!len) {
        return status;
    }
    if (status) {
        dma_unmap(&qsg, &iov);
        return status;
    }
    return dma_fill_mapped(n, &qsg, &iov, data, dlen, len);
}

/*
 * Protocol 00h with spdm_trans=nvme (SPC-5 7.7.1): the list adds E8h to
 * the TPer protocols, in order. With no TPer, the certificate query
 * (SPSP 0001h) returns a zero length. A Send is refused.
 */
static uint16_t nvme_security_info(FemuCtrl *n, NvmeCmd *cmd, bool send)
{
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint16_t spsp = (dw10 >> 8) & 0xffff;
    uint32_t len = le32_to_cpu(cmd->cdw11);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint8_t l[16] = { 0 };
    int k = 8;

    if (send || spsp > 1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (spsp == 0) {
        l[k++] = 0x00;
        if (n->opal_tper) {
            l[k++] = 0x01;
            l[k++] = 0x02;
        }
        if (n->kpio) {
            l[k++] = 0x03;
        }
        l[k++] = FEMU_SPDM_SECP;
        l[7] = k - 8;
    } else {
        k = 0;
    }
    return dma_read_prp_fill(n, l, k, len, prp1, prp2);
}

/*
 * Security Send (81h) and Security Receive (82h), Base 2.3 5.2.23 and
 * 5.2.25. Every byte the host names moves: a Receive pads with zeros, and
 * a discarded Send is still read. An interface error moves nothing and
 * carries DNR (SIIS 6.5, Table 25). A response leaves the TPer only once
 * the host has it, so a failed transfer keeps it for the next Receive.
 */
static uint16_t nvme_security(FemuCtrl *n, NvmeCmd *cmd, bool send)
{
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint8_t secp = dw10 >> 24;
    uint16_t spsp = (dw10 >> 8) & 0xffff;
    uint32_t len = le32_to_cpu(cmd->cdw11);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    g_autofree uint8_t *buf = NULL;
    bool timeout;
    FemuOpalIf r;
    uint16_t status;

    if (len > FEMU_OPAL_XFER_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (secp == FEMU_SPDM_SECP) {
        return nvme_security_spdm(n, cmd, send);
    }
    /* with a TPer, the certificate query and the rest stay with it */
    if (secp == FEMU_OPAL_SECP_INFO && femu_spdm_nvme(n) &&
        (spsp == 0 || !n->opal_tper)) {
        return nvme_security_info(n, cmd, send);
    }
    if (!n->opal_tper) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    buf = g_malloc0(MAX(len, FEMU_OPAL_BUF));
    if (send) {
        r = femu_opal_send_check(n->opal_tper, secp, spsp, len);
        if (r) {
            return nvme_security_status(r);
        }
        if (len) {
            status = dma_write_prp(n, buf, len, prp1, prp2);
            if (status) {
                return status;
            }
        }
        r = femu_opal_quiet_send(n, secp, spsp, le32_to_cpu(cmd->nsid), buf,
                                 len, &timeout);
        if (timeout) {
            return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        }
        return nvme_security_status(r);
    }
    r = femu_opal_recv_ns(n->opal_tper, secp, spsp, le32_to_cpu(cmd->nsid),
                          buf, len);
    if (r) {
        return nvme_security_status(r);
    }
    if (len) {
        status = dma_read_prp(n, buf, len, prp1, prp2);
        if (status) {
            return status;
        }
    }
    femu_opal_consume(n->opal_tper);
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

/*
 * Controller events past this many queued are dropped, so the queue stays
 * bounded. An event about a namespace is not counted against it: identical
 * events coalesce, so each namespace holds at most one entry per kind of
 * event, and the only such event today is Zone Descriptor Changed. Dropping
 * one lost that namespace's notice for good, as nothing raises it again.
 * FEMU_AER_MAX_NS_QUEUED still caps the whole queue against a new caller.
 */
#define FEMU_AER_MAX_QUEUED     16
#define FEMU_AER_MAX_NS_QUEUED  (FEMU_AER_MAX_QUEUED + NVME_MAX_NAMESPACES)

/*
 * Post one admin completion, with @status, for an entry the controller had
 * been holding.
 */
void nvme_post_held_cqe(FemuCtrl *n, const NvmeAerHold *hold,
                        const NvmeAerResult *result, uint32_t nsid,
                        uint16_t status)
{
    NvmeCQueue *cq = n->cq[hold->cqid];
    NvmeSQueue *sq = n->sq[hold->sqid];
    NvmeCqe cqe;

    /*
     * is_active is not checked here: it marks a queue brought up by Create I/O
     * Completion Queue, and the admin queue an Async Event Request arrives on
     * is built at controller enable instead, so it never carries the flag.
     */
    if (!cq) {
        return;
    }

    memset(&cqe, 0, sizeof(cqe));
    memcpy(&cqe.n.result, result, sizeof(*result));
    cqe.n.rsvd = cpu_to_le32(nsid);
    cqe.cid = hold->cid;
    cqe.status = cpu_to_le16(status << 1 | cq->phase);
    cqe.sq_id = cpu_to_le16(hold->sqid);
    /* where the queue head is now, not where it was when the request came */
    cqe.sq_head = cpu_to_le16(sq ? sq->head : hold->sq_head);

    nvme_write_cqe(n, cq, &cqe);
    nvme_inc_cq_tail(cq);
    nvme_isr_notify_admin(cq);
}

/*
 * Hand queued events to the Async Event Requests the host has outstanding.
 *
 * One event of a given type is reported at a time: posting sets that type in
 * aer_mask, and the mask is only cleared when the host reads the log page the
 * event pointed at. Until then further events of that type stay queued, so the
 * host is not told the same thing twice before it has looked.
 */
/*
 * Post queued events. Only ever called from the vCPU thread or from the
 * aer_bh bottom half, both of which hold the BQL, so outstanding_aers,
 * aer_mask and aer_held need no lock of their own. aer_lock covers just the
 * queue and its count, which a poller thread also appends to.
 */
void nvme_process_aers(FemuCtrl *n)
{
    /* an events_file cfs stopped the controller: no AER until a reset */
    if (unlikely(n->fs_cfs)) {
        return;
    }
    for (;;) {
        NvmeAsyncEvent *event = NULL, *cand, *next;

        /* a full completion queue takes the event once the host makes room */
        if (n->outstanding_aers) {
            NvmeCQueue *cq = n->cq[n->aer_held[n->outstanding_aers - 1].cqid];

            if (cq && nvme_cq_full(cq)) {
                return;
            }
        }

        qemu_mutex_lock(&n->aer_lock);
        QSIMPLEQ_FOREACH_SAFE(cand, &n->aer_queue, entry, next) {
            if (!n->outstanding_aers) {
                break;          /* nothing to complete it with */
            }
            if (nvme_is_ns_notice(cand) ? n->ns_notice_masked :
                !nvme_is_one_shot(cand) &&
                n->aer_mask & (1 << cand->result.event_type)) {
                continue;       /* already reported, awaiting the log read */
            }
            QSIMPLEQ_REMOVE(&n->aer_queue, cand, NvmeAsyncEvent, entry);
            n->aer_queued--;
            event = cand;
            break;
        }
        qemu_mutex_unlock(&n->aer_lock);

        if (!event) {
            return;
        }
        /* an alert is checked against the page it announces */
        if (femu_lsi_is_alert(event) && !femu_lsi_post(n)) {
            g_free(event);
            continue;
        }

        if (nvme_is_ns_notice(event)) {
            n->ns_notice_masked = true;
        } else if (!nvme_is_one_shot(event)) {
            n->aer_mask |= 1 << event->result.event_type;
            n->aer_shown[event->result.event_type].log_page =
                event->result.log_page;
            n->aer_shown[event->result.event_type].nsid = event->nsid;
        }
        n->outstanding_aers--;

        nvme_post_held_cqe(n, &n->aer_held[n->outstanding_aers],
                           &event->result, event->nsid, NVME_SUCCESS);
        g_free(event);
        femu_lsi_room(n);
    }
}

/*
 * Raise an asynchronous event, reporting it as soon as an AER is available. An
 * event about one namespace names it in dword 1 of the completion.
 */
bool nvme_enqueue_ns_event(FemuCtrl *n, uint8_t event_type, uint8_t event_info,
                           uint8_t log_page, uint32_t nsid)
{
    NvmeAsyncEvent *event;
    NvmeAsyncEvent *dup;
    uint32_t ctrl_queued = 0;

    trace_femu_aer_enqueue(event_type, event_info, log_page, nsid);
    event = g_new0(NvmeAsyncEvent, 1);
    event->result.event_type = event_type;
    event->result.event_info = event_info;
    event->result.log_page = log_page;
    event->nsid = nsid;

    qemu_mutex_lock(&n->aer_lock);
    /*
     * One queued copy of an event says all a second would, and copies would
     * fill the queue and push out other namespaces' events.
     */
    QSIMPLEQ_FOREACH(dup, &n->aer_queue, entry) {
        if (dup->result.event_type == event_type &&
            dup->result.event_info == event_info &&
            dup->result.log_page == log_page && dup->nsid == nsid) {
            qemu_mutex_unlock(&n->aer_lock);
            g_free(event);
            return true;
        }
        ctrl_queued += !dup->nsid;
    }
    if (nsid ? n->aer_queued >= FEMU_AER_MAX_NS_QUEUED :
               ctrl_queued >= FEMU_AER_MAX_QUEUED) {
        qemu_mutex_unlock(&n->aer_lock);
        g_free(event);
        return false;
    }
    QSIMPLEQ_INSERT_TAIL(&n->aer_queue, event, entry);
    n->aer_queued++;
    qemu_mutex_unlock(&n->aer_lock);

    /*
     * Posting happens in the bottom half. A zoned namespace raises events from
     * its I/O handler, which runs on a poller thread, and that thread must not
     * touch the admin completion queue the vCPU thread is serving.
     */
    qemu_bh_schedule(n->aer_bh);
    return true;
}

bool nvme_enqueue_event(FemuCtrl *n, uint8_t event_type, uint8_t event_info,
                        uint8_t log_page)
{
    return nvme_enqueue_ns_event(n, event_type, event_info, log_page, 0);
}

/*
 * The host has read, without Retain Asynchronous Event, the log page
 * @log_page of namespace @nsid. With @drop, queued events of the type for
 * that log go: the host has seen the state they describe. Without it they
 * stay, for a change the read did not include. The type stays masked until
 * the host reads the log of the event reported last (Base 2.3, 5.2.2), so a
 * read of another namespace's log leaves it masked. The caller posts what
 * this frees with nvme_process_aers(), outside its own locks.
 */
void nvme_clear_ns_events(FemuCtrl *n, uint8_t event_type, uint8_t log_page,
                          uint32_t nsid, bool drop)
{
    NvmeAsyncEvent *event, *next;

    if (n->aer_shown[event_type].log_page == log_page &&
        n->aer_shown[event_type].nsid == nsid) {
        n->aer_mask &= ~(1 << event_type);
    }

    if (!drop) {
        return;
    }
    qemu_mutex_lock(&n->aer_lock);
    QSIMPLEQ_FOREACH_SAFE(event, &n->aer_queue, entry, next) {
        if (event->result.event_type == event_type &&
            event->result.log_page == log_page && event->nsid == nsid) {
            QSIMPLEQ_REMOVE(&n->aer_queue, event, NvmeAsyncEvent, entry);
            n->aer_queued--;
            g_free(event);
        }
    }
    qemu_mutex_unlock(&n->aer_lock);
    femu_lsi_room(n);
}

void nvme_clear_events(FemuCtrl *n, uint8_t event_type)
{
    NvmeAsyncEvent *event, *next;

    n->aer_mask &= ~(1 << event_type);

    /*
     * Every other place that touches the queue holds this, because a poller
     * can be appending to it: the zoned mode reports a zone taken read only
     * from there. Walking it unlocked can free an entry the bottom half is
     * about to post and leaves the count out of step with the list.
     */
    qemu_mutex_lock(&n->aer_lock);
    QSIMPLEQ_FOREACH_SAFE(event, &n->aer_queue, entry, next) {
        if (event->result.event_type == event_type) {
            QSIMPLEQ_REMOVE(&n->aer_queue, event, NvmeAsyncEvent, entry);
            n->aer_queued--;
            g_free(event);
        }
    }
    qemu_mutex_unlock(&n->aer_lock);
    femu_lsi_room(n);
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
