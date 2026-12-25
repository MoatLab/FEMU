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

#define NVME_IDENTIFY_DATA_SIZE 4096

/*
 * Build the flat guest-RAM GPA->HVA table consulted by nvme_rw_rawmap().
 * Runs once at dataplane start on the vCPU/main thread under the BQL using
 * address_space_translate() under an RCU read lock (no map/unmap refcount
 * contention at high vCPU counts). Skipped when live migration, TCG, vIOMMU,
 * fuzzing, or MAP_SHARED host-sync backends are active so dirty logging, TB
 * invalidation, IOMMU translation, and fuzzer hooks keep full QEMU DMA.
 */
void hiops_rammap_build(FemuCtrl *n)
{
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    unsigned mdts_shift = 12 + NVME_CAP_MPSMIN(n->bar.cap) + n->mdts;
    uint64_t gpa = 0;
    const uint64_t gpa_max = 1ULL << 46;
    int gaps = 0;

    n->hiops_nram = 0;
    if (n->hiops_rawmap && !n->migratable && !n->test_fuzz && !tcg_enabled() &&
        n->mbe && n->mbe->logical_space &&
        n->mbe->mode != FEMU_STORE_HOST_SYNC &&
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
                !memory_region_is_rom(mr)) {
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

    n->mdts_max_bytes = (n->mdts && mdts_shift < 64) ?
                        (UINT64_C(1) << mdts_shift) : UINT64_MAX;
    n->fast_skip_clock_cfg = NOSSD(n) && n->hiops_inline && !n->stage_sets &&
                             !n->io_trace && !n->pcie_enabled &&
                             !n->fw_enabled && !n->dram_mbps &&
                             !n->dram_banks && !n->crypto_mbps && !n->rate;
    n->fast_batch_clock_cfg = !n->stage_sets && !n->io_trace && !n->rate;
    n->fast_nossd_cfg = n->fast_skip_clock_cfg && n->hiops_nram > 0 &&
                        n->mbe && n->mbe->logical_space &&
                        !n->power_loss && !n->fused_cw && !n->eol_admit &&
                        !n->eol_read_only && !n->ana &&
                        !n->reservations && !n->opal && !n->kpio &&
                        !n->cancel && !n->ns_wp && !n->power_states &&
                        !n->subsys && !n->cxl_dev && !n->meta &&
                        !n->persist_file && !n->sriov_max_vfs &&
                        !n->sriov_is_vf && !n->ocp && !n->fsched &&
                        !n->sdc && !n->err_read_unc_ppm &&
                        !n->err_write_fail_ppm && !n->nvme_live_mig;
    n->fast_bbssd_cfg = BBSSD(n) && n->fast_batch_clock_cfg &&
                        n->hiops_nram > 0 && n->mbe && n->mbe->logical_space &&
                        !n->hiops_dsa &&
                        !n->pcie_enabled && !n->fw_enabled &&
                        !n->dram_mbps && !n->dram_banks &&
                        !n->crypto_mbps && !n->power_loss &&
                        !n->fused_cw && !n->eol_admit && !n->eol_read_only &&
                        !n->ana && !n->reservations &&
                        !n->opal && !n->kpio && !n->cancel && !n->ns_wp &&
                        !n->power_states && !n->subsys && !n->cxl_dev &&
                        !n->meta && !n->persist_file && !n->sriov_max_vfs &&
                        !n->sriov_is_vf && !n->ocp && !n->fsched && !n->sdc &&
                        !n->io_causes && !n->streams && !n->plp &&
                        !n->err_read_unc_ppm && !n->err_write_fail_ppm &&
                        !nvme_ns_shared(n) && !n->nvme_live_mig;
    n->fast_cpl_cfg = !n->stage_sets && !n->fused_cw && !n->pcie_enabled &&
                      !n->dram_mbps && !n->dram_banks &&
                      !n->crypto_mbps && !n->fw_enabled &&
                      !n->cancel && !n->cxl_dev && !n->hiops_dsa &&
                      !n->reservations && !n->ocp &&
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
typedef struct NvmeOcpValFeat {
    uint8_t fid;
    uint8_t shift;          /* of the value in Set Features CDW11 */
    uint32_t mask;          /* of the value, after the shift */
    uint32_t def;
} NvmeOcpValFeat;

static const NvmeOcpValFeat nvme_ocp_val_feats[] = {
    { NVME_OCP_PLP_FAIL_MODE,       30, 0x3,    1 },
    { NVME_OCP_PLP_HEALTH_INTERVAL, 16, 0xffff, 0 },
    { NVME_OCP_TELEMETRY_PROFILE,    0, 0xff,   0 },
    { NVME_OCP_IDLE_WAKE_UP,         0, 0xffff, 0 },
};

static const NvmeOcpValFeat *nvme_ocp_val_feat(uint8_t fid)
{
    for (int i = 0; i < ARRAY_SIZE(nvme_ocp_val_feats); i++) {
        if (nvme_ocp_val_feats[i].fid == fid) {
            return &nvme_ocp_val_feats[i];
        }
    }
    return NULL;
}

/* the OCP features of NVM subsystem scope (OCP 4.15, the feature table) */
static bool nvme_ocp_subsys_fid(uint8_t fid)
{
    return fid == NVME_OCP_DSSD_POWER_STATE ||
           fid == NVME_OCP_EVENT_INJECTION || nvme_ocp_val_feat(fid);
}

/*
 * The factory value: plp_fail_mode picks C2h's (ROWTM-1 makes it ROM), and
 * with plp the check runs every 15 minutes (PLP-7).
 */
static uint32_t nvme_ocp_val_def(FemuCtrl *n, const NvmeOcpValFeat *f)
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
static uint16_t nvme_ocp_val_set(FemuCtrl *n, const NvmeOcpValFeat *f,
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
static uint32_t nvme_feat_cap(FemuCtrl *n, uint8_t fid)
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
static bool nvme_feat_uses_nsid(FemuCtrl *n, uint8_t fid)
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
static bool nvme_feature_uidx_ok(FemuCtrl *n, NvmeCmd *cmd, uint8_t fid)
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

static uint16_t nvme_hmb_set(FemuCtrl *n, NvmeCmd *cmd)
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
static uint16_t nvme_hmb_get(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe,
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

    sq = g_malloc0(sizeof(*sq));
    if (nvme_init_sq(sq, n, prp1, sqid, cqid, qsize + 1,
                NVME_SQ_FLAGS_QPRIO(qflags),
                NVME_SQ_FLAGS_PC(qflags))) {
        g_free(sq);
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

    cq = g_malloc0(sizeof(*cq));
    assert(cq != NULL);
    if (nvme_init_cq(cq, n, prp1, cqid, vector, qsize + 1,
                     NVME_CQ_FLAGS_IEN(qflags), NVME_CQ_FLAGS_PC(qflags))) {
        g_free(cq);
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
        n->fs_hung = g_new0(union cq_req_list, n->nr_pollers + 1);
        n->fs_fence_ack = g_new0(uint32_t, n->nr_pollers + 1);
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
        n->adm_freeze_ack = g_new0(uint32_t, n->nr_pollers + 1);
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

static uint16_t nvme_rpt_empty_id_struct(FemuCtrl *n, NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint8_t id[NVME_IDENTIFY_DATA_SIZE] = {};

    return dma_read_prp(n, id, sizeof(id), prp1, prp2);
}

static inline bool nvme_csi_has_nvm_support(NvmeNamespace *ns)
{
    switch (ns->csi) {
    case NVME_CSI_NVM:
    case NVME_CSI_ZONED:
        return true;
    }

    return false;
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
static bool nvme_csi_supported(FemuCtrl *n, uint8_t csi)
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

static bool nvme_ns_media_ro(NvmeNamespace *ns)
{
    return femu_wp(ns) ||
           (ns->ssd && (NS_BBSSD(ns) || NS_CSD(ns)) &&
            ssd_media_read_only(ns->ssd));
}

/*
 * The Key Per I/O status of a namespace: KPIOSNS (bit 1) with kpio, and
 * KPIOENS (bit 0) from the published view (Base Figure 335, NVM Figure 114).
 */
static uint8_t nvme_kpio_ns_status(FemuCtrl *n, NvmeNamespace *ns)
{
    const FemuKpioView *v = femu_kpio_ns_view(n, ns);

    if (!v) {
        return 0;
    }
    return 0x2 | (v->enabled ? 0x1 : 0);
}

static uint16_t nvme_identify_ns(FemuCtrl *n, NvmeCmd *cmd,
                                  bool present)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t nsid = le32_to_cpu(c->nsid);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (!present && nsid == NVME_NSID_BROADCAST &&
        nvme_ns_mgmt_cmds(n)) {
        NvmeIdNs id;

        nvme_ns_common_identify(n, &id);
        return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
    }
    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = present ? nvme_ns_allocated(n, nsid) : nvme_ns(n, nsid);
    if (unlikely(!ns)) {
        return nvme_rpt_empty_id_struct(n, cmd);
    }

    /*
     * CNS 00h belongs to the NVM Command Set and the sets built on it; Base
     * 2.0 prohibits it for any other (Figure 273 note 11). A host reads such
     * a namespace's size and format from CNS 08h instead.
     */
    if (ns->csi != NVME_CSI_NVM && ns->csi != NVME_CSI_ZONED) {
        return NVME_INVALID_CMD_SET | NVME_DNR;
    }
    if (nvme_ns_media_ro(ns) || n->ocp || n->kpio_view) {
        NvmeIdNs id = ns->id_ns;

        if (nvme_ns_media_ro(ns)) {
            id.nsattr |= NVME_NSATTR_CWP;
        }
        id.kpios = nvme_kpio_ns_status(n, ns);
        id.nuse = cpu_to_le64(nvme_ns_nuse(n, ns));
        return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
    }
    return dma_read_prp(n, (uint8_t *)&ns->id_ns, sizeof(NvmeIdNs), prp1, prp2);
}

/*
 * CNS 05h for the NVM Command Set. Without pif=2 it is all zero. With it,
 * every format with metadata reports the 64-bit guard (ELBAF PIF 10b),
 * and Linux then reads 16-byte PI tuples (CTRATT.ELBAS).
 */
QEMU_BUILD_BUG_ON(sizeof(FemuIdNsNvm) != NVME_IDENTIFY_DATA_SIZE);

/*
 * The extended formats of @id_ns. PIC: 16-bit guard with storage tag
 * (bit 0) and storage tag check read (bit 2), as NVM 1.2 Figure 118 asks
 * when a 64-bit guard format exists.
 */
static void nvme_fill_ns_nvm(FemuCtrl *n, const NvmeIdNs *id_ns,
                             FemuIdNsNvm *id)
{
    if (n->pif != 1 && n->pif != 2) {
        return;
    }
    id->pic = n->pif == 2 ? 0x05 : 0x03;
    for (int i = 0; i <= id_ns->nlbaf && i < 16; i++) {
        if (le16_to_cpu(id_ns->lbaf[i].ms) >= 16) {
            id->elbaf[i] = cpu_to_le32((uint32_t)n->pif << 7);
        }
    }
}

static uint16_t nvme_identify_ns_nvm(FemuCtrl *n, NvmeCmd *cmd,
                                     NvmeNamespace *ns)
{
    g_autofree FemuIdNsNvm *id = g_new0(FemuIdNsNvm, 1);
    NvmeIdNs caps;

    /* with no namespace, the formats the controller can make */
    if (!ns) {
        nvme_ns_common_identify(n, &caps);
    }
    nvme_fill_ns_nvm(n, ns ? &ns->id_ns : &caps, id);
    return dma_read_prp(n, (uint8_t *)id, sizeof(*id),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_identify_ns_csi(FemuCtrl *n, NvmeCmd *cmd,
                                  bool present)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t nsid = le32_to_cpu(c->nsid);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (!present && nsid == NVME_NSID_BROADCAST &&
        nvme_ns_mgmt_cmds(n)) {
        if (c->csi != NVME_CSI_NVM) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        /* the extended formats of every namespace the pool can make */
        return nvme_identify_ns_nvm(n, cmd, NULL);
    }
    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = present ? nvme_ns_allocated(n, nsid) : nvme_ns(n, nsid);
    if (unlikely(!ns)) {
        return nvme_rpt_empty_id_struct(n, cmd);
    }

    if (c->csi == NVME_CSI_NVM && nvme_csi_has_nvm_support(ns)) {
        return nvme_identify_ns_nvm(n, cmd, ns);
    } else if (c->csi == NVME_CSI_ZONED && ns->csi == NVME_CSI_ZONED) {
        /*
         * An Identify data structure is 4096 bytes. This transferred the
         * host's memory page size instead, which a guest sets through CC.MPS
         * and can raise above that whenever the controller advertises it,
         * reading past the end of the structure.
         */
        return dma_read_prp(n, (uint8_t *)ns->id_ns_zoned,
                            NVME_IDENTIFY_DATA_SIZE, prp1, prp2);
    } else if (c->csi == NVME_CSI_KV && ns->csi == NVME_CSI_KV) {
        return kvssd_identify_ns_csi(n, ns, cmd);
    } else if ((c->csi == NVME_CSI_SLM || c->csi == NVME_CSI_CP) &&
               ns->csi == c->csi) {
        return femu_csd_identify_ns(n, ns, cmd);
    }

    return NVME_INVALID_FIELD | NVME_DNR;
}

/*
 * A block erase sanitizes the whole subsystem, which here means every
 * namespace, and only block namespaces can be erased the way Format erases
 * them; the other modes keep geometry of their own. Offer it only then.
 */
bool nvme_can_sanitize(FemuCtrl *n)
{
    /*
     * A sanitize would erase the medium behind its CXL cache. Key Per I/O
     * takes choice b) of KPIO SSC 5.9: Sanitize fails while the SP is
     * owned (femu_opal_owned()).
     */
    if (n->cxl_dev) {
        return false;
    }
    for (int i = 0; i < n->namespace_limit; i++) {
        if (!n->namespaces[i].allocated) {
            continue;
        }
        if (!NS_BBSSD(&n->namespaces[i]) && !NS_NOSSD(&n->namespaces[i])) {
            return false;
        }
    }
    return n->namespace_limit > 0;
}

static uint16_t nvme_identify_ctrl(FemuCtrl *n, NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    NvmeIdCtrl id;

    /* assigned when the controller joins its subsystem, after realize */
    n->id_ctrl.cntlid = cpu_to_le16(n->cntlid);
    for (int i = 0; i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated && NS_ZNSSD(&n->namespaces[i])) {
            n->id_ctrl.oaes |= cpu_to_le32(NVME_AEC_ZDCN);
        }
    }

    /*
     * The capabilities are derived again for the answer, which keeps it in
     * step with logs 00h and 05h; the copy leaves the controller's own fields,
     * which the FTL reads, untouched.
     */
    id = n->id_ctrl;
    nvme_caps_id_ctrl(n, &id);

    return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
}

static uint16_t nvme_identify_ctrl_csi(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    /* ZNS 1.2 Figure 61 */
    typedef struct NvmeIdCtrlZoned {
        uint8_t     zasl;
        uint8_t     rsvd1[31];
        uint32_t    ver;
        uint8_t     rsvd36[4060];
    } NvmeIdCtrlZoned;

    NvmeIdCtrlZoned id = {};

    QEMU_BUILD_BUG_ON(sizeof(NvmeIdCtrlZoned) != NVME_IDENTIFY_DATA_SIZE);
    QEMU_BUILD_BUG_ON(offsetof(NvmeIdCtrlZoned, ver) != 32);

    if (c->csi == NVME_CSI_NVM) {
        uint8_t nvm[NVME_IDENTIFY_DATA_SIZE] = {};

        /* WZSL, byte 1, in MDTS units: a hard limit with NVMWZSV clear */
        if (n->eol_admit &&
            nvme_io_effects(n, NVME_CSI_NVM, NVME_CMD_WRITE_ZEROES)) {
            nvm[1] = n->mdts;
        }
        if (!OCSSD(n)) {
            /*
             * AOCS.RALBAS, byte 18 bit 0: Get LBA Status serves action type
             * 02h wherever dispatch accepts the command.
             */
            if (nvme_admin_effects(n, NVME_ADM_CMD_GET_LBA_STATUS)) {
                nvm[18] |= 0x1;
            }
            /* VER, bytes 23:20 (NVM 1.1 Figure 120, mandatory) */
            stl_le_p(&nvm[20], NVME_NVM_SPEC_VER);
        }
        /* KPIOCAP, byte 16: KPIOS 1, KPIOSC 0 */
        nvm[16] = n->kpio ? 0x1 : 0;
        return dma_read_prp(n, nvm, sizeof(nvm), prp1, prp2);
    } else if (c->csi == NVME_CSI_ZONED) {
        id.zasl = n->zasl;
        if (!OCSSD(n)) {
            id.ver = cpu_to_le32(NVME_ZNS_SPEC_VER);
        }
        return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
    } else if (c->csi == NVME_CSI_KV) {
        return kvssd_identify_ctrl_csi(n, cmd);
    } else if ((c->csi == NVME_CSI_SLM && CSD_SLM(n)) ||
               (c->csi == NVME_CSI_CP && CSD_CP(n))) {
        return femu_csd_identify_ctrl(n, cmd);
    }

    return NVME_INVALID_FIELD | NVME_DNR;
}

/*
 * The Format Index of CNS 09h and 0Ah, CDW11 bits 15:0, if it names a format
 * of this controller: at most the raw NLBAF (FEMU reports NULBAF 0). FEMU
 * offers these CNS values only with Namespace Management, where a host needs
 * them to pick a format for a new namespace.
 */
static bool nvme_identify_fmt_ok(FemuCtrl *n, NvmeCmd *cmd, NvmeIdNs *caps)
{
    uint16_t fidx = le32_to_cpu(cmd->cdw11) & 0xffff;

    if (!nvme_ns_mgmt_cmds(n)) {
        return false;
    }
    nvme_ns_common_identify(n, caps);
    return fidx <= caps->nlbaf;
}

/* CNS 09h: the Identify Namespace fields that hold for a format index */
static uint16_t nvme_identify_fmt_nvm(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    NvmeIdNs id;

    if (c->csi != NVME_CSI_NVM || !nvme_identify_fmt_ok(n, cmd, &id)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    return dma_read_prp(n, (uint8_t *)&id, sizeof(id), prp1, prp2);
}

/*
 * CNS 0Ah with CSI 00h: the NVM Command Set specific structure for a format
 * index, with the same extended formats as CNS 05h.
 */
static uint16_t nvme_identify_fmt_csi_nvm(FemuCtrl *n, NvmeCmd *cmd)
{
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    g_autofree FemuIdNsNvm *id = g_new0(FemuIdNsNvm, 1);
    NvmeIdNs caps;

    if (!nvme_identify_fmt_ok(n, cmd, &caps)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    nvme_fill_ns_nvm(n, &caps, id);
    return dma_read_prp(n, (uint8_t *)id, sizeof(*id), prp1, prp2);
}

static uint16_t nvme_identify_nslist(FemuCtrl *n, NvmeCmd *cmd,
                                  bool present)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t min_nsid = le32_to_cpu(c->nsid);
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};
    static const int data_len = sizeof(list);
    uint32_t *list_ptr = (uint32_t *)list;
    int i, j = 0;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    /*
     * Both 0xffffffff (NVME_NSID_BROADCAST) and 0xfffffffe are invalid values
     * since the Active Namespace ID List should return namespaces with ids
     * *higher* than the NSID specified in the command. This is also specified
     * in the spec (NVM Express v1.3d, Section 5.15.4).
     */
    if (min_nsid >= NVME_NSID_BROADCAST - 1) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    for (i = 1; i <= n->namespace_limit; i++) {
        ns = present ? nvme_ns_allocated(n, i) : nvme_ns(n, i);
        if (!ns) {
            continue;
        }
        if (ns->id <= min_nsid) {
            continue;
        }
        list_ptr[j++] = cpu_to_le32(ns->id);
        if (j == data_len / sizeof(uint32_t)) {
            break;
        }
    }

    return dma_read_prp(n, list, data_len, prp1, prp2);
}

static uint16_t nvme_identify_nslist_csi(FemuCtrl *n, NvmeCmd *cmd,
                                  bool present)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t min_nsid = le32_to_cpu(c->nsid);
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};
    static const int data_len = sizeof(list);
    uint32_t *list_ptr = (uint32_t *)list;
    int i, j = 0;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (min_nsid >= NVME_NSID_BROADCAST - 1) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    /*
     * A set that is not supported is refused, and for the active list
     * (5.2.13.2.7, not 1Ah) also one that is not enabled. The one
     * combination FEMU offers enables every set when CC.CSS selects by CSI,
     * and only NVM under CC.CSS 000b.
     */
    if (!nvme_csi_supported(n, c->csi)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!present && NVME_CC_CSS(n->bar.cc) != NVME_CC_CSS_CSI &&
        (c->csi != NVME_CSI_NVM ||
         NVME_CC_CSS(n->bar.cc) == NVME_CC_CSS_ADMIN_ONLY)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    for (i = 1; i <= n->namespace_limit; i++) {
        ns = present ? nvme_ns_allocated(n, i) : nvme_ns(n, i);
        if (!ns) {
            continue;
        }
        if (ns->id <= min_nsid || c->csi != ns->csi) {
            continue;
        }
        list_ptr[j++] = cpu_to_le32(ns->id);
        if (j == data_len / sizeof(uint32_t)) {
            break;
        }
    }

    return dma_read_prp(n, list, data_len, prp1, prp2);
}

/*
 * A namespace with no EUI64 or NGUID needs a UUID of its own (Base 2.3,
 * 4.7.1.4), and one that survives a restart. Derive it from the serial number
 * and the namespace ID: RFC 9562 version 8, from a SHA-256 of the two.
 */
static void nvme_ns_uuid(FemuCtrl *n, NvmeNamespace *ns, uint8_t *uuid)
{
    g_autofree char *name = g_strdup_printf("%.20s:%u", n->id_ctrl.sn,
                                            ns->id);
    GChecksum *ck = g_checksum_new(G_CHECKSUM_SHA256);
    guint8 digest[32];
    gsize len = sizeof(digest);

    /* Boot namespaces retain the original serial/NSID identity. */
    if (ns->creation_generation) {
        char *created = g_strdup_printf("%s:%" PRIu64, name,
                                       ns->creation_generation);

        g_free(name);
        name = created;
    }
    g_checksum_update(ck, (const guchar *)name, strlen(name));
    g_checksum_get_digest(ck, digest, &len);
    g_checksum_free(ck);

    memcpy(uuid, digest, NVME_NIDL_UUID);
    uuid[6] = (uuid[6] & 0x0f) | 0x80;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
}

/*
 * NUSE. With ocp it counts the blocks that hold data: a write allocates a
 * block, a deallocate frees it (OCP 2.7 NUSE-1 forbids a fixed value).
 * Otherwise it is the capacity, as every block counts as in use.
 */
/*
 * Pollers set and clear bits of ns->util with atomic operations, so each
 * word is read atomically too. The sum is a snapshot that may lag writes
 * still in flight, as NUSE may.
 */
uint64_t nvme_ns_nuse(FemuCtrl *n, NvmeNamespace *ns)
{
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t words = BITS_TO_LONGS(nsze);
    uint64_t sum = 0;

    if (!n->ocp || !ns->util) {
        return le64_to_cpu(ns->id_ns.nuse);
    }
    for (uint64_t i = 0; i < words; i++) {
        unsigned long w = qatomic_read(&ns->util[i]);

        if (i == words - 1 && nsze % BITS_PER_LONG) {
            w &= BITMAP_LAST_WORD_MASK(nsze);
        }
        sum += ctpopl(w);
    }
    return sum;
}

/*
 * The I/O Command Set Independent Identify Namespace structure (CNS 08h,
 * Base 2.3, Figure 335), mandatory with the command sets FEMU offers. Linux
 * asks for it first and takes readiness, sharing and the endurance group from
 * it, so NRDY has to be set.
 */
/* the UUIDs of the UUID List (CNS 17h), in the byte order of the list */
static const uint8_t nvme_ocp_uuid[16] = {
    0xc1, 0x94, 0xd5, 0x5b, 0xe0, 0x94, 0x47, 0x94,
    0xa2, 0x1d, 0x29, 0x99, 0x8f, 0x56, 0xbe, 0x6f,
};
/* 2ff92965-47be-4ce0-923d-649d30079203: the FEMU counter page (C0h) */
static const uint8_t nvme_femu_uuid[16] = {
    0x2f, 0xf9, 0x29, 0x65, 0x47, 0xbe, 0x4c, 0xe0,
    0x92, 0x3d, 0x64, 0x9d, 0x30, 0x07, 0x92, 0x03,
};

/*
 * UUID List (CNS 17h, Base 2.1, 5.1.13.2.17), with ocp=on only: entry 1 is
 * the OCP UUID and entry 2 the FEMU one. An entry is 32 bytes, the first at
 * byte 32, and its UUID is at byte 16 of it.
 */
static uint16_t nvme_identify_uuid_list(FemuCtrl *n, NvmeCmd *cmd)
{
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};

    if (!n->ocp) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    memcpy(&list[32 + 16], nvme_ocp_uuid, sizeof(nvme_ocp_uuid));
    memcpy(&list[64 + 16], nvme_femu_uuid, sizeof(nvme_femu_uuid));
    return dma_read_prp(n, list, sizeof(list), le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_identify_ns_cs_indep(FemuCtrl *n, NvmeCmd *cmd,
                                          bool present)
{
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint8_t id[NVME_IDENTIFY_DATA_SIZE] = {};
    NvmeNamespace *ns;

    if (!nsid || (nsid != NVME_NSID_BROADCAST && !nvme_nsid_valid(n, nsid))) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* CNS 1Fh, mandatory with Namespace Management from 2.1 (5.2.13.2.20) */
    if (present && nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    if (nsid == NVME_NSID_BROADCAST) {
        ns = NULL;
    } else {
        ns = present ? nvme_ns_allocated(n, nsid) : nvme_ns(n, nsid);
    }
    if (ns) {
        id[0] = n->vwc ? 0 : 1 << 5;        /* NSFEAT.VWCNP */
        id[1] = ns->id_ns.nmic;
        id[2] = ns->id_ns.rescap;
        id[3] = ns->id_ns.fpi;
        /* ANAGRPID: Linux reads the group from this structure */
        memcpy(&id[4], &ns->id_ns.anagrpid, 4);
        if (nvme_ns_media_ro(ns)) {
            id[8] = NVME_NSATTR_CWP;        /* NSATTR */
        }
        /* NSFEAT.RMEDIA for the namespaces of a rotational group */
        if (nvme_subsys_rotational(n->subsys) &&
            le16_to_cpu(ns->id_ns.endgid) == 1) {
            id[0] |= 1 << 4;
        }
        stw_le_p(&id[10], le16_to_cpu(ns->id_ns.nvmsetid));
        stw_le_p(&id[12], le16_to_cpu(ns->id_ns.endgid));
        id[14] = 0x1;                       /* NSTAT.NRDY */
        /* KPIOS, byte 15; MAXKT, bytes 17:16, valid with KPIOENS only */
        id[15] = nvme_kpio_ns_status(n, ns);
        if (id[15] & 0x1) {
            stw_le_p(&id[16], MAX(femu_kpio_ns_view(n, ns)->ntags, 1) - 1);
        }
        /* one Reachability Group holds every namespace (Base 8.1.21) */
        if (CSD_SLM(n)) {
            stl_le_p(&id[20], 1);           /* RGRPID */
        }
    }

    return dma_read_prp(n, id, sizeof(id), le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_identify_ns_descr_list(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeNamespace *ns;
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    uint32_t nsid = le32_to_cpu(c->nsid);
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    struct data {
        struct {
            NvmeIdNsDescr hdr;
            uint8_t v[NVME_NIDL_UUID];
        } uuid;
        struct {
            NvmeIdNsDescr hdr;
            uint8_t v;
        } csi;
    };

    struct data *ns_descrs = (struct data *)list;

    if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    ns = nvme_ns(n, nsid);
    if (unlikely(!ns)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    ns_descrs->uuid.hdr.nidt = NVME_NIDT_UUID;
    ns_descrs->uuid.hdr.nidl = NVME_NIDL_UUID;
    nvme_ns_uuid(nvme_ns_shared(n) ? ns->ctrl : n, ns,
                 ns_descrs->uuid.v);

    ns_descrs->csi.hdr.nidt = NVME_NIDT_CSI;
    ns_descrs->csi.hdr.nidl = NVME_NIDL_CSI;
    ns_descrs->csi.v = ns->csi;

    return dma_read_prp(n, list, sizeof(list), prp1, prp2);
}

static uint16_t nvme_identify_cmd_set(FemuCtrl *n, NvmeCmd *cmd)
{
    uint8_t list[NVME_IDENTIFY_DATA_SIZE] = {};
    static const int data_len = sizeof(list);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    NVME_SET_CSI(*list, NVME_CSI_NVM);
    NVME_SET_CSI(*list, NVME_CSI_ZONED);
    NVME_SET_CSI(*list, NVME_CSI_KV);
    if (CSD_SLM(n)) {
        NVME_SET_CSI(*list, NVME_CSI_SLM);
    }
    if (CSD_CP(n)) {
        NVME_SET_CSI(*list, NVME_CSI_CP);
    }

    return dma_read_prp(n, list, data_len, prp1, prp2);
}

static uint16_t nvme_identify_ctrl_list(FemuCtrl *n, NvmeCmd *cmd,
                                        bool attached)
{
    uint16_t list[2048] = { 0 };
    uint16_t min = le32_to_cpu(cmd->cdw10) >> 16;
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    NvmeNamespace *ns;
    uint16_t count = 0;

    if (!nvme_ns_mgmt_supported(n)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (attached) {
        if (nsid == NVME_NSID_BROADCAST) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        ns = nvme_ns_allocated(n, nsid);
        if (!ns) {
            return (nvme_nsid_valid(n, nsid) ? NVME_INVALID_FIELD :
                    NVME_INVALID_NSID) | NVME_DNR;
        }
        if (nvme_ns_shared(n)) {
            for (uint32_t i = min; i < NVME_MAX_CONTROLLERS; i++) {
                FemuCtrl *ctrl = nvme_subsys_ctrl(n->subsys, i);

                if (ctrl && nvme_ns_attached(ctrl, ns)) {
                    list[++count] = cpu_to_le16(i);
                }
            }
        } else if (ns->attached && n->cntlid >= min) {
            list[++count] = cpu_to_le16(n->cntlid);
        }
    } else if (n->subsys) {
        for (uint32_t i = min; i < NVME_MAX_CONTROLLERS; i++) {
            if (nvme_subsys_ctrl(n->subsys, i)) {
                list[++count] = cpu_to_le16(i);
            }
        }
    } else if (n->cntlid >= min) {
        list[++count] = cpu_to_le16(n->cntlid);
    }
    list[0] = cpu_to_le16(count);
    return dma_read_prp(n, (uint8_t *)list, sizeof(list),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

/*
 * Endurance Group List (CNS 19h): the groups this controller can reach whose
 * identifier is at least the one in CDW11 bits 15:0. A controller in a
 * subsystem has one group, 1; one without a subsystem reports no groups in
 * CTRATT, so it does not take this CNS.
 */
static uint16_t nvme_identify_endgrp_list(FemuCtrl *n, NvmeCmd *cmd)
{
    uint16_t list[2048] = { 0 };
    uint16_t min = le32_to_cpu(cmd->cdw11) & 0xffff;

    if (!n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (min <= 1) {
        list[0] = cpu_to_le16(1);
        list[1] = cpu_to_le16(1);
    }
    return dma_read_prp(n, (uint8_t *)list, sizeof(list),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_identify(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeIdentify *c = (NvmeIdentify *)cmd;
    /* CNS is bits 7:0; the controller identifier sits above it */
    uint32_t cns  = le32_to_cpu(c->cns) & 0xff;

    switch (cns) {
    case NVME_ID_CNS_NS_CTRL_LIST:
        return nvme_identify_ctrl_list(n, cmd, true);
    case NVME_ID_CNS_CTRL_LIST:
        return nvme_identify_ctrl_list(n, cmd, false);
    case NVME_ID_CNS_PRIMARY_CTRL_CAP:
        return femu_sriov_identify_pri_cap(n, cmd);
    case NVME_ID_CNS_SECONDARY_CTRL_LIST:
        return femu_sriov_identify_sec_list(n, cmd);
    case NVME_ID_CNS_NS_CS_INDEP:
        return nvme_identify_ns_cs_indep(n, cmd, false);
    case NVME_ID_CNS_NS_CS_INDEP_PRESENT:
        return nvme_identify_ns_cs_indep(n, cmd, true);
    case NVME_ID_CNS_NS:
        return nvme_identify_ns(n, cmd, false);
    case NVME_ID_CNS_NS_PRESENT:
        return nvme_identify_ns(n, cmd, true);
    case NVME_ID_CNS_CS_NS:
        return nvme_identify_ns_csi(n, cmd, false);
    case NVME_ID_CNS_CS_NS_PRESENT:
        return nvme_identify_ns_csi(n, cmd, true);
    case NVME_ID_CNS_CTRL:
        return nvme_identify_ctrl(n, cmd);
    case NVME_ID_CNS_CS_CTRL:
        return nvme_identify_ctrl_csi(n, cmd);
    case NVME_ID_CNS_NS_FMT:
        return nvme_identify_fmt_nvm(n, cmd);
    case NVME_ID_CNS_CS_NS_FMT:
        /*
         * Identify for a Format Index: CDW11 names the format, and NSID is
         * not used (KV 1.1 Figure 40), so any NSID gets the same reply.
         */
        if (c->csi == NVME_CSI_KV) {
            for (int i = 0; i < n->namespace_limit; i++) {
                if (n->namespaces[i].allocated &&
                    NS_KVSSD(&n->namespaces[i])) {
                    return kvssd_identify_ns_csi_fmt(n, &n->namespaces[i],
                                                     cmd);
                }
            }
        } else if (c->csi == NVME_CSI_NVM) {
            return nvme_identify_fmt_csi_nvm(n, cmd);
        }
        return NVME_INVALID_FIELD | NVME_DNR;
    case NVME_ID_CNS_NS_ACTIVE_LIST:
        return nvme_identify_nslist(n, cmd, false);
    case NVME_ID_CNS_NS_PRESENT_LIST:
        return nvme_identify_nslist(n, cmd, true);
    case NVME_ID_CNS_CS_NS_ACTIVE_LIST:
        return nvme_identify_nslist_csi(n, cmd, false);
    case NVME_ID_CNS_CS_NS_PRESENT_LIST:
        return nvme_identify_nslist_csi(n, cmd, true);
    case NVME_ID_CNS_NS_DESCR_LIST:
        return nvme_identify_ns_descr_list(n, cmd);
    case NVME_ID_CNS_NVMSET_LIST:
        return femu_plm_nvmset_list(n, cmd);
    case NVME_ID_CNS_IO_COMMAND_SET:
        return nvme_identify_cmd_set(n, cmd);
    case NVME_ID_CNS_ENDGRP_LIST:
        return nvme_identify_endgrp_list(n, cmd);
    case NVME_ID_CNS_UUID_LIST:
        return nvme_identify_uuid_list(n, cmd);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/* true when some namespace answers the key-value command set */
/*
 * The value a feature has before the host changes it: what realize set, so
 * Select = Default agrees with the first Get after a reset.
 */
/*
 * Flexible Data Placement (1Dh) names an endurance group, and a subsystem has
 * exactly one, identifier 1. Dword 0 holds FDPE and the configuration index,
 * which is always 0 (Base 2.3, 5.2.26.1.20).
 */
static uint16_t nvme_get_feature_fdp(FemuCtrl *n, uint32_t dw11, bool dflt,
                                     uint32_t *result)
{
    if (!n->subsys || (dw11 & 0xffff) != 1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    *result = !dflt && n->subsys->endgrp.fdp.enabled ? 1 : 0;
    return NVME_SUCCESS;
}

/*
 * Flexible Data Placement Events (1Eh): the reclaim unit handle behind a
 * namespace's placement handle (Base 2.3, 5.2.26.1.21).
 */
static uint16_t nvme_fdp_events_ruh(FemuCtrl *n, uint32_t nsid, uint32_t dw11,
                                    NvmeRuHandle **ruh)
{
    NvmeNamespace *ns = nvme_ns(n, nsid);
    uint16_t ph = dw11 & 0xffff;

    if (!n->subsys || !n->subsys->endgrp.fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }
    if (!ns || !ns->fdp.phs || ph >= ns->fdp.nphs) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    *ruh = &n->subsys->endgrp.fdp.ruhs[ns->fdp.phs[ph]];
    return NVME_SUCCESS;
}

/*
 * Every supported event type in ascending order, each with whether it is
 * enabled on the handle; dword 0 holds how many there are.
 */
static uint16_t nvme_get_feature_fdp_events(FemuCtrl *n, NvmeCmd *cmd,
                                            uint32_t dw11, bool dflt,
                                            NvmeCqe *cqe)
{
    NvmeFdpEventDescr edescr[ARRAY_SIZE(nvme_fdp_events_supported)];
    NvmeRuHandle *ruh;
    uint16_t status;
    int i;

    status = nvme_fdp_events_ruh(n, le32_to_cpu(cmd->nsid), dw11, &ruh);
    if (status) {
        return status;
    }

    for (i = 0; i < (int)ARRAY_SIZE(nvme_fdp_events_supported); i++) {
        uint8_t ev = nvme_fdp_events_supported[i];

        edescr[i].evt = ev;
        edescr[i].evta = dflt ? 1 :
            nvme_fdp_event_enabled(&n->subsys->endgrp, ruh, ev);
    }

    cqe->n.result = cpu_to_le32(ARRAY_SIZE(edescr));
    return dma_read_prp(n, (uint8_t *)edescr, sizeof(edescr),
                        le64_to_cpu(cmd->dptr.prp1),
                        le64_to_cpu(cmd->dptr.prp2));
}

static uint16_t nvme_get_feature_default(FemuCtrl *n, NvmeCmd *cmd,
                                         uint8_t fid, uint32_t dw11,
                                         NvmeCqe *cqe)
{
    /* Host Behavior Support defaults to every behavior off */
    if (fid == NVME_HOST_BEHAVIOR_SUPPORT) {
        uint8_t hbs[512] = { 0 };

        return dma_read_prp(n, hbs, sizeof(hbs), le64_to_cpu(cmd->dptr.prp1),
                            le64_to_cpu(cmd->dptr.prp2));
    }
    /* 84h has no default (5.2.26.1.35): FEMU reads the current state */
    if (fid == NVME_NS_WRITE_PROTECT) {
        cqe->n.result = cpu_to_le32(femu_wp_get(n, le32_to_cpu(cmd->nsid)));
        return NVME_SUCCESS;
    }
    /* no limit, in a defined scale (PLS 10b) */
    if (fid == NVME_POWER_LIMIT) {
        cqe->n.result = cpu_to_le32(femu_pl_get(n,
                                                NVME_GETFEAT_SELECT_DEFAULT));
        return NVME_SUCCESS;
    }
    /* APST defaults to off with an empty table */
    if (fid == NVME_AUTO_PST) {
        uint32_t res;
        uint16_t status = femu_apst_get(n, cmd, true, &res);

        cqe->n.result = cpu_to_le32(res);
        return status;
    }
    /* the Timestamp a Controller Level Reset leaves: zero, origin 000b */
    if (fid == NVME_TIMESTAMP) {
        uint8_t ts[8] = { 0 };

        return dma_read_prp(n, ts, sizeof(ts), le64_to_cpu(cmd->dptr.prp1),
                            le64_to_cpu(cmd->dptr.prp2));
    }

    uint32_t result = 0;

    switch (fid) {
    case NVME_LBA_RANGE_TYPE: {
        /*
         * This feature answers with a descriptor list rather than a value, so
         * it has to transfer one here too. Reporting success without writing
         * the buffer would leave the host parsing whatever it had there, and
         * the count in dword 0 is 0's based, so zero still claims one entry.
         * The default state is a single unused range.
         */
        NvmeRangeType rt;

        memset(&rt, 0, sizeof(rt));
        cqe->n.result = 0;
        return dma_read_prp(n, (uint8_t *)&rt, sizeof(rt),
                            le64_to_cpu(cmd->dptr.prp1),
                            le64_to_cpu(cmd->dptr.prp2));
    }
    case NVME_ARBITRATION:
        result = NVME_ARB_DEFAULT;
        break;
    case NVME_TEMPERATURE_THRESHOLD:
        /*
         * Only the composite sensor is implemented, so every other one reads
         * zero, and the under-temperature threshold starts there too. The
         * over threshold starts at the warning temperature Identify reports.
         * THSEL 2 and 3 are reserved, and "all sensors" is for Set only.
         */
        if (NVME_TEMP_THSEL(dw11) > 1 || NVME_TEMP_TMPSEL(dw11) == 0xf) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (NVME_TEMP_TMPSEL(dw11) != 0 || NVME_TEMP_THSEL(dw11)) {
            result = 0;
            break;
        }
        result = n->ocp ? NVME_OCP_WCTEMP : NVME_TEMPERATURE_WARNING;
        break;
    case NVME_VOLATILE_WRITE_CACHE:
        /* only a controller that reports a write cache has the feature */
        if (!n->vwc) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        result = n->vwc;
        break;
    case NVME_NUMBER_OF_QUEUES:
        result = (n->nr_io_queues - 1) | ((n->nr_io_queues - 1) << 16);
        break;
    case NVME_LBA_STATUS_ATTR:
        result = NVME_LSIPI << 16 | NVME_LSIPI;
        break;
    case NVME_INTERRUPT_COALESCING:
        result = n->intc_thresh | (n->intc_time << 8);
        break;
    case NVME_INTERRUPT_VECTOR_CONF:
        if ((dw11 & 0xffff) > n->nr_io_queues) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        result = (dw11 & 0xffff) | (n->intc << 16);
        break;
    case NVME_FDP_MODE: {
        uint16_t status = nvme_get_feature_fdp(n, dw11, true, &result);

        if (status) {
            return status;
        }
        break;
    }
    case NVME_FDP_EVENTS:
        return nvme_get_feature_fdp_events(n, cmd, dw11, true, cqe);
    case NVME_COMMAND_SET_PROFILE:
        /* one combination, index zero, holding every command set at once */
        result = 0;
        break;
    case NVME_OCP_DSSD_AEN_CONFIG:
        result = NVME_OCP_AEN_DEFAULT;
        break;
    case NVME_READ_RECOVERY:
        result = NVME_RRL_DEFAULT;
        break;
    case NVME_OCP_DSSD_POWER_STATE:
        /* the DSSD state of power state 0: its Maximum Power in watts */
        result = n->ps_max_watts;
        break;
    case NVME_OCP_PLP_FAIL_MODE:
    case NVME_OCP_PLP_HEALTH_INTERVAL:
    case NVME_OCP_TELEMETRY_PROFILE:
    case NVME_OCP_IDLE_WAKE_UP:
        result = nvme_ocp_val_def(n, nvme_ocp_val_feat(fid));
        break;
    default:
        /* every other feature starts at zero, including an empty event list */
        break;
    }

    cqe->n.result = cpu_to_le32(result);
    return NVME_SUCCESS;
}

/*
 * NVMSETID of Feature 12h (CDW11 bits 15:0): with plm=on it must name the
 * one set; 0h is reserved (3.2.2). Without NVM Sets it is ignored.
 */
static bool nvme_rrl_nvmset_ok(FemuCtrl *n, uint32_t dw11)
{
    return !n->plm || (dw11 & 0xffff) == FEMU_PLM_NVMSETID;
}

static uint16_t nvme_get_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    NvmeRangeType *rt;
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint8_t fid = NVME_GETSETFEAT_FID(dw10);
    uint8_t sel = NVME_GETFEAT_SELECT(dw10);

    if (!nvme_fid_supported(n, fid) || !nvme_feature_uidx_ok(n, cmd, fid)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nvme_resv_fid(fid)) {
        return nvme_resv_get_feature(n, cmd, cqe);
    }
    /*
     * Read Recovery Level: NVM subsystem or NVM Set scope takes NSID 0 only
     * (4.4); CDW11 bits 31:16 are reserved.
     */
    if (fid == NVME_READ_RECOVERY && (nsid || dw11 & 0xffff0000u ||
                                      !nvme_rrl_nvmset_ok(n, dw11))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* 13h and 14h: NVM Set scope, NSID 0, CDW11 names set 1 (4.4) */
    if (fid == NVME_PLM_CONFIG || fid == NVME_PLM_WINDOW) {
        if (nsid || dw11 != FEMU_PLM_NVMSETID) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (sel != NVME_GETFEAT_SELECT_CAP) {
            return femu_plm_get_feature(n, cmd, cqe);
        }
    }
    /* NVM subsystem scope with no NSID use: NSID 0 only (4.4) */
    if (fid == NVME_POWER_MEAS && nsid) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /* OCP GETF-4: the NVM subsystem features take NSID 0 or FFFFFFFFh */
    if (nvme_ocp_subsys_fid(fid) && nsid && nsid != NVME_NSID_BROADCAST) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nvme_feat_uses_nsid(n, fid)) {
        /* the events feature says what an all-namespaces NSID returns */
        if (fid == NVME_FDP_EVENTS && nsid == NVME_NSID_BROADCAST) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (!nvme_nsid_valid(n, nsid) || nsid == NVME_NSID_BROADCAST) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        if (!nvme_ns(n, nsid)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    if (fid == NVME_HOST_MEM_BUFFER &&
        (sel == NVME_GETFEAT_SELECT_DEFAULT ||
         sel == NVME_GETFEAT_SELECT_SAVED)) {
        return nvme_hmb_get(n, cmd, cqe, false);
    }
    /* GERRI-2: default and saved are no injection, with a zeroed buffer */
    if (fid == NVME_OCP_EVENT_INJECTION &&
        (sel == NVME_GETFEAT_SELECT_DEFAULT ||
         sel == NVME_GETFEAT_SELECT_SAVED)) {
        return femu_ocp_inj_get(n, cmd, cqe, false);
    }

    switch (sel) {
    case NVME_GETFEAT_SELECT_CURRENT:
        break;
    case NVME_GETFEAT_SELECT_SAVED:
        /* placement is configured at realize, which is what persists */
        if (fid == NVME_FDP_MODE || fid == NVME_FDP_EVENTS) {
            break;
        }
        /* with ocp, 02h and C7h hold a saved value (OCP PWR-5, SDSSDPS-10) */
        if (nvme_ocp_val_feat(fid)) {
            cqe->n.result = cpu_to_le32(n->ocp_val_saved[fid - 0xc0]);
            return NVME_SUCCESS;
        }
        if (fid == NVME_OCP_DSSD_POWER_STATE ||
            (fid == NVME_POWER_MANAGEMENT && n->ocp)) {
            cqe->n.result = cpu_to_le32(fid == NVME_POWER_MANAGEMENT ?
                                        n->power_mgmt_saved :
                                        n->ocp_dssd_ps_saved);
            return NVME_SUCCESS;
        }
        if (fid == NVME_POWER_LIMIT) {
            cqe->n.result = cpu_to_le32(femu_pl_get(n, sel));
            return NVME_SUCCESS;
        }
        /* nothing else is saved, so the saved value is the default */
        /* fall through */
    case NVME_GETFEAT_SELECT_DEFAULT:
        return nvme_get_feature_default(n, cmd, fid, dw11, cqe);
    case NVME_GETFEAT_SELECT_CAP:
        cqe->n.result = cpu_to_le32(nvme_feat_cap(n, fid));
        return NVME_SUCCESS;
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    switch (fid) {
    case NVME_KV_FEAT_CONFIG: {
        /* the mode that owns the namespace answers this one */
        NvmeNamespace *kv_ns = nvme_ns(n, nsid);

        if (!kv_ns || kv_ns->csi != NVME_CSI_KV) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return kvssd_get_feature(n, kv_ns, cmd, cqe);
    }
    case NVME_ARBITRATION:
        cqe->n.result = cpu_to_le32(n->features.arbitration);
        break;
    case NVME_POWER_MANAGEMENT:
        cqe->n.result = cpu_to_le32(femu_power_get(n));
        break;
    case NVME_AUTO_PST: {
        uint32_t res;
        uint16_t status = femu_apst_get(n, cmd, false, &res);

        cqe->n.result = cpu_to_le32(res);
        return status;
    }
    case NVME_OCP_DSSD_POWER_STATE:
        cqe->n.result = cpu_to_le32(n->ocp_dssd_ps);
        break;
    case NVME_LBA_RANGE_TYPE: {
        /*
         * The number of ranges is a 0's based count, so a host asking for one
         * range put zero in the field and this transferred nothing at all.
         * The cap was one range's worth rather than the whole table, so a
         * host asking for more than one got only the first either way.
         */
        NvmeNamespace *rt_ns = &n->namespaces[nsid - 1];
        uint32_t nr = (dw11 & 0x3f) + 1;

        rt = rt_ns->lba_range;
        return dma_read_prp(n, (uint8_t *)rt,
                MIN(sizeof(rt_ns->lba_range), nr * sizeof(*rt)),
                prp1, prp2);
    }
    case NVME_NUMBER_OF_QUEUES:
        cqe->n.result = cpu_to_le32((n->nr_io_queues - 1) |
                ((n->nr_io_queues - 1) << 16));
        break;
    case NVME_TEMPERATURE_THRESHOLD:
        /* one composite sensor; THSEL picks the over or under threshold */
        if (NVME_TEMP_TMPSEL(dw11) != 0 || NVME_TEMP_THSEL(dw11) > 1) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32(NVME_TEMP_THSEL(dw11) ?
                                    n->features.temp_thresh_under :
                                    n->features.temp_thresh);
        break;
    case NVME_ERROR_RECOVERY:
        cqe->n.result = cpu_to_le32(nvme_ns(n, nsid)->err_rec);
        break;
    case NVME_VOLATILE_WRITE_CACHE:
        if (!n->vwc) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32(n->features.volatile_wc);
        break;
    case NVME_INTERRUPT_COALESCING:
        cqe->n.result = cpu_to_le32(n->features.int_coalescing);
        break;
    case NVME_INTERRUPT_VECTOR_CONF:
        if ((dw11 & 0xffff) > n->nr_io_queues) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32(n->features.int_vector_config[dw11 & 0xffff]);
        break;
    case NVME_WRITE_ATOMICITY:
        cqe->n.result = cpu_to_le32(n->features.write_atomicity);
        break;
    case NVME_ASYNCHRONOUS_EVENT_CONF:
        cqe->n.result = cpu_to_le32(n->features.async_config);
        break;
    case NVME_SOFTWARE_PROGRESS_MARKER:
        cqe->n.result = cpu_to_le32(n->features.sw_prog_marker);
        break;
    case NVME_LBA_STATUS_ATTR:
        cqe->n.result = cpu_to_le32(NVME_LSIPI << 16 | n->features.lsiri);
        break;
    case NVME_COMMAND_SET_PROFILE:
        /* the only combination there is, and the only one selectable */
        cqe->n.result = 0;
        break;
    case NVME_SPINUP_CONTROL:
        /* fixed off: no capability bit is set, so a Set cannot change it */
        cqe->n.result = 0;
        break;
    case NVME_READ_RECOVERY:
        cqe->n.result = cpu_to_le32(qatomic_read(&n->rrl_level));
        break;
    case NVME_HCTM:
        cqe->n.result = cpu_to_le32((uint32_t)n->hctm_tmt1 << 16 |
                                    n->hctm_tmt2);
        break;
    case NVME_POWER_MEAS:
        cqe->n.result = cpu_to_le32(femu_pmeas_get(n));
        break;
    case NVME_POWER_LIMIT:
        cqe->n.result = cpu_to_le32(femu_pl_get(n,
                                                NVME_GETFEAT_SELECT_CURRENT));
        break;
    case NVME_NS_WRITE_PROTECT:
        cqe->n.result = cpu_to_le32(femu_wp_get(n, nsid));
        break;
    case NVME_OCP_DSSD_AEN_CONFIG:
        cqe->n.result = cpu_to_le32(n->ocp_aen_config);
        break;
    case NVME_OCP_LATENCY_MONITOR:
    case NVME_OCP_CLEAR_PCIE_ERRORS:
        /* the spec gives no value (GPCIE-1); C5h's state is in log C3h */
        cqe->n.result = 0;
        break;
    case NVME_OCP_PLP_FAIL_MODE:
    case NVME_OCP_PLP_HEALTH_INTERVAL:
    case NVME_OCP_TELEMETRY_PROFILE:
    case NVME_OCP_IDLE_WAKE_UP:
        cqe->n.result = cpu_to_le32(n->ocp_val[fid - 0xc0]);
        break;
    case NVME_FDP_MODE: {
        uint32_t result;
        uint16_t status = nvme_get_feature_fdp(n, dw11, false, &result);

        if (status) {
            return status;
        }
        cqe->n.result = cpu_to_le32(result);
        break;
    }
    case NVME_FDP_EVENTS:
        return nvme_get_feature_fdp_events(n, cmd, dw11, false, cqe);
    case NVME_HOST_BEHAVIOR_SUPPORT:
        return dma_read_prp(n, n->features.host_behavior,
                            sizeof(n->features.host_behavior), prp1, prp2);
    case NVME_HOST_MEM_BUFFER:
        return nvme_hmb_get(n, cmd, cqe, true);
    case NVME_OCP_EVENT_INJECTION:
        return femu_ocp_inj_get(n, cmd, cqe, true);
    case NVME_TIMESTAMP: {
        uint8_t ts[8];

        stq_le_p(ts, nvme_timestamp(n));
        return dma_read_prp(n, ts, sizeof(ts), prp1, prp2);
    }
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    return NVME_SUCCESS;
}

/* the Critical Warning byte the SMART page would report now */
static uint8_t nvme_critical_warning(FemuCtrl *n)
{
    NvmeSmartLog smart;

    nvme_smart_fill(n, &smart);
    return smart.critical_warning;
}

static uint16_t nvme_set_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    NvmeRangeType *rt;
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw11 = le32_to_cpu(cmd->cdw11);
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint8_t fid = NVME_GETSETFEAT_FID(dw10);
    uint8_t save = NVME_SETFEAT_SAVE(dw10);
    uint8_t smart_new;
    uint32_t aec_old;

    /* an identifier the controller does not support is an invalid field */
    if (!nvme_fid_supported(n, fid) || !nvme_feature_uidx_ok(n, cmd, fid)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nvme_resv_fid(fid)) {
        return nvme_resv_set_feature(n, cmd);
    }
    if ((fid == NVME_READ_RECOVERY || fid == NVME_POWER_MEAS ||
         fid == NVME_PLM_CONFIG || fid == NVME_PLM_WINDOW) && nsid) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (save && !(nvme_feat_cap(n, fid) & NVME_FEAT_CAP_SAVE)) {
        return NVME_FID_NOT_SAVEABLE | NVME_DNR;
    }

    if (nvme_feat_uses_nsid(n, fid)) {
        if (nsid != NVME_NSID_BROADCAST) {
            if (!nvme_nsid_valid(n, nsid)) {
                return NVME_INVALID_NSID | NVME_DNR;
            }
            if (!nvme_ns(n, nsid)) {
                return NVME_INVALID_FIELD | NVME_DNR;
            }
        }
    } else if (nsid && nsid != NVME_NSID_BROADCAST) {
        /* OCP GETF-4: the NVM subsystem features take NSID 0 or FFFFFFFFh */
        if (nvme_ocp_subsys_fid(fid)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (!nvme_nsid_valid(n, nsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        return NVME_FID_NOT_NSID_SPEC | NVME_DNR;
    }

    if (!(nvme_feat_cap(n, fid) & NVME_FEAT_CAP_CHANGE)) {
        return NVME_FEAT_NOT_CHANGEABLE | NVME_DNR;
    }

    switch (fid) {
    case NVME_KV_FEAT_CONFIG: {
        /* the mode that owns the namespace handles this one */
        NvmeNamespace *kv_ns = nvme_ns(n, nsid);
        uint16_t status;

        if (!kv_ns || kv_ns->csi != NVME_CSI_KV) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        status = kvssd_set_feature(n, kv_ns, cmd, cqe);
        if (status) {
            return status;
        }
        break;
    }
    case NVME_ARBITRATION:
        /* the pollers read the burst limit (AB) on each sweep */
        if (n->wrr) {
            /* the weights start a new round: no old credit survives */
            bool resume = nvme_pause_pollers(n);

            qatomic_set(&n->features.arbitration, dw11);
            nvme_wrr_reset(n);
            nvme_resume_pollers(n, resume);
        } else {
            qatomic_set(&n->features.arbitration, dw11);
        }
        break;
    case NVME_AUTO_PST:
        return femu_apst_set(n, cmd);
    case NVME_POWER_MANAGEMENT:
        /* a power state the controller does not describe (Figure 405) */
        if ((dw11 & 0x1f) > n->id_ctrl.npss) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        n->features.power_mgmt = dw11 & 0xff;
        femu_power_set(n, dw11 & 0x1f);
        if (save) {
            n->power_mgmt_saved = dw11 & 0xff;
        }
        /*
         * Power state 0 is DSSD power state MP of PS0 (OCP 4.8.11). Each
         * feature keeps its own saved value.
         */
        if (n->ocp) {
            n->ocp_dssd_ps = n->ps_max_watts;
        }
        break;
    case NVME_HCTM: {
        /*
         * TMT1 in bits 31:16, TMT2 in 15:0 (kelvin). 0 turns a level off;
         * a nonzero one must sit in MNTMT..MXTMT, and TMT1 < TMT2 when
         * both are on (Base 2.3, Figure 417). The level follows at once.
         */
        uint16_t t1 = dw11 >> 16;
        uint16_t t2 = dw11 & 0xffff;
        uint16_t lo = le16_to_cpu(n->id_ctrl.mntmt);
        uint16_t hi = le16_to_cpu(n->id_ctrl.mxtmt);

        if ((t1 && (t1 < lo || t1 > hi)) || (t2 && (t2 < lo || t2 > hi)) ||
            (t1 && t2 && t1 >= t2)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        n->hctm_tmt1 = t1;
        n->hctm_tmt2 = t2;
        femu_throttle_eval(n);
        break;
    }
    case NVME_OCP_DSSD_POWER_STATE:
        /*
         * Bits 6:0 hold the DSSD power state; below the minimum valid one
         * (C4h DCLP-8) is Invalid Field (DSSDPSS-2). Every valid state runs
         * power state 0, the only one FEMU has.
         */
        if ((dw11 & ~0x7fu) || (dw11 & 0x7f) < n->ps_max_watts) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        n->ocp_dssd_ps = dw11 & 0x7f;
        /* power state 0 runs; the Workload Hint stays */
        n->features.power_mgmt &= ~0x1fu;
        if (save) {
            n->ocp_dssd_ps_saved = dw11 & 0x7f;
        }
        break;
    case NVME_LBA_RANGE_TYPE:
        if (nsid == NVME_NSID_BROADCAST) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        {
            /* the same 0's based count, see the matching get above */
            NvmeNamespace *rt_ns = &n->namespaces[nsid - 1];
            uint32_t nr = (dw11 & 0x3f) + 1;

            uint16_t len = MIN(sizeof(rt_ns->lba_range), nr * sizeof(*rt));
            uint16_t status;

            rt = rt_ns->lba_range;
            status = dma_write_prp(n, (uint8_t *)rt, len, prp1, prp2);
            if (!status) {
                femu_pel_set_feature(n, cmd, rt, len);
            }
            return status;
        }
    case NVME_NUMBER_OF_QUEUES: {
        int q;

        /* 65535 would ask for 65536 queues, which no identifier can name */
        if ((dw11 & 0xffff) == 0xffff || (dw11 >> 16) == 0xffff) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        /* only before any I/O queue exists (Base 2.3, 5.2.26.2.1) */
        for (q = 1; q <= n->nr_io_queues; q++) {
            if (n->sq[q] || n->cq[q]) {
                return NVME_CMD_SEQ_ERROR | NVME_DNR;
            }
        }
        /* nr_io_queues is 0-based in the result */
        cqe->n.result = cpu_to_le32((n->nr_io_queues - 1) |
                ((n->nr_io_queues - 1) << 16));
        break;
    }
    case NVME_TEMPERATURE_THRESHOLD:
        /*
         * dw11 carries the threshold in its low half and, above it, which
         * sensor (TMPSEL) and which side (THSEL, 2 and 3 reserved) it applies
         * to. There is one composite sensor; "all sensors" sets it too.
         */
        if ((NVME_TEMP_TMPSEL(dw11) != 0 && NVME_TEMP_TMPSEL(dw11) != 0xf) ||
            NVME_TEMP_THSEL(dw11) > 1) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (NVME_TEMP_THSEL(dw11)) {
            n->features.temp_thresh_under = dw11 & 0xffff;
        } else {
            n->features.temp_thresh = dw11 & 0xffff;
        }
        if (n->thermal_timer) {
            femu_temp_eval(n);
            break;
        }
        femu_tel_temp_edge(n);
        femu_pel_warning(n, nvme_critical_warning(n));
        /*
         * Crossing a threshold raises a SMART event once, pointing the host
         * at the health log, if the host enabled it. It is armed again when
         * the thresholds move back past the temperature and the previous
         * event has been read.
         */
        if (femu_temp_condition(n) && !n->temp_warn_issued) {
            if (NVME_AEC_SMART(n->features.async_config) &
                NVME_SMART_TEMPERATURE) {
                n->temp_warn_issued = 1;
                nvme_enqueue_event(n, NVME_AER_TYPE_SMART,
                                   NVME_AER_INFO_SMART_TEMP_THRESH,
                                   NVME_LOG_SMART_INFO);
            }
        } else if (!femu_temp_condition(n) &&
                !(n->aer_mask & 1 << NVME_AER_TYPE_SMART)) {
            n->temp_warn_issued = 0;
        }
        break;
    case NVME_ERROR_RECOVERY: {
        /*
         * The read path tests this on the pollers to decide whether an
         * unwritten block is an error, so change it with the dataplane
         * stopped, as the write cache setting alongside does.
         */
        bool resume;

        /* with ocp NSFEAT.DAE is clear, so DULBE (bit 16) is not offered */
        if (n->ocp && (dw11 & (1 << 16))) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        resume = nvme_pause_pollers(n);

        if (nsid == NVME_NSID_BROADCAST) {
            for (uint32_t i = 0; i < n->namespace_limit; i++) {
                if (n->namespaces[i].allocated &&
                    (!nvme_ns_shared(n) ||
                     nvme_ns_attached(n, &n->namespaces[i]))) {
                    n->namespaces[i].err_rec = dw11;
                }
            }
        } else {
            nvme_ns(n, nsid)->err_rec = dw11;
        }
        nvme_resume_pollers(n, resume);
        break;
    }
    case NVME_VOLATILE_WRITE_CACHE: {
        bool resume;
        int64_t end;

        if (!n->vwc) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        /*
         * ssd_buffer_enabled() reads this on the FTL thread to decide
         * whether the write buffer may still accept pages, so change it with
         * the dataplane stopped rather than under a request in flight.
         */
        resume = nvme_pause_pollers(n);
        /*
         * A disabled cache may not hold pages, and no later write may come
         * to drain it. Drain here; if a page finds no room, keep the cache on.
         * plm: the host caused this drain, so a forced GC in it ends a
         * DTWIN with DEAT (do_gc_pass()).
         */
        if (!(dw11 & 1)) {
            uint16_t status = bbssd_flush_all(n);

            if (status) {
                nvme_resume_pollers(n, resume);
                return status;
            }
        }
        /* KV: the open page of packed values may not stay in DRAM */
        if (!(dw11 & 1) && n->features.volatile_wc) {
            uint16_t status = kvssd_flush_all(n);

            if (status) {
                nvme_resume_pollers(n, resume);
                return status;
            }
        }
        n->features.volatile_wc = dw11 & 0x1;
        /*
         * durable_at_done: the written-back pages are durable when their
         * programs end. The command completes then; the dispatcher keeps
         * its identity (femu_vwc_post()).
         */
        end = n->durable_at_done && !(dw11 & 1) ?
              femu_durable_deadline(n) : 0;
        if (end > femu_dev_now(n)) {
            n->vwc_end = end;
            n->vwc_held = true;
            timer_mod(n->vwc_timer, n->vwc_end);
            nvme_resume_pollers(n, resume);
            femu_pel_set_feature(n, cmd, NULL, 0);
            return NVME_NO_COMPLETE;
        }
        nvme_resume_pollers(n, resume);
        break;
    }
    case NVME_INTERRUPT_COALESCING: {
        /* pollers read the setting per entry; send what the old one held */
        bool resume = nvme_pause_pollers(n);

        nvme_ic_flush(n);
        n->features.int_coalescing = dw11;
        nvme_resume_pollers(n, resume);
        break;
    }
    case NVME_INTERRUPT_VECTOR_CONF: {
        bool resume;

        if ((dw11 & 0xffff) > n->nr_io_queues) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        resume = nvme_pause_pollers(n);
        nvme_ic_flush(n);
        n->features.int_vector_config[dw11 & 0xffff] = dw11 & 0x1ffff;
        nvme_resume_pollers(n, resume);
        break;
    }
    case NVME_WRITE_ATOMICITY:
        n->features.write_atomicity = dw11;
        break;
    case NVME_ASYNCHRONOUS_EVENT_CONF:
        /*
         * Telemetry Log Notices: enabled while a capture is held, the notice
         * goes out now (the AEC rule); turned off, an unsent one is dropped.
         */
        if ((dw11 & NVME_AEC_TELEMETRY) && n->tel_tcda && !n->ocp &&
            !(n->features.async_config & NVME_AEC_TELEMETRY)) {
            nvme_enqueue_event(n, NVME_AER_TYPE_NOTICE,
                               NVME_AER_INFO_TELEMETRY,
                               NVME_LOG_TELEMETRY_CTRL);
        } else if (!(dw11 & NVME_AEC_TELEMETRY)) {
            /* a sent notice stays unacknowledged until the log is read */
            uint8_t mask = n->aer_mask;

            nvme_clear_ns_events(n, NVME_AER_TYPE_NOTICE,
                                 NVME_LOG_TELEMETRY_CTRL, 0, true);
            n->aer_mask = mask;
        }
        /* ANA Change Notices: a change not yet read goes out on enable */
        if ((dw11 & NVME_AEC_ANA_CHANGE) && n->ana_pending &&
            !(n->features.async_config & NVME_AEC_ANA_CHANGE)) {
            nvme_enqueue_event(n, NVME_AER_TYPE_NOTICE,
                               NVME_AER_INFO_ANA_CHANGE, NVME_LOG_ANA);
        }
        /*
         * A SMART warning already set goes out when its event is enabled
         * (Base 2.3, 5.2.26.1.5): the spare, reliability and read-only
         * bits; temperature is evaluated below.
         */
        smart_new = NVME_AEC_SMART(dw11) &
                    ~NVME_AEC_SMART(n->features.async_config) &
                    (NVME_SMART_SPARE | NVME_SMART_RELIABILITY |
                     NVME_SMART_MEDIA_READ_ONLY |
                     NVME_SMART_FAILED_VOLATILE_MEDIA);
        aec_old = n->features.async_config;
        n->features.async_config = dw11;
        if (smart_new && (nvme_critical_warning(n) & smart_new)) {
            qatomic_or(&n->health_pending,
                       nvme_critical_warning(n) & smart_new);
            qemu_bh_schedule(n->aer_bh);
        }
        /* enabling temperature events during an excursion reports it */
        if (n->thermal_timer) {
            femu_temp_eval(n);
        }
        femu_lsi_config(n, aec_old);
        break;
    case NVME_SOFTWARE_PROGRESS_MARKER:
        n->features.sw_prog_marker = dw11;
        break;
    case NVME_LBA_STATUS_ATTR:
        /* a shorter interval than LSIPI is unsupported: the closest is LSIPI */
        n->features.lsiri = MAX(dw11 & 0xffff, NVME_LSIPI);
        cqe->n.result = cpu_to_le32(NVME_LSIPI << 16 | n->features.lsiri);
        femu_lsi_config(n, n->features.async_config);
        break;
    case NVME_OCP_LATENCY_MONITOR:
        /* the payload holds the configuration; SV is accepted (LMSF-10) */
        return femu_ocp_lat_set(n, cmd);
    case NVME_OCP_EVENT_INJECTION:
        return femu_ocp_inj_set(n, cmd);
    case NVME_NS_WRITE_PROTECT:
        return femu_wp_set(n, nsid, dw11);
    case NVME_POWER_LIMIT: {
        uint16_t status = femu_pl_set(n, le32_to_cpu(cmd->cdw13), save);

        if (status) {
            return status;
        }
        break;
    }
    case NVME_POWER_MEAS: {
        uint32_t result;
        uint16_t status = femu_pmeas_set(n, dw11, &result);

        if (status) {
            return status;
        }
        cqe->n.result = cpu_to_le32(result);
        break;
    }
    case NVME_READ_RECOVERY: {
        /*
         * Figures 419 and 420: CDW12 bits 3:0 the level; NVMSETID (CDW11
         * bits 15:0) names the set with plm=on, and is ignored without NVM
         * Sets. The level is not saveable, and it persists across resets
         * (Base 2.3, 4.4).
         */
        uint32_t dw12 = le32_to_cpu(cmd->cdw12);

        if (dw12 & ~0xfu || dw11 & 0xffff0000u ||
            !nvme_rrl_nvmset_ok(n, dw11) ||
            !(NVME_RRLS & (1u << dw12))) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        qatomic_set(&n->rrl_level, dw12);
        break;
    }
    case NVME_PLM_CONFIG:
    case NVME_PLM_WINDOW:
        /* Figure 249: 14h is prohibited in the PEL, 13h optional */
        return femu_plm_set_feature(n, cmd, cqe);
    case NVME_OCP_CLEAR_PCIE_ERRORS:
        /*
         * CPCIE-13: bit 31 clears the PCIe correctable error counters of
         * log C0h. The emulated link reports no errors, so they stay zero.
         */
        if (dw11 & ~(1u << 31)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        break;
    case NVME_OCP_PLP_FAIL_MODE:
    case NVME_OCP_PLP_HEALTH_INTERVAL:
    case NVME_OCP_TELEMETRY_PROFILE:
    case NVME_OCP_IDLE_WAKE_UP: {
        uint16_t status = nvme_ocp_val_set(n, nvme_ocp_val_feat(fid), dw11,
                                           save);

        if (status) {
            return status;
        }
        /* a new interval counts from now */
        if (fid == NVME_OCP_PLP_HEALTH_INTERVAL) {
            femu_plp_restart(n);
        }
        break;
    }
    case NVME_OCP_DSSD_AEN_CONFIG:
        /* SDAEC-13: bits 31:2 are reserved */
        if (dw11 & ~0x3u) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        n->ocp_aen_config = dw11;
        /*
         * SDAEC-18: FEMU media is ready when CC.EN is set, before a host
         * can enable this event. So enabling it reports that event, once
         * per Controller Level Reset. No error event exists: C1h clears
         * Error Reporting AEN Supported (EREC-5).
         */
        if ((dw11 & 0x2) && !n->ocp_media_ready_sent) {
            n->ocp_media_ready_sent = true;
            nvme_enqueue_event(n, NVME_AER_TYPE_VENDOR_SPECIFIC, 0x01, 0);
        }
        break;
    case NVME_FDP_MODE:
        if (!n->subsys || (dw11 & 0xffff) != 1) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        /*
         * The mode may only change while the endurance group holds no
         * namespaces, and FEMU builds them at realize, so it never can.
         */
        return NVME_CMD_SEQ_ERROR | NVME_DNR;
    case NVME_HOST_BEHAVIOR_SUPPORT: {
        /*
         * A 512-byte structure (Base 2.3, Figure 426). The first four bytes
         * are each 0 or 1; Copy Descriptor Formats Enable ignores its bits
         * 1:0, which name formats that need no enabling.
         */
        uint8_t hbs[512];
        uint16_t status;
        int i;

        status = dma_write_prp(n, hbs, sizeof(hbs), prp1, prp2);
        if (status) {
            return status;
        }
        for (i = 0; i < 4; i++) {
            if (hbs[i] > 1) {
                return NVME_INVALID_FIELD | NVME_DNR;
            }
        }
        memcpy(n->features.host_behavior, hbs, sizeof(hbs));
        n->features.host_behavior[4] &= ~0x3;
        /* Preserve the command buffer, including ignored input bits. */
        femu_pel_set_feature(n, cmd, hbs, sizeof(hbs));
        return NVME_SUCCESS;
    }
    case NVME_HOST_MEM_BUFFER:
        return nvme_hmb_set(n, cmd);
    case NVME_TIMESTAMP: {
        /* Figure 414: 48 bits of milliseconds; bytes 7:6 are reserved */
        uint8_t ts[8];
        uint16_t status;

        uint8_t ev[16];

        status = dma_write_prp(n, ts, sizeof(ts), prp1, prp2);
        if (status) {
            return status;
        }
        /* Figure 236: the value it had, and the time since the last reset */
        stq_le_p(ev, nvme_timestamp(n) & ((1ULL << 48) - 1));
        stq_le_p(ev + 8, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) - n->clr_ms);
        nvme_timestamp_set(n, ldq_le_p(ts), 1);
        if (n->ocp) {
            femu_ocp_lat_host_ts(n, ldq_le_p(ts));
        }
        femu_pel_log(n, NVME_PEL_TIMESTAMP_CHANGE, 1, ev, sizeof(ev));
        break;
    }
    case NVME_FDP_EVENTS: {
        /*
         * NOET in dword 11 counts the one-byte event types in the buffer, and
         * dword 12 bit 0 enables or disables them (Figures 437-439).
         */
        uint8_t noet = (dw11 >> 16) & 0xff;
        bool enable = le32_to_cpu(cmd->cdw12) & 0x1;
        uint8_t events[256];
        uint64_t mask = 0;
        NvmeRuHandle *ruh;
        uint16_t status;
        int i;

        status = nvme_fdp_events_ruh(n, le32_to_cpu(cmd->nsid), dw11, &ruh);
        if (status) {
            return status;
        }
        if (noet) {
            status = dma_write_prp(n, events, noet, prp1, prp2);
            if (status) {
                return status;
            }
        }
        for (i = 0; i < noet; i++) {
            if (!nvme_fdp_event_supported(events[i])) {
                return NVME_INVALID_FIELD | NVME_DNR;
            }
            mask |= 1ULL << nvme_fdp_evf_shifts[events[i]];
        }
        nvme_fdp_event_filter_set(&n->subsys->endgrp, ruh, mask, enable);
        femu_pel_set_feature(n, cmd, events, noet);
        return NVME_SUCCESS;
    }
    case NVME_COMMAND_SET_PROFILE:
        /*
         * The controller offers a single combination, so the host may select
         * index zero and nothing else. Refusing index zero as well left a host
         * that asks for what it already has with an error. Under any CC.CSS
         * but 110b the feature has no effect and the command succeeds
         * (Base 2.3, 5.2.26.1.17).
         */
        if ((dw11 & 0x1ff) && NVME_CC_CSS(n->bar.cc) == NVME_CC_CSS_CSI) {
            return NVME_IOCS_COMBINATION_REJECTED | NVME_DNR;
        }
        break;
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    femu_pel_set_feature(n, cmd, NULL, 0);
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

        if (!ns->allocated) {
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
        ssd_wear_health(ns->ssd, &wh, view != FEMU_MEDIA_DETAIL);
        if (view != FEMU_MEDIA_DETAIL) {
            st->media_errors += ssd_media_errors(ns->ssd);
            st->media_ro |= wh.media_ro;
            st->die_failed |= wh.die_failed;
            st->available_spare = MIN(st->available_spare, wh.spare);
            used = ssd_percentage_used(ns->ssd);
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

            ssd_pd_stats(ns->ssd, &reclaims, &pads, &closes);
            /* Include relocation, padding, translation and parity writes. */
            st->media_bytes +=
                femu_media_pages(ssd_nand_write_pages(ns->ssd),
                                 ssd_gc_write_pages(ns->ssd),
                                 ssd_map_write_pages(ns->ssd), pads,
                                 ns->ssd->parity_pages) *
                ssd_page_size(ns->ssd);
            continue;
        }

        st->host_pages += ssd_host_write_pages(ns->ssd);
        st->gc_pages   += ssd_gc_write_pages(ns->ssd);
        st->nand_pages += ssd_nand_write_pages(ns->ssd);
        st->map_pages += ssd_map_write_pages(ns->ssd);
        st->map_reads += ssd_map_read_pages(ns->ssd);
        {
            uint64_t rb[4];

            ssd_rber_counters(ns->ssd, rb);
            for (int k = 0; k < 4; k++) {
                st->rber[k] += rb[k];
            }
        }
        ssd_hybrid_stats(ns->ssd, &st->hybrid_switches, &st->hybrid_full,
                         &st->hybrid_erases);
        {
            uint64_t r, pads, cl;

            ssd_pd_stats(ns->ssd, &r, &pads, &cl);
            st->pd[0] += r;
            st->pd[1] += pads;
            st->pd[2] += cl;
            st->parity += ns->ssd->parity_pages;
        }
        st->read_reclaims += ssd_read_reclaims(ns->ssd);
        st->grown_bad_blocks += wh.grown_bad;
        st->erase_fails += wh.erase_fails;
        st->retired_lines += wh.retired;
        st->wl_relocations += ssd_wl_relocations(ns->ssd);
        st->wl_pages += ssd_wl_pages(ns->ssd);
        st->gc_copyback_pages += ssd_gc_copyback_pages(ns->ssd);
        {
            uint64_t pages, fw_ns;

            ssd_gc_fw_stats(ns->ssd, &pages, &fw_ns);
            st->gc_fw[0] += pages;
            st->gc_fw[1] += fw_ns;
        }
        {
            uint64_t c, l, t;

            ssd_pace_stats(ns->ssd, &c, &l, &t);
            st->pace[0] += c;
            st->pace[1] += l;
            st->pace[2] += t;
        }
        st->partial_page_writes += ssd_partial_page_writes(ns->ssd);
        for (int op = 0; op < 3; op++) {
            st->plane_ops[op] += ssd_plane_ops(ns->ssd, op);
        }
        {
            uint64_t w, ps, dg;

            ssd_stall_stats(ns->ssd, &w, &ps, &dg);
            st->stall_writes += w;
            st->stall_passes += ps;
            st->stall_destages += dg;
        }
        st->retention_refreshes += ssd_retention_refreshes(ns->ssd);
        st->buf_reads += ssd_buffer_reads(ns->ssd);
        st->buf_read_hits += ssd_buffer_read_hits(ns->ssd);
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

        if (!ns->allocated || !ns->ssd || ns->ssd_shared ||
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
            if (n->namespaces[i].allocated) {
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

        if (!ns->allocated) {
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
static uint16_t nvme_dev_self_test(FemuCtrl *n, NvmeCmd *cmd)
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
