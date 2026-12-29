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

static uint32_t femu_queue_feature(FemuCtrl *n)
{
    uint32_t last = MAX(1u, femu_io_queue_limit(n)) - 1;

    return last | (last << 16);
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
        result = femu_queue_feature(n);
        break;
    case NVME_LBA_STATUS_ATTR:
        result = NVME_LSIPI << 16 | NVME_LSIPI;
        break;
    case NVME_INTERRUPT_COALESCING:
        result = n->intc_thresh | (n->intc_time << 8);
        break;
    case NVME_INTERRUPT_VECTOR_CONF:
        if ((dw11 & 0xffff) >= femu_vector_limit(n)) {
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

uint16_t nvme_get_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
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
        cqe->n.result = cpu_to_le32(femu_queue_feature(n));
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
        if ((dw11 & 0xffff) >= femu_vector_limit(n)) {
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

uint16_t nvme_set_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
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
        cqe->n.result = cpu_to_le32(femu_queue_feature(n));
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
                if (nvme_ns_allocated(n, i + 1) &&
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

        if ((dw11 & 0xffff) >= femu_vector_limit(n)) {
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

uint16_t nvme_fw_log_info(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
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
