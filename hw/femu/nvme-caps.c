/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * What the controller says it handles. The Commands Supported and Effects log,
 * the Supported Log Pages log and the Identify Controller fields that sum them
 * up are all built from the functions here, and the dispatch of the optional
 * commands asks the same functions. The caps qtests check the result against
 * what every mode actually answers.
 */

#include "qemu/osdep.h"
#include "./nvme.h"
#include "./ocssd/oc12.h"
#include "./ocssd/oc20.h"
#include "./csd/csd.h"

static const uint32_t nvme_cse_acs[256] = {
    [NVME_ADM_CMD_DELETE_SQ]        = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_CREATE_SQ]        = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_GET_LOG_PAGE]     = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_DELETE_CQ]        = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_CREATE_CQ]        = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_IDENTIFY]         = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_ABORT]            = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_SET_FEATURES]     = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_GET_FEATURES]     = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_ASYNC_EV_REQ]     = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_DEV_SELF_TEST]    = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_SET_DB_MEMORY]    = NVME_CMD_EFF_CSUPP,
    [NVME_ADM_CMD_GET_LBA_STATUS]   = NVME_CMD_EFF_CSUPP,
};

/*
 * Each mode's own I/O commands, which nvme_io_cmd() hands to the mode. Open-
 * Channel 1.2 takes only its vector commands; every other block mode takes
 * the NVM Read and Write as well.
 */
static const uint32_t nvme_mode_io_rw[256] = {
    [NVME_CMD_WRITE]                = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [NVME_CMD_READ]                 = NVME_CMD_EFF_CSUPP,
};

static const uint32_t nvme_mode_io_zns[256] = {
    [NVME_CMD_WRITE]                = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [NVME_CMD_READ]                 = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_ZONE_APPEND]          = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [NVME_CMD_ZONE_MGMT_SEND]       = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [NVME_CMD_ZONE_MGMT_RECV]       = NVME_CMD_EFF_CSUPP,
};

/*
 * The Key Value command set. A key is not a logical block, so the commands
 * that replace or remove a value are the ones that change what a read returns.
 */
static const uint32_t nvme_mode_io_kv[256] = {
    [NVME_KV_CMD_STORE]             = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [NVME_KV_CMD_RETRIEVE]          = NVME_CMD_EFF_CSUPP,
    [NVME_KV_CMD_LIST]              = NVME_CMD_EFF_CSUPP,
    [NVME_KV_CMD_DELETE]            = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [NVME_KV_CMD_EXIST]             = NVME_CMD_EFF_CSUPP,
};

static const uint32_t nvme_mode_io_oc12[256] = {
    [OC12_CMD_ERASE]                = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [OC12_CMD_WRITE]                = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [OC12_CMD_READ]                 = NVME_CMD_EFF_CSUPP,
};

static const uint32_t nvme_mode_io_oc20[256] = {
    [NVME_CMD_WRITE]                = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [NVME_CMD_READ]                 = NVME_CMD_EFF_CSUPP,
    [OC20_CMD_VECT_ERASE]           = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [OC20_CMD_VECT_WRITE]           = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [OC20_CMD_VECT_READ]            = NVME_CMD_EFF_CSUPP,
};

/* the device memory and program commands change no logical block */
static const uint32_t nvme_mode_io_csd[256] = {
    [NVME_CMD_WRITE]                = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC,
    [NVME_CMD_READ]                 = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_ALLOC_FDM]        = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_DEALLOC_AFDM]     = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_NVM_TO_AFDM]      = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_EXEC]             = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_READ_AFDM]        = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_WRITE_AFDM]       = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_CREATE_GROUP]     = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_SET_QOS]          = NVME_CMD_EFF_CSUPP,
    [NVME_CMD_CSD_DELETE_GROUP]     = NVME_CMD_EFF_CSUPP,
};

/*
 * Subsystem Local Memory (SLM 1.2, Figure 5) and Computational Programs (CP
 * 1.2, Figure 15). Memory is not a logical block, and Flush has no effect on
 * either namespace.
 */
static const uint32_t nvme_csi_io_slm[256] = {
    [NVME_CMD_FLUSH]                = NVME_CMD_EFF_CSUPP,
    [NVME_SLM_CMD_COPY]             = NVME_CMD_EFF_CSUPP,
    [NVME_SLM_CMD_READ]             = NVME_CMD_EFF_CSUPP,
    [NVME_SLM_CMD_FILL]             = NVME_CMD_EFF_CSUPP,
    [NVME_SLM_CMD_WRITE]            = NVME_CMD_EFF_CSUPP,
};

static const uint32_t nvme_csi_io_cp[256] = {
    [NVME_CMD_FLUSH]                = NVME_CMD_EFF_CSUPP,
    [NVME_CP_CMD_EXECUTE]           = NVME_CMD_EFF_CSUPP,
};

static const uint32_t *nvme_mode_io(FemuCtrl *n, uint8_t mode)
{
    switch (mode) {
    case FEMU_NOSSD_MODE:
    case FEMU_BBSSD_MODE:
        return nvme_mode_io_rw;
    case FEMU_ZNSSD_MODE:
        return nvme_mode_io_zns;
    case FEMU_KVSSD_MODE:
        return nvme_mode_io_kv;
    case FEMU_CSD_MODE:
        return nvme_mode_io_csd;
    case FEMU_OCSSD_MODE:
        return n->lver == OCSSD12 ? nvme_mode_io_oc12 : nvme_mode_io_oc20;
    default:
        return NULL;
    }
}

/* admin commands the controller's mode adds, through its own handler table */
static uint32_t nvme_mode_admin_effects(FemuCtrl *n, uint8_t opc)
{
    switch (n->femu_mode) {
    case FEMU_BBSSD_MODE:
        return opc == NVME_ADM_CMD_FEMU_FLIP ? NVME_CMD_EFF_CSUPP : 0;
    case FEMU_CSD_MODE:
        switch (opc) {
        case NVME_ADM_CMD_CSD_MRS_MGMT:
        case NVME_ADM_CMD_CSD_COMPUTE_LOAD:
        case NVME_ADM_CMD_CSD_COMPUTE_ACTIVATE:
        case NVME_ADM_CMD_CSD_COMPUTE_LOAD_DATA:
            return n->csd_ctrl_state && !n->csd_params.legacy_opcodes ?
                   NVME_CMD_EFF_CSUPP : 0;
        case NVME_ADM_CMD_CSD_LEGACY_MRS_MGMT:
        case NVME_ADM_CMD_CSD_LEGACY_LOAD:
        case NVME_ADM_CMD_CSD_LEGACY_ACTIVATE:
        case NVME_ADM_CMD_CSD_LEGACY_LOAD_DATA:
            return n->csd_ctrl_state && n->csd_params.legacy_opcodes ?
                   NVME_CMD_EFF_CSUPP : 0;
        case NVME_ADM_CMD_CP_LOAD_PROGRAM:
        case NVME_ADM_CMD_CP_PROGRAM_ACT:
        case NVME_ADM_CMD_CP_MRS_MGMT:
            return CSD_CP(n) ? NVME_CMD_EFF_CSUPP : 0;
        }
        return 0;
    case FEMU_OCSSD_MODE:
        switch (opc) {
        case NVME_ADM_CMD_FEMU_DEBUG:
            return NVME_CMD_EFF_CSUPP;
        case OC12_ADM_CMD_IDENTITY:     /* the same opcode as OC 2.0 Geometry */
            return NVME_CMD_EFF_CSUPP;
        case OC12_ADM_CMD_GET_L2P_TBL:
        case OC12_ADM_CMD_GET_BB_TBL:
        case OC12_ADM_CMD_SET_BB_TBL:
            return n->lver == OCSSD12 ? NVME_CMD_EFF_CSUPP : 0;
        case OC20_ADM_CMD_SET_LOG_PAGE:
            return n->lver == OCSSD20 ? NVME_CMD_EFF_CSUPP : 0;
        }
        return 0;
    default:
        return 0;
    }
}

/* Restricted VFs cannot run media-wide or vendor management commands. */
bool nvme_vf_admin_allowed(uint8_t opc)
{
    switch (opc) {
    case NVME_ADM_CMD_DELETE_SQ:
    case NVME_ADM_CMD_CREATE_SQ:
    case NVME_ADM_CMD_DELETE_CQ:
    case NVME_ADM_CMD_CREATE_CQ:
    case NVME_ADM_CMD_IDENTIFY:
    case NVME_ADM_CMD_SET_FEATURES:
    case NVME_ADM_CMD_GET_FEATURES:
    case NVME_ADM_CMD_GET_LOG_PAGE:
    case NVME_ADM_CMD_ABORT:
    case NVME_ADM_CMD_SET_DB_MEMORY:
    case NVME_ADM_CMD_ASYNC_EV_REQ:
        return true;
    default:
        return false;
    }
}

uint32_t nvme_admin_effects(FemuCtrl *n, uint8_t opc)
{
    if (n->sriov_vf_nsid && !nvme_vf_admin_allowed(opc)) {
        return 0;
    }
    switch (opc) {
    case NVME_ADM_CMD_FORMAT_NVM:
        return n->oacs & NVME_OACS_FORMAT ?
               NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC | NVME_CMD_EFF_NCC : 0;
    case NVME_ADM_CMD_SANITIZE:
        return nvme_can_sanitize(n) ?
               NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC : 0;
    case NVME_ADM_CMD_NS_MGMT:
        return nvme_ns_mgmt_cmds(n) ?
               NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC | NVME_CMD_EFF_NIC : 0;
    case NVME_ADM_CMD_NS_ATTACHMENT:
        return nvme_ns_mgmt_cmds(n) ?
               NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_NIC : 0;
    case NVME_ADM_CMD_DIRECTIVE_SEND:
    case NVME_ADM_CMD_DIRECTIVE_RECV:
        return n->streams || nvme_fdp_directive(n) ? NVME_CMD_EFF_CSUPP : 0;
    case NVME_ADM_CMD_DOWNLOAD_FW:
        return n->fw_slots > 1 ? NVME_CMD_EFF_CSUPP : 0;
    case NVME_ADM_CMD_LOCKDOWN:
        return n->lockdown ? NVME_CMD_EFF_CSUPP : 0;
    case NVME_ADM_CMD_MI_SEND:
    case NVME_ADM_CMD_MI_RECV:
        return n->nvme_mi ? NVME_CMD_EFF_CSUPP : 0;
    case NVME_ADM_CMD_VIRT_MGMT:
        return (!n->sriov_is_vf && n->sriov_max_vfs) ? NVME_CMD_EFF_CSUPP : 0;
    case NVME_ADM_CMD_SECURITY_SEND:
    case NVME_ADM_CMD_SECURITY_RECV:
        return n->opal || n->kpio || femu_spdm_nvme(n) ?
               NVME_CMD_EFF_CSUPP : 0;
    case NVME_ADM_CMD_ACTIVATE_FW:
        /* an activation changes FR in Identify Controller */
        return n->fw_slots > 1 ? NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_CCC : 0;
    case NVME_ADM_CMD_SANITIZE_NS:
        /* it erases a namespace's logical blocks */
        return n->sanitize_ns ? NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC : 0;
    case NVME_ADM_CMD_GET_LOG_PAGE:
    case NVME_ADM_CMD_GET_FEATURES:
    case NVME_ADM_CMD_SET_FEATURES:
        /*
         * USS: the UUID index selects OCP pages and features (ocp=on).
         * NCC, NIC: feature 84h changes NSATTR.CWP of a namespace, or of
         * several with NSID FFFFFFFFh. CCC: feature 23h changes the power
         * states Identify Controller reports.
         */
        return NVME_CMD_EFF_CSUPP | (n->ocp ? 1u << 19 : 0) |
               (opc == NVME_ADM_CMD_SET_FEATURES && n->ns_wp ?
                NVME_CMD_EFF_NCC | NVME_CMD_EFF_NIC : 0) |
               (opc == NVME_ADM_CMD_SET_FEATURES && n->power_limit ?
                NVME_CMD_EFF_CCC : 0);
    default:
        return nvme_cse_acs[opc] | nvme_mode_admin_effects(n, opc);
    }
}

/*
 * The optional commands, each turned on by its ONCS bit. Key value namespaces
 * have none of them. Dataset Management, Write Zeroes, Copy and Write
 * Uncorrectable change logical blocks without going through the zone state
 * machine, so zoned namespaces refuse them.
 */
static uint32_t nvme_optional_effects(FemuCtrl *n, uint8_t csi, uint8_t opc,
                                      bool *optional)
{
    bool nvm = csi == NVME_CSI_NVM;
    uint16_t bit;
    uint32_t eff = NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC;

    *optional = true;
    switch (opc) {
    case NVME_CMD_COMPARE:
        bit = NVME_ONCS_COMPARE;
        nvm |= csi == NVME_CSI_ZONED;
        eff = NVME_CMD_EFF_CSUPP;
        break;
    case NVME_CMD_VERIFY:
        bit = NVME_ONCS_VERIFY;
        nvm |= csi == NVME_CSI_ZONED;
        eff = NVME_CMD_EFF_CSUPP;
        break;
    case NVME_CMD_DSM:
        bit = NVME_ONCS_DSM;
        break;
    case NVME_CMD_WRITE_ZEROES:
        bit = NVME_ONCS_WRITE_ZEROS;
        break;
    case NVME_CMD_COPY:
        bit = NVME_ONCS_COPY;
        break;
    case NVME_CMD_WRITE_UNCOR:
        bit = NVME_ONCS_WRITE_UNCORR;
        break;
    default:
        *optional = false;
        return 0;
    }

    return nvm && (n->oncs & bit) ? eff : 0;
}

/*
 * What a namespace of command set @csi running @mode handles: Flush, the
 * optional commands and I/O Management, which nvme_io_cmd() serves itself,
 * then whatever the mode's own handler takes.
 */
static uint32_t nvme_mode_io_effects(FemuCtrl *n, uint8_t csi, uint8_t mode,
                                     uint8_t opc)
{
    const uint32_t *tbl;
    bool optional;
    uint32_t eff;

    /* their opcodes overlap the NVM ones, so they are looked up first */
    if (csi == NVME_CSI_SLM) {
        return nvme_csi_io_slm[opc];
    }
    if (csi == NVME_CSI_CP) {
        return nvme_csi_io_cp[opc];
    }
    /* Base 2.3, 8.1.24: every command set but Open-Channel */
    if (nvme_resv_opcode(opc)) {
        return n->reservations && mode != FEMU_OCSSD_MODE ?
               NVME_CMD_EFF_CSUPP : 0;
    }
    eff = nvme_optional_effects(n, csi, opc, &optional);

    /*
     * An Open-Channel address is a sparse vector address. The common handlers
     * index the backing store with a flat LBA, so they are refused there.
     */
    if (optional) {
        return mode == FEMU_OCSSD_MODE ? 0 : eff;
    }

    switch (opc) {
    case NVME_CMD_FLUSH:
        return NVME_CMD_EFF_CSUPP | NVME_CMD_EFF_LBCC;
    case NVME_CMD_CANCEL:
        /* femu_cancel_check() allows bbssd and NoSSD only */
        return n->cancel ? NVME_CMD_EFF_CSUPP : 0;
    case NVME_CMD_IO_MGMT_RECV:
    case NVME_CMD_IO_MGMT_SEND:
        return csi == NVME_CSI_NVM && n->subsys &&
               n->subsys->endgrp.fdp.enabled ? NVME_CMD_EFF_CSUPP : 0;
    }

    tbl = nvme_mode_io(n, mode);
    return tbl ? tbl[opc] : 0;
}

uint32_t nvme_ns_io_effects(FemuCtrl *n, NvmeNamespace *ns, uint8_t opc)
{
    return nvme_mode_io_effects(n, ns->csi, ns->femu_mode, opc);
}

/*
 * A command set's entry is what its namespaces handle between them. With no
 * namespace of the set, it is what one would handle: the zoned and key value
 * modes for theirs, and the controller's mode, or NoSSD, for NVM.
 */
uint32_t nvme_io_effects(FemuCtrl *n, uint8_t csi, uint8_t opc)
{
    uint32_t eff = 0;
    bool any = false;
    uint8_t mode;

    for (int i = 0; n->namespaces && i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && ns->csi == csi) {
            eff |= nvme_ns_io_effects(n, ns, opc);
            any = true;
        }
    }
    if (any) {
        return eff;
    }

    switch (csi) {
    case NVME_CSI_ZONED:
        mode = FEMU_ZNSSD_MODE;
        break;
    case NVME_CSI_KV:
        mode = FEMU_KVSSD_MODE;
        break;
    case NVME_CSI_NVM:
        mode = ZNSSD(n) || KVSSD(n) ? FEMU_NOSSD_MODE : n->femu_mode;
        break;
    default:
        return 0;
    }
    return nvme_mode_io_effects(n, csi, mode, opc);
}

static bool nvme_has_zoned_ns(FemuCtrl *n)
{
    for (int i = 0; n->namespaces && i < n->namespace_limit; i++) {
        if (n->namespaces[i].allocated && NS_ZNSSD(&n->namespaces[i])) {
            return true;
        }
    }
    return false;
}

/*
 * A page is listed only where it would really answer: the endurance group and
 * placement pages need a subsystem, and a command set's own pages are listed
 * for that command set only.
 */
uint32_t nvme_log_support(FemuCtrl *n, uint8_t csi, uint8_t lid)
{
    switch (lid) {
    case NVME_LOG_SUPPORTED:
    case NVME_LOG_ERROR_INFO:
    case NVME_LOG_SMART_INFO:
    case NVME_LOG_FW_SLOT_INFO:
    case NVME_LOG_CMD_EFFECTS:
    case NVME_LOG_DEV_SELF_TEST:
    case NVME_LOG_TELEMETRY_HOST:
    case NVME_LOG_TELEMETRY_CTRL:
    case NVME_LOG_LBA_STATUS:
    case NVME_LOG_FID_EFFECTS:
    case NVME_LOG_MI_EFFECTS:
    case NVME_LOG_FEMU_STATS:
        return NVME_LIDS_LSUPP;
    case NVME_LOG_OCP_EREC:
    case NVME_LOG_OCP_FWACT:
    case NVME_LOG_OCP_LATENCY:
    case NVME_LOG_OCP_DEVCAP:
    case NVME_LOG_OCP_UNSUPP:
    case NVME_LOG_OCP_HWCOMP:
    case NVME_LOG_OCP_TCG:
    case NVME_LOG_OCP_TSTR:
        return n->ocp ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_PERSISTENT_EVENT:
        /* its LID specific parameter: Establish Context and Read Header */
        return NVME_LIDS_LSUPP | 1 << 16;
    case NVME_LOG_CHANGED_NS_LIST:
        return nvme_ns_mgmt_cmds(n) ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_ANA:
        return n->ana ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_RESV_NOTIFY:
        return n->reservations ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_LOCKDOWN:
        return n->lockdown ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_SANITIZE_NS_LIST:
        return n->sanitize_ns ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_POWER_MEAS:
        return n->power_meas ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_SANITIZE:
        return nvme_can_sanitize(n) ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_ENDGRP:
        return n->subsys ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_PLM_SET:
    case NVME_LOG_PLM_EVENTS:
        return n->plm ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_ROTATIONAL:
        /* no LID specific parameter; CDW11 LSI names the group */
        return nvme_subsys_rotational(n->subsys) ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_FDP_CONFS:
    case NVME_LOG_FDP_RUH_USAGE:
    case NVME_LOG_FDP_STATS:
    case NVME_LOG_FDP_EVENTS:
        /*
         * FDP is fixed at realize: with it off there is no FDP capability
         * (CTRATT.FDPS clear), so the placement pages are neither listed
         * nor answered.
         */
        return n->subsys && n->subsys->endgrp.fdp.enabled ?
               NVME_LIDS_LSUPP : 0;
    case NVME_LOG_REACH_GROUPS:
    case NVME_LOG_REACH_ASSOCS:
        /* Reachability Reporting comes with the memory namespace */
        return CSD_SLM(n) ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_CP_PROGRAM_LIST:
    case NVME_LOG_CP_PROGRAM_TYPES:
    case NVME_LOG_CP_MRS_LIST:
        return csi == NVME_CSI_CP && CSD_CP(n) ? NVME_LIDS_LSUPP : 0;
    case NVME_LOG_CHANGED_ZONE_LIST:
        return csi == NVME_CSI_ZONED && nvme_has_zoned_ns(n) ?
               NVME_LIDS_LSUPP : 0;
    case OC20_CHUNK_INFO:
        return csi == NVME_CSI_NVM && OCSSD(n) && n->lver == OCSSD20 ?
               NVME_LIDS_LSUPP : 0;
    default:
        return 0;
    }
}

/*
 * The command set whose log pages, commands and features a Get Log Page
 * reads: @csi from CDW14 when CC.CSS is 110b, else the set CC.CSS selects
 * (Base 2.3, Figure 205 and 5.2.12.1.1). With admin commands only there is
 * no I/O command set, and NVME_CSI_NONE says so.
 */
uint8_t nvme_log_csi(FemuCtrl *n, uint8_t csi)
{
    switch (NVME_CC_CSS(n->bar.cc)) {
    case NVME_CC_CSS_NVM:
        return NVME_CSI_NVM;
    case NVME_CC_CSS_CSI:
        return csi;
    default:
        return NVME_CSI_NONE;
    }
}

/*
 * The Identify Controller fields that sum up the logs: OACS from the admin
 * commands, ONCS and OCFS from the NVM command set, LPA from the log pages and
 * SANICAP from Sanitize.
 */
void nvme_caps_id_ctrl(FemuCtrl *n, NvmeIdCtrl *id)
{
    static const struct {
        uint8_t opc;
        uint16_t bit;
    } oacs[] = {
        { NVME_ADM_CMD_SECURITY_SEND,   NVME_OACS_SECURITY },
        { NVME_ADM_CMD_FORMAT_NVM,      NVME_OACS_FORMAT },
        { NVME_ADM_CMD_DOWNLOAD_FW,     NVME_OACS_FW },
        { NVME_ADM_CMD_NS_MGMT,         NVME_OACS_NS_MGMT },
        { NVME_ADM_CMD_DEV_SELF_TEST,   NVME_OACS_DST },
        { NVME_ADM_CMD_DIRECTIVE_SEND,  NVME_OACS_DIRECTIVES },
        { NVME_ADM_CMD_MI_SEND,         NVME_OACS_MI },
        { NVME_ADM_CMD_VIRT_MGMT,       NVME_OACS_VIRT_MGMT },
        { NVME_ADM_CMD_SET_DB_MEMORY,   NVME_OACS_DBBUF },
        { NVME_ADM_CMD_GET_LBA_STATUS,  NVME_OACS_GLSS },
        { NVME_ADM_CMD_LOCKDOWN,        NVME_OACS_CFLS },
    }, oncs[] = {
        { NVME_CMD_COMPARE,             NVME_ONCS_COMPARE },
        { NVME_CMD_WRITE_UNCOR,         NVME_ONCS_WRITE_UNCORR },
        { NVME_CMD_DSM,                 NVME_ONCS_DSM },
        { NVME_CMD_WRITE_ZEROES,        NVME_ONCS_WRITE_ZEROS },
        { NVME_CMD_VERIFY,              NVME_ONCS_VERIFY },
        { NVME_CMD_COPY,                NVME_ONCS_COPY },
        { NVME_CMD_RESV_REGISTER,       NVME_ONCS_RESRVATIONS },
    };
    uint16_t a = 0;
    uint16_t o = n->oncs & NVME_ONCS_FEATURES;
    /* OCP 2.7 STD-LOG-18: no SMART per namespace */
    uint8_t lpa = (n->ocp ? 0 : NVME_LPA_NS_SMART) | NVME_LPA_EXTENDED;
    int i;

    for (i = 0; i < ARRAY_SIZE(oacs); i++) {
        if (nvme_admin_effects(n, oacs[i].opc)) {
            a |= oacs[i].bit;
        }
    }
    for (i = 0; i < ARRAY_SIZE(oncs); i++) {
        if (nvme_io_effects(n, NVME_CSI_NVM, oncs[i].opc)) {
            o |= oncs[i].bit;
        }
    }
    /*
     * NVMWZSV clear makes WZSL a hard limit, not a hint (Base 2.3, ONCS bit
     * 3): end-of-life admission needs a bound on Write Zeroes. The command
     * stays supported, as Commands Supported and Effects says.
     */
    if (n->eol_admit) {
        o &= ~NVME_ONCS_WRITE_ZEROS;
    }
    if (nvme_fid_supported(n, NVME_TIMESTAMP)) {
        o |= NVME_ONCS_TIMESTAMP;
    }
    /* feature 23h shall be saveable */
    if (n->power_limit) {
        o |= NVME_ONCS_FEATURES;
    }
    /* a Copy's write portion is one write here, so it is single-atomic */
    if (o & NVME_ONCS_COPY) {
        o |= NVME_ONCS_NVMCSA;
    }

    if (nvme_log_support(n, NVME_CSI_NVM, NVME_LOG_CMD_EFFECTS)) {
        lpa |= NVME_LPA_CSE;
    }
    if (nvme_log_support(n, NVME_CSI_NVM, NVME_LOG_TELEMETRY_HOST) &&
        nvme_log_support(n, NVME_CSI_NVM, NVME_LOG_TELEMETRY_CTRL)) {
        lpa |= NVME_LPA_TELEMETRY;
        if (n->telemetry_da4) {
            lpa |= NVME_LPA_DA4;
        }
    }
    if (nvme_log_support(n, NVME_CSI_NVM, NVME_LOG_PERSISTENT_EVENT)) {
        lpa |= NVME_LPA_PERSISTENT_EVENT;
    }

    id->oacs = cpu_to_le16(a);
    id->oncs = cpu_to_le16(o);
    /* descriptor formats 0 and 2 (the latter names a source namespace) */
    id->ocfs = cpu_to_le16(o & NVME_ONCS_COPY ? (n->opal ? 0x1 : 0x5) : 0);
    /*
     * Memory Copy takes formats 2h and 4h whatever ONCS says, and with it a
     * Copy may read the memory namespace through format 4h.
     */
    if (CSD_SLM(n)) {
        id->ocfs |= cpu_to_le16(1 << 2 | 1 << 4);
    }
    id->lpa = lpa;
    /* block erase; with sanitize_ops crypto erase and overwrite too */
    /* Key Per I/O on each namespace alone: KPIOS 1, KPIOSC 0 */
    id->kpioc = n->kpio ? 0x1 : 0;
    /*
     * NVMe-MI: NVMESD for a storage device that takes the in-band tunnel.
     * VPD Write and out-of-band endpoints are absent, so VWCI and MEC are 0.
     */
    id->nvmsr = n->nvme_mi ? 0x1 : 0;
    id->vwci = 0;
    id->mec = 0;
    id->sanicap = cpu_to_le32(nvme_admin_effects(n, NVME_ADM_CMD_SANITIZE) ?
                              1 << 1 | (n->sanitize_ops ? 1 << 0 | 1 << 2 :
                                        0) : 0);
}
