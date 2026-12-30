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
#include "qapi/visitor.h"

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

/*
 * Base 2.1: FEMU already reports fields 2.0 reserves (ONCS bit 9, Copy format
 * 2h, FDP). OCSSD has no NVM Read or Write, so it cannot claim the NVM
 * Command Set of a 2.x controller and stays at 1.4.
 */
#define NVME_SPEC_VER           (0x00020100)
#define NVME_SPEC_VER_OCSSD     (0x00010400)

static uint32_t nvme_spec_ver(FemuCtrl *n)
{
    if (OCSSD(n)) {
        return NVME_SPEC_VER_OCSSD;
    }
    if (n->nvme_spec_profile && !strcmp(n->nvme_spec_profile, "2.4")) {
        return 0x00020400;
    }
    return NVME_SPEC_VER;
}

static void femu_aer_bh(void *opaque);
static void femu_exit_extensions(FemuCtrl *n);

/* map a namespace_modes token to a femu_mode; returns -1 on an unknown token */
int nvme_mode_from_token(const char *tok)
{
    static const struct {
        const char *name;
        int mode;
    } names[] = {
        { "nossd", FEMU_NOSSD_MODE }, { "bbssd", FEMU_BBSSD_MODE },
        { "znssd", FEMU_ZNSSD_MODE }, { "zns", FEMU_ZNSSD_MODE },
        { "ocssd", FEMU_OCSSD_MODE }, { "csd", FEMU_CSD_MODE },
        { "kvssd", FEMU_KVSSD_MODE }, { "kv", FEMU_KVSSD_MODE },
    };

    /* any letter case, as the ssd-config.sh mode= key takes it */
    for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
        if (!g_ascii_strcasecmp(tok, names[i].name)) {
            return names[i].mode;
        }
    }
    return -1;
}

/*
 * mode=NAME sets femu_mode by name. femu_mode stays a number, which QMP
 * device_add sends as one. A femu_mode other than its default must name the
 * same mode; FEMU cannot tell an explicit femu_mode=2 from the default.
 */
static bool femu_mode_resolve(FemuCtrl *n, Error **errp)
{
    int m;

    if (!n->mode_name) {
        return true;
    }
    m = nvme_mode_from_token(n->mode_name);
    if (m < 0) {
        error_setg(errp, "mode '%s' is not one of ocssd, bbssd, nossd, zns, "
                   "csd or kv", n->mode_name);
        return false;
    }
    if (n->femu_mode != FEMU_NOSSD_MODE && n->femu_mode != m) {
        error_setg(errp, "mode=%s and femu_mode=%u name different modes",
                   n->mode_name, n->femu_mode);
        return false;
    }
    n->femu_mode = m;
    return true;
}

static void nvme_init_ctrl(FemuCtrl *n)
{
    NvmeIdCtrl *id = &n->id_ctrl;
    uint8_t *pci_conf = n->parent_obj.config;
    char *subnqn;

    id->vid = cpu_to_le16(pci_get_word(pci_conf + PCI_VENDOR_ID));
    id->ssvid = cpu_to_le16(pci_get_word(pci_conf + PCI_SUBSYSTEM_VENDOR_ID));

    id->rab          = 6;
    id->cntrltype    = 0x1;     /* an I/O controller */
    id->wctemp       = cpu_to_le16(n->ocp ? NVME_OCP_WCTEMP :
                                            NVME_TEMPERATURE_WARNING);
    id->cctemp       = cpu_to_le16(n->ocp ? NVME_OCP_CCTEMP :
                                            NVME_TEMPERATURE_CRITICAL);
    /* HCTM: the host may set TMT1 and TMT2 from 0 C to the critical level */
    if (n->throttle) {
        id->hctma    = cpu_to_le16(1);
        id->mntmt    = cpu_to_le16(273);
        id->mxtmt    = id->cctemp;
    }
    id->ieee[0]      = 0x00;
    id->ieee[1]      = 0x02;
    id->ieee[2]      = 0xb3;
    /*
     * CMIC bit 1: the subsystem may hold more than one controller, as one
     * with SR-IOV does; bit 2: this controller is an SR-IOV VF.
     */
    id->cmic         = (nvme_ns_shared(n) || n->sriov_max_vfs ||
                        n->sriov_is_vf) ? 2 : 0;
    if (n->sriov_is_vf) {
        id->cmic    |= 1 << 2;
    }
    id->mdts         = n->mdts;
    id->ver          = cpu_to_le32(nvme_spec_ver(n));
    if (n->sriov_is_vf) {
        id->cntlid = cpu_to_le16(pcie_sriov_vf_number(&n->parent_obj) + 1);
    }
    /* RPMB Boot Partition Write Protection: 00b is only for 2.0 and earlier */
    id->bpcap        = nvme_spec_ver(n) >= 0x00020100 ? 0x1 : 0;
    /* OACS, ONCS, OCFS, LPA and SANICAP: nvme_caps_id_ctrl() at realize */

    /*
     * The subsystem's one endurance group, which every namespace is in and
     * log 09h reports; FDP is a property of that group.
     */
    if (n->subsys) {
        id->ctratt = cpu_to_le32(NVME_CTRATT_ENDGRPS |
                                 (n->subsys->endgrp.fdp.enabled ?
                                  NVME_CTRATT_FDPS : 0));
        id->endgidmax = cpu_to_le16(1);
    }
    if (n->ocp) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_UUIDL);
    }
    /* ELBAS: CNS 05h reports the extended formats (the 64-bit guard) */
    if (n->pif == 1 || n->pif == 2) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_ELBAS);
    }
    /* HIDS: a 128-bit Host Identifier, for reservations */
    if (n->reservations) {
        id->ctratt |= cpu_to_le32(1 << 0);
    }
    /* RRLVLS and the levels Feature 12h takes */
    if (n->rrl) {
        id->ctratt |= cpu_to_le32(1 << 3);
        id->rrls = cpu_to_le16(NVME_RRLS);
    }
    /* the one NVM Set of plm=on */
    if (n->plm) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_NSETS | NVME_CTRATT_PLM);
        id->oaes |= cpu_to_le32(NVME_AEC_PLEA);
        id->nsetidmax = cpu_to_le16(FEMU_PLM_NVMSETID);
    }
    /*
     * PMS, and the sample interval: one sample a second, SRS 5h (10 ms)
     * times SRV 100. MSMT 0: any SMT.
     */
    /* NWPWPS: No Write Protect and Write Protect only (no RPMB) */
    if (n->ns_wp) {
        id->nwpc = 1;
    }
    if (n->power_meas) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_PMS);
        id->ipmsr = cpu_to_le16(5 << 8 | 100);
    }
    if (n->nvme_live_mig) {
        id->ctratt |= cpu_to_le32(NVME_CTRATT_LIVE_MIG);
    }

    /* an extended self-test takes a minute at most; both complete at once */
    id->edstt        = cpu_to_le16(1);
    id->acl          = n->acl;
    id->aerl         = n->aerl;
    /*
     * Slot 1 is read only. With fw_slots above 1 the host can download and
     * commit, and activation without a reset works (bit 4), in 100 ms.
     */
    if (n->fw_slots > 1) {
        id->frmw     = 1 << 4 | n->fw_slots << 1 | 1;
        id->fwug     = 1;                       /* 4 KiB */
        id->mtfa     = cpu_to_le16(1);
        id->mptfawr  = cpu_to_le16(1);
        id->oaes    |= cpu_to_le32(NVME_AEC_FW_ACTIVATION);
    } else {
        id->frmw     = 1 << 1 | 1;
    }
    /* 64 KiB units: one, or 5 MiB with ocp (OCP 2.7 STD-LOG-22) */
    id->pels         = cpu_to_le32(n->ocp ? 80 : 1);
    id->elpe         = n->elpe;
    id->npss         = 0;
    id->sqes         = (n->max_sqes << 4) | 0x6;
    id->cqes         = (n->max_cqes << 4) | 0x4;
    id->nn           = cpu_to_le32(n->num_namespaces);
    /* HMB: the whole mapping table or nothing, in 4 KiB units */
    id->hmpre        = cpu_to_le32(n->hmb_mb * 256);
    id->hmmin        = cpu_to_le32(n->hmb_mb * 256);
    id->hmmaxd       = cpu_to_le16(n->hmb_mb ? 4096 : 0);
    /* the Open-Channel commands take PRPs only, so they get no SGLs */
    if (n->sgl && !OCSSD(n)) {
        id->sgls     = cpu_to_le32(0x1);   /* advertise address-SGL support */
    }
    subnqn           = g_strdup_printf("nqn.2019-08.org.qemu:%s", n->serial);
    strpadcpy((char *)id->subnqn, sizeof(id->subnqn), subnqn, '\0');
    g_free(subnqn);
    /* FUSES bit 0: Compare and Write (fused_cw); ACWU is 0's based */
    id->fuses        = cpu_to_le16(n->fused_cw ? 1 : 0);
    id->acwu         = cpu_to_le16(n->fused_acwu);
    /* CRYES: x-opal keys and the crypto_mbps engine model encryption */
    id->fna          = n->opal || n->crypto_mbps ? NVME_FNA_CRYES : 0;
    /*
     * Flush Behavior 10b: a Flush to every namespace at once (NSID FFFFFFFFh)
     * is refused, which is what the I/O path does.
     */
    id->vwc          = n->vwc | (0x2 << 1);
    /* one FTL request runs each such write whole: never torn (awupf_lbas) */
    id->awun         = cpu_to_le16(n->awupf_lbas ? n->awupf_lbas - 1 : 0);
    id->awupf        = cpu_to_le16(n->awupf_lbas ? n->awupf_lbas - 1 : 0);
    /* MXPS is 0: Maximum Power counts in 0.01 W */
    id->psd[0].mp    = cpu_to_le16(n->ps_max_watts * 100);
    id->psd[0].enlat = cpu_to_le32(0x10);
    id->psd[0].exlat = cpu_to_le32(0x4);
    femu_power_id(n, id);

    n->features.sw_prog_marker  = 0;
    nvme_reset_features(n);

    n->bar.cap = 0;
    NVME_CAP_SET_MQES(n->bar.cap, n->max_q_ents);
    NVME_CAP_SET_CQR(n->bar.cap, n->cqr);
    /* weighted round robin with an urgent class only with wrr=on */
    NVME_CAP_SET_AMS(n->bar.cap, n->wrr ? 1 : 0);
    NVME_CAP_SET_TO(n->bar.cap, 0xf);
    NVME_CAP_SET_DSTRD(n->bar.cap, n->db_stride);
    NVME_CAP_SET_NSSRS(n->bar.cap, 0);
    /* NVM plus sets chosen by CSI; NOIOCSS would claim no I/O set at all */
    NVME_CAP_SET_CSS(n->bar.cap, 1);
    /* OCP 2.7 NVMe-CFG-13: the NVM command set only, no CSI selection */
    if (!n->ocp) {
        NVME_CAP_SET_CSS(n->bar.cap, NVME_CAP_CSS_CSI_SUPP);
    }

    /* OCP 2.7 NVMe-CFG-12: CPS 11b, NVM subsystem power scope */
    if (n->ocp) {
        n->bar.cap |= 3ULL << 46;
    }
    NVME_CAP_SET_MPSMIN(n->bar.cap, n->mpsmin);
    NVME_CAP_SET_MPSMAX(n->bar.cap, n->mpsmax);
    /* 2.x: CC.EN=1 waits for the media; CRTO below gives how long */
    if (nvme_spec_ver(n) >= 0x00020000) {
        NVME_CAP_SET_CRMS(n->bar.cap, NVME_CAP_CRMS_CRWMS);
    }

    n->bar.vs = nvme_spec_ver(n);
    n->bar.intmc = n->bar.intms = 0;
    /* n->temperature comes from the device property; do not overwrite it */
}

/*
 * The CMB is a RAM region, so a peer device's thread can copy data into it
 * without the BQL, as it does for guest memory (peer-to-peer DMA). The
 * region owns the buffer, and it is not migrated because FEMU never is.
 */
static bool nvme_init_cmb(FemuCtrl *n, Error **errp)
{
    n->bar.cmbloc = n->cmbloc;
    n->bar.cmbsz  = n->cmbsz;

    if (!memory_region_init_ram_flags_nomigrate(&n->ctrl_mem, OBJECT(n),
                                                "nvme-cmb",
                                                NVME_CMBSZ_GETSIZE(n->cmbsz),
                                                0, errp)) {
        return false;
    }
    n->cmbuf = memory_region_get_ram_ptr(&n->ctrl_mem);
    pci_register_bar(&n->parent_obj, NVME_CMBLOC_BIR(n->bar.cmbloc),
                     PCI_BASE_ADDRESS_SPACE_MEMORY |
                     PCI_BASE_ADDRESS_MEM_TYPE_64, &n->ctrl_mem);
    return true;
}

/*
 * The Device Serial Number: a 64-bit FNV-1a hash of the Identify serial
 * number, which differs per device, and the PCI function. The serial is
 * set after nvme_init_pci(), so realize writes the capability again then.
 */
static uint64_t femu_dsn(FemuCtrl *n)
{
    uint64_t h = 0xcbf29ce484222325ULL;

    for (size_t i = 0; i < sizeof(n->id_ctrl.sn); i++) {
        h = (h ^ n->id_ctrl.sn[i]) * 0x100000001b3ULL;
    }
    return (h ^ n->parent_obj.devfn) * 0x100000001b3ULL;
}

static void femu_dsn_update(FemuCtrl *n)
{
    if (n->ocp) {
        pci_set_quad(n->parent_obj.config + 0x100 + PCI_ERR_SIZEOF + 4,
                     femu_dsn(n));
    }
}

static bool nvme_init_pci(FemuCtrl *n, Error **errp)
{
    uint8_t *pci_conf = n->parent_obj.config;

    pci_conf[PCI_INTERRUPT_PIN] = n->sriov_is_vf ? 0 : 1;
    /* Coperd: QEMU-OCSSD(0x1d1d,0x1f1f), QEMU-NVMe(0x8086,0x5845) */
    pci_config_set_prog_interface(pci_conf, 0x2);
    pci_config_set_vendor_id(pci_conf, n->vid);
    pci_config_set_device_id(pci_conf, n->did);
    pci_config_set_class(pci_conf, PCI_CLASS_STORAGE_EXPRESS);
    pcie_endpoint_cap_init(&n->parent_obj, 0x80);
    if (n->sriov_is_vf) {
        uint32_t tbl_off = 0, pba_off = 0;
        uint64_t bar_sz = femu_sriov_vf_bar_size(n->sriov_pf, &tbl_off,
                                                 &pba_off);
        uint16_t nr_v = n->sriov_pf->sriov_vi_max_per_vf ?
                        n->sriov_pf->sriov_vi_max_per_vf : 4;

        pcie_cap_flr_init(&n->parent_obj);
        pcie_ari_init(&n->parent_obj, PCI_CONFIG_SPACE_SIZE);
        memory_region_init(&n->bar0, OBJECT(n), "nvme-vf-bar0", bar_sz);
        memory_region_init_io(&n->iomem, OBJECT(n), &femu_mmio_ops, n, "nvme",
                              tbl_off);
        memory_region_add_subregion(&n->bar0, 0, &n->iomem);
        pci_register_bar(&n->parent_obj, 0, PCI_BASE_ADDRESS_SPACE_MEMORY |
                         PCI_BASE_ADDRESS_MEM_TYPE_64, &n->bar0);
        if (msix_init(&n->parent_obj, nr_v, &n->bar0, 0, tbl_off,
                      &n->bar0, 0, pba_off, 0, errp) < 0) {
            return false;
        }
        return true;
    }
    /*
     * OCP 2.7 PCI-6, PCI-25 and PCI-26: Function Level Reset, the Device
     * Serial Number and Advanced Error Reporting capabilities.
     *
     *   0x100  AER (PCI_ERR_SIZEOF)    0x148  Device Serial Number
     */
    if (n->ocp || n->sriov_max_vfs) {
        pcie_cap_flr_init(&n->parent_obj);
    }
    if (n->ocp) {
        pcie_cap_deverr_init(&n->parent_obj);
        pcie_aer_init(&n->parent_obj, PCI_ERR_VER, 0x100, PCI_ERR_SIZEOF,
                      &error_abort);
        pcie_dev_ser_num_init(&n->parent_obj, 0x100 + PCI_ERR_SIZEOF,
                              femu_dsn(n));
    }
    /* SPDM over DOE: the DOE capability goes after AER and DSN */
    if (!femu_spdm_init(n, n->ocp ? 0x100 + PCI_ERR_SIZEOF +
                                    PCI_EXT_CAP_DSN_SIZEOF :
                                    PCI_CONFIG_SPACE_SIZE, errp)) {
        return false;
    }
    /*
     * PCI power management (pci_pm=on): D0 and D3hot. The PCI core turns
     * the BARs off outside D0; No_Soft_Reset keeps the controller state
     * across D3hot to D0, as QEMU's NVMe controller does.
     */
    if (n->pci_pm) {
        pci_pm_init(&n->parent_obj, 0x60, &error_abort);
        pci_set_word(pci_conf + 0x60 + PCI_PM_PMC, PCI_PM_CAP_VER_1_2);
        pci_set_word(pci_conf + 0x60 + PCI_PM_CTRL, PCI_PM_CTRL_NO_SOFT_RESET);
        pci_set_word(n->parent_obj.wmask + 0x60 + PCI_PM_CTRL,
                     PCI_PM_CTRL_STATE_MASK);
    }

    memory_region_init_io(&n->iomem, OBJECT(n), &femu_mmio_ops, n, "nvme",
                          n->reg_size);
    pci_register_bar(&n->parent_obj, 0, PCI_BASE_ADDRESS_SPACE_MEMORY |
                     PCI_BASE_ADDRESS_MEM_TYPE_64, &n->iomem);
    /* without MSI-X (a machine with no MSI), the device runs on INTx */
    if (!msix_init_exclusive_bar(&n->parent_obj, n->nr_io_queues + 1, 4,
                                 NULL)) {
        msi_init(&n->parent_obj, 0x50, 32, true, false, NULL);
    }
    if (n->sriov_max_vfs && !femu_sriov_init_pf_cap(n, errp)) {
        return false;
    }

    return !n->cmbsz || nvme_init_cmb(n, errp);
}

/*
 * Hand one request to the backend that serves its namespace. Namespaces may run
 * different modes, so the backend is chosen per request rather than per
 * controller.
 */
uint64_t femu_ftl_process_req(FemuCtrl *n, NvmeRequest *req)
{
    NvmeNamespace *ns = req->ns;
    uint64_t lat = 0;

    if (!ns) {
        return 0;
    }
    if (unlikely(req->cmd_opcode >= 0xc0 && n->policy_plugin_inst &&
                 req->reqlat)) {
        return req->reqlat;
    }
    /* x-opal: the data came from the MBR shadow or was zeros */
    if (unlikely(req->opal_synth)) {
        return femu_opal_synth_lat(req);
    }

    /* The medium's own worker uses the same FTL; it serializes both. */
    if (n->cxl_media && ns->ssd_borrowed) {
        return femu_cxl_nvme_ops->ftl(n, ns, req);
    }

    if (n->power_loss) {
        if (req->status != NVME_SUCCESS) {
            return 0;
        }
        req->reqlat = 0;
        req->status = nvme_power_io(n, req);
        lat = req->reqlat;
    }

    /* a Memory Copy from block namespaces charges their reads */
    if (NS_SLM(ns)) {
        return req->status == NVME_SUCCESS && req->dsm_ranges ?
               bb_ftl_read_ranges(n, req) : 0;
    }
    if (NS_ZNSSD(ns)) {
        return zns_ftl_process_req(ns, req);
    }
    if (NS_BBSSD(ns) || NS_CSD(ns)) {
        return MAX(lat, bb_ftl_process_req(n, ns, req));
    }

    return 0;
}

/*
 * A table that breaks the rules of femu-ext-ops.h is a bug in its mode, so
 * each lookup checks the tables and stops QEMU on a broken one.
 */
static const FemuExtCtrlOps *femu_ext_ops_lookup(uint8_t mode, uint8_t lver)
{
    static const FemuExtCtrlOps *const all[] = {
        &femu_ocssd12_ext_ops, &femu_ocssd20_ext_ops, &femu_nossd_ext_ops,
        &femu_bbssd_ext_ops, &femu_zns_ext_ops, &femu_csd_ext_ops,
        &femu_kvssd_ext_ops,
    };
    const FemuExtCtrlOps *ops = femu_ext_ops_table(mode, lver);
    const char *why = NULL;

    for (size_t i = 0; i < ARRAY_SIZE(all); i++) {
        if (!femu_ext_ops_check(all[i], &why)) {
            error_report("femu: mode table %s: %s",
                         all[i]->name ? all[i]->name : "?", why);
            abort();
        }
    }
    if (!femu_ext_ops_check_set(all, ARRAY_SIZE(all), &why)) {
        error_report("femu: mode tables: %s", why);
        abort();
    }
    return ops;
}

static FemuExtCtrlOps femu_ext_ops_copy(uint8_t mode, uint8_t lver)
{
    const FemuExtCtrlOps *ops = femu_ext_ops_lookup(mode, lver);

    return ops ? *ops : (FemuExtCtrlOps) { 0 };
}

/* The controller's copy, for the admin and start-up paths. */
static void nvme_register_extensions(FemuCtrl *n)
{
    n->ext_ops = femu_ext_ops_copy(n->femu_mode, n->lver);
    if (OCSSD(n) && n->lver == OCSSD20) {
        n->ext_ops.state = oc20_ctrl_state_new();
    }
}

/*
 * Select the handler table for one namespace: a copy of its own mode's
 * table, so I/O dispatches on the namespace, not the controller.
 *
 * The state slot holds a per-namespace object and is left empty for the
 * namespace's own init to fill. Copying it gave the second namespace of a mode
 * the first one's before its init ran, and an init that reads a filled slot as
 * already done then left the two sharing one object -- for the key-value mode
 * one key space and one value store behind two namespaces, so a key stored on
 * either overwrote the other's.
 */
void nvme_register_extensions_ns(FemuCtrl *n, NvmeNamespace *ns)
{
    ns->ext_ops = femu_ext_ops_copy(ns->femu_mode, n->lver);
}

const FemuCxlNvmeOps *femu_cxl_nvme_ops;

/*
 * The linked medium supplies the FTL and its geometry, so only a plain
 * single-namespace bbssd controller can front it.
 */
static bool femu_cxl_link_check(FemuCtrl *n, Error **errp)
{
    const char *why = NULL;

    if (!femu_cxl_nvme_ops) {
        why = "a build with the CXL SSD";
    } else if (!BBSSD(n)) {
        why = "femu_mode=1";
    } else if (n->num_namespaces != 1 || n->namespace_modes ||
               n->namespace_sizes) {
        why = "a single bbssd namespace";
    } else if (n->ns_mgmt || n->subsys) {
        why = "no namespace management or subsystem";
    } else if (n->streams || n->power_loss || n->bb_params.buffer_size ||
               n->op_pcent) {
        why = "no streams, power_loss, buffer_size or op_pcent";
    } else if (n->meta || n->pi || n->dps) {
        why = "no metadata or protection information";
    }
    if (why) {
        error_setg(errp, "cxl_ssd requires %s", why);
        return false;
    }
    return true;
}

/*
 * Give back what realize has taken. QEMU does not call the exit callback for a
 * device that never realized, and a device_add that fails validation is an
 * ordinary outcome -- the monitor reports it and the user tries again -- so a
 * rejected configuration otherwise kept its whole memory backend, pinned.
 */
static void femu_realize_undo(FemuCtrl *n)
{
    femu_migrate_exit(n);
    femu_sriov_exit_pf(n);
    if (n->sriov_is_vf) {
        femu_sriov_detach_vf(n);
    }
    femu_fabric_leave(n);
    /* a device that never came up keeps the file it was given */
    femu_persist_abort(n);
    femu_iotrace_abort(n);
    femu_events_cancel(n);
    femu_events_free(n);
    femu_lsi_exit(n);
    g_clear_pointer(&n->die_slow_pct, g_free);
    g_clear_pointer(&n->fw_core_avail, g_free);
    /* the AER log, if nvme_init_pci() got that far; exit frees it again */
    pcie_aer_exit(&n->parent_obj);
    n->parent_obj.exp.aer_log.log = NULL;
    /*
     * Namespaces that did come up own an FTL and its channel tree, which is
     * the largest allocation here. Every mode's exit tests the state it frees
     * before touching it, so running them over a controller that got part way
     * is safe, and it has to happen before the namespace array goes.
     */
    if (n->cxl_dev && femu_cxl_nvme_ops) {
        femu_cxl_nvme_ops->detach(n);
    }
    nvme_resv_exit(n);
    g_clear_pointer(&n->san_timer, timer_free);
    femu_ctrl_timers_free(n);
    g_clear_pointer(&n->plm_st.hold_timer, timer_free);
    g_clear_pointer(&n->plp_timer, timer_free);
    femu_opal_stop(n);
    femu_spdm_exit(n);
    femu_mi_exit(n);
    if (!n->shared_storage) {
        femu_exit_extensions(n);
    }
    femu_plugin_unload(n->policy_plugin_inst);
    n->policy_plugin_inst = NULL;

    femu_cancel_exit(n);
    if (n->aer_bh) {
        qemu_bh_delete(n->aer_bh);
        n->aer_bh = NULL;
        qemu_mutex_destroy(&n->aer_lock);
        qemu_mutex_destroy(&n->streams_lock);
        qemu_cond_destroy(&n->cdq_changed);
        qemu_mutex_destroy(&n->nvme_mig_lock);
    }
    nvme_irq_vectors_cleanup(n);
    /* the CMB region owns the buffer and goes with the device */
    n->cmbuf = NULL;
    if (!n->shared_storage) {
        nvme_release_namespaces(n);
    }
    /* after the FTL and the namespaces, which write the same fields */
    if (n->subsys) {
        femu_fdp_snap_restore(n);
        femu_subsys_unregister_ctrl(n->subsys, n);
    }
    g_free(n->aer_held);
    n->aer_held = NULL;
    g_free(n->elpes);
    n->elpes = NULL;
    g_free(n->tel_host_da4);
    n->tel_host_da4 = NULL;
    g_free(n->tel_ctrl_da4);
    n->tel_ctrl_da4 = NULL;
    if (!n->shared_storage) {
        g_free(n->namespaces);
    }
    n->namespaces = NULL;
    g_free(n->cq);
    n->cq = NULL;
    g_free(n->sq);
    n->sq = NULL;
    if (!n->shared_storage && !n->cxl_dev) {
        free_dram_backend(n->mbe);
    } else if (n->cxl_dev) {
        backend_free_range_locks(n->mbe);
    }
    n->mbe = NULL;

    /*
     * QEMU frees only the config space of a device whose realize failed, and
     * the interrupt table regions MSI-X adds under its exclusive bar each hold
     * a reference on the controller they belong to. Left in place, a refused
     * device_add never reached finalize at all, so the whole object leaked,
     * not only the tables.
     */
    if (msix_present(&n->parent_obj)) {
        if (n->sriov_is_vf) {
            msix_uninit(&n->parent_obj, &n->bar0, &n->bar0);
        } else {
            msix_uninit_exclusive_bar(&n->parent_obj);
        }
    }
}

void femu_realize_steps(PCIDevice *pci_dev, Error **errp)
{
    FemuCtrl *n = FEMU(pci_dev);
    int64_t bs_size;
    uint64_t nand_cap = 0;

    if (pci_is_vf(pci_dev)) {
        PCIDevice *pf_dev = pcie_sriov_get_pf(pci_dev);

        if (!pf_dev) {
            error_setg(errp, "femu: SR-IOV VF missing owning PF");
            return;
        }
        femu_sriov_inherit_vf(n, FEMU(pf_dev));
    }

    if (!femu_io_cpus_init(n, errp) || !femu_mode_resolve(n, errp) ||
        !femu_partition_nand(n, errp) || !femu_nand_tiers(n, errp) ||
        !femu_mem_limit_check(n, errp)) {
        return;
    }
    if (n->ftl_workers < 1 || n->ftl_workers > FEMU_FTL_WORKERS_MAX) {
        error_setg(errp, "ftl_workers must be between 1 and %d",
                   FEMU_FTL_WORKERS_MAX);
        return;
    }
    if (n->ftl_workers > 1 &&
        (n->femu_mode != FEMU_BBSSD_MODE || n->namespace_modes ||
         n->num_namespaces < 2 || n->shared_ftl || n->shared_nand_bus ||
         n->ns_mgmt || nvme_ns_shared(n) || n->subsys || n->events_file ||
         n->power_loss || n->fused_cw || n->parallel_read_kib ||
         n->replay_clock || n->csd_params.pause ||
         n->bb_params.gc_idle_ms || n->plm || n->opal || n->kpio)) {
        error_setg(errp, "ftl_workers > 1 requires static multi-namespace "
                   "bbssd with independent FTL domains (no shared_ftl, "
                   "shared_nand_bus, ns_mgmt, subsys/FDP, events_file, "
                   "power_loss, fused_cw, parallel_read_kib, x-replay-clock, "
                   "csd_pause, gc_idle, plm, opal or kpio)");
        return;
    }
    if (!n->ftl_shards || n->ftl_shards > FEMU_FTL_WORKERS_MAX ||
        (n->ftl_shards & (n->ftl_shards - 1))) {
        error_setg(errp, "ftl_shards must be a power of two from 1 to %d",
                   FEMU_FTL_WORKERS_MAX);
        return;
    }
    if (n->ftl_shard_stripe_kb < 4 || n->ftl_shard_stripe_kb > 4096 ||
        (n->ftl_shard_stripe_kb & (n->ftl_shard_stripe_kb - 1))) {
        error_setg(errp, "ftl_shard_stripe_kb must be a power of two from "
                   "4 to 4096");
        return;
    }
    if (n->ftl_shards > 1) {
        uint64_t pg_bytes = (uint64_t)n->bb_params.secsz *
                            (uint64_t)n->bb_params.secs_per_pg;
        uint64_t stripe_bytes = (uint64_t)n->ftl_shard_stripe_kb * 1024ULL;
        bool ch_ok = n->configured_nchs >= (int)n->ftl_shards &&
                     (n->configured_nchs % (int)n->ftl_shards) == 0;
        bool lun_ok = n->configured_luns >= (int)n->ftl_shards &&
                      (n->configured_luns % (int)n->ftl_shards) == 0;

        if (n->femu_mode != FEMU_BBSSD_MODE || n->namespace_modes ||
            n->num_namespaces != 1 || n->ftl_workers > 1 || n->ftl_inline ||
            n->shared_ftl ||
            n->shared_nand_bus || n->ns_mgmt || nvme_ns_shared(n) ||
            n->subsys || n->cxl_dev || n->events_file || n->power_loss ||
            n->durable_at_done || n->fused_cw || n->parallel_read_kib ||
            n->replay_clock || n->bb_params.gc_idle_ms || n->plm ||
            n->streams || n->persist_ftl || n->die_slow || n->die_stats ||
            n->precon_fill_pct || n->bb_params.die_parity ||
            n->bb_params.rain_parity || n->bb_params.tier_mode ||
            (n->bb_params.mapping_scheme && *n->bb_params.mapping_scheme &&
             strcmp(n->bb_params.mapping_scheme, "page"))) {
            error_setg(errp, "ftl_shards > 1 requires a single plain bbssd "
                       "namespace with mapping=page and ftl_workers=1");
            return;
        }
        if (!ch_ok && !lun_ok) {
            error_setg(errp, "ftl_shards=%u must divide nchs (%d) or "
                       "luns_per_ch (%d)", n->ftl_shards,
                       n->configured_nchs, n->configured_luns);
            return;
        }
        if (!pg_bytes || stripe_bytes < pg_bytes ||
            (stripe_bytes % pg_bytes) != 0) {
            error_setg(errp, "ftl_shard_stripe_kb (%u KiB) must be a "
                       "multiple of NAND page size", n->ftl_shard_stripe_kb);
            return;
        }
    }
    if (!pci_is_vf(pci_dev) && !femu_sriov_init_pf_state(n, errp)) {
        return;
    }
    if (n->backend_mode && *n->backend_mode &&
        strcmp(n->backend_mode, "dram") &&
        strcmp(n->backend_mode, "sparse-file") &&
        strcmp(n->backend_mode, "metaonly")) {
        error_setg(errp, "femu: backend_mode must be dram, sparse-file or "
                   "metaonly");
        return;
    }
    if (n->backend_file && *n->backend_file &&
        (!n->backend_mode || strcmp(n->backend_mode, "sparse-file"))) {
        error_setg(errp, "femu: backend_file requires "
                   "backend_mode=sparse-file");
        return;
    }
    if (n->backend_mode && !strcmp(n->backend_mode, "sparse-file")) {
        if (!n->backend_file || !*n->backend_file) {
            error_setg(errp, "femu: backend_mode=sparse-file requires "
                       "backend_file");
            return;
        }
        if (n->hostmem || n->migratable || n->cxl_dev || n->persist_file ||
            nvme_ns_shared(n) || n->meta > 0 || n->power_loss ||
            n->durable_at_done || n->pi || n->opal || n->kpio || n->sdc ||
            OCSSD(n)) {
            error_setg(errp, "femu: backend_mode=sparse-file is not supported "
                       "with memdev, migratable, cxl_ssd, persist_file, "
                       "shared namespaces, meta, power_loss, durable_at_done, "
                       "pi, x-opal, kpio, sdc or OCSSD");
            return;
        }
    } else if (n->backend_mode && !strcmp(n->backend_mode, "metaonly")) {
        if (n->hostmem || n->migratable || n->cxl_dev || n->persist_file ||
            nvme_ns_shared(n) || n->meta > 0 || n->power_loss ||
            n->durable_at_done || n->pi || n->opal || n->kpio || n->sdc ||
            OCSSD(n)) {
            error_setg(errp, "femu: backend_mode=metaonly is not supported "
                       "with memdev, migratable, cxl_ssd, persist_file, "
                       "shared namespaces, meta, power_loss, durable_at_done, "
                       "pi, x-opal, kpio, sdc or OCSSD");
            return;
        }
    }
    if (n->poll_mode && *n->poll_mode) {
        if (!strcmp(n->poll_mode, "adaptive")) {
            n->poll_adaptive = true;
        } else if (strcmp(n->poll_mode, "busy")) {
            error_setg(errp, "poll_mode must be 'busy' or 'adaptive'");
            return;
        }
    }
    if (n->poll_adaptive) {
        if (n->events_file) {
            error_setg(errp, "poll_mode=adaptive is not supported with "
                       "events_file");
            return;
        }
        if (n->replay_clock) {
            error_setg(errp, "poll_mode=adaptive is not supported with "
                       "x-replay-clock");
            return;
        }
        if (n->idle_backoff) {
            error_setg(errp, "poll_mode=adaptive cannot be combined with "
                       "idle_backoff");
            return;
        }
        if (n->femu_mode == FEMU_BBSSD_MODE &&
            n->bb_params.pg_rd_lat > 0 && n->bb_params.pg_rd_lat < 5000) {
            error_setg(errp, "poll_mode=adaptive requires pg_rd_lat == 0 or "
                       ">= 5000 ns to avoid wakeup jitter dominating media "
                       "latency");
            return;
        }
    }
    if (n->replay_queued && !n->replay_clock) {
        error_setg(errp, "x-replay-queued needs x-replay-clock");
        return;
    }
    if (n->replay_clock &&
        (n->multipoller_enabled || n->csd_params.pause || n->events_file ||
         n->cxl_dev || nvme_ns_shared(n) || n->namespace_modes ||
         (n->femu_mode != FEMU_BBSSD_MODE &&
          n->femu_mode != FEMU_NOSSD_MODE &&
          n->femu_mode != FEMU_ZNSSD_MODE))) {
        error_setg(errp, "x-replay-clock needs unshared single-poller "
                   "BBSSD, FDP, ZNS or NoSSD without events");
        return;
    }
    /*
     * csd_pause times the controller on a clock of its own, and a shared
     * namespace takes the FTL of another controller. Refuse it before the
     * shared path, which skips the namespace checks.
     */
    if (n->csd_params.pause && nvme_ns_shared(n)) {
        error_setg(errp, "csd_pause cannot be used with shared namespaces: "
                   "two clocks would time one FTL");
        return;
    }
    if (!femu_apply_nand_profile(n, errp) || !femu_ocp_resolve(n, errp) ||
        !femu_fw_resolve(n, errp) || !femu_plane_reads_check(n, errp) ||
        !femu_spdm_check(n, errp) || !femu_mi_check(n, errp) ||
        !nvme_resv_check_props(n, errp) || !nvme_ana_check_props(n, errp)) {
        return;
    }

    if (nvme_ns_shared(n)) {
        FemuCtrl *storage = n->subsys->storage;

        if (!DEVICE(n->subsys)->realized) {
            error_setg(errp, "realize the subsystem before its controllers");
            return;
        }
        n->ns_mgmt = true;
        if ((!NOSSD(n) && !BBSSD(n)) || n->streams || n->dps ||
            n->namespace_modes) {
            error_setg(errp, "shared namespaces require homogeneous NoSSD or "
                       "bbssd without Streams or default protection");
            return;
        }
        /* shared namespaces are never KV, so the KV index knobs do nothing */
        if (femu_kv_index_check(n, errp)) {
            return;
        }
        if (femu_kv_index_set(n)) {
            error_setg(errp, "kv_index=lsm and the kv_lsm_* knobs need a "
                       "key-value namespace; shared namespaces are NoSSD or "
                       "bbssd");
            return;
        }
        if (femu_kv_pack_set(n)) {
            error_setg(errp, "kv_pack=off needs a key-value namespace; "
                       "shared namespaces are NoSSD or bbssd");
            return;
        }
        if (n->kv_max_keys) {
            error_setg(errp, "kv_max_keys needs a key-value namespace; "
                       "shared namespaces are NoSSD or bbssd");
            return;
        }
        /* shared namespaces are never KV, so the KV timing knobs do nothing */
        if (femu_kv_timing_set(n)) {
            error_setg(errp, "kv_timing=model and kv_model_coeffs need a "
                       "key-value namespace; shared namespaces are NoSSD or "
                       "bbssd");
            return;
        }
        /* kpio takes Copy and Write Uncorrectable away before the match */
        if (n->kpio) {
            n->oncs &= ~(NVME_ONCS_WRITE_UNCORR | NVME_ONCS_COPY);
        }
        /* one TPer serves shared namespaces: every controller agrees */
        if (storage && (n->kpio != storage->kpio ||
                        (n->kpio && n->kpio_tags != storage->kpio_tags))) {
            error_setg(errp, "kpio and kpio_tags must match the other "
                       "controllers of the shared namespaces");
            return;
        }
        if (storage && (n->femu_mode != storage->femu_mode ||
                        n->meta != storage->meta || n->pi != storage->pi ||
                        n->pif != storage->pif ||
                        n->mc != storage->mc || n->dpc != storage->dpc ||
                        n->nlbaf != storage->nlbaf ||
                        n->vwc != storage->vwc || n->oncs != storage->oncs)) {
            error_setg(errp, "shared namespace mode and capabilities "
                       "must match");
            return;
        }
        /* a joining controller runs the owner's FTL, as the owner set it */
        if (storage && n->bb_params.gc_frontier !=
                       storage->bb_params.gc_frontier) {
            error_setg(errp, "gc_frontier must match the controller that "
                       "owns the shared namespaces");
            return;
        }
        if (storage && n->bb_params.gc_erase_order !=
                       storage->bb_params.gc_erase_order) {
            error_setg(errp, "gc_erase_order must match the controller that "
                       "owns the shared namespaces");
            return;
        }
        /* a joining controller skips mode init, so refuse it here too */
        if (n->bb_params.gc_idle_ms) {
            error_setg(errp, "FEMU: gc_idle_ms is not supported with shared "
                       "namespaces");
            return;
        }
    }
    /* before the rber_ppb and rrl checks, so a refusal names plm */
    if (!femu_plm_check(n, errp)) {
        return;
    }
    /* the raw bit error model runs on one bbssd FTL; bb_init() checks more */
    if (n->bb_params.rber_ppb) {
        const char *why = NULL;

        if (n->femu_mode != FEMU_BBSSD_MODE) {
            why = "a femu_mode other than 1";
        } else if (n->namespace_modes && n->namespace_modes[0]) {
            why = "namespace_modes";
        } else if (n->ns_mgmt || nvme_ns_shared(n)) {
            why = "managed or shared namespaces";
        }
        if (why) {
            error_setg(errp, "FEMU: rber_ppb is not supported with %s", why);
            return;
        }
    }
    /*
     * Without rber_ppb the level changes no read, but it still lives in one
     * bbssd FTL; with rber_ppb the block above checked this.
     */
    if (n->rrl && !n->bb_params.rber_ppb) {
        const char *why = NULL;

        if (n->femu_mode != FEMU_BBSSD_MODE) {
            why = "a femu_mode other than 1";
        } else if (n->namespace_modes && n->namespace_modes[0]) {
            why = "namespace_modes";
        } else if (n->ns_mgmt || nvme_ns_shared(n)) {
            why = "managed or shared namespaces";
        }
        if (why) {
            error_setg(errp, "FEMU: rrl is not supported with %s", why);
            return;
        }
    }
    /* the level must persist across power cycles; the file does not keep it */
    if (n->rrl && n->persist_file) {
        error_setg(errp, "FEMU: rrl is not supported with persist_file");
        return;
    }
    /* level 4 until a Set Features 12h; resets keep the level */
    n->rrl_level = NVME_RRL_DEFAULT;
    /*
     * The first version of idle collection runs one bbssd namespace built
     * at realize. bb_init() checks the rest.
     */
    if (n->bb_params.gc_idle_ms) {
        g_autofree char *why = NULL;

        if (n->femu_mode != FEMU_BBSSD_MODE) {
            why = g_strdup_printf("femu_mode %u", n->femu_mode);
        } else if (n->namespace_modes && n->namespace_modes[0]) {
            why = g_strdup("namespace_modes");
        } else if (n->ns_mgmt) {
            why = g_strdup("ns_mgmt");
        }
        if (why) {
            error_setg(errp, "FEMU: gc_idle_ms is not supported with %s", why);
            return;
        }
    }
    if (n->ns_mgmt && n->subsys && !n->subsys->ns_mgmt) {
        error_setg(errp, "ns_mgmt=on does not support subsys; "
                   "use a standalone controller");
        return;
    }

    nvme_check_size();

    if (!nvme_check_constraints(n, errp)) {
        return;
    }
    femu_warn_ignored_props(n);
    if (!femu_check_multiplane_props(n, errp)) {
        return;
    }
    /* every mode: rber_timing_only changes the RBER model, so it needs it */
    if (n->bb_params.rber_timing_only && !n->bb_params.rber_ppb) {
        error_setg(errp, "femu: rber_timing_only needs rber_ppb");
        return;
    }
    if (!femu_thermal_check(n, errp) || !femu_power_check(n, errp) ||
        !femu_pmeas_check(n, errp) || !femu_wp_check(n, errp) ||
        !femu_sanns_check(n, errp) || !femu_cancel_check(n, errp) ||
        !femu_fused_check(n, errp) ||
        !femu_shared_ftl_check(n, errp) || !femu_durable_check(n, errp)) {
        return;
    }
    if (!femu_check_wear_props(n, errp) ||
        !femu_check_rain_ro_props(n, errp)) {
        return;
    }
    if (!femu_check_copyback_props(n, errp) || !femu_precon_check(n, errp)) {
        return;
    }
    if (!femu_check_gc_fw_props(n, errp)) {
        return;
    }
    if (!bb_tier_check_props(n, errp)) {
        return;
    }
    if (!femu_check_pd_props(n, errp)) {
        return;
    }
    if (!femu_check_onfi_props(n, errp)) {
        return;
    }
    {
        const BbCtrlParams *bp = &n->bb_params;
        const char *pm = (bp->prog_mode && *bp->prog_mode) ?
                         bp->prog_mode : NULL;
        const char *pp = (bp->nand_preempt_policy &&
                          *bp->nand_preempt_policy) ?
                         bp->nand_preempt_policy : NULL;
        bool is_bb_csd = BBSSD(n) || CSD(n);
        bool is_bb_csd_kv = is_bb_csd || KVSSD(n);
        bool is_oneshot = false;
        bool is_latched = false;

        if (pm) {
            if (!is_bb_csd || n->cxl_dev) {
                error_setg(errp, "femu: prog_mode is supported on bbssd and "
                           "CSD namespaces only");
                return;
            }
            if (strcmp(pm, "page") && strcmp(pm, "two-pass") &&
                strcmp(pm, "oneshot-buffered") &&
                strcmp(pm, "oneshot-latched")) {
                error_setg(errp, "femu: prog_mode must be page, two-pass, "
                           "oneshot-buffered or oneshot-latched");
                return;
            }
            if (!strcmp(pm, "two-pass") && bp->prog_pass2_ns <= 0) {
                error_setg(errp, "femu: prog_mode=two-pass requires "
                           "prog_pass2_ns > 0");
                return;
            }
            is_latched = !strcmp(pm, "oneshot-latched");
            is_oneshot = !strcmp(pm, "oneshot-buffered") || is_latched;
        }
        if (!is_oneshot && (bp->oneshot_prog_ns || bp->oneshot_flush_ms)) {
            error_setg(errp, "femu: oneshot_prog_ns and oneshot_flush_ms "
                       "require prog_mode=oneshot-buffered or "
                       "oneshot-latched");
            return;
        }
        if (!is_latched && bp->oneshot_latch_ns) {
            error_setg(errp, "femu: oneshot_latch_ns requires "
                       "prog_mode=oneshot-latched");
            return;
        }
        if (is_oneshot) {
            const char *map = bp->mapping_scheme;
            const char *why = NULL;

            if (bp->prog_pass2_ns) {
                why = "prog_pass2_ns";
            } else if (bp->gc_copyback) {
                why = "gc_copyback";
            } else if (bp->die_parity || bp->rain_parity) {
                why = "die_parity or rain_parity";
            } else if (map && *map && strcmp(map, "page") &&
                       strcmp(map, "dftl")) {
                why = "a mapping other than page or dftl";
            }
            if (why) {
                error_setg(errp, "femu: prog_mode=%s is not supported with %s",
                           pm, why);
                return;
            }
        }
        if (pp) {
            if (!is_bb_csd_kv || n->cxl_dev) {
                error_setg(errp, "femu: nand_preempt_policy requires bbssd, "
                           "CSD or KV mode");
                return;
            }
            if (strcmp(pp, "legacy") && strcmp(pp, "host") &&
                strcmp(pp, "sq-priority")) {
                error_setg(errp, "femu: nand_preempt_policy must be legacy, "
                           "host or sq-priority");
                return;
            }
            if (strcmp(pp, "legacy") && !bp->pe_suspend && !bp->read_prio) {
                error_setg(errp, "femu: nand_preempt_policy=%s requires "
                           "pe_suspend or read_prio", pp);
                return;
            }
        }
        if (bp->suspend_max_shift_ns && (!is_bb_csd_kv || !bp->pe_suspend)) {
            error_setg(errp, "femu: suspend_max_shift_ns requires "
                       "pe_suspend");
            return;
        }
        if (bp->read_bypass_max && (!is_bb_csd_kv || !bp->read_prio)) {
            error_setg(errp, "femu: read_bypass_max requires read_prio");
            return;
        }
    }

    if (n->numa_local_memory && (nvme_ns_shared(n) || n->cxl_dev)) {
        error_setg(errp, "numa_local_memory requires a private backend");
        return;
    }

    if (!n->dram_banks &&
        (n->dram_row_bytes != 4096 || n->dram_trp_ns != 15 ||
         n->dram_trcd_ns != 15 || n->dram_tcl_ns != 15)) {
        error_setg(errp, "femu: dram_row_bytes, dram_trp_ns, dram_trcd_ns and "
                   "dram_tcl_ns require dram_banks > 0");
        return;
    }
    if (!femu_dram_init(&n->dram_model, n->dram_banks, n->dram_row_bytes,
                        n->dram_trp_ns, n->dram_trcd_ns, n->dram_tcl_ns,
                        n->dram_mbps)) {
        error_setg(errp, "femu: dram_banks must be 0 or a power of two up to "
                   "%u, and dram_row_bytes a power of two from 512 to 65536",
                   FEMU_DRAM_MAX_BANKS);
        return;
    }
    if (n->policy_plugin_arg && *n->policy_plugin_arg &&
        (!n->policy_plugin || !*n->policy_plugin)) {
        error_setg(errp, "femu: policy_plugin_arg requires policy_plugin");
        return;
    }

    /* Format and Sanitize would rewrite the whole medium under its cache. */
    if (n->cxl_dev) {
        if (!femu_cxl_link_check(n, errp) ||
            !femu_cxl_nvme_ops->prepare(n, errp)) {
            return;
        }
        n->oacs &= ~NVME_OACS_FORMAT;
    }

    bs_size = ((int64_t)n->memsz) * 1024 * 1024;

    /*
     * Explicit over-provisioning (bbssd only). Without it, the spare area is just
     * the incidental gap between the NAND capacity implied by the geometry and the
     * devsz_mb-derived namespace. With op_pcent set, back the device with the full
     * NAND capacity and expose a namespace op_pcent smaller, so the over-provision
     * ratio is a known fraction. op_pcent == 0 keeps the devsz_mb-based sizing.
     */
    if (BBSSD(n) && n->op_pcent) {
        BbCtrlParams *bb = &n->bb_params;

        /* the checks keep the NAND bytes, and 100 times them, in 64 bits */
        if (bb_check_geometry(n, errp)) {
            return;
        }
        nand_cap = (uint64_t)bb->nchs * bb->luns_per_ch * bb->pls_per_lun *
                   bb->blks_per_pl * bb->pgs_per_blk * bb->secs_per_pg * bb->secsz;
        if (n->ns_channel_groups) {
            if (nand_cap > FEMU_MAX_NAND_BYTES / n->num_namespaces) {
                error_setg(errp, "ns_channel_groups exceeds total NAND limit");
                return;
            }
            nand_cap *= n->num_namespaces;
        }
        bs_size = nand_cap;
    }

    if (n->hostmem) {
        if (!n->backend_reserve) {
            error_setg(errp, "femu: memdev and backend_reserve=off cannot be "
                       "combined; set reserve=off on the memory-backend");
            return;
        }
        if (n->numa_local_memory) {
            error_setg(errp, "femu: memdev manages its own NUMA policy; do "
                       "not combine with numa_local_memory");
            return;
        }
        if (n->cxl_dev) {
            error_setg(errp, "femu: memdev is not supported with cxl_ssd");
            return;
        }
        if (nvme_ns_shared(n) && n->subsys->storage) {
            error_setg(errp, "femu: secondary controller on shared namespaces "
                       "cannot attach its own memdev");
            return;
        }
    }

    if (n->sriov_is_vf) {
        /* VF borrows PF-owned DRAM backend and namespaces via shared_storage */
    } else if (nvme_ns_shared(n) && n->subsys->storage) {
        n->mbe = n->subsys->storage->mbe;
        n->shared_storage = true;
    } else if (n->cxl_dev) {
        if (!n->backend_reserve) {
            error_setg(errp, "femu: backend_reserve=off is not supported with "
                       "cxl_ssd");
            return;
        }
        /* prepare() lent the medium's backend; the pollers bring its locks */
        backend_init_range_locks(n->mbe);
    } else {
        bool all_kv;

        if (femu_all_ns_kv(n, &all_kv, errp)) {
            return;
        }
        if (all_kv) {
            if (n->hostmem) {
                error_setg(errp, "femu: memdev is not used by pure KV "
                           "namespaces");
                return;
            }
            n->mbe = NULL;
        } else if (n->backend_mode && !strcmp(n->backend_mode, "metaonly")) {
            if (init_dram_backend_metaonly(&n->mbe, bs_size, errp)) {
                return;
            }
        } else if (n->backend_mode &&
                   !strcmp(n->backend_mode, "sparse-file")) {
            if (init_dram_backend_sparse_file(&n->mbe, n->backend_file,
                                              bs_size, errp)) {
                return;
            }
        } else if (!femu_mem_take(&n->budget, bs_size, "memory backend")) {
            femu_mem_budget_error(&n->budget, errp);
            return;
        } else if (n->hostmem) {
            if (init_dram_backend_memdev(&n->mbe, n->hostmem, bs_size, errp)) {
                return;
            }
            if (n->mbe->mode == FEMU_STORE_HOST_SYNC &&
                (n->power_loss || n->durable_at_done || n->persist_file)) {
                error_setg(errp, "femu: shared memdev (share=on) is not "
                           "supported with power_loss, durable_at_done or "
                           "persist_file");
                free_dram_backend(n->mbe);
                n->mbe = NULL;
                return;
            }
        } else if (n->migratable) {
            if (init_dram_backend_migratable(&n->mbe, OBJECT(n), bs_size,
                                             n->backend_reserve, errp)) {
                return;
            }
        } else if (init_dram_backend(&n->mbe, bs_size,
                                     n->numa_local_memory ? n->io_numa_node :
                                     -1, n->backend_reserve, errp)) {
            return;
        }
    }

    /* Private, fixed queue ownership for the lifetime of the backend. */
    if (n->ftl_inline && (BBSSD(n) || ZNSSD(n)) && !n->namespace_modes &&
        n->mbe && n->mbe->logical_space && !n->hostmem && !n->migratable &&
        !n->cxl_dev && !n->sriov_is_vf && !n->sriov_max_vfs &&
        !nvme_ns_shared(n) && !n->shared_storage && n->num_namespaces == 1 &&
        n->nr_io_queues > 1 && femu_poller_count(n) == n->nr_io_queues) {
        backend_init_readers(n->mbe, n->nr_io_queues);
    }

    /* the host-link model is armed only when a knob asks for it */
    n->pcie_enabled = (n->pcie_bandwidth_mbps || n->pcie_prop_delay_ns ||
                       n->fabric_dpu_cores);
    n->pcie_tx_next_avail_time = 0;
    n->pcie_rx_next_avail_time = 0;
    n->fw_enabled = n->fw_cpu_ns || n->fw_read_ns || n->fw_write_ns ||
                    n->fw_other_ns || n->fw_submit_ns || n->fw_complete_ns ||
                    n->fw_page_ns || n->fw_desc_ns || n->fw_range_ns ||
                    n->fw_gc_shared;
    if (n->fw_enabled) {
        n->fw_core_avail = g_new0(uint64_t, n->fw_cores);
    }
    qemu_spin_init(&n->pcie_lock);
    qemu_spin_init(&n->dram_lock);
    n->dram_next_avail_time = 0;
    qemu_spin_init(&n->crypto_lock);
    n->crypto_next_avail_time = 0;
    qemu_spin_init(&n->fw_cpu_lock);

    n->completed = 0;
    n->power_on_ms = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    /* doorbells start at 0x1000, two per queue, each 4 << stride bytes apart */
    /*
     * The transport makes BAR0 bits 13:4 read only, so the registers take at
     * least 16 KiB whatever the doorbells need (PCIe Transport 1.3, 3.8.1.10).
     */
    n->reg_size = MAX(16 * KiB, pow2ceil(0x1000 + 2 * (n->nr_io_queues + 1) *
                                         (4 << n->db_stride)));
    /* ns_size is the per-namespace share of the exposed capacity */
    n->ns_capacity = bs_size;
    if (BBSSD(n) && n->op_pcent) {
        n->ns_capacity = nand_cap * 100 / (100ULL + n->op_pcent);
    }
    n->ns_size = n->ns_capacity / (uint64_t)n->num_namespaces;
    if (BBSSD(n) && n->op_pcent) {
        n->ns_size &= ~((1ULL << BDRV_SECTOR_BITS) - 1);
    }

    /* Coperd: [1..nr_io_queues] are used as IO queues */
    n->sq = g_malloc0(sizeof(*n->sq) * (n->nr_io_queues + 1));
    n->cq = g_malloc0(sizeof(*n->cq) * (n->nr_io_queues + 1));
    n->namespace_limit = n->num_namespaces;
    n->namespaces = n->shared_storage ?
                    (n->sriov_pf ? n->sriov_pf->namespaces :
                     n->subsys->storage->namespaces) :
                    g_new0(NvmeNamespace, NVME_MAX_NUM_NAMESPACES);
    n->elpes = g_malloc0(sizeof(*n->elpes) * (n->elpe + 1));
    qemu_spin_init(&n->elp_lock);
    qemu_spin_init(&n->retention_lock);
    for (int d = 0; d < NVME_DST_RESULTS; d++) {
        n->dst_results[d].status = 0xf;     /* entry is empty */
    }
    /* the backing store starts empty, as if never written */
    if (!n->shared_storage) {
        nvme_sanitize_state(n)->sstat = NVME_SSTAT_GDE;
        if (nvme_ns_shared(n)) {
            nvme_sanitize_state(n)->cdw10 = 0;
        }
    }
    seqlock_init(&n->ts_seq);
    nvme_timestamp_set(n, 0, 0);
    n->clr_ms = qemu_clock_get_ms(QEMU_CLOCK_REALTIME);
    n->aer_held = g_malloc0(sizeof(*n->aer_held) * (n->aerl + 1));
    QSIMPLEQ_INIT(&n->aer_queue);
    qemu_mutex_init(&n->aer_lock);
    qemu_mutex_init(&n->streams_lock);
    qemu_cond_init(&n->cdq_changed);
    qemu_mutex_init(&n->nvme_mig_lock);
    femu_nvme_mig_reset(n);
    n->aer_bh = qemu_bh_new_guarded(femu_aer_bh, n,
                                    &DEVICE(n)->mem_reentrancy_guard);
    femu_cancel_init(n);
    nvme_irq_vectors_init(n);

    /* From here on, refusal must unwind the backend and controller state. */
    if (n->policy_plugin && *n->policy_plugin) {
        FemuPluginDeviceInfo pinfo = {
            .abi_version = FEMU_PLUGIN_ABI_VERSION,
            .page_bytes = (uint32_t)n->bb_params.secsz *
                          (uint32_t)n->bb_params.secs_per_pg,
            .devsz_mb = n->memsz,
            .nchs = n->configured_nchs,
            .luns_per_ch = n->configured_luns,
            .pls_per_lun = n->bb_params.pls_per_lun,
            .pgs_per_blk = n->bb_params.pgs_per_blk,
            .blks_per_pl = n->bb_params.blks_per_pl,
            .tt_lines = n->bb_params.blks_per_pl,
            .fdp_enabled = n->subsys && n->subsys->params.fdp.enabled,
            .arg = n->policy_plugin_arg,
        };
        char *perr = NULL;

        n->policy_plugin_inst = femu_plugin_load(n->policy_plugin, &pinfo,
                                                 &perr);
        if (!n->policy_plugin_inst) {
            error_setg(errp, "femu: %s", perr ? perr : "plugin load failed");
            free(perr);
            femu_realize_undo(n);
            return;
        }
        free(perr);
    }

    if (!nvme_init_pci(n, errp) || !femu_fabric_join(n, errp) ||
        !femu_migrate_init(n, errp)) {
        femu_realize_undo(n);
        return;
    }

    /* FDP: register controller with subsystem if linked */
    if (nvme_init_subsys(n, errp)) {
        femu_realize_undo(n);
        return;
    }

    nvme_init_ctrl(n);
    /*
     * Stop here if the namespaces did not come up. The mode init below builds on
     * initialized namespace state and would otherwise run against half-built
     * namespaces, and it takes the same Error argument, which must not already
     * carry an error.
     */
    if (n->shared_storage && !n->sriov_is_vf && n->ocp) {
        error_setg(errp, "ocp is not supported with a femu-subsys");
        femu_realize_undo(n);
        return;
    }
    /* before any FTL builds its media, which keeps a pointer to it */
    if (n->die_slow) {
        size_t nr = (size_t)n->bb_params.nchs * n->bb_params.luns_per_ch;

        n->die_slow_pct = g_new(uint32_t, nr);
        for (size_t i = 0; i < nr; i++) {
            n->die_slow_pct[i] = 100;
        }
    }
    if (n->shared_storage) {
        FemuCtrl *owner = n->sriov_pf ? n->sriov_pf : n->subsys->storage;

        /* kpio or SR-IOV VF: fixed namespaces of the storage owner */
        n->namespace_limit = (n->kpio || n->sriov_is_vf) ?
                             owner->namespace_limit : NVME_MAX_NUM_NAMESPACES;
        n->namespace_pool_size = owner->namespace_pool_size;
        n->id_ctrl.nn = cpu_to_le32(n->namespace_limit);
        if (!n->kpio && !n->sriov_is_vf) {
            n->id_ctrl.oaes |= cpu_to_le32(NVME_AEC_NS_ATTR);
        }
        nvme_set_ctrl_capacity(n);
    } else if (nvme_init_namespaces(n, errp)) {
        femu_realize_undo(n);
        return;
    }
    /*
     * Fill the capabilities once the namespaces exist, before any FTL runs:
     * a managed bbssd namespace reads OACS to pick its addressing, and the
     * shared storage object copies these fields.
     */
    /*
     * kpio: Copy and Write Uncorrectable write data with no key id, so
     * they are off (dispatch, effects and Identify all read n->oncs).
     */
    if (n->kpio) {
        n->oncs &= ~(NVME_ONCS_WRITE_UNCORR | NVME_ONCS_COPY);
    }
    nvme_caps_id_ctrl(n, &n->id_ctrl);
    if (n->opal || n->kpio) {
        NvmeNamespace *ns = nvme_ns_allocated(n, 1);
        FemuOpalCfg cfg = {
            .lba_size = ns ? NVME_ID_NS_LBADS_BYTES(ns) : 512,
            .admins = 4,
            .users = 8,
            .mpa = n->opal_mpa,
            .kpio = n->kpio,
            .kpio_tags = n->kpio_tags,
            .kpio_rows = n->kpio ? n->num_namespaces : 1,
            .kpio_total = (n->kpio ? n->num_namespaces : 1) * n->kpio_tags,
        };

        if (!femu_opal_config_check(n, errp)) {
            femu_realize_undo(n);
            return;
        }
        femu_opal_pin(&cfg.msid, "MSID", n->serial);
        femu_opal_pin(&cfg.psid, "PSID", n->serial);
        g_strlcpy(cfg.serial, n->serial ? n->serial : "", sizeof(cfg.serial));
        if (n->shared_storage) {
            femu_opal_borrow(n);
        } else {
            femu_opal_start(n, &cfg);
        }
    }
    /* reservations and ANA work on the namespaces that now exist */
    nvme_resv_realize(n);
    nvme_ana_id(n, &n->id_ctrl);
    femu_lsi_init(n);
    /* OCP C6h: the device is "born" when it is realized */
    {
        g_autoptr(GDateTime) now = g_date_time_new_now_local();
        g_autofree char *day = g_date_time_format(now, "%m%d%Y");

        pstrcpy(n->born_on, sizeof(n->born_on), day);
    }
    if (n->sanitize_ms) {
        /* guest-visible state: it runs on the virtual clock */
        n->san_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL,
                                    nvme_sanitize_timer_cb, n);
    }
    femu_ctrl_timers_init(n);
    for (uint32_t i = 1; n->ana && i <= n->namespace_limit; i++) {
        if (nvme_ns_allocated(n, i)) {
            nvme_ana_ns(n, nvme_ns_allocated(n, i));
        }
    }

    nvme_register_extensions(n);

    /*
     * Bring up each namespace under its own mode. The controller keeps the table
     * for its own femu_mode for the admin paths, while each namespace gets the
     * one matching the mode it runs.
     */
    for (int i = 0; !n->shared_storage && i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        uint8_t idx = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
        uint64_t page_size = (uint64_t)n->bb_params.secsz *
                            n->bb_params.secs_per_pg;

        if (n->power_loss && (!page_size ||
            page_size % (1ULL << ns->id_ns.lbaf[idx].lbads) ||
            ns->backend_offset % page_size || ns->size % page_size)) {
            error_setg(errp, "power_loss requires page-aligned namespaces "
                       "and whole LBAs per NAND page");
            femu_realize_undo(n);
            return;
        }
        nvme_register_extensions_ns(n, ns);
        if (ns->ext_ops.init) {
            Error *local_err = NULL;

            ns->ext_ops.init(n, ns, &local_err);
            if (local_err) {
                error_propagate(errp, local_err);
                femu_realize_undo(n);
                return;
            }
        }
    }

    /* the DTWIN write limit comes from the FTL of namespace 1 */
    if (!femu_plm_init(n, errp)) {
        femu_realize_undo(n);
        return;
    }

    /* Managed devices name boot namespaces once, never during Create. */
    for (int i = 0; !n->shared_storage && i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (n->ns_mgmt && ns->ext_ops.init_ctrl_name) {
            ns->ext_ops.init_ctrl_name(n, ns);
        }
    }

    /* No namespace runs the controller's own mode: name it from that mode. */
    if (!n->shared_storage && n->num_namespaces && !n->devname[0] &&
        n->ext_ops.init_ctrl_name) {
        n->ext_ops.init_ctrl_name(n, NULL);
    }

    /* the serial number is final now */
    femu_dsn_update(n);

    /* hmb_mb holds the whole mapping table: 8 bytes per page */
    if (n->hmb_mb && n->mbe &&
        (uint64_t)n->hmb_mb * MiB <
        (uint64_t)n->mbe->size / ((uint64_t)n->bb_params.secsz *
                                  n->bb_params.secs_per_pg) * 8) {
        error_setg(errp, "hmb_mb %u MiB is smaller than the mapping table "
                   "of this device (8 bytes per page)", n->hmb_mb);
        femu_realize_undo(n);
        return;
    }

    /* Validate retention before starting threads that would need unwinding. */
    /* the trace first: its failure leaves nothing of the others to undo */
    /* events before the PEL: a refused file leaves no PEL timer behind */
    /*
     * The plan runs after persist_file, whose saved FTL wins, and before
     * the PEL, whose timer femu_realize_undo() does not stop, and before
     * the FTL thread, so it runs alone on the FTL.
     */
    if (!femu_iotrace_init(n, errp) || !femu_persist_init(n, errp) ||
        !femu_precon_run(n, errp) ||
        !femu_events_init(n, errp) || !femu_pel_init(n, errp)) {
        femu_realize_undo(n);
        return;
    }
    n->config_generation = 1;

    if (nvme_ns_shared(n)) {
        if (!n->subsys->storage) {
            n->subsys->storage = nvme_subsys_take_storage(n);
            for (uint32_t i = 0; i < n->num_namespaces; i++) {
                set_bit(i, n->attached_ns);
            }
            n->shared_storage = true;
            /* until the PCI realize ends (femu_qdev_realize()) */
            n->created_storage = true;
            if (n->opal_tper) {
                femu_opal_adopt(n->subsys->storage, n);
            }
        } else if (n->kpio) {
            /* kpio has no Namespace Attachment: every namespace is seen */
            FemuCtrl *storage = n->subsys->storage;

            for (uint32_t i = 0; i < storage->namespace_limit; i++) {
                if (storage->namespaces[i].allocated) {
                    set_bit(i, n->attached_ns);
                }
            }
        }
        memcpy(n->id_ctrl.sn, n->subsys->storage->id_ctrl.sn,
               sizeof(n->id_ctrl.sn));
        memcpy(n->id_ctrl.mn, n->subsys->storage->id_ctrl.mn,
               sizeof(n->id_ctrl.mn));
        memcpy(n->id_ctrl.fr, n->subsys->storage->id_ctrl.fr,
               sizeof(n->id_ctrl.fr));
        memcpy(n->id_ctrl.subnqn, n->subsys->subnqn,
               sizeof(n->id_ctrl.subnqn));
    }

    /*
     * One FTL thread serves every namespace that needs one. It is started after
     * all namespaces are built, so it never runs against half-initialized state,
     * and only once every geometry check has passed.
     */
    if (n->cxl_dev) {
        femu_cxl_nvme_ops->attach(n, &n->namespaces[0]);
    }

    /* after the namespaces, so the epoch reads the clock pollers will read */
    if (n->ocp) {
        femu_ocp_lat_init(n);
    }
    /* slot 1 holds the revision Identify reports, also from shared storage */
    femu_fw_init(n);

    n->use_ftl_thread = femu_needs_ftl_thread(n);
    n->n_ftl_workers = 1;
    if (n->use_ftl_thread && n->ftl_shards > 1 && !n->test_fuzz &&
        n->namespaces && n->namespaces[0].nr_ssd_shards > 1) {
        n->n_ftl_workers = n->namespaces[0].nr_ssd_shards;
    } else if (n->use_ftl_thread && n->ftl_workers > 1 && !n->test_fuzz) {
        bool disjoint = true;

        for (uint32_t a = 0; a < n->num_namespaces && disjoint; a++) {
            struct ssd *sa = n->namespaces ? n->namespaces[a].ssd : NULL;

            if (!sa) {
                disjoint = false;
                break;
            }
            for (uint32_t b = a + 1; b < n->num_namespaces; b++) {
                if (n->namespaces[b].ssd == sa) {
                    disjoint = false;
                    break;
                }
            }
        }
        if (disjoint) {
            n->n_ftl_workers = MIN(n->ftl_workers, n->num_namespaces);
        }
    }
    /* x-fuzz: no FEMU thread runs beside the fuzzer's own */
    if (n->use_ftl_thread && !n->test_fuzz) {
        if (n->poll_adaptive) {
            n->ftl_sleep = qemu_memalign(64, sizeof(FemuPollSleep));
            femu_poll_sleep_init(n->ftl_sleep);
        }
        if (n->n_ftl_workers > 1) {
            size_t sbytes = sizeof(FemuSweep) * n->n_ftl_workers;

            n->ftl_w_in_sweep = qemu_memalign(64, sbytes);
            memset(n->ftl_w_in_sweep, 0, sbytes);
            if (n->ftl_inline) {
                size_t lbytes = sizeof(FemuNsSpin) * n->num_namespaces;

                n->ns_ftl_spin = qemu_memalign(64, lbytes);
                for (uint32_t i = 0; i < n->num_namespaces; i++) {
                    qemu_spin_init(&n->ns_ftl_spin[i].lock);
                }
            }
            if (n->poll_adaptive) {
                n->ftl_w_sleep = qemu_memalign(64, sizeof(FemuPollSleep) *
                                               n->n_ftl_workers);
                for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
                    femu_poll_sleep_init(&n->ftl_w_sleep[s]);
                }
            }
        }
        qemu_event_init(&n->ftl_start, false);
        qemu_thread_create(&n->ftl_thread, "FEMU-FTL-Thread", femu_ftl_thread,
                           n, QEMU_THREAD_JOINABLE);
        n->ftl_thread_running = true;
    }
    femu_thermal_start(n);
    femu_pmeas_start(n);
    femu_mi_init(n);
}

static DeviceRealize femu_parent_realize;

/*
 * Wraps the PCI realize, which calls femu_realize() and then loads the
 * option ROM. On a refusal it has already run femu_exit(), which restored
 * the subsystem; on success the snapshot goes.
 */
static void femu_qdev_realize(DeviceState *dev, Error **errp)
{
    Error *err = NULL;

    femu_check_req_layout();
    QEMU_BUILD_BUG_ON((offsetof(FemuCtrl, dram_lock) / 64) ==
                      (offsetof(FemuCtrl, crypto_lock) / 64));
    femu_parent_realize(dev, &err);
    if (err) {
        error_propagate(errp, err);
        return;
    }
    femu_fdp_snap_commit(FEMU(dev));
    FEMU(dev)->created_storage = false;
}

/*
 * Stop and join the FTL thread. The rings, namespaces, FTL state and backend it
 * works on are all freed right after this, so it must no longer be running.
 */
static void femu_stop_ftl_thread(FemuCtrl *n)
{
    FemuQueryReq *q;

    if (!n->ftl_thread_running) {
        return;
    }

    n->ftl_stopping = true;
    smp_mb();   /* publish the flag before waiting on the thread to see it */
    qemu_event_set(&n->ftl_start);
    femu_wake_ftl(n, true);
    qemu_thread_join(&n->ftl_thread);
    qemu_event_destroy(&n->ftl_start);
    if (n->ftl_sleep) {
        femu_poll_sleep_destroy(n->ftl_sleep);
        qemu_vfree(n->ftl_sleep);
        n->ftl_sleep = NULL;
    }
    if (n->ftl_w_sleep) {
        for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
            femu_poll_sleep_destroy(&n->ftl_w_sleep[s]);
        }
        qemu_vfree(n->ftl_w_sleep);
        n->ftl_w_sleep = NULL;
    }
    if (n->ftl_w_in_sweep) {
        qemu_vfree(n->ftl_w_in_sweep);
        n->ftl_w_in_sweep = NULL;
    }
    qemu_vfree(n->ns_ftl_spin);
    n->ns_ftl_spin = NULL;
    n->ftl_thread_running = false;
    /* nothing serves a query posted after the thread's last pass */
    q = qatomic_xchg(&n->query_req, NULL);
    if (q) {
        femu_query_cancel(q);
    }
}

/*
 * Post whatever events are queued, from the main loop rather than a poller.
 * Health warnings the FTL thread saw begin are raised here first, for the
 * kinds the host enabled in Asynchronous Event Configuration.
 */
static void femu_aer_bh(void *opaque)
{
    FemuCtrl *n = opaque;
    uint32_t bits = qatomic_xchg(&n->health_pending, 0);
    uint32_t aec = NVME_AEC_SMART(n->features.async_config);

    /* a warning that began is a controller-initiated telemetry trigger too */
    femu_tel_capture(n, qatomic_xchg(&n->tel_req, 0));
    /* a health warning moved: NVMe-MI flags see it now, not at the tick */
    femu_mi_note(n);

    if (bits & aec & NVME_SMART_SPARE) {
        nvme_enqueue_event(n, NVME_AER_TYPE_SMART,
                           NVME_AER_INFO_SMART_SPARE_THRESH,
                           NVME_LOG_SMART_INFO);
    }
    if (bits & aec & NVME_SMART_RELIABILITY) {
        nvme_enqueue_event(n, NVME_AER_TYPE_SMART,
                           NVME_AER_INFO_SMART_RELIABILITY,
                           NVME_LOG_SMART_INFO);
    }
    /*
     * Media placed in read only mode is a reliability event too (Fig. 153),
     * and so is a failed volatile memory backup (OCP INCS-1).
     */
    if (bits & aec & (NVME_SMART_MEDIA_READ_ONLY |
                      NVME_SMART_FAILED_VOLATILE_MEDIA)) {
        nvme_enqueue_event(n, NVME_AER_TYPE_SMART,
                           NVME_AER_INFO_SMART_RELIABILITY,
                           NVME_LOG_SMART_INFO);
    }
    nvme_process_aers(n);
}

/*
 * Run each mode's exit once. A namespace may run a mode other than the
 * controller's, and every mode's exit walks the namespaces itself, so dispatch
 * over the distinct handlers rather than once per namespace.
 */
static void femu_exit_extensions(FemuCtrl *n)
{
    femu_ctrl_exit_modes(n);
    femu_bus_free(n);
}

static void femu_exit(PCIDevice *pci_dev)
{
    FemuCtrl *n = FEMU(pci_dev);

    hiops_rammap_teardown(n);
    femu_sriov_exit_pf(n);
    if (n->sriov_is_vf) {
        femu_sriov_detach_vf(n);
    }
    femu_migrate_exit(n);
    pcie_aer_exit(pci_dev);
    pci_dev->exp.aer_log.log = NULL;

    femu_debug("femu_exit starting!\n");
    femu_thermal_stop(n);
    femu_pmeas_stop(n);
    /* no scheduled action may reach a device that is going */
    femu_events_cancel(n);

    /*
     * Stop every thread first. femu_exit_extensions() releases each mode's FTL
     * and namespace state, which the pollers read on the I/O path, and
     * nvme_destroy_poller() then frees the rings and joins nothing.
     *
     * Pollers before the FTL thread: they are what feeds it, so stopping the
     * consumer first leaves them enqueueing into a ring nothing drains, which
     * fills and then complains once per request.
     */
    femu_save_job_exit(n);
    femu_persist_quiesce(n);
    femu_stop_pollers(n);
    femu_stop_ftl_thread(n);
    /* no thread reads the schedule now */
    femu_events_free(n);
    /* no poller posts a completion now */
    femu_iotrace_exit(n);
    femu_persist_exit(n);
    femu_pel_exit(n);
    femu_lsi_exit(n);
    /* no media op runs now; the FTLs that read the table are stopped */
    g_clear_pointer(&n->die_slow_pct, g_free);
    femu_fw_exit(n);
    nvme_resv_exit(n);
    g_clear_pointer(&n->san_timer, timer_free);
    femu_ctrl_timers_free(n);
    g_clear_pointer(&n->plm_st.hold_timer, timer_free);
    g_clear_pointer(&n->plp_timer, timer_free);
    if (n->cxl_dev) {
        femu_cxl_nvme_ops->detach(n);
    }
    if (!n->shared_storage) {
        femu_exit_extensions(n);
    }
    femu_plugin_unload(n->policy_plugin_inst);
    n->policy_plugin_inst = NULL;
    femu_spdm_exit(n);
    femu_mi_exit(n);
    femu_mem_check_empty(&n->mem, "a controller");

    nvme_clear_ctrl(n, true, FEMU_FS_WHY_UNPLUG);
    femu_nvme_mig_reset(n);
    nvme_destroy_poller(n);
    g_free(n->nand_profile_name);
    n->nand_profile_name = NULL;
    g_clear_pointer(&n->nand_profile_data, g_free);
    /* the pollers are gone: no grant can read it any more */
    femu_opal_stop(n);
    /* the pollers are gone, so nothing can wake the bottom half any more */
    qemu_bh_delete(n->aer_bh);
    n->aer_bh = NULL;
    qemu_mutex_destroy(&n->aer_lock);
    qemu_mutex_destroy(&n->streams_lock);
    qemu_cond_destroy(&n->cdq_changed);
    qemu_mutex_destroy(&n->nvme_mig_lock);
    femu_cancel_exit(n);
    if (!n->shared_storage && !n->cxl_dev) {
        free_dram_backend(n->mbe);
    } else if (n->cxl_dev) {
        backend_free_range_locks(n->mbe);
    }

    if (!n->shared_storage) {
        nvme_release_namespaces(n);
    }
    femu_fabric_leave(n);
    g_free(n->fw_core_avail);
    n->fw_core_avail = NULL;

    /* FDP: unregister controller from subsystem */
    if (n->subsys) {
        /* PCI refused the device after femu_realize() */
        femu_fdp_snap_restore(n);
        femu_subsys_unregister_ctrl(n->subsys, n);
    }

    if (!n->shared_storage) {
        g_free(n->namespaces);
    }
    nvme_irq_vectors_cleanup(n);
    {
        NvmeAsyncEvent *event;

        while ((event = QSIMPLEQ_FIRST(&n->aer_queue)) != NULL) {
            QSIMPLEQ_REMOVE_HEAD(&n->aer_queue, entry);
            g_free(event);
        }
    }
    g_free(n->aer_held);
    g_free(n->elpes);
    g_free(n->tel_host_da4);
    g_free(n->tel_ctrl_da4);
    g_free(n->cq);
    g_free(n->sq);
    /*
     * The BAR regions are owned by this device and were never referenced by
     * it, so there is nothing here to release: a memory region holds a
     * reference on its owner, not the other way round. Dropping one per BAR
     * took the controller's reference count below what the address space
     * still held, and the flatview that outlives the eject then finalized the
     * device from inside its own teardown loop, freeing this object while it
     * was still walking regions embedded in it.
     */
    if (n->sriov_is_vf) {
        msix_uninit(pci_dev, &n->bar0, &n->bar0);
    } else {
        msix_uninit_exclusive_bar(pci_dev);
    }
}

static void femu_instance_init(Object *obj)
{
    qemu_mutex_init(&FEMU(obj)->ocp_lat.lock);
    qemu_mutex_init(&FEMU(obj)->ocp_inj_lock);
    qemu_mutex_init(&FEMU(obj)->iotrace_lock);
    qemu_mutex_init(&FEMU(obj)->rn_lock);
    qemu_mutex_init(&FEMU(obj)->ps_lock);
    seqlock_init(&FEMU(obj)->ocp_lat.seq);
    seqlock_init(&FEMU(obj)->plm_st.seq);
    object_property_add_bool(obj, "simulate-power-loss", NULL,
                             femu_simulate_power_loss);
    femu_plp_add_props(obj);
    femu_iotrace_add_props(obj);
    object_property_add_str(obj, "die-slow", femu_die_slow_get,
                            femu_die_slow_set);
    nvme_ana_add_props(obj);
    object_property_add(obj, "grant-bytes", "uint32", femu_grant_get,
                        femu_grant_set, NULL, NULL);
    femu_ctrl_describe_runtime(obj);
    if (qtest_enabled()) {
        object_property_add_bool(obj, "x-replay-queued", NULL,
                                 femu_replay_queued_set);
        object_property_add_str(obj, "x-replay-booking", femu_replay_booking,
                                NULL);
        object_property_add_bool(obj, "x-replay-clock", NULL,
                                 femu_replay_clock_set);
        object_property_add_bool(obj, "x-oc12-clock", NULL,
                                 femu_test_oc12_clock);
        object_property_add_str(obj, "x-csd-pause-stats",
                                femu_test_pause_stats, NULL);
        object_property_add_str(obj, "x-stream-test", nvme_streams_test, NULL);
        object_property_add_str(obj, "x-ns-test", NULL, femu_test_namespace);
        femu_sdc_add_props(obj);
        femu_lsi_add_props(obj);
        femu_plm_add_props(obj);
        object_property_add_str(obj, "x-ftl-check", femu_test_ftl_check, NULL);
        object_property_add_str(obj, "x-ftl-check-all",
                                femu_test_ftl_check_all, NULL);
        object_property_add_uint64_ptr(obj, "x-mem-taken",
                                       &FEMU(obj)->budget.taken,
                                       OBJ_PROP_FLAG_READ);
        object_property_add_uint32_ptr(obj, "x-ftl-fail-at",
                                       &FEMU(obj)->test_ftl_fail_at,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add_str(obj, "x-ftl-probe", femu_test_ftl_probe_get,
                                femu_test_ftl_probe_set);
        object_property_add_str(obj, "x-durable-check",
                                femu_test_durable_check, NULL);
        object_property_add_str(obj, "x-flush-check", femu_test_flush_check,
                                NULL);
        object_property_add_str(obj, "x-gc-order", femu_test_gc_order, NULL);
        object_property_add_str(obj, "x-gc-fw", femu_test_gc_fw, NULL);
        object_property_add_str(obj, "x-gc-clock", femu_test_gc_clock, NULL);
        object_property_add_str(obj, "x-gc-lines", femu_test_gc_lines, NULL);
        femu_test_add_u32(obj, "x-gc-hold-us",
                          &FEMU(obj)->test_gc_hold_us, true);
        femu_test_add_u32(obj, "x-gc-pass-off",
                          &FEMU(obj)->test_gc_pass_off, true);
        object_property_add_str(obj, "x-rain-fail", NULL,
                                femu_test_rain_fail);
        object_property_add_str(obj, "x-rain-check", femu_test_rain_check,
                                NULL);
        object_property_add_str(obj, "x-tier-check", femu_test_tier_check,
                                NULL);
        object_property_add_str(obj, "x-fdp-check", femu_test_fdp_check, NULL);
        object_property_add_str(obj, "x-fdp-slc", femu_test_fdp_slc, NULL);
        object_property_add_str(obj, "x-fdp-ns-mapped", femu_test_fdp_ns_mapped,
                                NULL);
        object_property_add_str(obj, "x-ftl-trace", femu_test_ftl_trace, NULL);
        object_property_add_str(obj, "x-ftl-state", femu_test_ftl_state, NULL);
        object_property_add_uint32_ptr(obj, "x-precon-break",
                                       &FEMU(obj)->test_precon_break,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add_str(obj, "x-gc-frontier", femu_test_gc_frontier,
                                NULL);
        object_property_add_str(obj, "x-gc-idle", femu_test_gc_idle, NULL);
        object_property_add_str(obj, "x-maint-idle", femu_test_maint_idle,
                                NULL);
        object_property_add_bool(obj, "x-gc-idle-hold",
                                 femu_test_gc_idle_hold_get,
                                 femu_test_gc_idle_hold_set);
        object_property_add_str(obj, "x-gc-idle-kick", femu_test_gc_idle_kick,
                                NULL);
        object_property_add_str(obj, "x-rber-u", femu_test_rber_get,
                                femu_test_rber_set);
        object_property_add(obj, "x-gc-idle-latch", "uint32", NULL,
                            femu_test_gc_idle_latch, NULL, NULL);
        object_property_add_str(obj, "x-gc-idle-order", femu_test_gc_idle_order,
                                NULL);
        object_property_add_bool(obj, "x-save-hold", femu_test_save_hold_get,
                                 femu_test_save_hold_set);
        object_property_add_bool(obj, "x-tp-hold", femu_test_tp_hold_get,
                                 femu_test_tp_hold_set);
        object_property_add_bool(obj, "x-eol-enter", NULL,
                                 femu_test_eol_enter);
        object_property_add_uint32_ptr(obj, "x-cmt-slots",
                                       &FEMU(obj)->test_cmt_slots,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add_uint32_ptr(obj, "x-query-delay-ms",
                                       &FEMU(obj)->test_query_delay_ms,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add(obj, "x-ftl-hold", "uint32",
                            femu_test_ftl_hold_get, femu_test_ftl_hold_set,
                            NULL, NULL);
        object_property_add_bool(obj, "x-fetch-hold",
                                 femu_test_fetch_hold_get,
                                 femu_test_fetch_hold_set);
        object_property_add_uint32_ptr(obj, "x-cpl-hold",
                                       &FEMU(obj)->test_cpl_hold,
                                       OBJ_PROP_FLAG_READWRITE);
        object_property_add(obj, "x-cpl-count", "uint32",
                            femu_test_cpl_count_get, NULL, NULL, NULL);
        femu_test_add_u32(obj, "x-ftl-ring-full",
                          &FEMU(obj)->ftl_ring_full, false);
        femu_test_add_u32(obj, "x-ftl-inline-steps",
                          &FEMU(obj)->ftl_inline_steps, false);
        femu_test_add_u32(obj, "x-ring-slots",
                          &FEMU(obj)->test_ring_slots, true);
        femu_test_add_u32(obj, "x-ocp-lat-skew-ms",
                          &FEMU(obj)->test_ocp_lat_skew_ms, true);
        object_property_add_bool(obj, "x-telemetry-trigger", NULL,
                                 femu_test_telemetry_trigger);
        /* heats or cools the thermal model without I/O */
        femu_test_add_u32(obj, "x-idle-mw", &FEMU(obj)->idle_mw, true);
        object_property_add_uint32_ptr(obj, "x-stage-hold-ms",
                                       &FEMU(obj)->test_stage_hold_ms,
                                       OBJ_PROP_FLAG_READWRITE);
        femu_events_add_test_props(obj);
        femu_test_add_u32(obj, "x-tier-fold-stop",
                          &FEMU(obj)->test_tier_fold_stop, true);
        femu_test_add_u32(obj, "x-place-fail",
                          &FEMU(obj)->test_place_fail, true);
        femu_test_add_u32(obj, "x-place-skip",
                          &FEMU(obj)->test_place_skip, true);
        femu_test_add_u32(obj, "x-persist-schema",
                          &FEMU(obj)->test_persist_schema, true);
        object_property_add_str(obj, "x-poll-stats",
                                femu_test_poll_stats_get, NULL);
        object_property_add_str(obj, "x-power-broker",
                                femu_test_power_broker_get, NULL);
        object_property_add_str(obj, "x-fdp-interference",
                                femu_test_fdp_interference_get, NULL);
        object_property_add_str(obj, "x-pass2-stats",
                                femu_test_pass2_stats_get, NULL);
        object_property_add_str(obj, "x-rber-research",
                                femu_test_rber_research_get, NULL);
        object_property_add_str(obj, "x-comp-stats",
                                femu_test_comp_stats_get, NULL);
        object_property_add_str(obj, "x-sriov-stats",
                                femu_test_sriov_stats_get, NULL);
        femu_test_add_u32(obj, "x-mig-measure", &FEMU(obj)->test_mig_measure,
                          true);
        object_property_add_str(obj, "x-mig-stage",
                                femu_test_mig_stage_get, NULL);
        object_property_add_str(obj, "x-mig-stats",
                                femu_test_mig_stats_get, NULL);
        object_property_add_bool(obj, "x-poll-arm-hold",
                                 femu_test_poll_arm_hold_get,
                                 femu_test_poll_arm_hold_set);
        femu_test_add_u32(obj, "x-zone-lock-hold-ms",
                          &FEMU(obj)->test_zone_lock_hold_ms, true);
        femu_test_add_u32(obj, "x-zone-draining",
                          &FEMU(obj)->test_zone_draining, false);
        femu_test_add_u32(obj, "x-zone-write-hold-ms",
                          &FEMU(obj)->test_zone_write_hold_ms, true);
        femu_test_add_u32(obj, "x-zone-log-hold-ms",
                          &FEMU(obj)->test_zone_log_hold_ms, true);
        femu_test_add_u32(obj, "x-zone-log-changes",
                          &FEMU(obj)->test_zone_log_changes, false);
        femu_test_add_u32(obj, "x-zone-report-hold-ms",
                          &FEMU(obj)->test_zone_report_hold_ms, true);
        femu_test_add_u32(obj, "x-zone-held", &FEMU(obj)->test_zone_held,
                          false);
        object_property_add(obj, "x-copy-hold", "uint32",
                            femu_test_copy_hold_get, femu_test_copy_hold_set,
                            NULL, NULL);
        object_property_add(obj, "x-copy-held", "uint32",
                            femu_test_copy_held_get, NULL, NULL, NULL);
        object_property_add(obj, "x-range-waits", "uint64",
                            femu_test_range_waits_get, NULL, NULL, NULL);
        object_property_add(obj, "x-fused-inflight", "uint32",
                            femu_test_fused_inflight_get, NULL, NULL, NULL);
        object_property_add(obj, "x-backend-size", "uint64",
                            femu_test_backend_size_get, NULL, NULL, NULL);
        object_property_add(obj, "x-opal-gkey", "uint64",
                            femu_test_opal_gkey_get, NULL, NULL, NULL);
        object_property_add_bool(obj, "x-opal-power-cycle", NULL,
                                 femu_test_opal_power_cycle_set);
        object_property_add_str(obj, "x-oc12-trace", femu_test_oc12_trace,
                                NULL);
        object_property_add_bool(obj, "x-fuzz", femu_test_fuzz_get,
                                 femu_test_fuzz_set);
        object_property_add_bool(obj, "x-fuzz-control",
                                 femu_test_fuzz_control_get,
                                 femu_test_fuzz_control_set);
    }
}

/*
 * x-fuzz-control: each input starts with an enabled controller and an
 * 8-entry admin queue pair, so an input needs only a submission queue
 * entry and a doorbell write to reach the plant in nvme_admin_cmd().
 * Without this, most inputs that the fuzzer kept had lost the enable
 * writes. gen-generic-seeds.py uses the same addresses.
 *
 * A reset only marks the enable as pending. It runs when the fuzzer sets
 * bus mastering at the start of the next input. The queues then map
 * guest RAM, not a bounce buffer, and the fuzzer has removed the DMA
 * patterns of the last input, so the map fills nothing in.
 */
static void femu_fuzz_control_enable(FemuCtrl *n)
{
    nvme_write_bar(n, 0x24, 0x00070007, 4);
    nvme_write_bar(n, 0x28, 0x200000, 8);
    nvme_write_bar(n, 0x30, 0x201000, 8);
    nvme_write_bar(n, 0x14, 0x00460001, 4);
}

static uint32_t femu_pci_read_config(PCIDevice *dev, uint32_t addr, int len)
{
    uint32_t val;

    if (femu_spdm_read_config(FEMU(dev), addr, len, &val)) {
        return val;
    }
    return pci_default_read_config(dev, addr, len);
}

static void femu_pci_write_config(PCIDevice *dev, uint32_t addr,
                                  uint32_t val, int len)
{
    FemuCtrl *n = FEMU(dev);

    femu_spdm_write_config(n, addr, val, len);
    pci_default_write_config(dev, addr, val, len);
    nvme_irqfd_config_written(FEMU(dev), addr, len);
    /* AER keeps its first-error pointer and header log with the status */
    if (pcie_find_capability(dev, PCI_EXT_CAP_ID_ERR)) {
        pcie_aer_write_config(dev, addr, val, len);
    }
    /* a no-op unless pcie_cap_flr_init() made the FLR bit writable */
    pcie_cap_flr_write_config(dev, addr, val, len);
    if (unlikely(n->fuzz_control_pending) &&
        (pci_get_word(dev->config + PCI_COMMAND) & PCI_COMMAND_MASTER)) {
        n->fuzz_control_pending = false;
        femu_fuzz_control_enable(n);
    }
}

/*
 * A Function Level Reset (OCP 2.7 PCI-6) or a system reset, with ocp,
 * power_limit or x-fuzz: a Controller Level Reset, then the registers the
 * host programs back to their reset values. A saveable feature such as
 * Power Limit (23h) takes its saved value then. Otherwise the controller
 * keeps its state, as it always has. x-fuzz also clears the CMB and the
 * guest memory the controller touched, so each input of the generic fuzzer
 * starts from the same controller and queue memory.
 */
static void femu_pci_reset(DeviceState *dev)
{
    FemuCtrl *n = FEMU(dev);
    bool enabled = NVME_CC_EN(n->bar.cc);

    /* a PCI function reset ends the SPDM sessions, whatever ocp is */
    femu_spdm_reset(n);
    if (!n->sriov_is_vf && n->sriov_max_vfs) {
        pcie_sriov_pf_reset(&n->parent_obj);
    }
    if (n->sriov_is_vf && n->sriov_pf) {
        n->sriov_pf->sriov_vf_flr_resets++;
    }
    if (!n->ocp && !n->power_limit && !n->test_fuzz &&
        !n->sriov_is_vf && !n->sriov_max_vfs) {
        /*
         * The controller keeps its state, but a start under way ends: its
         * queued admin commands would post into memory the host took back.
         */
        if (n->starting) {
            nvme_write_bar(n, 0x14, n->bar.cc & ~1u, 4);
            femu_hmb_off(n);
            femu_shut_clear(n);
            femu_mi_note(n);
        } else {
            bool resume = nvme_pause_pollers(n);

            /* the host's memory is its own again after any reset */
            femu_hmb_off(n);
            /* a device reset ends a shutdown, whatever EN and ocp are */
            femu_shut_clear(n);
            nvme_resume_pollers(n, resume);
            femu_mi_note(n);
            /* the NVMe-MI responder resets with the function (Figure 97) */
            femu_mi_ctrl_reset(n, false);
        }
        return;
    }
    if (enabled) {
        /* the CC write pauses pollers, clears CC and resets NVMe-MI */
        nvme_write_bar(n, 0x14, 0, 4);
    }
    n->bar.cc = 0;
    if (n->sriov_max_vfs && !n->sriov_is_vf) {
        femu_sriov_apply_primary(n);
    }
    /* the host's memory is its own again after any reset */
    femu_hmb_off(n);
    /* a device reset ends a shutdown, whatever EN and ocp are */
    femu_shut_clear(n);
    n->bar.csts = 0;
    if (!enabled) {
        /* A failed shutdown can leave CFS set with EN clear. */
        femu_mi_note(n);
        femu_mi_ctrl_reset(n, false);
    }
    n->bar.aqa = 0;
    n->bar.asq = 0;
    n->bar.acq = 0;
    n->bar.intms = 0;
    n->bar.intmc = 0;
    if (n->test_fuzz) {
        if (n->cmbuf) {
            memset(n->cmbuf, 0, NVME_CMBSZ_GETSIZE(n->bar.cmbsz));
        }
        femu_fuzz_clear(n);
        n->fuzz_control_pending = n->fuzz_control_buf != NULL;
    }
}

static void femu_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);
    PCIDeviceClass *pc = PCI_DEVICE_CLASS(oc);

    pc->realize = femu_realize;
    pc->exit = femu_exit;
    device_class_set_parent_realize(dc, femu_qdev_realize,
                                    &femu_parent_realize);
    pc->config_read = femu_pci_read_config;
    pc->config_write = femu_pci_write_config;
    pc->class_id = PCI_CLASS_STORAGE_EXPRESS;
    pc->vendor_id = PCI_VENDOR_ID_INTEL;
    pc->device_id = 0x5845;
    pc->revision = 2;

    set_bit(DEVICE_CATEGORY_STORAGE, dc->categories);
    dc->desc = "FEMU Non-Volatile Memory Express";
    femu_config_register(oc);
    dc->vmsd = &femu_vmstate;
    device_class_set_legacy_reset(dc, femu_pci_reset);
}

static const TypeInfo femu_info = {
    .name          = "femu",
    .parent        = TYPE_PCI_DEVICE,
    .instance_size = sizeof(FemuCtrl),
    .instance_align = __alignof__(FemuCtrl),
    .class_init    = femu_class_init,
    .instance_init = femu_instance_init,
    .instance_finalize = femu_instance_finalize,
    .interfaces = (InterfaceInfo[]) {
        { INTERFACE_PCIE_DEVICE },
        { }
    },
};

static void femu_register_types(void)
{
    type_register_static(&nvme_subsys_info);
    type_register_static(&femu_info);
}

type_init(femu_register_types)
