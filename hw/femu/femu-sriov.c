/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * PCIe SR-IOV PF/VF capability management and NVMe Base 2.0 Virtualization
 * Management (Admin opcode 0x1C, Identify CNS 0x14 Primary Controller
 * Capabilities, Identify CNS 0x15 Secondary Controller List).
 */
#include "qemu/osdep.h"
#include "qemu/cutils.h"
#include "hw/pci/pcie.h"
#include "hw/pci/pcie_sriov.h"
#include "hw/pci/msix.h"
#include "qapi/error.h"
#include "nvme.h"
#include "femu-fsched.h"
#include "femu-sriov.h"

/* NVMe Base 2.0 Section 5.17.2.15: Primary Controller Capabilities (CNS 14h) */
typedef struct QEMU_PACKED FemuPriCtrlCap {
    uint16_t cntlid;
    uint16_t portid;
    uint8_t  crt;
    uint8_t  rsvd5[27];
    uint32_t vqfrt;
    uint32_t vqrfa;
    uint16_t vqrfap;
    uint16_t vqprt;
    uint16_t vqfrsm;
    uint16_t vqgran;
    uint8_t  rsvd48[16];
    uint32_t vifrt;
    uint32_t virfa;
    uint16_t virfap;
    uint16_t viprt;
    uint16_t vifrsm;
    uint16_t vigran;
    uint8_t  rsvd80[4016];
} FemuPriCtrlCap;

/* NVMe Base 2.0 Section 5.17.2.16: Secondary Controller List (CNS 15h) */
typedef struct QEMU_PACKED FemuSecCtrlEntry {
    uint16_t scid;
    uint16_t pcid;
    uint8_t  scs;
    uint8_t  rsvd5[3];
    uint16_t vfn;
    uint16_t nvq;
    uint16_t nvi;
    uint8_t  rsvd14[18];
} FemuSecCtrlEntry;

typedef struct QEMU_PACKED FemuSecCtrlList {
    uint8_t numcntl;
    uint8_t rsvd1[31];
    FemuSecCtrlEntry sec[127];
} FemuSecCtrlList;

enum {
    FEMU_CRT_VQ = 1 << 0,
    FEMU_CRT_VI = 1 << 1,
};

enum {
    FEMU_VM_ACT_PRM_ALLOC   = 0x01,
    FEMU_VM_ACT_SEC_OFFLINE = 0x07,
    FEMU_VM_ACT_SEC_ASSIGN  = 0x08,
    FEMU_VM_ACT_SEC_ONLINE  = 0x09,
};

enum {
    FEMU_VM_RT_VQ = 0x0,
    FEMU_VM_RT_VI = 0x1,
};

uint64_t femu_sriov_vf_bar_size(const FemuCtrl *pf, uint32_t *msix_tbl_off,
                                uint32_t *msix_pba_off)
{
    uint32_t nr_q = pf->sriov_vq_max_per_vf ? pf->sriov_vq_max_per_vf : 4;
    uint32_t nr_v = pf->sriov_vi_max_per_vf ? pf->sriov_vi_max_per_vf : 4;
    uint32_t reg_sz = MAX(16 * KiB,
                          (uint32_t)pow2ceil(0x1000 + 2 * (nr_q + 1) *
                                             (4 << pf->db_stride)));
    uint32_t tbl_off = reg_sz;
    uint32_t tbl_sz = QEMU_ALIGN_UP(nr_v * PCI_MSIX_ENTRY_SIZE, 4096);
    uint32_t pba_off = tbl_off + tbl_sz;
    uint32_t pba_sz = QEMU_ALIGN_UP(DIV_ROUND_UP(nr_v, 64) * 8, 4096);

    if (msix_tbl_off) {
        *msix_tbl_off = tbl_off;
    }
    if (msix_pba_off) {
        *msix_pba_off = pba_off;
    }
    return pow2ceil((uint64_t)pba_off + pba_sz);
}

static bool sriov_parse_nsids(FemuCtrl *n, uint32_t *ids, Error **errp)
{
    const char *p = n->sriov_vf_nsids;

    if (!p) {
        return true;
    }
    if (!n->sriov_max_vfs || n->ns_mgmt || n->subsys) {
        error_setg(errp, "femu: sriov_vf_nsids requires VFs and fixed "
                   "namespaces without a subsystem");
        return false;
    }
    for (unsigned i = 0; i < n->sriov_max_vfs; i++) {
        const char *end;

        if (!g_ascii_isdigit(*p) || qemu_strtoui(p, &end, 10, &ids[i]) ||
            !ids[i] || ids[i] > n->num_namespaces ||
            *end != (i + 1 == n->sriov_max_vfs ? 0 : ':')) {
            error_setg(errp, "femu: sriov_vf_nsids requires one valid "
                       "namespace ID per VF separated by colons");
            return false;
        }
        for (unsigned j = 0; j < i; j++) {
            if (ids[j] == ids[i]) {
                error_setg(errp, "femu: duplicate sriov_vf_nsids entry %u",
                           ids[i]);
                return false;
            }
        }
        p = end + 1;
    }
    return true;
}

bool femu_sriov_init_pf_state(FemuCtrl *n, Error **errp)
{
    uint16_t max_vfs = n->sriov_max_vfs;
    uint32_t vq_flex, vi_flex;
    uint32_t ids[FEMU_SRIOV_MAX_VFS] = { 0 };

    if (max_vfs > FEMU_SRIOV_MAX_VFS) {
        error_setg(errp, "femu: sriov_max_vfs must be 0 to %u",
                   FEMU_SRIOV_MAX_VFS);
        return false;
    }
    if (!sriov_parse_nsids(n, ids, errp)) {
        return false;
    }
    if (!max_vfs) {
        return true;
    }
    if (!pci_is_express(&n->parent_obj)) {
        error_setg(errp, "femu: sriov_max_vfs requires a PCIe bus/root port");
        return false;
    }
    if (n->nr_io_queues < 2) {
        error_setg(errp, "femu: sriov_max_vfs requires queues >= 2");
        return false;
    }
    if ((n->femu_mode != FEMU_BBSSD_MODE && n->femu_mode != FEMU_NOSSD_MODE) ||
        n->namespace_modes || n->ftl_workers > 1 || n->ftl_shards > 1 ||
        n->cxl_dev) {
        error_setg(errp, "femu: sriov_max_vfs requires bbssd or nossd mode "
                   "with single-worker FTL (no namespace_modes, "
                   "ftl_workers > 1, ftl_shards > 1, or cxl_ssd)");
        return false;
    }
    vq_flex = n->sriov_vq_flexible ? n->sriov_vq_flexible :
              (uint32_t)max_vfs * 4;
    vi_flex = n->sriov_vi_flexible ? n->sriov_vi_flexible :
              (uint32_t)max_vfs * 2;
    if (vq_flex < max_vfs * 2) {
        error_setg(errp, "femu: sriov_vq_flexible must be at least %u",
                   max_vfs * 2);
        return false;
    }
    if (vi_flex < max_vfs) {
        error_setg(errp, "femu: sriov_vi_flexible must be at least %u",
                   max_vfs);
        return false;
    }
    n->sriov_vq_total = vq_flex;
    n->sriov_vq_avail = vq_flex;
    n->sriov_vi_total = vi_flex;
    n->sriov_vi_avail = vi_flex;
    n->sriov_vq_max_per_vf = MIN((uint16_t)n->nr_io_queues,
                                 (uint16_t)MAX(2u, vq_flex / max_vfs));
    n->sriov_vi_max_per_vf = MIN((uint16_t)(n->nr_io_queues + 1),
                                 (uint16_t)MAX(2u, vi_flex / max_vfs));

    /*
     * PCI BARs and queue arrays cannot grow at reset. Provision the
     * larger dimension once, then gate queues and vectors independently.
     */
    if (n->nr_io_queues > NVME_MAX_QS) {
        error_setg(errp, "femu: too many private queues");
        return false;
    }
    n->sriov_private_io = n->nr_io_queues;
    n->nr_io_queues = MIN(NVME_MAX_QS,
                          n->nr_io_queues + MAX(vq_flex, vi_flex));
    n->sriov_sec = g_new0(FemuSriovSecState, max_vfs);
    for (uint16_t i = 0; i < max_vfs; i++) {
        n->sriov_sec[i].nsid = ids[i];
        n->sriov_sec[i].scid = i + 1;
        n->sriov_sec[i].vfn = i + 1;
        n->sriov_sec[i].online = false;
        n->sriov_sec[i].nvq = 0;
        n->sriov_sec[i].nvi = 0;
        n->sriov_sec[i].vf = NULL;
    }
    qemu_mutex_init(&n->sriov_ftl_lock);
    n->sriov_ftl_lock_init = true;
    return true;
}

bool femu_sriov_init_pf_cap(FemuCtrl *n, Error **errp)
{
    PCIDevice *pci_dev = &n->parent_obj;
    uint16_t ari_off, sriov_off;
    uint64_t vf_bar_sz;

    if (!n->sriov_max_vfs || pci_is_vf(pci_dev)) {
        return true;
    }
    ari_off = pci_get_long(pci_dev->config + PCI_CONFIG_SPACE_SIZE) ?
              FEMU_SRIOV_ARI_OFFSET : PCI_CONFIG_SPACE_SIZE;
    sriov_off = ari_off + PCI_EXT_CAP_ARI_SIZEOF;
    pcie_ari_init(pci_dev, ari_off);
    if (!pcie_sriov_pf_init(pci_dev, sriov_off, "femu", n->did,
                            n->sriov_max_vfs, n->sriov_max_vfs, 1, 1, errp)) {
        return false;
    }
    vf_bar_sz = femu_sriov_vf_bar_size(n, NULL, NULL);
    pcie_sriov_pf_init_vf_bar(pci_dev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY |
                              PCI_BASE_ADDRESS_MEM_TYPE_64, vf_bar_sz);
    return true;
}

void femu_sriov_exit_pf(FemuCtrl *n)
{
    if (!n->sriov_is_vf && n->sriov_max_vfs) {
        if (n->parent_obj.exp.sriov_cap) {
            pcie_sriov_pf_exit(&n->parent_obj);
        }
        g_clear_pointer(&n->sriov_sec, g_free);
        if (n->sriov_ftl_lock_init) {
            qemu_mutex_destroy(&n->sriov_ftl_lock);
            n->sriov_ftl_lock_init = false;
        }
    }
}

FemuSriovSecState *femu_sriov_vf_sec(FemuCtrl *vf)
{
    uint16_t vfn;

    if (!vf || !vf->sriov_is_vf || !vf->sriov_pf || !vf->sriov_pf->sriov_sec) {
        return NULL;
    }
    vfn = pcie_sriov_vf_number(&vf->parent_obj);
    if (vfn >= vf->sriov_pf->sriov_max_vfs) {
        return NULL;
    }
    return &vf->sriov_pf->sriov_sec[vfn];
}

void femu_sriov_inherit_vf(FemuCtrl *vf, FemuCtrl *pf)
{
    uint16_t vfn = pcie_sriov_vf_number(&vf->parent_obj);

    vf->sriov_is_vf = true;
    vf->sriov_pf = pf;
    vf->cntlid = vfn + 1;
    vf->shared_storage = true;
    vf->femu_mode = pf->femu_mode;
    vf->memsz = pf->memsz;
    vf->num_namespaces = pf->num_namespaces;
    vf->namespace_limit = pf->namespace_limit;
    vf->nr_io_queues = pf->sriov_vq_max_per_vf ? pf->sriov_vq_max_per_vf : 4;
    vf->max_q_ents = pf->max_q_ents;
    vf->db_stride = pf->db_stride;
    vf->mbe = pf->mbe;
    vf->ssd = pf->ssd;
    vf->vid = pf->vid;
    vf->did = pf->did;
    vf->sriov_vf_bw_mbps = pf->sriov_vf_bw_mbps;
    /*
     * QEMU creates a VF with the property defaults; nothing on the command
     * line reaches it. Take the PF's transfer limit, so a VF accepts no
     * larger command than the PF, and its polling and placement policy, so
     * an idle VF parks its threads as the PF does.
     */
    vf->mdts = pf->mdts;
    g_free(vf->poll_mode);
    vf->poll_mode = g_strdup(pf->poll_mode);
    vf->idle_backoff = pf->idle_backoff;
    vf->adaptive_batch = pf->adaptive_batch;
    vf->io_numa_node = pf->io_numa_node;
    /* Inherit the tracing policy. Each VF owns its poller counters. */
    vf->io_stages = pf->io_stages;
    vf->stage_ns = pf->stage_ns;
    vf->io_causes = pf->io_causes;
    vf->io_causes_detail = pf->io_causes_detail;
    if (pf->sriov_sec && vfn < pf->sriov_max_vfs) {
        vf->sriov_vf_nsid = pf->sriov_sec[vfn].nsid;
        if (vf->sriov_vf_nsid) {
            vf->oacs = 0;
        }
        pf->sriov_sec[vfn].vf = vf;
    }
}

void femu_sriov_detach_vf(FemuCtrl *vf)
{
    FemuSriovSecState *sec = femu_sriov_vf_sec(vf);

    if (sec && sec->vf == vf) {
        sec->vf = NULL;
    }
}

uint32_t femu_io_queue_limit(FemuCtrl *n)
{
    if (n->sriov_is_vf) {
        FemuSriovSecState *sec = femu_sriov_vf_sec(n);

        return sec && sec->nvq >= 2 ? sec->nvq - 1 : 0;
    }
    return n->sriov_private_io ?
        n->sriov_private_io + n->sriov_primary[FEMU_VM_RT_VQ] :
        n->nr_io_queues;
}

uint32_t femu_vector_limit(FemuCtrl *n)
{
    if (n->sriov_is_vf) {
        FemuSriovSecState *sec = femu_sriov_vf_sec(n);

        return sec ? sec->nvi : 0;
    }
    return n->sriov_private_io ?
        n->sriov_private_io + 1 + n->sriov_primary[FEMU_VM_RT_VI] :
        n->nr_io_queues + 1;
}

/* Keep both the active and the requested allocation covered until FLR. */
static uint16_t primary_reserved(FemuCtrl *n, unsigned rt)
{
    return MAX(n->sriov_primary[rt], n->sriov_pending[rt]);
}

void femu_sriov_apply_primary(FemuCtrl *n)
{
    n->sriov_vq_avail += primary_reserved(n, FEMU_VM_RT_VQ) -
                         n->sriov_pending[FEMU_VM_RT_VQ];
    n->sriov_vi_avail += primary_reserved(n, FEMU_VM_RT_VI) -
                         n->sriov_pending[FEMU_VM_RT_VI];
    memcpy(n->sriov_primary, n->sriov_pending, sizeof(n->sriov_primary));
}

static uint16_t primary_alloc(FemuCtrl *n, uint16_t cntlid, uint8_t rt,
                              uint16_t nr, NvmeCqe *cqe)
{
    uint32_t *avail, pool, total;

    if (cntlid != n->cntlid) {
        return NVME_INVALID_CTRL_ID | NVME_DNR;
    }
    if (rt == FEMU_VM_RT_VQ) {
        avail = &n->sriov_vq_avail;
        total = n->sriov_vq_total;
    } else if (rt == FEMU_VM_RT_VI) {
        avail = &n->sriov_vi_avail;
        total = n->sriov_vi_total;
    } else {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nr > total || nr > n->nr_io_queues - n->sriov_private_io) {
        return NVME_INVALID_NUM_RESOURCES | NVME_DNR;
    }
    pool = *avail + primary_reserved(n, rt);
    if (nr > pool) {
        return NVME_INVALID_RESOURCE_ID | NVME_DNR;
    }
    n->sriov_pending[rt] = nr;
    *avail = pool - primary_reserved(n, rt);
    cqe->n.result = cpu_to_le32(nr);
    return NVME_SUCCESS;
}

uint16_t femu_sriov_identify_pri_cap(FemuCtrl *n, NvmeCmd *cmd)
{
    FemuPriCtrlCap cap = { 0 };
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);

    if (n->sriov_is_vf || !n->sriov_max_vfs) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    QEMU_BUILD_BUG_ON(sizeof(cap) != 4096);
    cap.cntlid = cpu_to_le16(n->cntlid);
    cap.portid = cpu_to_le16(0);
    cap.crt = FEMU_CRT_VQ | FEMU_CRT_VI;
    cap.vqfrt = cpu_to_le32(n->sriov_vq_total);
    cap.vqrfa = cpu_to_le32(n->sriov_vq_total - n->sriov_vq_avail -
                            primary_reserved(n, FEMU_VM_RT_VQ));
    cap.vqrfap = cpu_to_le16(n->sriov_primary[FEMU_VM_RT_VQ]);
    cap.vqprt = cpu_to_le16(n->sriov_private_io + 1);
    cap.vqfrsm = cpu_to_le16(n->sriov_vq_max_per_vf);
    cap.vqgran = cpu_to_le16(1);
    cap.vifrt = cpu_to_le32(n->sriov_vi_total);
    cap.virfa = cpu_to_le32(n->sriov_vi_total - n->sriov_vi_avail -
                            primary_reserved(n, FEMU_VM_RT_VI));
    cap.virfap = cpu_to_le16(n->sriov_primary[FEMU_VM_RT_VI]);
    cap.viprt = cpu_to_le16(n->sriov_private_io + 1);
    cap.vifrsm = cpu_to_le16(n->sriov_vi_max_per_vf);
    cap.vigran = cpu_to_le16(1);

    return dma_read_prp(n, (uint8_t *)&cap, sizeof(cap), prp1, prp2);
}

uint16_t femu_sriov_identify_sec_list(FemuCtrl *n, NvmeCmd *cmd)
{
    FemuSecCtrlList list = { 0 };
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint16_t min_scid = (le32_to_cpu(cmd->cdw10) >> 16) & 0xffff;
    uint8_t out = 0;

    if (n->sriov_is_vf || !n->sriov_max_vfs || !n->sriov_sec) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    QEMU_BUILD_BUG_ON(sizeof(list) != 4096);
    for (uint16_t i = 0; i < n->sriov_max_vfs && out < 127; i++) {
        FemuSriovSecState *sec = &n->sriov_sec[i];

        if (sec->scid < min_scid) {
            continue;
        }
        list.sec[out].scid = cpu_to_le16(sec->scid);
        list.sec[out].pcid = cpu_to_le16(n->cntlid);
        list.sec[out].scs = sec->online ? 1 : 0;
        list.sec[out].vfn = cpu_to_le16(sec->vfn);
        list.sec[out].nvq = cpu_to_le16(sec->nvq);
        list.sec[out].nvi = cpu_to_le16(sec->nvi);
        out++;
    }
    list.numcntl = out;

    return dma_read_prp(n, (uint8_t *)&list, sizeof(list), prp1, prp2);
}

uint16_t femu_sriov_virt_mgmt(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint32_t cdw11 = le32_to_cpu(cmd->cdw11);
    uint8_t act = cdw10 & 0x0f;
    uint8_t rt = (cdw10 >> 8) & 0x07;
    uint16_t cntlid = (cdw10 >> 16) & 0xffff;
    uint16_t nr = cdw11 & 0xffff;
    FemuSriovSecState *sec;

    if (n->sriov_is_vf || !n->sriov_max_vfs || !n->sriov_sec) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    if (act == FEMU_VM_ACT_PRM_ALLOC) {
        return primary_alloc(n, cntlid, rt, nr, cqe);
    }
    if (!cntlid || cntlid > n->sriov_max_vfs) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    sec = &n->sriov_sec[cntlid - 1];

    switch (act) {
    case FEMU_VM_ACT_SEC_ASSIGN:
        if (sec->online) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (rt == FEMU_VM_RT_VQ) {
            uint32_t pool = n->sriov_vq_avail + sec->nvq;

            if (nr > n->sriov_vq_max_per_vf || nr > pool) {
                return NVME_INVALID_FIELD | NVME_DNR;
            }
            n->sriov_vq_avail = pool - nr;
            sec->nvq = nr;
        } else if (rt == FEMU_VM_RT_VI) {
            uint32_t pool = n->sriov_vi_avail + sec->nvi;

            if (nr > n->sriov_vi_max_per_vf || nr > pool) {
                return NVME_INVALID_FIELD | NVME_DNR;
            }
            n->sriov_vi_avail = pool - nr;
            sec->nvi = nr;
        } else {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        cqe->n.result = cpu_to_le32(nr);
        return NVME_SUCCESS;

    case FEMU_VM_ACT_SEC_ONLINE:
        /* NVMe Base 2.0 Section 8.26: nvq includes Admin queue (min 2 VQ). */
        if (sec->nvq < 2 || sec->nvi < 1) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        sec->online = true;
        return NVME_SUCCESS;

    case FEMU_VM_ACT_SEC_OFFLINE:
        sec->online = false;
        if (sec->vf) {
            nvme_clear_ctrl(sec->vf, false, FEMU_FS_WHY_RESET);
            sec->vf->bar.cc &= ~1u;
            sec->vf->bar.csts &= ~(NVME_CSTS_READY | NVME_CSTS_FAILED);
        }
        return NVME_SUCCESS;

    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}
