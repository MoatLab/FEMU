/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Zero-base-edit PCIe SR-IOV and NVMe Virtualization Management (0x1C,
 * Identify CNS 0x14 / 0x15) for FEMU.
 */
#ifndef FEMU_SRIOV_H
#define FEMU_SRIOV_H

#include <stdbool.h>
#include <stdint.h>

#define FEMU_SRIOV_MAX_VFS      64
#define FEMU_SRIOV_ARI_OFFSET   0x200
#define FEMU_SRIOV_CAP_OFFSET   0x220

typedef struct FemuSriovSecState {
    uint32_t nsid;
    uint16_t scid;
    uint16_t vfn;
    uint16_t nvq;
    uint16_t nvi;
    bool online;
    struct FemuCtrl *vf;
} FemuSriovSecState;

typedef struct FemuCtrl FemuCtrl;
typedef struct NvmeCmd NvmeCmd;
typedef struct NvmeCqe NvmeCqe;

uint64_t femu_sriov_vf_bar_size(const FemuCtrl *pf, uint32_t *msix_tbl_off,
                                uint32_t *msix_pba_off);
bool femu_sriov_init_pf_state(FemuCtrl *n, Error **errp);
bool femu_sriov_init_pf_cap(FemuCtrl *n, Error **errp);
void femu_sriov_apply_primary(FemuCtrl *n);
uint32_t femu_io_queue_limit(FemuCtrl *n);
uint32_t femu_vector_limit(FemuCtrl *n);
void femu_sriov_exit_pf(FemuCtrl *n);
void femu_sriov_inherit_vf(FemuCtrl *vf, FemuCtrl *pf);
void femu_sriov_detach_vf(FemuCtrl *vf);
FemuSriovSecState *femu_sriov_vf_sec(FemuCtrl *vf);
uint16_t femu_sriov_identify_pri_cap(FemuCtrl *n, NvmeCmd *cmd);
uint16_t femu_sriov_identify_sec_list(FemuCtrl *n, NvmeCmd *cmd);
uint16_t femu_sriov_virt_mgmt(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);

#endif
