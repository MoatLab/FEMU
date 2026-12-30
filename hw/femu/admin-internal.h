/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef ADMIN_INTERNAL_H
#define ADMIN_INTERNAL_H


/* Asynchronous events and changed namespace notices */
void nvme_ns_changed(FemuCtrl *n, uint32_t nsid, bool notify);
uint16_t nvme_changed_ns_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                             uint64_t off, bool rae);

/* Namespace lifecycle, attachment and format */
uint16_t nvme_format(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_ns_mgmt(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t nvme_ns_attachment(FemuCtrl *n, NvmeCmd *cmd);

/* Sanitize execution, admission and status logs */
uint16_t nvme_sanitize(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_sanitize_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                           uint64_t off, bool rae);
uint16_t nvme_sanns_list_log(FemuCtrl *n, NvmeCmd *cmd,
                             uint32_t buf_len, uint64_t off);
bool nvme_sanitize_allows(NvmeCmd *cmd);
uint16_t nvme_sanns_admin_check(FemuCtrl *n, NvmeCmd *cmd);

/* Command lockdown and Security Send and Receive */
bool nvme_locked_out(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_lockdown(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_lockdown_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                           uint64_t off);
uint16_t nvme_security(FemuCtrl *n, NvmeCmd *cmd, bool send);

uint16_t nvme_del_sq(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_create_sq(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_del_cq(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_create_cq(FemuCtrl *n, NvmeCmd *cmd);

#define NVME_IDENTIFY_DATA_SIZE 4096

typedef struct NvmeOcpValFeat {
    uint8_t fid;
    uint8_t shift;          /* of the value in Set Features CDW11 */
    uint32_t mask;          /* of the value, after the shift */
    uint32_t def;
} NvmeOcpValFeat;

static inline bool nvme_csi_has_nvm_support(NvmeNamespace *ns)
{
    switch (ns->csi) {
    case NVME_CSI_NVM:
    case NVME_CSI_ZONED:
        return true;
    }

    return false;
}

const NvmeOcpValFeat *nvme_ocp_val_feat(uint8_t fid);
bool nvme_ocp_subsys_fid(uint8_t fid);
uint32_t nvme_ocp_val_def(FemuCtrl *n, const NvmeOcpValFeat *f);
uint16_t nvme_ocp_val_set(FemuCtrl *n, const NvmeOcpValFeat *f, uint32_t dw11,
                          bool save);
uint32_t nvme_feat_cap(FemuCtrl *n, uint8_t fid);
bool nvme_feat_uses_nsid(FemuCtrl *n, uint8_t fid);
bool nvme_feature_uidx_ok(FemuCtrl *n, NvmeCmd *cmd, uint8_t fid);
uint16_t nvme_hmb_set(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_hmb_get(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe, bool current);
uint16_t nvme_rpt_empty_id_struct(FemuCtrl *n, NvmeCmd *cmd);
bool nvme_csi_supported(FemuCtrl *n, uint8_t csi);
uint16_t nvme_identify(FemuCtrl *n, NvmeCmd *cmd);
uint16_t nvme_get_feature_fdp(FemuCtrl *n, uint32_t dw11, bool dflt,
                              uint32_t *result);
uint16_t nvme_get_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t nvme_set_feature(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t nvme_fw_log_info(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                          uint64_t off, bool rae);
uint16_t nvme_error_log_info(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                             uint64_t off, bool rae);
uint16_t nvme_fid_effects(FemuCtrl *n, NvmeCmd *cmd, uint8_t csi,
                          uint32_t buf_len, uint64_t off);
uint16_t nvme_mi_effects(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                         uint64_t off);
uint16_t nvme_supported_log_pages(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                                  uint64_t off);
uint16_t nvme_femu_stats_info(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                              uint64_t off);
bool nvme_ocp_nsid_ok(NvmeCmd *cmd);
uint16_t nvme_ocp_smart_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                            uint64_t off);
uint16_t nvme_ocp_hwcomp_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                             uint64_t off);
uint16_t nvme_ocp_devcap_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                             uint64_t off);
uint16_t nvme_ocp_erec_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                           uint64_t off);
uint16_t nvme_ocp_fwact_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                            uint64_t off);
uint16_t nvme_ocp_unsupp_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                             uint64_t off);
uint16_t nvme_ocp_tcg_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                          uint64_t off);
uint16_t nvme_ocp_tstr_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                           uint64_t off);
uint16_t nvme_telemetry_log(FemuCtrl *n, NvmeCmd *cmd, uint8_t lid,
                            uint32_t buf_len, uint64_t off, bool rae);
uint16_t nvme_smart_info(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
                         uint64_t off, bool rae);
uint16_t nvme_endgrp_info(FemuCtrl *n, uint32_t buf_len, uint64_t off,
                          NvmeCmd *cmd);
uint16_t nvme_rotational_log(FemuCtrl *n, uint32_t buf_len, uint64_t off,
                             NvmeCmd *cmd);
uint16_t nvme_fdp_confs(FemuCtrl *n, uint32_t endgrpid, uint32_t buf_len,
                        uint64_t off, NvmeCmd *cmd);
uint16_t nvme_fdp_ruh_usage(FemuCtrl *n, uint32_t endgrpid, uint32_t buf_len,
                            uint64_t off, NvmeCmd *cmd);
uint16_t nvme_fdp_stats(FemuCtrl *n, uint32_t endgrpid, uint32_t buf_len,
                        uint64_t off, NvmeCmd *cmd);
uint16_t nvme_fdp_events(FemuCtrl *n, uint32_t endgrpid, uint32_t buf_len,
                         uint64_t off, NvmeCmd *cmd);
uint16_t nvme_cmd_effects(FemuCtrl *n, NvmeCmd *cmd, uint8_t csi,
                          uint32_t buf_len, uint64_t off);
uint16_t nvme_dev_self_test(FemuCtrl *n, NvmeCmd *cmd);

#endif /* ADMIN_INTERNAL_H */
