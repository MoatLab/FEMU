/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Command lockdown and Security Send and Receive */
#include "qemu/osdep.h"
#include "nvme.h"
#include "nvme-opal.h"
#include "admin-internal.h"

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
bool nvme_locked_out(FemuCtrl *n, NvmeCmd *cmd)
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
uint16_t nvme_lockdown(FemuCtrl *n, NvmeCmd *cmd)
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
uint16_t nvme_lockdown_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t buf_len,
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
uint16_t nvme_security(FemuCtrl *n, NvmeCmd *cmd, bool send)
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
