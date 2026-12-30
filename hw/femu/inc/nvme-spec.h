/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * NVMe specification wire protocol definitions (registers, opcodes,
 * SQE/CQE/SGL, Identify, Log Pages, Features, FDP, ZNS, KV, MI).
 *
 * Tier 1 header: pure C11 standard types only (no QEMU/GLib deps).
 */

#ifndef FEMU_INC_NVME_SPEC_H
#define FEMU_INC_NVME_SPEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef QEMU_PACKED
#define QEMU_PACKED __attribute__((packed))
#endif
#ifndef QEMU_BUILD_BUG_ON
#define QEMU_BUILD_BUG_ON(x) _Static_assert(!(x), #x)
#endif

typedef struct NvmeBar {
    uint64_t    cap;
    uint32_t    vs;
    uint32_t    intms;
    uint32_t    intmc;
    uint32_t    cc;
    uint32_t    rsvd1;
    uint32_t    csts;
    uint32_t    nssrc;
    uint32_t    aqa;
    uint64_t    asq;
    uint64_t    acq;
    uint32_t    cmbloc;
    uint32_t    cmbsz;
} NvmeBar;

enum NvmeCapShift {
    CAP_MQES_SHIFT      = 0,
    CAP_CQR_SHIFT       = 16,
    CAP_AMS_SHIFT       = 17,
    CAP_TO_SHIFT        = 24,
    CAP_DSTRD_SHIFT     = 32,
    CAP_NSSRS_SHIFT     = 36,
    CAP_CSS_SHIFT       = 37,
    CAP_OC_SHIFT        = 44,
    CAP_MPSMIN_SHIFT    = 48,
    CAP_MPSMAX_SHIFT    = 52,
    CAP_CRMS_SHIFT      = 59,
};

enum NvmeCapMask {
    CAP_MQES_MASK      = 0xffff,
    CAP_CQR_MASK       = 0x1,
    CAP_AMS_MASK       = 0x3,
    CAP_TO_MASK        = 0xff,
    CAP_DSTRD_MASK     = 0xf,
    CAP_NSSRS_MASK     = 0x1,
    CAP_CSS_MASK       = 0xff,
    CAP_OC_MASK        = 0x1,
    CAP_MPSMIN_MASK    = 0xf,
    CAP_MPSMAX_MASK    = 0xf,
    CAP_CRMS_MASK      = 0x3,
};

#define NVME_MAX_QS PCI_MSIX_FLAGS_QSIZE
#define NVME_MAX_QUEUE_ENTRIES  0xffff
#define NVME_MAX_STRIDE         12
#define NVME_MAX_NUM_NAMESPACES 256
#define NVME_MAX_QUEUE_ES       0xf
#define NVME_MIN_CQUEUE_ES      0x4
#define NVME_MIN_SQUEUE_ES      0x6
#define NVME_SPARE_THRESHOLD    20
#define NVME_TEMPERATURE        0x143
#define NVME_TEMPERATURE_WARNING  0x157     /* 70 C */
#define NVME_TEMPERATURE_CRITICAL 0x175     /* 100 C */
/* Temperature Threshold feature, CDW11: sensor and over (0) or under (1) */
#define NVME_TEMP_TMPSEL(dw11)  (((dw11) >> 16) & 0xf)
#define NVME_TEMP_THSEL(dw11)   (((dw11) >> 20) & 0x3)
#define NVME_ABORT_MARKED       (1u << 16)
/* queued when a Sanitize Namespace of its namespace started */
#define NVME_SANNS_MARKED       (1u << 17)

#define NVME_CAP_MQES(cap)  (((cap) >> CAP_MQES_SHIFT)   & CAP_MQES_MASK)
#define NVME_CAP_CQR(cap)   (((cap) >> CAP_CQR_SHIFT)    & CAP_CQR_MASK)
#define NVME_CAP_AMS(cap)   (((cap) >> CAP_AMS_SHIFT)    & CAP_AMS_MASK)
#define NVME_CAP_TO(cap)    (((cap) >> CAP_TO_SHIFT)     & CAP_TO_MASK)
#define NVME_CAP_DSTRD(cap) (((cap) >> CAP_DSTRD_SHIFT)  & CAP_DSTRD_MASK)
#define NVME_CAP_NSSRS(cap) (((cap) >> CAP_NSSRS_SHIFT)  & CAP_NSSRS_MASK)
#define NVME_CAP_CSS(cap)   (((cap) >> CAP_CSS_SHIFT)    & CAP_CSS_MASK)
#define NVME_CAP_OC12(cap)  (((cap) >> CAP_OC_SHIFT)     & CAP_OC_MASK)
#define NVME_CAP_MPSMIN(cap)(((cap) >> CAP_MPSMIN_SHIFT) & CAP_MPSMIN_MASK)
#define NVME_CAP_MPSMAX(cap)(((cap) >> CAP_MPSMAX_SHIFT) & CAP_MPSMAX_MASK)
#define NVME_CAP_CRMS(cap)  (((cap) >> CAP_CRMS_SHIFT)   & CAP_CRMS_MASK)

#define NVME_CAP_SET_MQES(cap, val)   (cap |= (uint64_t)(val & CAP_MQES_MASK)  \
                                                           << CAP_MQES_SHIFT)
#define NVME_CAP_SET_CQR(cap, val)    (cap |= (uint64_t)(val & CAP_CQR_MASK)   \
                                                           << CAP_CQR_SHIFT)
#define NVME_CAP_SET_AMS(cap, val)    (cap |= (uint64_t)(val & CAP_AMS_MASK)   \
                                                           << CAP_AMS_SHIFT)
#define NVME_CAP_SET_TO(cap, val)     (cap |= (uint64_t)(val & CAP_TO_MASK)    \
                                                           << CAP_TO_SHIFT)
#define NVME_CAP_SET_DSTRD(cap, val)  (cap |= (uint64_t)(val & CAP_DSTRD_MASK) \
                                                           << CAP_DSTRD_SHIFT)
#define NVME_CAP_SET_NSSRS(cap, val)  (cap |= (uint64_t)(val & CAP_NSSRS_MASK) \
                                                           << CAP_NSSRS_SHIFT)
#define NVME_CAP_SET_CSS(cap, val)    (cap |= (uint64_t)(val & CAP_CSS_MASK)   \
                                                           << CAP_CSS_SHIFT)
#define NVME_CAP_SET_OC(cap, val)   (cap |= (uint64_t)(val & CAP_OC_MASK)\
                                                            << CAP_OC_SHIFT)
#define NVME_CAP_SET_MPSMIN(cap, val) (cap |= (uint64_t)(val & CAP_MPSMIN_MASK)\
                                                           << CAP_MPSMIN_SHIFT)
#define NVME_CAP_SET_MPSMAX(cap, val) (cap |= (uint64_t)(val & CAP_MPSMAX_MASK)\
                                                            << CAP_MPSMAX_SHIFT)
#define NVME_CAP_SET_CRMS(cap, val)   (cap |= (uint64_t)(val & CAP_CRMS_MASK) \
                                                            << CAP_CRMS_SHIFT)

/* CAP.CRMS: Controller Ready With Media Support */
#define NVME_CAP_CRMS_CRWMS     0x1

/* Controller Ready Timeouts register */
#define NVME_REG_CRTO           0x68
enum NvmeCsi {
    NVME_CSI_NVM                = 0x00,
    NVME_CSI_KV                 = 0x01,
    NVME_CSI_ZONED              = 0x02,
    NVME_CSI_SLM                = 0x03,     /* Subsystem Local Memory */
    NVME_CSI_CP                 = 0x04,     /* Computational Programs */
    /* not a CSI: CC.CSS enables no I/O command set (nvme_log_csi()) */
    NVME_CSI_NONE               = 0xff,
};

enum NvmeCapCss {
    NVME_CAP_CSS_NVM        = 1 << 0,
    NVME_CAP_CSS_CSI_SUPP   = 1 << 6,
    NVME_CAP_CSS_ADMIN_ONLY = 1 << 7,
};

enum NvmeCcShift {
    CC_EN_SHIFT     = 0,
    CC_CSS_SHIFT    = 4,
    CC_MPS_SHIFT    = 7,
    CC_AMS_SHIFT    = 11,
    CC_SHN_SHIFT    = 14,
    CC_IOSQES_SHIFT = 16,
    CC_IOCQES_SHIFT = 20,
};

enum NvmeCcMask {
    CC_EN_MASK      = 0x1,
    CC_CSS_MASK     = 0x7,
    CC_MPS_MASK     = 0xf,
    CC_AMS_MASK     = 0x7,
    CC_SHN_MASK     = 0x3,
    CC_IOSQES_MASK  = 0xf,
    CC_IOCQES_MASK  = 0xf,
};

#define NVME_CC_EN(cc)     ((cc >> CC_EN_SHIFT)     & CC_EN_MASK)
#define NVME_CC_CSS(cc)    ((cc >> CC_CSS_SHIFT)    & CC_CSS_MASK)
#define NVME_CC_MPS(cc)    ((cc >> CC_MPS_SHIFT)    & CC_MPS_MASK)
#define NVME_CC_AMS(cc)    ((cc >> CC_AMS_SHIFT)    & CC_AMS_MASK)
#define NVME_CC_SHN(cc)    ((cc >> CC_SHN_SHIFT)    & CC_SHN_MASK)
#define NVME_CC_IOSQES(cc) ((cc >> CC_IOSQES_SHIFT) & CC_IOSQES_MASK)
#define NVME_CC_IOCQES(cc) ((cc >> CC_IOCQES_SHIFT) & CC_IOCQES_MASK)

enum NvmeCcCss {
    NVME_CC_CSS_NVM        = 0x0,
    NVME_CC_CSS_CSI        = 0x6,
    NVME_CC_CSS_ADMIN_ONLY = 0x7,
};

enum NvmeCstsShift {
    CSTS_RDY_SHIFT      = 0,
    CSTS_CFS_SHIFT      = 1,
    CSTS_SHST_SHIFT     = 2,
    CSTS_NSSRO_SHIFT    = 4,
};

enum NvmeCstsMask {
    CSTS_RDY_MASK   = 0x1,
    CSTS_CFS_MASK   = 0x1,
    CSTS_SHST_MASK  = 0x3,
    CSTS_NSSRO_MASK = 0x1,
};

enum NvmeCsts {
    NVME_CSTS_READY         = 1 << CSTS_RDY_SHIFT,
    NVME_CSTS_FAILED        = 1 << CSTS_CFS_SHIFT,
    NVME_CSTS_SHST_NORMAL   = 0 << CSTS_SHST_SHIFT,
    NVME_CSTS_SHST_PROGRESS = 1 << CSTS_SHST_SHIFT,
    NVME_CSTS_SHST_COMPLETE = 2 << CSTS_SHST_SHIFT,
    NVME_CSTS_NSSRO         = 1 << CSTS_NSSRO_SHIFT,
};

#define NVME_CSTS_RDY(csts)     ((csts >> CSTS_RDY_SHIFT)   & CSTS_RDY_MASK)
#define NVME_CSTS_CFS(csts)     ((csts >> CSTS_CFS_SHIFT)   & CSTS_CFS_MASK)
#define NVME_CSTS_SHST(csts)    ((csts >> CSTS_SHST_SHIFT)  & CSTS_SHST_MASK)
#define NVME_CSTS_NSSRO(csts)   ((csts >> CSTS_NSSRO_SHIFT) & CSTS_NSSRO_MASK)

enum NvmeAqaShift {
    AQA_ASQS_SHIFT  = 0,
    AQA_ACQS_SHIFT  = 16,
};

enum NvmeAqaMask {
    AQA_ASQS_MASK   = 0xfff,
    AQA_ACQS_MASK   = 0xfff,
};

#define NVME_AQA_ASQS(aqa) ((aqa >> AQA_ASQS_SHIFT) & AQA_ASQS_MASK)
#define NVME_AQA_ACQS(aqa) ((aqa >> AQA_ACQS_SHIFT) & AQA_ACQS_MASK)

enum NvmeCmblocShift {
    CMBLOC_BIR_SHIFT  = 0,
    CMBLOC_OFST_SHIFT = 12,
};

enum NvmeCmblocMask {
    CMBLOC_BIR_MASK  = 0x7,
    CMBLOC_OFST_MASK = 0xfffff,
};

#define NVME_CMBLOC_BIR(cmbloc) ((cmbloc >> CMBLOC_BIR_SHIFT)  & CMBLOC_BIR_MASK)
#define NVME_CMBLOC_OFST(cmbloc)((cmbloc >> CMBLOC_OFST_SHIFT) & CMBLOC_OFST_MASK)

#define NVME_CMBLOC_SET_BIR(cmbloc, val)   (cmbloc |= (uint64_t)(val & CMBLOC_BIR_MASK)  \
                                                                   << CMBLOC_BIR_SHIFT)
#define NVME_CMBLOC_SET_OFST(cmbloc, val) \
    (cmbloc |= (uint64_t)(val & CMBLOC_OFST_MASK) << CMBLOC_OFST_SHIFT)
enum NvmeCmbszShift {
    CMBSZ_SQS_SHIFT   = 0,
    CMBSZ_CQS_SHIFT   = 1,
    CMBSZ_LISTS_SHIFT = 2,
    CMBSZ_RDS_SHIFT   = 3,
    CMBSZ_WDS_SHIFT   = 4,
    CMBSZ_SZU_SHIFT   = 8,
    CMBSZ_SZ_SHIFT    = 12,
};

enum NvmeCmbszMask {
    CMBSZ_SQS_MASK   = 0x1,
    CMBSZ_CQS_MASK   = 0x1,
    CMBSZ_LISTS_MASK = 0x1,
    CMBSZ_RDS_MASK   = 0x1,
    CMBSZ_WDS_MASK   = 0x1,
    CMBSZ_SZU_MASK   = 0xf,
    CMBSZ_SZ_MASK    = 0xfffff,
};

#define NVME_CMBSZ_SQS(cmbsz)  ((cmbsz >> CMBSZ_SQS_SHIFT)   & CMBSZ_SQS_MASK)
#define NVME_CMBSZ_CQS(cmbsz)  ((cmbsz >> CMBSZ_CQS_SHIFT)   & CMBSZ_CQS_MASK)
#define NVME_CMBSZ_LISTS(cmbsz)((cmbsz >> CMBSZ_LISTS_SHIFT) & CMBSZ_LISTS_MASK)
#define NVME_CMBSZ_RDS(cmbsz)  ((cmbsz >> CMBSZ_RDS_SHIFT)   & CMBSZ_RDS_MASK)
#define NVME_CMBSZ_WDS(cmbsz)  ((cmbsz >> CMBSZ_WDS_SHIFT)   & CMBSZ_WDS_MASK)
#define NVME_CMBSZ_SZU(cmbsz)  ((cmbsz >> CMBSZ_SZU_SHIFT)   & CMBSZ_SZU_MASK)
#define NVME_CMBSZ_SZ(cmbsz)   ((cmbsz >> CMBSZ_SZ_SHIFT)    & CMBSZ_SZ_MASK)

#define NVME_CMBSZ_SET_SQS(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_SQS_MASK)  \
                                                                << CMBSZ_SQS_SHIFT)
#define NVME_CMBSZ_SET_CQS(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_CQS_MASK)  \
                                                                 << CMBSZ_CQS_SHIFT)
#define NVME_CMBSZ_SET_LISTS(cmbsz, val) (cmbsz |= (uint64_t)(val & CMBSZ_LISTS_MASK)  \
                                                                << CMBSZ_LISTS_SHIFT)
#define NVME_CMBSZ_SET_RDS(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_RDS_MASK)  \
                                                                << CMBSZ_RDS_SHIFT)
#define NVME_CMBSZ_SET_WDS(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_WDS_MASK)  \
                                                                << CMBSZ_WDS_SHIFT)
#define NVME_CMBSZ_SET_SZU(cmbsz, val)   (cmbsz |= (uint64_t)(val & CMBSZ_SZU_MASK)  \
                                                                << CMBSZ_SZU_SHIFT)
#define NVME_CMBSZ_SET_SZ(cmbsz, val)    (cmbsz |= (uint64_t)(val & CMBSZ_SZ_MASK)  \
                                                                << CMBSZ_SZ_SHIFT)

#define NVME_CMBSZ_GETSIZE(cmbsz) \
    (NVME_CMBSZ_SZ(cmbsz) * (1 << (12 + 4 * NVME_CMBSZ_SZU(cmbsz))))

typedef struct QEMU_PACKED NvmeSglDescriptor {
    uint64_t addr;
    uint32_t len;
    uint8_t  rsvd[3];
    uint8_t  type;
} NvmeSglDescriptor;

#define NVME_SGL_TYPE(type)     ((type >> 4) & 0xf)
#define NVME_SGL_SUBTYPE(type)  (type & 0xf)

enum NvmeSglDescriptorType {
    NVME_SGL_DESCR_TYPE_DATA_BLOCK       = 0x0,
    NVME_SGL_DESCR_TYPE_BIT_BUCKET       = 0x1,
    NVME_SGL_DESCR_TYPE_SEGMENT          = 0x2,
    NVME_SGL_DESCR_TYPE_LAST_SEGMENT     = 0x3,
    NVME_SGL_DESCR_TYPE_KEYED_DATA_BLOCK = 0x4,
    NVME_SGL_DESCR_TYPE_VENDOR_SPECIFIC  = 0xf,
};

typedef union NvmeCmdDptr {
    struct {
        uint64_t    prp1;
        uint64_t    prp2;
    };

    NvmeSglDescriptor sgl;
} NvmeCmdDptr;

enum NvmePsdt {
    NVME_PSDT_PRP                 = 0x0,
    NVME_PSDT_SGL_MPTR_CONTIGUOUS = 0x1,
    NVME_PSDT_SGL_MPTR_SGL        = 0x2,
};

typedef struct NvmeCmd {
    uint16_t    opcode:8;
    uint16_t    fuse:2;
    uint16_t    res1:4;
    uint16_t    psdt:2;
    uint16_t    cid;
    uint32_t    nsid;
    uint64_t    res2;
    uint64_t    mptr;
    NvmeCmdDptr dptr;
    uint32_t    cdw10;
    uint32_t    cdw11;
    uint32_t    cdw12;
    uint32_t    cdw13;
    uint32_t    cdw14;
    uint32_t    cdw15;
} NvmeCmd;

#define NVME_CMD_FLAGS_FUSE(flags) (flags & 0x3)
#define NVME_CMD_FLAGS_PSDT(flags) ((flags >> 6) & 0x3)

enum NvmeAdminCommands {
    NVME_ADM_CMD_DELETE_SQ      = 0x00,
    NVME_ADM_CMD_CREATE_SQ      = 0x01,
    NVME_ADM_CMD_GET_LOG_PAGE   = 0x02,
    NVME_ADM_CMD_DELETE_CQ      = 0x04,
    NVME_ADM_CMD_CREATE_CQ      = 0x05,
    NVME_ADM_CMD_NS_MGMT        = 0x0d,
    NVME_ADM_CMD_NS_ATTACHMENT  = 0x15,
    NVME_ADM_CMD_DIRECTIVE_SEND = 0x19,
    NVME_ADM_CMD_DIRECTIVE_RECV = 0x1a,
    NVME_ADM_CMD_VIRT_MGMT      = 0x1c,
    NVME_ADM_CMD_MI_SEND        = 0x1d,
    NVME_ADM_CMD_MI_RECV        = 0x1e,
    NVME_ADM_CMD_IDENTIFY       = 0x06,
    NVME_ADM_CMD_ABORT          = 0x08,
    NVME_ADM_CMD_SET_FEATURES   = 0x09,
    NVME_ADM_CMD_GET_FEATURES   = 0x0a,
    NVME_ADM_CMD_ASYNC_EV_REQ   = 0x0c,
    NVME_ADM_CMD_ACTIVATE_FW    = 0x10,
    NVME_ADM_CMD_DOWNLOAD_FW    = 0x11,
    NVME_ADM_CMD_DEV_SELF_TEST  = 0x14,
    NVME_ADM_CMD_LOCKDOWN       = 0x24,
    NVME_ADM_CMD_SANITIZE       = 0x84,
    NVME_ADM_CMD_SANITIZE_NS    = 0x8c,   /* sanitize_ns=on */
    NVME_ADM_CMD_GET_LBA_STATUS = 0x86,
    NVME_ADM_CMD_FORMAT_NVM     = 0x80,
    NVME_ADM_CMD_SECURITY_SEND  = 0x81,
    NVME_ADM_CMD_SECURITY_RECV  = 0x82,
    NVME_ADM_CMD_SET_DB_MEMORY  = 0x7c,
    NVME_ADM_CMD_FEMU_DEBUG     = 0xee,
    NVME_ADM_CMD_FEMU_FLIP      = 0xef,
};

enum NvmeIoCommands {
    NVME_CMD_FLUSH              = 0x00,
    NVME_CMD_WRITE              = 0x01,
    NVME_CMD_READ               = 0x02,
    NVME_CMD_WRITE_UNCOR        = 0x04,
    NVME_CMD_COMPARE            = 0x05,
    NVME_CMD_WRITE_ZEROES       = 0x08,
    NVME_CMD_DSM                = 0x09,
    NVME_CMD_VERIFY             = 0x0c,
    NVME_CMD_IO_MGMT_RECV       = 0x12,
    NVME_CMD_CANCEL             = 0x18,
    NVME_CMD_COPY               = 0x19,
    NVME_CMD_IO_MGMT_SEND       = 0x1d,
    NVME_CMD_RESV_REGISTER      = 0x0d,
    NVME_CMD_RESV_REPORT        = 0x0e,
    NVME_CMD_RESV_ACQUIRE       = 0x11,
    NVME_CMD_RESV_RELEASE       = 0x15,
    NVME_CMD_ZONE_MGMT_SEND     = 0x79,
    NVME_CMD_ZONE_MGMT_RECV     = 0x7a,
    NVME_CMD_ZONE_APPEND        = 0x7d,
};

/* NVMe-KV 1.3 Figure 5: opcodes for the Key Value Command Set */
enum NvmeKvOpcode {
    NVME_KV_CMD_STORE           = 0x01,
    NVME_KV_CMD_RETRIEVE        = 0x02,
    NVME_KV_CMD_LIST            = 0x06,
    NVME_KV_CMD_DELETE          = 0x10,
    NVME_KV_CMD_EXIST           = 0x14,
    NVME_CMD_OC_ERASE           = 0x90,
    NVME_CMD_OC_WRITE           = 0x91,
    NVME_CMD_OC_READ            = 0x92,
};

typedef struct NvmeDeleteQ {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    rsvd1[9];
    uint16_t    qid;
    uint16_t    rsvd10;
    uint32_t    rsvd11[5];
} NvmeDeleteQ;

typedef struct NvmeCreateCq {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    rsvd1[5];
    uint64_t    prp1;
    uint64_t    rsvd8;
    uint16_t    cqid;
    uint16_t    qsize;
    uint16_t    cq_flags;
    uint16_t    irq_vector;
    uint32_t    rsvd12[4];
} NvmeCreateCq;

#define NVME_CQ_FLAGS_PC(cq_flags)  (cq_flags & 0x1)
#define NVME_CQ_FLAGS_IEN(cq_flags) ((cq_flags >> 1) & 0x1)

typedef struct NvmeCreateSq {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    rsvd1[5];
    uint64_t    prp1;
    uint64_t    rsvd8;
    uint16_t    sqid;
    uint16_t    qsize;
    uint16_t    sq_flags;
    uint16_t    cqid;
    uint32_t    rsvd12[4];
} NvmeCreateSq;

#define NVME_SQ_FLAGS_PC(sq_flags)      (sq_flags & 0x1)
#define NVME_SQ_FLAGS_QPRIO(sq_flags)   ((sq_flags >> 1) & 0x3)

enum NvmeQueueFlags {
    NVME_Q_PC           = 1,
    NVME_Q_PRIO_URGENT  = 0,
    NVME_Q_PRIO_HIGH    = 1,
    NVME_Q_PRIO_NORMAL  = 2,
    NVME_Q_PRIO_LOW     = 3,
};

typedef struct NvmeIdentity {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    nsid;
    uint64_t    rsvd2[2];
    uint64_t    prp1;
    uint64_t    prp2;
    uint32_t    cns;
    uint16_t    nvmsetid;
    uint8_t     rsvd11;
    uint8_t     csi;
    uint32_t    rsvd12[4];
} NvmeIdentify;

typedef struct QEMU_PACKED NvmeRwCmd {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    nsid;
    uint32_t    cdw2;
    uint32_t    cdw3;
    uint64_t    mptr;
    uint64_t    prp1;
    uint64_t    prp2;
    uint64_t    slba;
    uint16_t    nlb;
    uint16_t    control;
    uint8_t     dsmgmt;
    uint8_t     rsvd;
    uint16_t    dspec;
    uint32_t    reftag;
    uint16_t    apptag;
    uint16_t    appmask;
} NvmeRwCmd;

enum {
    NVME_RW_LR                  = 1 << 15,
    NVME_RW_FUA                 = 1 << 14,
    NVME_WZ_DEAC                = 1 << 9,
    NVME_RW_DSM_FREQ_UNSPEC     = 0,
    NVME_RW_DSM_FREQ_TYPICAL    = 1,
    NVME_RW_DSM_FREQ_RARE       = 2,
    NVME_RW_DSM_FREQ_READS      = 3,
    NVME_RW_DSM_FREQ_WRITES     = 4,
    NVME_RW_DSM_FREQ_RW         = 5,
    NVME_RW_DSM_FREQ_ONCE       = 6,
    NVME_RW_DSM_FREQ_PREFETCH   = 7,
    NVME_RW_DSM_FREQ_TEMP       = 8,
    NVME_RW_DSM_LATENCY_NONE    = 0 << 4,
    NVME_RW_DSM_LATENCY_IDLE    = 1 << 4,
    NVME_RW_DSM_LATENCY_NORM    = 2 << 4,
    NVME_RW_DSM_LATENCY_LOW     = 3 << 4,
    NVME_RW_DSM_SEQ_REQ         = 1 << 6,
    NVME_RW_DSM_COMPRESSED      = 1 << 7,
    NVME_RW_PRINFO_PRACT        = 1 << 13,
    NVME_RW_PRINFO_PRCHK_GUARD  = 1 << 12,
    NVME_RW_PRINFO_PRCHK_APP    = 1 << 11,
    NVME_RW_PRINFO_PRCHK_REF    = 1 << 10,
};

typedef struct NvmeDsmCmd {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    nsid;
    uint64_t    rsvd2[2];
    uint64_t    prp1;
    uint64_t    prp2;
    uint32_t    nr;
    uint32_t    attributes;
    uint32_t    rsvd12[4];
} NvmeDsmCmd;

enum {
    NVME_DSMGMT_IDR = 1 << 0,
    NVME_DSMGMT_IDW = 1 << 1,
    NVME_DSMGMT_AD  = 1 << 2,
};

/* Copy source range, descriptor format 0 (NVM 1.2, Figure 39) */
typedef struct QEMU_PACKED NvmeCopyRange {
    uint32_t    snsid;          /* format 2; reserved in format 0 */
    uint8_t     rsvd4[4];
    uint64_t    slba;
    uint16_t    nlb;            /* 0's based */
    uint8_t     rsvd18[6];
    uint32_t    eilbrt;
    uint16_t    elbat;
    uint16_t    elbatm;
} NvmeCopyRange;

/* a Copy source range of descriptor format 4h (SLM 1.2, Figure 11) */
typedef struct QEMU_PACKED NvmeSlmCopyRange {
    uint32_t    snsid;
    uint8_t     rsvd4[4];
    uint64_t    saddr;
    uint32_t    nbyte;
    uint8_t     rsvd20[2];
    uint16_t    sopt;           /* bit 15: Fast Copy Only */
    uint8_t     rsvd24[8];
} NvmeSlmCopyRange;

/* the Copy limits every block namespace reports */
#define FEMU_COPY_MSSRL     128
#define FEMU_COPY_MCL       1024
#define FEMU_COPY_MSRC      127

typedef struct NvmeDsmRange {
    uint32_t    cattr;
    uint32_t    nlb;
    uint64_t    slba;
} NvmeDsmRange;

bool nvme_dsm_next(const NvmeDsmRange *ranges, int count, int *index,
                   uint64_t *slba, uint64_t *nlb);

enum NvmeAsyncEventRequest {
    NVME_AER_TYPE_ERROR                     = 0,
    NVME_AER_TYPE_SMART                     = 1,
    NVME_AER_TYPE_NOTICE                    = 2,
    NVME_AER_TYPE_IO_SPECIFIC               = 6,
    NVME_AER_TYPE_VENDOR_SPECIFIC           = 7,
    NVME_AER_INFO_ERR_INVALID_SQ            = 0,
    NVME_AER_INFO_ERR_INVALID_DB            = 1,
    NVME_AER_INFO_ERR_DIAG_FAIL             = 2,
    NVME_AER_INFO_ERR_PERS_INTERNAL_ERR     = 3,
    NVME_AER_INFO_ERR_TRANS_INTERNAL_ERR    = 4,
    NVME_AER_INFO_ERR_FW_IMG_LOAD_ERR       = 5,
    NVME_AER_INFO_SMART_RELIABILITY         = 0,
    NVME_AER_INFO_SMART_TEMP_THRESH         = 1,
    /* ZNS: a zone descriptor changed for a reason the host did not cause */
    NVME_AER_INFO_NOTICE_ZONE_DESCR_CHANGED = 0xef,
    NVME_AER_INFO_SMART_SPARE_THRESH        = 2,
};

typedef struct NvmeAerResult {
    uint8_t event_type;
    uint8_t event_info;
    uint8_t log_page;
    uint8_t resv;
} NvmeAerResult;

typedef struct NvmeCqe {
    union {
        struct {
            uint32_t    result;
            uint32_t    rsvd;
        } n;
        uint64_t res64;
    };
    uint16_t    sq_head;
    uint16_t    sq_id;
    uint16_t    cid;
    uint16_t    status;
} NvmeCqe;

/* Preserve wire byte order when publishing both fields in one native store. */
static inline uint32_t nvme_cqe_dw3(uint16_t cid_le, uint16_t status_le)
{
    const uint16_t fields[2] = { cid_le, status_le };
    uint32_t word;

    memcpy(&word, fields, sizeof(word));
    return word;
}

enum NvmeStatusCodes {
    NVME_SUCCESS                = 0x0000,
    NVME_INVALID_OPCODE         = 0x0001,
    NVME_INVALID_FIELD          = 0x0002,
    NVME_CID_CONFLICT           = 0x0003,
    NVME_DATA_TRAS_ERROR        = 0x0004,
    NVME_POWER_LOSS_ABORT       = 0x0005,
    NVME_INTERNAL_DEV_ERROR     = 0x0006,
    NVME_CMD_ABORT_REQ          = 0x0007,
    NVME_CMD_ABORT_SQ_DEL       = 0x0008,
    NVME_CMD_ABORT_FAILED_FUSE  = 0x0009,
    NVME_CMD_ABORT_MISSING_FUSE = 0x000a,
    NVME_INVALID_NSID           = 0x000b,
    NVME_CMD_SEQ_ERROR          = 0x000c,
    NVME_SANITIZE_IN_PROGRESS   = 0x001d,
    NVME_NS_WRITE_PROTECTED     = 0x0020,
    NVME_CMD_INTERRUPTED        = 0x0021,
    NVME_SANITIZE_NS_IN_PROGRESS = 0x002c,
    NVME_HOSTID_INCONSISTENT    = 0x0018,   /* 64 and 128 bit at once */
    NVME_INVALID_SGL_SEG_DESCR  = 0x000d,
    NVME_INVALID_NUM_SGL_DESCRS = 0x000e,
    NVME_DATA_SGL_LEN_INVALID   = 0x000f,
    NVME_SGL_DESCR_TYPE_INVALID = 0x0011,
    NVME_INVALID_PRP_OFFSET     = 0x0013,
    NVME_ATOMIC_WRITE_UNIT_EXCEEDED = 0x0014,
    NVME_OPERATION_DENIED       = 0x0015,
    NVME_CMD_PROHIBITED         = 0x0023,   /* by Lockdown */
    NVME_INVALID_KEY_TAG        = 0x0025,   /* Key Per I/O */
    NVME_FDP_DISABLED           = 0x0029,
    NVME_INVALID_PHID_LIST      = 0x002a,
    NVME_IOCS_COMBINATION_REJECTED = 0x012b,
    NVME_INVALID_CMD_SET        = 0x012c,
    NVME_LBA_RANGE              = 0x0080,
    NVME_CAP_EXCEEDED           = 0x0081,
    NVME_NS_NOT_READY           = 0x0082,
    NVME_NS_RESV_CONFLICT       = 0x0083,
    NVME_CMD_SIZE_LIMIT         = 0x0183,
    NVME_NS_INCOMPATIBLE        = 0x0185,
    NVME_CMD_OVERLAP_IO_RANGE   = 0x0187,
    NVME_INVALID_CQID           = 0x0100,
    NVME_INVALID_QID            = 0x0101,
    NVME_MAX_QSIZE_EXCEEDED     = 0x0102,
    NVME_ACL_EXCEEDED           = 0x0103,
    NVME_RESERVED               = 0x0104,
    NVME_AER_LIMIT_EXCEEDED     = 0x0105,
    NVME_INVALID_FW_SLOT        = 0x0106,
    NVME_INVALID_FW_IMAGE       = 0x0107,
    NVME_INVALID_IRQ_VECTOR     = 0x0108,
    NVME_INVALID_LOG_ID         = 0x0109,
    NVME_NS_INSUFFICIENT_CAP    = 0x0115,
    NVME_NS_ID_UNAVAILABLE      = 0x0116,
    NVME_NS_ALREADY_ATTACHED    = 0x0118,
    NVME_NS_PRIVATE             = 0x0119,
    NVME_NS_NOT_ATTACHED        = 0x011a,
    NVME_NS_THIN_PROVISION      = 0x011b,
    NVME_CTRL_LIST_INVALID      = 0x011c,
    NVME_INVALID_CTRL_ID        = 0x011f,
    NVME_INVALID_NUM_RESOURCES  = 0x0121,
    NVME_INVALID_RESOURCE_ID    = 0x0122,
    NVME_ANA_GROUP_INVALID      = 0x0124,
    NVME_ANA_PERSISTENT_LOSS    = 0x0301,   /* path related */
    NVME_ANA_INACCESSIBLE       = 0x0302,
    NVME_ANA_CHANGE             = 0x0303,
    NVME_PROHIBIT_NOT_SUPPORTED = 0x0128,   /* Lockdown: not prohibitable */
    NVME_IOCS_NOT_SUPPORTED     = 0x0129,
    NVME_INVALID_FORMAT         = 0x010a,
    NVME_FW_REQ_RESET           = 0x010b,
    NVME_INVALID_QUEUE_DEL      = 0x010c,
    NVME_FID_NOT_SAVEABLE       = 0x010d,
    NVME_INVALID_POWER_LIMIT    = 0x013e,
    /* Figure 392; Figure 103 lists 3Ch for the same status */
    NVME_SANITIZE_NS_LIMIT      = 0x0112,
    /* Cancel: the CID names this Cancel (Figure 592) */
    NVME_CANCEL_INVALID_CID     = 0x0184,
    NVME_FEAT_NOT_CHANGEABLE    = 0x010e,
    NVME_FID_NOT_NSID_SPEC      = 0x010f,
    NVME_FW_REQ_SUSYSTEM_RESET  = 0x0110,
    NVME_FW_REQ_CLR             = 0x0111,
    NVME_FW_ACT_PROHIBITED      = 0x0113,
    NVME_FW_OVERLAP             = 0x0114,
    NVME_STREAM_RESOURCE_ALLOC_FAILED = 0x017f,
    NVME_CONFLICTING_ATTRS      = 0x0180,
    NVME_INVALID_PROT_INFO      = 0x0181,
    NVME_WRITE_TO_RO            = 0x0182,
    NVME_ZONE_BOUNDARY_ERROR    = 0x01b8,
    NVME_ZONE_FULL              = 0x01b9,
    NVME_ZONE_READ_ONLY         = 0x01ba,
    NVME_ZONE_OFFLINE           = 0x01bb,
    NVME_ZONE_INVALID_WRITE     = 0x01bc,
    NVME_ZONE_TOO_MANY_ACTIVE   = 0x01bd,
    NVME_ZONE_TOO_MANY_OPEN     = 0x01be,
    NVME_ZONE_INVAL_TRANSITION  = 0x01bf,
    NVME_INVALID_ZONE_OP        = 0x01b6,
    NVME_NOZRWA                 = 0x01b7,

    /* key-value command set */
    NVME_KV_FORMAT_IN_PROGRESS  = 0x0084,
    NVME_FORMAT_IN_PROGRESS     = 0x0084,
    NVME_KV_INVALID_VALUE_SIZE  = 0x0085,
    NVME_KV_INVALID_KEY_SIZE    = 0x0086,
    NVME_KV_KEY_NOT_EXIST       = 0x0087,
    NVME_KV_UNRECOVERED_ERROR   = 0x0088,
    NVME_KV_KEY_EXISTS          = 0x0089,
    NVME_INVALID_MEMORY_ADDRESS = 0x01C0,
    NVME_WRITE_FAULT            = 0x0280,
    NVME_UNRECOVERED_READ       = 0x0281,
    NVME_E2E_GUARD_ERROR        = 0x0282,
    NVME_E2E_APP_ERROR          = 0x0283,
    NVME_E2E_REF_ERROR          = 0x0284,
    NVME_CMP_FAILURE            = 0x0285,
    NVME_ACCESS_DENIED          = 0x0286,
    NVME_DULB                   = 0x0287,
    NVME_MORE                   = 0x2000,
    NVME_DNR                    = 0x4000,
    NVME_NO_COMPLETE            = 0xffff,
};

#define NVME_SET_CSI(vec, csi) (vec |= (uint8_t)(1 << (csi)))

typedef struct NvmeFwSlotInfoLog {
    uint8_t     afi;
    uint8_t     reserved1[7];
    uint8_t     frs1[8];
    uint8_t     frs2[8];
    uint8_t     frs3[8];
    uint8_t     frs4[8];
    uint8_t     frs5[8];
    uint8_t     frs6[8];
    uint8_t     frs7[8];
    uint8_t     reserved2[448];
} NvmeFwSlotInfoLog;

/* one Self-test Result data structure (Base 2.3, Figure 216) */
typedef struct QEMU_PACKED NvmeDstResult {
    uint8_t     status;         /* code in 7:4, result in 3:0 */
    uint8_t     segn;
    uint8_t     vdinfo;
    uint8_t     rsvd3;
    uint64_t    poh;
    uint32_t    nsid;
    uint64_t    flba;
    uint8_t     sct;
    uint8_t     sc;
    uint8_t     vs[2];
} NvmeDstResult;

#define NVME_DST_RESULTS    20

typedef struct NvmeErrorLog {
    uint64_t    error_count;
    uint16_t    sqid;
    uint16_t    cid;
    uint16_t    status_field;
    uint16_t    param_error_location;
    uint64_t    lba;
    uint32_t    nsid;
    uint8_t     vs;
    uint8_t     trtype;     /* byte 29: transport type, 0 for PCIe */
    uint8_t     csi;        /* byte 30: command set of the command */
    uint8_t     opc;        /* byte 31: opcode of the command */
    uint64_t    csinfo;
    uint16_t    ttsi;       /* bytes 41:40: transport type information */
    uint8_t     resv42[21];
    uint8_t     lpver;      /* byte 63: log page version, 1 in Base 2.1 */
} NvmeErrorLog;

typedef struct NvmeSmartLog {
    uint8_t     critical_warning;
    uint8_t     temperature[2];
    uint8_t     available_spare;
    uint8_t     available_spare_threshold;
    uint8_t     percentage_used;
    uint8_t     egcws;      /* Endurance Group Critical Warning Summary */
    uint8_t     reserved1[25];
    uint64_t    data_units_read[2];
    uint64_t    data_units_written[2];
    uint64_t    host_read_commands[2];
    uint64_t    host_write_commands[2];
    uint64_t    controller_busy_time[2];
    uint64_t    power_cycles[2];
    uint64_t    power_on_hours[2];
    uint64_t    unsafe_shutdowns[2];
    uint64_t    media_errors[2];
    uint64_t    number_of_error_log_entries[2];
    uint8_t     reserved2[320];
} NvmeSmartLog;

enum NvmeSmartWarn {
    NVME_SMART_SPARE                  = 1 << 0,
    NVME_SMART_TEMPERATURE            = 1 << 1,
    NVME_SMART_RELIABILITY            = 1 << 2,
    NVME_SMART_MEDIA_READ_ONLY        = 1 << 3,
    NVME_SMART_FAILED_VOLATILE_MEDIA  = 1 << 4,
};

typedef struct NvmeEffectsLog {
    uint32_t    acs[256];
    uint32_t    iocs[256];
    uint8_t     resv[2048];
} NvmeEffectsLog;

enum {
    NVME_CMD_EFF_CSUPP      = 1 << 0,
    NVME_CMD_EFF_LBCC       = 1 << 1,
    NVME_CMD_EFF_NCC        = 1 << 2,
    NVME_CMD_EFF_NIC        = 1 << 3,
    NVME_CMD_EFF_CCC        = 1 << 4,
    NVME_CMD_EFF_CSE_MASK   = 3 << 16,
    NVME_CMD_EFF_UUID_SEL   = 1 << 19,
};

enum NvmeLogIdentifier {
    NVME_LOG_SUPPORTED      = 0x00,
    NVME_LOG_ERROR_INFO     = 0x01,
    NVME_LOG_SMART_INFO     = 0x02,
    NVME_LOG_FW_SLOT_INFO   = 0x03,
    NVME_LOG_CHANGED_NS_LIST = 0x04,
    NVME_LOG_CMD_EFFECTS    = 0x05,
    NVME_LOG_DEV_SELF_TEST  = 0x06,
    NVME_LOG_TELEMETRY_HOST = 0x07,
    NVME_LOG_TELEMETRY_CTRL = 0x08,
    NVME_LOG_PLM_SET        = 0x0a,    /* Predictable Latency, plm=on */
    NVME_LOG_PLM_EVENTS     = 0x0b,    /* PL Event Aggregate, plm=on */
    NVME_LOG_ANA            = 0x0c,
    NVME_LOG_PERSISTENT_EVENT = 0x0d,
    NVME_LOG_LBA_STATUS     = 0x0e,
    NVME_LOG_FID_EFFECTS    = 0x12,
    NVME_LOG_MI_EFFECTS     = 0x13,
    NVME_LOG_LOCKDOWN       = 0x14,
    NVME_LOG_ENDGRP         = 0x09,
    NVME_LOG_ROTATIONAL     = 0x16,
    NVME_LOG_REACH_GROUPS   = 0x1a,
    NVME_LOG_REACH_ASSOCS   = 0x1b,
    NVME_LOG_FDP_CONFS      = 0x20,
    NVME_LOG_FDP_RUH_USAGE  = 0x21,
    NVME_LOG_FDP_STATS      = 0x22,
    NVME_LOG_FDP_EVENTS     = 0x23,
    NVME_LOG_POWER_MEAS     = 0x25,
    NVME_LOG_SANITIZE_NS_LIST = 0x7f,  /* sanitize_ns=on */
    NVME_LOG_CHANGED_ZONE_LIST  = 0xbf,
    NVME_LOG_RESV_NOTIFY        = 0x80,
    NVME_LOG_SANITIZE           = 0x81,
    NVME_LOG_CP_PROGRAM_LIST    = 0x82,     /* CP 1.2, 4.1.4 */
    NVME_LOG_CP_PROGRAM_TYPES   = 0x83,
    NVME_LOG_CP_MRS_LIST        = 0x84,
    NVME_LOG_FEMU_STATS         = 0xc0,    /* OCP SMART Extended with ocp=on */
    NVME_LOG_OCP_EREC           = 0xc1,    /* OCP Error Recovery, ocp=on */
    NVME_LOG_OCP_FWACT          = 0xc2,    /* OCP FW Activation History */
    NVME_LOG_OCP_LATENCY        = 0xc3,    /* OCP Latency Monitor, ocp=on */
    NVME_LOG_OCP_DEVCAP         = 0xc4,    /* OCP Device Capabilities, ocp=on */
    NVME_LOG_OCP_UNSUPP         = 0xc5,    /* OCP Unsupported Requirements */
    NVME_LOG_OCP_HWCOMP         = 0xc6,    /* OCP Hardware Component, ocp=on */
    NVME_LOG_OCP_TCG            = 0xc7,    /* OCP TCG Configuration, ocp=on */
    NVME_LOG_OCP_TSTR           = 0xc9,    /* OCP Telemetry String, ocp=on */
};

/* LID Supported and Effects data structure, one per log page identifier */
enum NvmeLidSupport {
    NVME_LIDS_LSUPP = 1 << 0,   /* the controller answers this identifier */
};

/*
 * Vendor-specific log page C0h: the emulator's own media counters. These used
 * to be written into the reserved area of the SMART log, which since NVMe Base
 * 2.0 is not reserved -- bytes 192 to 231 carry the composite temperature
 * times, the eight temperature sensors and the thermal transition counts, so
 * `nvme smart-log` reported page counters as temperatures.
 *
 * The field offsets within the page are the ones the counters had within that
 * reserved area, so a reader changes the log it asks for and the base it
 * counts from, and nothing else.
 */
typedef struct FemuStatsLog {
    uint32_t    waf_x1000;        /* write amplification, scaled by 1000 */
    uint8_t     rsvd4[4];
    uint64_t    host_write_pages; /* pages the host asked to program */
    uint64_t    gc_write_pages;   /* pages relocated by garbage collection */
    uint64_t    nand_write_pages; /* pages actually programmed */
    uint64_t    max_block_reads;  /* reads of the most-read block since erase */
    uint64_t    read_reclaims;    /* lines rewritten because of read stress */
    uint64_t    retention_refreshes; /* lines rewritten because of age */
    uint64_t    buffer_reads;     /* host read pages the buffer saw */
    uint64_t    buffer_read_hits; /* of those, the pages it held */
    uint64_t    buffer_writes;    /* host write pages */
    uint64_t    buffer_write_hits; /* of those, the pages it already held */
    uint64_t    hybrid_switch_merges;
    uint64_t    hybrid_full_merges;
    uint64_t    hybrid_merge_erases;
    uint64_t    overworn_blocks;  /* in service past their erase limit */
    uint64_t    grown_bad_blocks; /* worn-out blocks taken out of service */
    uint64_t    retired_lines;    /* lines taken out of service */
    uint64_t    wl_relocations;   /* lines moved by wear levelling */
    uint64_t    wl_pages;         /* pages they copied, also at offset 16 */
    uint64_t    partial_page_writes; /* pages written only in part */
    uint64_t    plane_reads;      /* plane operations charged to NAND */
    uint64_t    plane_programs;
    uint64_t    plane_erases;
    uint64_t    energy_uj;        /* those times energy_*_nj, in uJ */
    uint64_t    gc_stalled_writes; /* host writes that collected first */
    uint64_t    gc_stall_passes;  /* collection passes they ran */
    uint64_t    buffer_full_destages; /* writes that emptied a full buffer */
    uint64_t    cq_full_completions; /* completions held for a full CQ */
    uint64_t    pace_copies;      /* pages paced steps copied, also at 16 */
    uint64_t    pace_lines;       /* lines paced collection finished */
    uint64_t    pace_takeovers;   /* paced lines a forced pass finished */
    uint64_t    gc_copyback_pages; /* pages moved on their die, also at 16 */
    uint64_t    pd_open_reclaims; /* lines rewritten for open-block reads */
    uint64_t    pd_pad_pages;     /* pages programmed to close open lines */
    uint64_t    pd_pad_closes;    /* lines or units those pads closed */
    uint64_t    map_write_pages;  /* translation pages programmed (dftl) */
    uint64_t    map_read_pages;   /* translation pages read (dftl) */
    uint64_t    rber_retry_reads; /* host page reads with a read retry */
    uint64_t    rber_retry_passes; /* read-retry page reads */
    uint64_t    rber_soft_reads;  /* host page reads with a soft decode */
    uint64_t    rber_limit_reads; /* host page reads past the decode limit */
    uint64_t    erase_failures;   /* blocks an erase failure killed */
    uint64_t    gc_fw_pages;      /* GC moves with a firmware slot */
    uint64_t    gc_fw_ns;         /* firmware time of those slots, ns */
    /*
     * plm=on: the GC of the last NDWIN that ended, from its entry to its
     * exit, Set 14h hold included (femu_plm_stats()). Zero with plm=off.
     */
    uint64_t    plm_ndwins;       /* NDWIN entries since realize */
    uint64_t    plm_nd_seq;       /* the entry the fields below cover */
    uint64_t    plm_nd_ms;        /* its length */
    uint64_t    plm_nd_target;    /* free line target (plm_ndwin_lines) */
    uint64_t    plm_nd_free0;     /* free lines at its start */
    uint64_t    plm_nd_free1;     /* free lines at its end */
    uint64_t    plm_nd_victims0;  /* lines in the victim queue at its start */
    uint64_t    plm_nd_ahead0_ns; /* media work booked ahead at its start */
    uint64_t    plm_nd_ahead_max_ns; /* most of it after a GC pass */
    uint64_t    plm_nd_copies;    /* pages GC moved */
    uint64_t    plm_nd_erases;    /* blocks erased */
    uint64_t    plm_nd_gc_lun_ns; /* LUN time GC booked, all LUNs */
    uint64_t    plm_nd_bg_victims; /* victims of background passes */
    uint64_t    plm_nd_prep_victims; /* of preparation steps */
    uint64_t    plm_nd_forced_victims; /* of other forced passes */
    uint64_t    plm_nd_gc_wall_ns; /* FTL thread time in GC passes */
    uint64_t    plm_gc_lun_ns;    /* LUN time GC booked since realize */
    uint64_t    plm_luns;         /* LUNs of NVM Set 1 */
    uint8_t     rsvd496[16];
} FemuStatsLog;

/*
 * The header of the Telemetry Host-Initiated and Controller-Initiated log
 * pages (Base 2.3, Figures 218 and 220), followed in the log by 512-byte data
 * blocks.
 */
typedef struct QEMU_PACKED NvmeTelemetryLog {
    uint8_t     lid;
    uint8_t     rsvd1[4];
    uint8_t     ieee[3];
    uint16_t    da1lb;              /* last block of each data area */
    uint16_t    da2lb;
    uint16_t    da3lb;
    uint8_t     rsvd14[2];
    uint32_t    da4lb;
    uint8_t     rsvd20[360];
    uint8_t     scope;              /* 01h: the controller */
    uint8_t     dgn;                /* data generation number */
    uint8_t     tcda;               /* controller-initiated data available */
    uint8_t     tcdgn;
    uint8_t     rid[128];           /* reason identifier */
} NvmeTelemetryLog;

typedef struct NvmePSD {
    uint16_t    mp;
    uint16_t    reserved;
    uint32_t    enlat;
    uint32_t    exlat;
    uint8_t     rrt;
    uint8_t     rrl;
    uint8_t     rwt;
    uint8_t     rwl;
    uint8_t     resv[16];
} NvmePSD;

#define NVME_IDENTIFY_DATA_SIZE 4096

/*
 * Command set versions in the VER field of the I/O Command Set specific
 * Identify Controller structure (CNS 06h): MJR in bits 31:16, MNR in 15:8,
 * TER in 7:0. NVM 1.1 and ZNS 1.2 belong to Base 2.1, which FEMU reports.
 */
#define NVME_NVM_SPEC_VER       (0x00010100)
#define NVME_ZNS_SPEC_VER       (0x00010200)

enum NvmeIdCns {
    NVME_ID_CNS_NS                    = 0x00,
    NVME_ID_CNS_CTRL                  = 0x01,
    NVME_ID_CNS_NS_ACTIVE_LIST        = 0x02,
    NVME_ID_CNS_NS_DESCR_LIST         = 0x03,
    NVME_ID_CNS_NVMSET_LIST           = 0x04,
    NVME_ID_CNS_CS_NS                 = 0x05,
    NVME_ID_CNS_CS_CTRL               = 0x06,
    NVME_ID_CNS_NS_CS_INDEP           = 0x08,
    NVME_ID_CNS_NS_FMT                = 0x09,  /* NVM NS for a format index */
    NVME_ID_CNS_CS_NS_FMT             = 0x0a,  /* CSI-specific NS for a format index */
    NVME_ID_CNS_CS_NS_ACTIVE_LIST     = 0x07,
    NVME_ID_CNS_NS_PRESENT_LIST       = 0x10,
    NVME_ID_CNS_NS_PRESENT            = 0x11,
    NVME_ID_CNS_NS_CTRL_LIST          = 0x12,
    NVME_ID_CNS_CTRL_LIST             = 0x13,
    NVME_ID_CNS_PRIMARY_CTRL_CAP      = 0x14,
    NVME_ID_CNS_SECONDARY_CTRL_LIST   = 0x15,
    NVME_ID_CNS_UUID_LIST             = 0x17,
    NVME_ID_CNS_ENDGRP_LIST           = 0x19,
    NVME_ID_CNS_CS_NS_PRESENT_LIST    = 0x1a,
    NVME_ID_CNS_CS_NS_PRESENT         = 0x1b,
    NVME_ID_CNS_IO_COMMAND_SET        = 0x1c,
    NVME_ID_CNS_NS_CS_INDEP_PRESENT   = 0x1f,
};

typedef struct QEMU_PACKED NvmeIdCtrl {
    uint16_t    vid;
    uint16_t    ssvid;
    uint8_t     sn[20];
    uint8_t     mn[40];
    uint8_t     fr[8];
    uint8_t     rab;
    uint8_t     ieee[3];
    uint8_t     cmic;
    uint8_t     mdts;
    uint16_t    cntlid;
    uint32_t    ver;
    uint32_t    rtd3r;
    uint32_t    rtd3e;
    uint32_t    oaes;
    uint32_t    ctratt;
    uint16_t    rrls;
    uint8_t     bpcap;
    uint8_t     rsvd103[8];
    uint8_t     cntrltype;
    uint8_t     fguid[16];
    uint8_t     rsvd128[6];
    uint8_t     crcap;          /* Controller Reachability Capabilities */
    uint8_t     rsvd135[118];
    uint8_t     nvmsr;          /* NVM Subsystem Report */
    uint8_t     vwci;           /* VPD Write Cycle Information */
    uint8_t     mec;            /* Management Endpoint Capabilities */
    uint16_t    oacs;
    uint8_t     acl;
    uint8_t     aerl;
    uint8_t     frmw;
    uint8_t     lpa;
    uint8_t     elpe;
    uint8_t     npss;
    uint8_t     avscc;
    uint8_t     apsta;
    uint16_t    wctemp;
    uint16_t    cctemp;
    uint16_t    mtfa;
    uint32_t    hmpre;
    uint32_t    hmmin;
    uint8_t     tnvmcap[16];
    uint8_t     unvmcap[16];
    uint32_t    rpmbs;
    uint16_t    edstt;
    uint8_t     dsto;
    uint8_t     fwug;
    uint16_t    kas;
    uint16_t    hctma;
    uint16_t    mntmt;
    uint16_t    mxtmt;
    uint32_t    sanicap;
    uint32_t    hmminds;
    uint16_t    hmmaxd;
    uint16_t    nsetidmax;
    uint16_t    endgidmax;
    uint8_t     anatt;          /* ANA Transition Time, s */
    uint8_t     anacap;
    uint32_t    anagrpmax;
    uint32_t    nanagrpid;
    uint32_t    pels;           /* Persistent Event log size, 64 KiB units */
    uint8_t     rsvd356[2];
    uint8_t     kpioc;          /* Key Per I/O: KPIOS bit 0, KPIOSC bit 1 */
    uint8_t     rsvd359;
    uint16_t    mptfawr;        /* Max Processing Time for FW Activation w/o Reset */
    uint8_t     rsvd362[23];
    uint8_t     mups;           /* Maximum Unlimited Power Scale */
    uint8_t     rsvd386[4];
    uint16_t    mup;            /* Maximum Unlimited Power */
    uint16_t    ipmsr;          /* Interval Power Measurement Sample Rate */
    uint16_t    msmt;           /* Maximum Stop Measurement Time, min */
    uint8_t     rsvd396[116];
    uint8_t     sqes;
    uint8_t     cqes;
    uint16_t    maxcmd;
    uint32_t    nn;
    uint16_t    oncs;
    uint16_t    fuses;
    uint8_t     fna;
    uint8_t     vwc;
    uint16_t    awun;
    uint16_t    awupf;
    uint8_t     nvscc;
    uint8_t     nwpc;           /* Namespace Write Protection Capabilities */
    uint16_t    acwu;
    uint16_t    ocfs;           /* Copy descriptor formats offered */
    uint32_t    sgls;
    uint8_t     rsvd540[228];
    uint8_t     subnqn[256];
    uint8_t     rsvd1024[1024];
    NvmePSD     psd[32];
    uint8_t     vs[1024];
} NvmeIdCtrl;

enum NvmeIdCtrlOacs {
    NVME_OACS_SECURITY      = 1 << 0,
    NVME_OACS_FORMAT        = 1 << 1,
    NVME_OACS_FW            = 1 << 2,
    NVME_OACS_NS_MGMT       = 1 << 3,
    NVME_OACS_DST           = 1 << 4,
    NVME_OACS_DIRECTIVES    = 1 << 5,
    NVME_OACS_MI            = 1 << 6,
    NVME_OACS_VIRT_MGMT     = 1 << 7,
    NVME_OACS_DBBUF         = 1 << 8,
    NVME_OACS_GLSS          = 1 << 9,
    NVME_OACS_CFLS          = 1 << 10,
};

/* Format NVM Attributes: bit 2 is Cryptographic Erase Supported */
enum NvmeIdCtrlFna {
    NVME_FNA_CRYES          = 1 << 2,
};

enum NvmeIdCtrlOncs {
    NVME_ONCS_COMPARE       = 1 << 0,
    NVME_ONCS_WRITE_UNCORR  = 1 << 1,
    NVME_ONCS_DSM           = 1 << 2,
    NVME_ONCS_WRITE_ZEROS   = 1 << 3,
    NVME_ONCS_FEATURES      = 1 << 4,
    NVME_ONCS_RESRVATIONS   = 1 << 5,
    NVME_ONCS_TIMESTAMP     = 1 << 6,
    NVME_ONCS_VERIFY        = 1 << 7,
    NVME_ONCS_COPY          = 1 << 8,
    NVME_ONCS_NVMCSA        = 1 << 9,
};

enum NvmeIdCtrlFrmw {
    NVME_FRMW_SLOT1_RO = 1 << 0,
};

enum NvmeIdCtrlLpa {
    NVME_LPA_NS_SMART = 1 << 0,
    NVME_LPA_CSE      = 1 << 1,
    NVME_LPA_EXTENDED = 1 << 2,
    NVME_LPA_TELEMETRY = 1 << 3,
    NVME_LPA_PERSISTENT_EVENT = 1 << 4,
    NVME_LPA_DA4      = 1 << 6,
};

/* Persistent Event log event types (Base 2.3, Figure 233) */
enum NvmePelEventType {
    NVME_PEL_SMART_SNAPSHOT     = 0x01,
    NVME_PEL_FW_COMMIT          = 0x02,
    NVME_PEL_TIMESTAMP_CHANGE   = 0x03,
    NVME_PEL_POWER_ON_RESET     = 0x04,
    NVME_PEL_HW_ERROR           = 0x05,
    NVME_PEL_CHANGE_NS          = 0x06,
    NVME_PEL_FORMAT_START       = 0x07,
    NVME_PEL_FORMAT_COMPLETION  = 0x08,
    NVME_PEL_SANITIZE_START     = 0x09,
    NVME_PEL_SANITIZE_COMPLETION = 0x0a,
    NVME_PEL_SET_FEATURE        = 0x0b,
    NVME_PEL_TELEMETRY_CREATED  = 0x0c,
};

#define NVME_CTRL_SQES_MIN(sqes) ((sqes) & 0xf)
#define NVME_CTRL_SQES_MAX(sqes) (((sqes) >> 4) & 0xf)
#define NVME_CTRL_CQES_MIN(cqes) ((cqes) & 0xf)
#define NVME_CTRL_CQES_MAX(cqes) (((cqes) >> 4) & 0xf)

typedef struct NvmeIcVector NvmeIcVector;

typedef struct NvmeFeatureVal {
    uint32_t    arbitration;
    uint32_t    power_mgmt;
    uint32_t    temp_thresh;        /* over-temperature threshold, K */
    uint32_t    temp_thresh_under;  /* under-temperature threshold, K */
    uint32_t    volatile_wc;
    uint32_t    nr_io_queues;
    uint32_t    int_coalescing;
    uint32_t    *int_vector_config;
    NvmeIcVector *ic_vec;       /* nr_io_queues + 1 vectors */
    uint32_t    write_atomicity;
    uint32_t    async_config;
    uint32_t    sw_prog_marker;
    uint16_t    lsiri;      /* LBA Status Information Report Interval */
    uint8_t     host_behavior[512]; /* Host Behavior Support (16h) */
} NvmeFeatureVal;

#define NVME_ARB_AB(arb)        (arb & 0x7)
#define NVME_ARB_LPW(arb)       ((arb >> 8) & 0xff)
#define NVME_ARB_MPW(arb)       ((arb >> 16) & 0xff)
#define NVME_ARB_HPW(arb)       ((arb >> 24) & 0xff)
/* the reset value: AB 7 (no burst limit), HPW 31, MPW 15, LPW 7 */
#define NVME_ARB_DEFAULT        0x1f0f0707

#define NVME_INTC_THR(intc)     (intc & 0xff)
#define NVME_INTC_TIME(intc)    ((intc >> 8) & 0xff)

#define NVME_ERR_REC_DULBE(err_rec) (err_rec & 0x10000)

enum NvmeFeatureIds {
    NVME_ARBITRATION                = 0x1,
    NVME_KV_FEAT_CONFIG             = 0x20, /* Key Value Configuration */
    NVME_POWER_MANAGEMENT           = 0x2,
    NVME_LBA_RANGE_TYPE             = 0x3,
    NVME_TEMPERATURE_THRESHOLD      = 0x4,
    NVME_ERROR_RECOVERY             = 0x5,
    NVME_VOLATILE_WRITE_CACHE       = 0x6,
    NVME_NUMBER_OF_QUEUES           = 0x7,
    NVME_INTERRUPT_COALESCING       = 0x8,
    NVME_INTERRUPT_VECTOR_CONF      = 0x9,
    NVME_WRITE_ATOMICITY            = 0xa,
    NVME_ASYNCHRONOUS_EVENT_CONF    = 0xb,
    NVME_AUTO_PST                   = 0xc,
    NVME_HOST_MEM_BUFFER            = 0xd,
    NVME_TIMESTAMP                  = 0xe,
    NVME_HCTM                       = 0x10, /* Host Controlled Thermal Mgmt */
    NVME_READ_RECOVERY              = 0x12, /* Read Recovery Level, rrl=on */
    NVME_PLM_CONFIG                 = 0x13, /* PLM Config, plm=on */
    NVME_PLM_WINDOW                 = 0x14, /* PLM Window, plm=on */
    NVME_LBA_STATUS_ATTR            = 0x15, /* NVM 1.2, 4.1.3.5 */
    NVME_HOST_BEHAVIOR_SUPPORT      = 0x16,
    NVME_COMMAND_SET_PROFILE        = 0x19,
    NVME_SPINUP_CONTROL             = 0x1a,
    NVME_FDP_MODE                   = 0x1d,
    NVME_FDP_EVENTS                 = 0x1e,
    NVME_POWER_LIMIT                = 0x23, /* power_limit=on */
    NVME_NS_WRITE_PROTECT           = 0x84, /* ns_wp=on */
    NVME_POWER_MEAS                 = 0x25, /* power_meas=on */
    NVME_SOFTWARE_PROGRESS_MARKER   = 0x80,
    NVME_HOST_IDENTIFIER            = 0x81,
    NVME_RESV_NOTIFY_MASK           = 0x82,
    NVME_RESV_PERSISTENCE           = 0x83,
    NVME_OCP_EVENT_INJECTION        = 0xc0,  /* OCP 2.7, ocp=on */
    NVME_OCP_PLP_FAIL_MODE          = 0xc2,  /* OCP 2.7, DP-CFG-6 A */
    NVME_OCP_CLEAR_PCIE_ERRORS      = 0xc3,  /* OCP 2.7, ocp=on */
    NVME_OCP_LATENCY_MONITOR        = 0xc5,  /* OCP 2.7, ocp=on */
    NVME_OCP_PLP_HEALTH_INTERVAL    = 0xc6,  /* OCP 2.7, ocp=on */
    NVME_OCP_DSSD_POWER_STATE       = 0xc7,  /* OCP 2.7, ocp=on */
    NVME_OCP_TELEMETRY_PROFILE      = 0xc8,  /* OCP 2.7, ocp=on */
    NVME_OCP_DSSD_AEN_CONFIG        = 0xc9,  /* OCP 2.7, ocp=on */
    NVME_OCP_IDLE_WAKE_UP           = 0xca,  /* OCP 2.7, ocp=on */
    NVME_FID_MAX                    = 0x100
};

typedef enum NvmeFeatureCap {
    NVME_FEAT_CAP_SAVE      = 1 << 0,
    NVME_FEAT_CAP_NS        = 1 << 1,
    NVME_FEAT_CAP_CHANGE    = 1 << 2,
} NvmeFeatureCap;

typedef enum NvmeGetFeatureSelect {
    NVME_GETFEAT_SELECT_CURRENT = 0x0,
    NVME_GETFEAT_SELECT_DEFAULT = 0x1,
    NVME_GETFEAT_SELECT_SAVED   = 0x2,
    NVME_GETFEAT_SELECT_CAP     = 0x3,
} NvmeGetFeatureSelect;

/* CDW10 of Get/Set Features: the identifier, the selector, the save bit */
#define NVME_GETSETFEAT_FID(dw10)   ((dw10) & 0xff)
#define NVME_GETFEAT_SELECT(dw10)   (((dw10) >> 8) & 0x7)
#define NVME_SETFEAT_SAVE(dw10)     (((dw10) >> 31) & 0x1)

typedef struct NvmeRangeType {
    uint8_t     type;
    uint8_t     attributes;
    uint8_t     rsvd2[14];
    uint64_t    slba;
    uint64_t    nlb;
    uint8_t     guid[16];
    uint8_t     rsvd48[16];
} NvmeRangeType;

typedef struct NvmeLBAF {
    uint16_t    ms;
    uint8_t     lbads;
    uint8_t     rp;
} NvmeLBAF;

#define NVME_NSID_BROADCAST 0xffffffff

/*
 * The NVM Command Set Identify Namespace data (CNS 05h, CSI 00h; NVM 1.2):
 * an extended LBA format per format, whose bits 8:7 (PIF) select the
 * protection information guard.
 */
typedef struct QEMU_PACKED FemuIdNsNvm {
    uint64_t    lbstm;
    uint8_t     pic;
    uint8_t     rsvd9[3];
    uint32_t    elbaf[64];
    uint32_t    npdgl;
    uint32_t    nprg;
    uint32_t    npra;
    uint32_t    nors;
    uint32_t    npdal;
    uint8_t     rsvd288[3808];
} FemuIdNsNvm;

typedef struct NvmeIdNs {
    uint64_t    nsze;
    uint64_t    ncap;
    uint64_t    nuse;
    uint8_t     nsfeat;
    uint8_t     nlbaf;
    uint8_t     flbas;
    uint8_t     mc;
    uint8_t     dpc;
    uint8_t     dps;
    uint8_t     nmic;
    uint8_t     rescap;
    uint8_t     fpi;
    uint8_t     dlfeat;
    uint16_t    nawun;
    uint16_t    nawupf;
    uint16_t    nacwu;
    uint16_t    nabsn;
    uint16_t    nabo;
    uint16_t    nabspf;
    uint16_t    noiob;
    uint8_t     nvmcap[16];
    uint16_t    npwg;
    uint16_t    npwa;
    uint16_t    npdg;
    uint16_t    npda;
    uint16_t    nows;
    uint16_t    mssrl;          /* Copy: blocks in one source range */
    uint32_t    mcl;            /* Copy: blocks in one command */
    uint8_t     msrc;           /* Copy: source ranges, 0's based */
    uint8_t     kpios;          /* KPIOENS bit 0, KPIOSNS bit 1 */
    uint8_t     rsvd82[10];     /* KPIODAAG (87:84) is 0: one LBA */
    uint32_t    anagrpid;       /* bytes 95:92 */
    uint8_t     rsvd96[3];
    uint8_t     nsattr;         /* bit 0: Currently Write Protected */
    uint16_t    nvmsetid;
    uint16_t    endgid;
    uint8_t     nguid[16];
    uint64_t    eui64;
    NvmeLBAF    lbaf[16];
    uint8_t     rsvd192[192];
    uint8_t     vs[3712];
} NvmeIdNs;

typedef struct QEMU_PACKED NvmeIdNsDescr {
    uint8_t nidt;
    uint8_t nidl;
    uint8_t rsvd2[2];
} NvmeIdNsDescr;

enum NvmeNsIdentifierLength {
    NVME_NIDL_EUI64             = 8,
    NVME_NIDL_NGUID             = 16,
    NVME_NIDL_UUID              = 16,
    NVME_NIDL_CSI               = 1,
};

enum NvmeNsIdentifierType {
    NVME_NIDT_EUI64             = 0x01,
    NVME_NIDT_NGUID             = 0x02,
    NVME_NIDT_UUID              = 0x03,
    NVME_NIDT_CSI               = 0x04,
};

#define NVME_ID_NS_NSFEAT_THIN(nsfeat)      ((nsfeat & 0x1))
#define NVME_ID_NS_FLBAS_EXTENDED(flbas)    ((flbas >> 4) & 0x1)
#define NVME_ID_NS_FLBAS_INDEX(flbas)       ((flbas & 0xf))
#define NVME_ID_NS_MC_SEPARATE(mc)          ((mc >> 1) & 0x1)
#define NVME_ID_NS_MC_EXTENDED(mc)          ((mc & 0x1))
#define NVME_ID_NS_DPC_LAST_EIGHT(dpc)      ((dpc >> 4) & 0x1)
#define NVME_ID_NS_DPC_FIRST_EIGHT(dpc)     ((dpc >> 3) & 0x1)
#define NVME_ID_NS_DPC_TYPE_3(dpc)          ((dpc >> 2) & 0x1)
#define NVME_ID_NS_DPC_TYPE_2(dpc)          ((dpc >> 1) & 0x1)
#define NVME_ID_NS_DPC_TYPE_1(dpc)          ((dpc & 0x1))
#define NVME_ID_NS_DPC_TYPE_MASK            0x7

enum NvmeIdNsDps {
    DPS_TYPE_NONE   = 0,
    DPS_TYPE_1      = 1,
    DPS_TYPE_2      = 2,
    DPS_TYPE_3      = 3,
    DPS_TYPE_MASK   = 0x7,
    DPS_FIRST_EIGHT = 8,
};

static inline void nvme_spec_check_size(void)
{
    QEMU_BUILD_BUG_ON(sizeof(NvmeAerResult) != 4);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCqe) != 16);
    QEMU_BUILD_BUG_ON(sizeof(NvmeDsmRange) != 16);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeDeleteQ) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCreateCq) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCreateSq) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeIdentify) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRwCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeDsmCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRangeType) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeErrorLog) != 64);
    /* Base 2.1 Figure 205 */
    QEMU_BUILD_BUG_ON(offsetof(NvmeErrorLog, csi) != 30);
    QEMU_BUILD_BUG_ON(offsetof(NvmeErrorLog, opc) != 31);
    QEMU_BUILD_BUG_ON(offsetof(NvmeErrorLog, ttsi) != 40);
    QEMU_BUILD_BUG_ON(offsetof(NvmeErrorLog, lpver) != 63);
    QEMU_BUILD_BUG_ON(sizeof(NvmeFwSlotInfoLog) != 512);
    QEMU_BUILD_BUG_ON(sizeof(NvmeSmartLog) != 512);
    QEMU_BUILD_BUG_ON(sizeof(FemuStatsLog) != 512);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, rber_retry_reads) != 296);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, rber_limit_reads) != 320);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, erase_failures) != 328);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, plm_ndwins) != 352);
    QEMU_BUILD_BUG_ON(offsetof(FemuStatsLog, plm_luns) != 488);
    QEMU_BUILD_BUG_ON(sizeof(NvmeTelemetryLog) != 512);
    QEMU_BUILD_BUG_ON(sizeof(NvmeIdCtrl) != 4096);
    QEMU_BUILD_BUG_ON(sizeof(NvmeIdNs) != 4096);
}

/* Async Event Configuration, bits 7:0: which SMART warnings raise an event */
#define NVME_AEC_SMART(aec) ((aec) & 0xff)
#define NVME_AEC_NS_ATTR    (1u << 8)
#define NVME_AEC_FW_ACTIVATION (1u << 9)
#define NVME_AEC_TELEMETRY  (1u << 10)  /* Telemetry Log Notices */
#define NVME_AEC_ANA_CHANGE (1u << 11)  /* ANA Change Notices */
#define NVME_AEC_PLEA       (1u << 12)  /* PL Event Aggregate Log Change */
/* LBA Status Information Poll Interval, 100 ms units; the LSIRI floor */
#define NVME_LSIPI          10
#define NVME_AER_INFO_ANA_CHANGE 0x03   /* notice: ANA Change */
#define NVME_AER_INFO_PLEA      0x04    /* notice: PL Event Aggregate Log */
#define NVME_AER_INFO_TELEMETRY 0x02    /* notice: Telemetry Log Changed */
#define NVME_AER_INFO_RESV_LOG  0x00    /* I/O specific: log 80h has pages */
#define NVME_AER_INFO_SANITIZED 0x01    /* I/O specific: sanitize done */
#define NVME_AER_INFO_SANITIZED_DEALLOC 0x02 /* ... with unexpected dealloc */
#define NVME_AER_INFO_FW_ACT    0x01    /* notice: Firmware Activation Starting */
#define NVME_AEC_ZDCN       (1u << 27)  /* Zone Descriptor Changed Notices */
#define NVME_AEC_RGCNS      (1u << 17)  /* Reachability Group Change Notices */

/*
 * An Async Event Request the controller is holding. The admin path builds its
 * completion on the stack rather than from a request object, so what has to be
 * kept is the identity of the entry to post once an event arrives.
 */

#endif /* FEMU_INC_NVME_SPEC_H */
