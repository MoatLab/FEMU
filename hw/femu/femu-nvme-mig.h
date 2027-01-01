/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * NVMe 2.1/2.2 TP4159 / TP4188 Hardware Live Migration (CDQ / UDMQ /
 * Track Send / Track Receive / Migration Send / Migration Receive) for FEMU.
 */

#ifndef FEMU_NVME_MIG_H
#define FEMU_NVME_MIG_H

#include <stdbool.h>
#include <stdint.h>

typedef struct FemuCtrl FemuCtrl;
typedef struct NvmeCmd NvmeCmd;
typedef struct NvmeCqe NvmeCqe;

/* NVMe 2.1/2.2 ratified Admin command opcodes (TP4159 / TP4118) */
#define NVME_ADM_CMD_TRACK_SEND 0x3d
#define NVME_ADM_CMD_TRACK_RECV 0x3e
#define NVME_ADM_CMD_MIG_SEND   0x41
#define NVME_ADM_CMD_MIG_RECV   0x42
#define NVME_ADM_CMD_CDQ        0x45

/* CDQ Management SEL values */
#define NVME_CDQ_SEL_CREATE     0x00
#define NVME_CDQ_SEL_DELETE     0x01
#define NVME_CDQ_SEL_SET_HEAD   0x02

/* Track Send SEL values (0x3d) */
#define NVME_TRACK_SEND_STOP    0x00
#define NVME_TRACK_SEND_START   0x01
#define NVME_TRACK_SEND_HEAD    0x02

/* Migration Send SEL values (0x41) */
#define NVME_MIG_SEND_SUSPEND    0x00
#define NVME_MIG_SEND_RESUME     0x01
#define NVME_MIG_SEND_SET_STATE  0x02
#define NVME_MIG_SEND_TRACK_UDMQ 0x03

/* Migration Receive SEL values (0x42) */
#define NVME_MIG_RECV_GET_STATE  0x00
#define NVME_MIG_RECV_GET_QUEUES 0x01

/* Identify Controller CTRATT bit for TP4159 Live Migration / CDQ */
#define NVME_CTRATT_LIVE_MIG     (1U << 21)

#define FEMU_NVME_MAX_CDQ        8
#define FEMU_CDQ_MAX_BYTES       (4U << 20)
#define FEMU_NVME_MIG_MAGIC      0x47494d46U /* "FMIG" */
#define FEMU_NVME_MIG_VERSION    1U

/* 24-byte User Data Migration Queue (UDMQ) dirty-LBA entry */
typedef struct FemuUdmqEntry {
    uint32_t nsid;
    uint32_t nlb;
    uint64_t slba;
    uint64_t seq;
} FemuUdmqEntry;

/* Serialized NVMe TP4159 controller migration state header */
typedef struct FemuNvmeMigBlob {
    uint32_t magic;
    uint32_t version;
    uint32_t cntlid;
    uint32_t flags;       /* bit 0: suspended, bit 1: FemuStateStream appended */
    uint64_t host_write_pages;
    uint64_t nand_write_pages;
    uint64_t udmq_posted;
    uint64_t state_digest;
    uint32_t active_cdqs;
    uint32_t crc32;
} FemuNvmeMigBlob;

/* Serialized controller queue / tracking state snapshot */
typedef struct FemuNvmeMigQueueState {
    uint32_t nr_sqs;
    uint32_t nr_cqs;
    uint16_t active_udmq_id;
    uint16_t suspended;
    uint32_t udmq_head;
    uint32_t udmq_tail;
    uint64_t udmq_posted;
    uint64_t udmq_dropped;
} FemuNvmeMigQueueState;

typedef struct FemuCdq {
    bool active;
    uint16_t cdqid;
    uint8_t cdq_type; /* 0 = UDMQ */
    uint64_t dma_addr;
    uint64_t *pages;
    uint32_t nr_pages;
    uint32_t page_size;
    uint32_t size_bytes;
    uint32_t cap_entries;
    uint32_t head;
    uint32_t tail;
    uint64_t posted;
    uint64_t dropped;
} FemuCdq;

/* One slot stays empty to distinguish full from empty. */
static inline uint32_t femu_cdq_pending(const FemuCdq *q)
{
    return (q->tail + q->cap_entries - q->head) % q->cap_entries;
}

typedef struct FemuNvmeMigState {
    bool suspended;
    bool suspended_resume_pollers;
    bool udmq_active;
    uint16_t active_udmq_id;
    uint16_t next_cdq_id;
    uint64_t udmq_seq;
    uint64_t suspend_cnt;
    uint64_t resume_cnt;
    uint64_t state_saves;
    uint64_t state_loads;
    FemuCdq cdqs[FEMU_NVME_MAX_CDQ];
} FemuNvmeMigState;

/* Caller holds nvme_mig_lock for summary only. */
void femu_cdq_drain_locked(FemuCtrl *n);
uint64_t femu_cdq_summary(FemuNvmeMigState *ms, uint32_t *count);
uint16_t femu_cdq_track(FemuCtrl *n, uint16_t cdqid, bool enable, NvmeCqe *cqe);
uint16_t femu_cdq_report(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe,
                         bool include_io_queues);
uint16_t femu_nvme_cmd_cdq(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t femu_nvme_cmd_track_send(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t femu_nvme_cmd_track_recv(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t femu_nvme_cmd_mig_send(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
uint16_t femu_nvme_cmd_mig_recv(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe);
void femu_nvme_mig_record_write(FemuCtrl *n, uint32_t nsid, uint64_t slba,
                                uint32_t nlb);
void femu_nvme_mig_reset(FemuCtrl *n);

#endif
