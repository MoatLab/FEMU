/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone multi-transport FEMU host daemon linking libfemu-core.a.
 *
 * Transports:
 *  - vfio-user: Spec-compliant SOCK_STREAM vfio-user v0.0 PCIe NVMe server
 *               supporting VERSION + JSON capabilities, DMA_MAP/DMA_UNMAP,
 *               DEVICE_GET_INFO/REGINFO/IRQINFO/SET_IRQS/RESET, multi-queue
 *               SQ/CQ, PRP1/PRP2/PRP-list DMA, and libfemu-core execution.
 *  - ublk:      Real Linux 6.0+ io_uring ublk server (zero external liburing
 *               dependency) exposing libfemu-core as live /dev/ublkbN.
 *
 * Run `./femu-hostd --self-test` for an end-to-end live SOCK_STREAM
 * vfio-user NVMe + PRP-list + ublk dispatch + invariant verification loop.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <poll.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/io_uring.h>
#include <linux/vfio.h>
#endif
#include "nvme-block.h"

/* Standard vfio-user v0.0 wire protocol constants (hw/vfio-user/protocol.h) */
#define VFIO_USER_VERSION            1
#define VFIO_USER_DMA_MAP            2
#define VFIO_USER_DMA_UNMAP          3
#define VFIO_USER_DEVICE_GET_INFO    4
#define VFIO_USER_DEVICE_GET_REGINFO 5
#define VFIO_USER_DEVICE_GET_IRQINFO 7
#define VFIO_USER_DEVICE_SET_IRQS    8
#define VFIO_USER_REGION_READ        9
#define VFIO_USER_REGION_WRITE       10
#define VFIO_USER_DEVICE_RESET       13

#define VFIO_USER_F_TYPE_COMMAND     0U
#define VFIO_USER_F_TYPE_REPLY       1U
#define VFIO_USER_F_NO_REPLY         (1U << 4)
#define VFIO_USER_F_ERROR            (1U << 5)

#define VFIO_REGION_BAR0             0U
#define VFIO_REGION_PCI_CFG          7U
#define HOST_MAX_IO_QS               16U
#define HOST_QUEUE_DEPTH             64U
#define HOST_DB_OFFSET           4096U
#define HOST_DB_BYTES            4096U
#define HOST_DB_SLOTS            (2U * (HOST_MAX_IO_QS + 1U))
#define HOST_MAX_DMA_REGIONS         16U

typedef struct VfuHdr {
    uint16_t msg_id;
    uint16_t cmd;
    uint32_t msg_size;
    uint32_t flags;
    uint32_t error_no;
} __attribute__((packed)) VfuHdr;

typedef struct VfuVersion {
    uint16_t major;
    uint16_t minor;
} __attribute__((packed)) VfuVersion;

typedef struct VfuDmaMap {
    uint32_t argsz;
    uint32_t flags;
    uint64_t offset;
    uint64_t iova;
    uint64_t size;
} __attribute__((packed)) VfuDmaMap;

typedef struct VfuDmaUnmap {
    uint32_t argsz;
    uint32_t flags;
    uint64_t iova;
    uint64_t size;
} __attribute__((packed)) VfuDmaUnmap;

typedef struct VfuDevInfo {
    uint32_t argsz;
    uint32_t flags;
    uint32_t num_regions;
    uint32_t num_irqs;
} __attribute__((packed)) VfuDevInfo;

typedef struct VfuRegInfo {
    uint32_t argsz;
    uint32_t flags;
    uint32_t index;
    uint32_t cap_offset;
    uint64_t size;
    uint64_t offset;
} __attribute__((packed)) VfuRegInfo;

typedef struct VfuIrqInfo {
    uint32_t argsz;
    uint32_t flags;
    uint32_t index;
    uint32_t count;
} __attribute__((packed)) VfuIrqInfo;

typedef struct VfuRegAccess {
    uint64_t offset;
    uint32_t region;
    uint32_t count;
} __attribute__((packed)) VfuRegAccess;

/* NVMe SQE / CQE wire layout */
typedef struct HostNvmeCmd {
    uint8_t  opcode;
    uint8_t  flags;
    uint16_t cid;
    uint32_t nsid;
    uint64_t rsvd2;
    uint64_t mptr;
    uint64_t prp1;
    uint64_t prp2;
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
} __attribute__((packed)) HostNvmeCmd;

typedef struct HostNvmeCqe {
    uint32_t dw0;
    uint32_t dw1;
    uint16_t sq_head;
    uint16_t sq_id;
    uint16_t cid;
    uint16_t status;
} __attribute__((packed)) HostNvmeCqe;

/*
 * Self-contained Linux 6.0+ ublk UAPI ABI so femu-hostd compiles cleanly on
 * older userspace headers (e.g. Ubuntu 22.04) while talking directly to a
 * Linux 6.0+ ublk_drv kernel module via io_uring URING_CMD.
 */
#define HOST_UBLK_CMD_ADD_DEV         0x04U
#define HOST_UBLK_CMD_DEL_DEV         0x05U
#define HOST_UBLK_CMD_START_DEV       0x06U
#define HOST_UBLK_CMD_STOP_DEV        0x07U
#define HOST_UBLK_CMD_SET_PARAMS      0x08U

#define HOST_UBLK_IO_FETCH_REQ        0x20U
#define HOST_UBLK_IO_COMMIT_FETCH     0x21U

#define HOST_UBLK_IO_RES_OK           0
#define HOST_UBLK_IO_F_FUA            (1U << 13)
#define HOST_UBLK_IO_OP_READ          0U
#define HOST_UBLK_IO_OP_WRITE         1U
#define HOST_UBLK_IO_OP_FLUSH         2U
#define HOST_UBLK_IO_OP_DISCARD       3U

#define HOST_UBLK_F_CMD_IOCTL_ENCODE  (1ULL << 6)
#define HOST_UBLK_PARAM_TYPE_BASIC    (1U << 0)
#define HOST_UBLK_PARAM_TYPE_DISCARD  (1U << 1)

#ifndef IORING_SETUP_SQE128
#define IORING_SETUP_SQE128           (1U << 10)
#endif
#ifndef IORING_OP_URING_CMD_NUM
#define IORING_OP_URING_CMD_NUM       46U
#endif

typedef struct HostUblkCtrlCmd {
    uint32_t dev_id;
    uint16_t queue_id;
    uint16_t len;
    uint64_t addr;
    uint64_t data[1];
    uint16_t dev_path_len;
    uint16_t pad;
    uint32_t reserved;
} HostUblkCtrlCmd;

typedef struct HostUblkDevInfo {
    uint16_t nr_hw_queues;
    uint16_t queue_depth;
    uint16_t state;
    uint16_t pad0;
    uint32_t max_io_buf_bytes;
    uint32_t dev_id;
    int32_t  ublksrv_pid;
    uint32_t pad1;
    uint64_t flags;
    uint64_t ublksrv_flags;
    uint32_t owner_uid;
    uint32_t owner_gid;
    uint64_t reserved1;
    uint64_t reserved2;
} HostUblkDevInfo;

typedef struct HostUblkDesc {
    uint32_t op_flags;
    uint32_t nr_sectors;
    uint64_t start_sector;
    uint64_t addr;
} HostUblkDesc;

typedef struct HostUblkIoCmd {
    uint16_t q_id;
    uint16_t tag;
    int32_t  result;
    uint64_t addr;
} HostUblkIoCmd;

typedef struct HostUblkParamBasic {
    uint32_t attrs;
    uint8_t  logical_bs_shift;
    uint8_t  physical_bs_shift;
    uint8_t  io_opt_shift;
    uint8_t  io_min_shift;
    uint32_t max_sectors;
    uint32_t chunk_sectors;
    uint64_t dev_sectors;
    uint64_t virt_boundary_mask;
} HostUblkParamBasic;

typedef struct HostUblkParamDiscard {
    uint32_t discard_alignment;
    uint32_t discard_granularity;
    uint32_t max_discard_sectors;
    uint32_t max_write_zeroes_sectors;
    uint16_t max_discard_segments;
    uint16_t reserved0;
} HostUblkParamDiscard;

typedef struct HostUblkParamDevt {
    uint32_t char_major;
    uint32_t char_minor;
    uint32_t disk_major;
    uint32_t disk_minor;
} HostUblkParamDevt;

typedef struct HostUblkParamZoned {
    uint32_t max_open_zones;
    uint32_t max_active_zones;
    uint32_t max_zone_append_sectors;
    uint8_t  reserved[20];
} HostUblkParamZoned;

typedef struct HostUblkParams {
    uint32_t             len;
    uint32_t             types;
    HostUblkParamBasic   basic;
    HostUblkParamDiscard discard;
    HostUblkParamDevt    devt;
    HostUblkParamZoned   zoned;
} HostUblkParams;

#define HOST_UBLK_U_CMD_ADD_DEV    _IOWR('u', HOST_UBLK_CMD_ADD_DEV, \
                                         HostUblkCtrlCmd)
#define HOST_UBLK_U_CMD_DEL_DEV    _IOWR('u', HOST_UBLK_CMD_DEL_DEV, \
                                         HostUblkCtrlCmd)
#define HOST_UBLK_U_CMD_START_DEV  _IOWR('u', HOST_UBLK_CMD_START_DEV, \
                                         HostUblkCtrlCmd)
#define HOST_UBLK_U_CMD_STOP_DEV   _IOWR('u', HOST_UBLK_CMD_STOP_DEV, \
                                         HostUblkCtrlCmd)
#define HOST_UBLK_U_CMD_SET_PARAMS _IOWR('u', HOST_UBLK_CMD_SET_PARAMS, \
                                         HostUblkCtrlCmd)
#define HOST_UBLK_U_IO_FETCH_REQ   _IOWR('u', HOST_UBLK_IO_FETCH_REQ, \
                                         HostUblkIoCmd)
#define HOST_UBLK_U_IO_COMMIT_FETCH _IOWR('u', HOST_UBLK_IO_COMMIT_FETCH, \
                                          HostUblkIoCmd)

typedef struct HostDmaRegion {
    uint64_t gpa;
    uint64_t size;
    uint8_t *hva;
    int      fd;
} HostDmaRegion;

typedef struct HostNvmeQueue {
    uint64_t gpa;
    uint16_t size;
    uint16_t head;
    uint16_t tail;
    uint16_t phase;
    uint16_t cqid;
    uint16_t last_sq; /* last producer of an entry on this CQ */
    bool     active;
} HostNvmeQueue;

typedef struct HostServer {
    uint8_t          scratch[131072];
    uint32_t         active_sq, active_cq;
    FemuBlockEngine *eng;
    FemuBlockConfig  cfg;
    HostDmaRegion    dma[HOST_MAX_DMA_REGIONS];
    size_t           ndma;
    uint8_t          pci_cfg[256];
    int              db_fd;
    uint32_t         *db;
    uint32_t         cc;
    uint32_t         csts;
    uint32_t         aqa;
    uint64_t         asq_gpa;
    uint64_t         acq_gpa;
    HostNvmeQueue    asq;
    HostNvmeQueue    acq;
    HostNvmeQueue    iosq[HOST_MAX_IO_QS + 1];
    HostNvmeQueue    iocq[HOST_MAX_IO_QS + 1];
    uint64_t         sim_ns;
    uint64_t         seq;
    bool             aer_pending;
    uint64_t         read_cmds, write_cmds;
    uint64_t         read_sectors, write_sectors;
    uint64_t         total_io;
    uint64_t         last_lat_ns;
} HostServer;

static volatile sig_atomic_t g_host_stop;

static void host_handle_sig(int sig)
{
    (void)sig;
    g_host_stop = 1;
}

static uint8_t *host_gpa_to_hva(HostServer *s, uint64_t gpa, uint64_t len)
{
    for (size_t i = 0; i < s->ndma; i++) {
        if (gpa >= s->dma[i].gpa &&
            len <= s->dma[i].size &&
            gpa - s->dma[i].gpa <= s->dma[i].size - len) {
            return s->dma[i].hva + (gpa - s->dma[i].gpa);
        }
    }
    return NULL;
}

static void host_init_pci_cfg(HostServer *s)
{
    memset(s->pci_cfg, 0, sizeof(s->pci_cfg));
    /* VID 0x1b36, DID 0x0010, NVMe class 0x010802 */
    s->pci_cfg[0x00] = 0x36;
    s->pci_cfg[0x01] = 0x1b;
    s->pci_cfg[0x02] = 0x10;
    s->pci_cfg[0x03] = 0x00;
    s->pci_cfg[0x09] = 0x02;
    s->pci_cfg[0x0a] = 0x08;
    s->pci_cfg[0x0b] = 0x01;
}

/*
 * Keep the register page private. The fd contains only padding and
 * doorbells, and the peer cannot truncate the mapping underneath us.
 */
static bool host_map_doorbells(HostServer *s)
{
    int fd = memfd_create("femu-doorbells", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    void *page;

    if (fd < 0) {
        return false;
    }
    if (ftruncate(fd, HOST_DB_OFFSET + HOST_DB_BYTES) == 0 &&
        fcntl(fd,
              F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0) {
        page = mmap(NULL, HOST_DB_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED,
                    fd, HOST_DB_OFFSET);
        if (page != MAP_FAILED) {
            s->db = page;
            s->db_fd = fd;
            return true;
        }
    }
    int saved = errno;
    close(fd);
    errno = saved;
    return false;
}

static void host_store_db(HostServer *s, unsigned slot, uint32_t value)
{
    if (s->db) {
        __atomic_store_n(&s->db[slot], value, __ATOMIC_RELEASE);
    }
}

static void host_reset_ctrl(HostServer *s)
{
    for (unsigned i = 0; i < HOST_DB_SLOTS; i++) {
        host_store_db(s, i, 0);
    }
    s->aer_pending = false;
    s->cc = 0;
    s->csts = 0;
    memset(&s->asq, 0, sizeof(s->asq));
    memset(&s->acq, 0, sizeof(s->acq));
    s->active_sq = s->active_cq = 0;
    memset(s->iosq, 0, sizeof(s->iosq));
    memset(s->iocq, 0, sizeof(s->iocq));
}

/* Scatter-gather PRP1 / PRP2 / PRP-list DMA transfer into/out of @buf. */
static bool host_prp_rw(HostServer *s, uint64_t prp1, uint64_t prp2,
                        uint8_t *buf, uint32_t len, bool is_write_to_dev)
{
    uint32_t pgsz = 4096U;
    uint32_t off1 = (uint32_t)(prp1 & (pgsz - 1U));
    uint32_t first = pgsz - off1;
    uint32_t done = 0;

    if (first > len) {
        first = len;
    }
    {
        uint8_t *p = host_gpa_to_hva(s, prp1, first);

        if (!p) {
            return false;
        }
        if (is_write_to_dev) {
            memcpy(buf, p, first);
        } else {
            memcpy(p, buf, first);
        }
        done = first;
    }
    if (done == len) {
        return true;
    }
    if (len - done <= pgsz) {
        uint8_t *p = host_gpa_to_hva(s, prp2, len - done);

        if (!p) {
            return false;
        }
        if (is_write_to_dev) {
            memcpy(buf + done, p, len - done);
        } else {
            memcpy(p, buf + done, len - done);
        }
        return true;
    }
    /* PRP2 points to a PRP list of 64-bit page addresses. */
    {
        uint64_t list_base = prp2 & ~(uint64_t)(pgsz - 1U);
        uint32_t idx = (uint32_t)((prp2 & (pgsz - 1U)) / 8U);
        uint32_t hops = 0;

        if ((prp2 & 7U) != 0) {
            return false;
        }
        while (done < len) {
            uint64_t *entp = (uint64_t *)host_gpa_to_hva(
                s, list_base + (uint64_t)idx * 8ULL, 8ULL);
            uint64_t pg_gpa;
            uint32_t chunk;
            uint8_t *p;

            if (!entp) {
                return false;
            }
            pg_gpa = *entp;
            if (idx == (pgsz / 8U) - 1U && len - done > pgsz) {
                if ((pg_gpa & 7U) != 0 || ++hops > 64U) {
                    return false;
                }
                list_base = pg_gpa & ~(uint64_t)(pgsz - 1U);
                idx = (uint32_t)((pg_gpa & (pgsz - 1U)) / 8U);
                continue;
            }
            chunk = len - done;
            if (chunk > pgsz) {
                chunk = pgsz;
            }
            p = host_gpa_to_hva(s, pg_gpa, chunk);
            if (!p) {
                return false;
            }
            if (is_write_to_dev) {
                memcpy(buf + done, p, chunk);
            } else {
                memcpy(p, buf + done, chunk);
            }
            done += chunk;
            idx++;
        }
    }
    return true;
}

/*
 * The socket thread owns the DMA mappings until this dispatch returns.
 * Resolve both rings before consuming an SQE or changing media state.
 */
static HostNvmeCqe *host_cq_ring(HostServer *s, HostNvmeQueue *cq)
{
    return (HostNvmeCqe *)host_gpa_to_hva(
        s, cq->gpa, (uint64_t)cq->size * sizeof(HostNvmeCqe));
}

static void host_post_cqe(HostNvmeCqe *ring, HostNvmeQueue *cq, uint16_t sqid,
                          uint16_t sq_head, uint16_t cid, uint16_t status,
                          uint32_t dw0)
{
    HostNvmeCqe cqe;

    cqe.dw0 = dw0;
    cqe.dw1 = 0;
    cqe.sq_head = sq_head;
    cqe.sq_id = sqid;
    cqe.cid = cid;
    cqe.status = (uint16_t)((status << 1) | (cq->phase & 1U));
    /*
     * Publish the phase bit only after all data and CQE fields are visible.
     * Use bytes so even a misaligned DMA base needs no atomic word access.
     */
    uint8_t *entry = (uint8_t *)&ring[cq->tail];
    memcpy(entry, &cqe, 14);
    entry[15] = (uint8_t)(cqe.status >> 8);
    __atomic_store_n(entry + 14, (uint8_t)cqe.status, __ATOMIC_RELEASE);
    cq->last_sq = sqid;
    cq->tail++;
    if (cq->tail >= cq->size) {
        cq->tail = 0;
        cq->phase ^= 1U;
    }
}

/* Reserve one entry so equal head and tail always mean empty. */
static bool host_cq_full(const HostNvmeQueue *cq)
{
    return !cq->size || (cq->tail + 1U) % cq->size == cq->head;
}

/* A head doorbell can release only entries already published to the client. */
static bool host_update_cq_head(HostNvmeQueue *cq, uint32_t head)
{
    if (head < cq->size) {
        unsigned released = (head + cq->size - cq->head) % cq->size;
        unsigned posted = (cq->tail + cq->size - cq->head) % cq->size;

        if (released && released <= posted) {
            cq->head = head;
            return true;
        }
    }
    return false;
}

#define HOST_FW_REV "00000001"

static uint64_t host_data_units(uint64_t sectors)
{
    /* SMART counts thousands of 512-byte sectors, rounded up. */
    return sectors / 1000 + (sectors % 1000 != 0);
}

static uint16_t host_get_log(HostServer *s, const HostNvmeCmd *cmd)
{
    uint8_t page[512] = { 0 };
    uint8_t lid = cmd->cdw10 & 0xff;
    uint32_t numd = cmd->cdw10 >> 16;
    uint32_t limit = lid == 1 ? 64 : sizeof(page);

    if (lid < 1 || lid > 3) {
        return 0x0109; /* Invalid Log Page */
    }
    /* SMART is global. Error and firmware logs also accept NSID zero. */
    if ((cmd->nsid != UINT32_MAX && (lid == 2 || cmd->nsid != 0)) ||
        cmd->cdw11 || cmd->cdw12 || cmd->cdw13 || numd >= limit / 4) {
        return 0x0002;
    }
    switch (lid) {
    case 1: /* No persistent error records. */
        break;
    case 2: { /* SMART / Health Information */
        uint64_t reads = host_data_units(s->read_sectors);
        uint64_t writes = host_data_units(s->write_sectors);

        page[3] = 100; /* Available spare */
        memcpy(page + 32, &reads, sizeof(reads));
        memcpy(page + 48, &writes, sizeof(writes));
        memcpy(page + 64, &s->read_cmds, sizeof(s->read_cmds));
        memcpy(page + 80, &s->write_cmds, sizeof(s->write_cmds));
        break;
    }
    case 3: /* Firmware Slot Information */
        page[0] = 1;
        memcpy(page + 8, HOST_FW_REV, 8);
        break;
    }
    return host_prp_rw(s, cmd->prp1, cmd->prp2, page, 4 * (numd + 1),
                       false) ? 0 : 0x0002;
}

static void host_process_admin_sq(HostServer *s, uint16_t new_tail)
{
    HostNvmeCmd *ring = (HostNvmeCmd *)host_gpa_to_hva(
        s, s->asq.gpa, (uint64_t)s->asq.size * sizeof(HostNvmeCmd));
    HostNvmeCqe *completions = host_cq_ring(s, &s->acq);

    if (!ring || !completions || !s->asq.size || new_tail >= s->asq.size) {
        return;
    }
    unsigned budget = s->db ? 32 : UINT_MAX;

    while (budget-- && s->asq.head != new_tail && !host_cq_full(&s->acq)) {
        HostNvmeCmd cmd = ring[s->asq.head];
        uint16_t status = 0;
        uint32_t dw0 = 0;

        s->asq.head = (uint16_t)((s->asq.head + 1U) % s->asq.size);
        if (cmd.opcode == 0x0c) { /* Asynchronous Event Request */
            /*
             * AERL is zero. No events are generated by this endpoint.
             * Completing an idle request makes initiators resubmit forever.
             */
            if (!s->aer_pending) {
                s->aer_pending = true;
                continue;
            }
            status = 0x0105;
        } else if (cmd.opcode == 0x02) {
            status = host_get_log(s, &cmd);
        } else if (cmd.opcode == 0x06) { /* Identify */
            uint8_t idbuf[4096];
            uint8_t cns = (uint8_t)(cmd.cdw10 & 0xffU);

            memset(idbuf, 0, sizeof(idbuf));
            if (cns == 1U) {
                idbuf[0] = 0x36;
                idbuf[1] = 0x1b;
                memset(idbuf + 4, ' ', 60);
                memcpy(idbuf + 4, "FEMUHOSTD001", 12);
                memcpy(idbuf + 24, "FEMU-HOSTD-VFIO-USER", 20);
                memcpy(idbuf + 64, HOST_FW_REV, 8);
                idbuf[77] = 5;     /* MDTS = 128 KiB */
                idbuf[260] = 3;    /* One read-only firmware slot */
                idbuf[512] = 0x66; /* SQES */
                idbuf[513] = 0x44; /* CQES */
                idbuf[516] = 1;    /* NN = 1 */
                idbuf[520] = 1U << 2; /* ONCS: DSM */
            } else if (cns == 0U && cmd.nsid != 1U) {
                status = 0x000b;
            } else if (cns == 0U) {
                uint64_t nsze = (s->cfg.devsz_mb << 20) / s->cfg.lba_bytes;

                memcpy(idbuf, &nsze, sizeof(nsze));
                memcpy(idbuf + 8, &nsze, sizeof(nsze));
                memcpy(idbuf + 16, &nsze, sizeof(nsze));
                idbuf[128 + 2] = 9; /* 512 B LBA */
            } else if (cns == 2U) {
                /* Return only active IDs strictly above the starting NSID. */
                uint32_t one = cmd.nsid == 0 ? 1 : 0;

                memcpy(idbuf, &one, sizeof(one));
            } else if (cns == 3U && cmd.nsid == 1U) {
                idbuf[0] = 4; /* Command Set Identifier */
                idbuf[1] = 1; /* One byte, NVM (zero) */
            } else if (cns == 6U && !(cmd.cdw11 >> 24)) {
                /* No optional NVM command set controller capabilities. */
            } else {
                status = 0x0002;
            }
            if (status == 0 &&
                !host_prp_rw(s, cmd.prp1, cmd.prp2, idbuf, sizeof(idbuf),
                             false)) {
                status = 0x0002;
            }
        } else if (cmd.opcode == 0x05) { /* Create I/O CQ */
            uint16_t qid = (uint16_t)(cmd.cdw10 & 0xffffU);
            uint16_t qsz = (uint16_t)((cmd.cdw10 >> 16) + 1U);

            if (!qid || qid > HOST_MAX_IO_QS || s->iocq[qid].active) {
                status = 0x0101;
            } else if (qsz < 2 || qsz > HOST_QUEUE_DEPTH) {
                status = 0x0102;
            } else {
                host_store_db(s, 2U * qid + 1U, 0);
                s->iocq[qid].gpa = cmd.prp1;
                s->iocq[qid].size = qsz;
                s->iocq[qid].head = 0;
                s->iocq[qid].tail = 0;
                s->iocq[qid].phase = 1;
                s->iocq[qid].active = true;
                s->active_cq |= 1U << qid;
            }
        } else if (cmd.opcode == 0x01) { /* Create I/O SQ */
            uint16_t qid = (uint16_t)(cmd.cdw10 & 0xffffU);
            uint16_t qsz = (uint16_t)((cmd.cdw10 >> 16) + 1U);
            uint16_t cqid = (uint16_t)(cmd.cdw11 >> 16);

            if (!qid || qid > HOST_MAX_IO_QS || s->iosq[qid].active) {
                status = 0x0101;
            } else if (qsz < 2 || qsz > HOST_QUEUE_DEPTH) {
                status = 0x0102;
            } else if (!cqid || cqid > HOST_MAX_IO_QS ||
                       !s->iocq[cqid].active) {
                status = 0x0100;
            } else {
                host_store_db(s, 2U * qid, 0);
                s->iosq[qid].gpa = cmd.prp1;
                s->iosq[qid].size = qsz;
                s->iosq[qid].head = 0;
                s->iosq[qid].tail = 0;
                s->iosq[qid].cqid = cqid;
                s->iosq[qid].active = true;
                s->active_sq |= 1U << qid;
            }
        } else if (cmd.opcode == 0x00) { /* Delete I/O SQ */
            uint16_t qid = (uint16_t)(cmd.cdw10 & 0xffffU);

            if (!qid || qid > HOST_MAX_IO_QS || !s->iosq[qid].active) {
                status = 0x0101;
            } else {
                s->iosq[qid] = (HostNvmeQueue) { 0 };
                s->active_sq &= ~(1U << qid);
                host_store_db(s, 2U * qid, 0);
            }
        } else if (cmd.opcode == 0x04) { /* Delete I/O CQ */
            uint16_t qid = (uint16_t)(cmd.cdw10 & 0xffffU);

            if (!qid || qid > HOST_MAX_IO_QS || !s->iocq[qid].active) {
                status = 0x0101;
            } else {
                for (unsigned i = 1; i <= HOST_MAX_IO_QS; i++) {
                    if (s->iosq[i].active && s->iosq[i].cqid == qid) {
                        status = 0x010c;
                        break;
                    }
                }
                if (!status) {
                    s->iocq[qid] = (HostNvmeQueue) { 0 };
                    s->active_cq &= ~(1U << qid);
                    host_store_db(s, 2U * qid + 1U, 0);
                }
            }
        } else if (cmd.opcode == 0x09 || cmd.opcode == 0x0a) {
            if ((cmd.cdw10 & 0xffU) == 0x07U) {
                dw0 = ((HOST_MAX_IO_QS - 1U) << 16) | (HOST_MAX_IO_QS - 1U);
            }
        } else {
            status = 0x0001;
        }
        host_post_cqe(completions, &s->acq, 0, s->asq.head, cmd.cid,
                      status, dw0);
    }
}

static void host_process_io_sq(HostServer *s, uint16_t sqid, uint16_t new_tail)
{
    HostNvmeQueue *sq;
    HostNvmeQueue *cq;
    HostNvmeCmd *ring;
    HostNvmeCqe *completions;
    uint8_t *io_buf = NULL;

    if (!sqid || sqid > HOST_MAX_IO_QS || !s->iosq[sqid].active) {
        return;
    }
    sq = &s->iosq[sqid];
    cq = &s->iocq[sq->cqid];
    if (!cq->active || !sq->size || new_tail >= sq->size) {
        return;
    }
    ring = (HostNvmeCmd *)host_gpa_to_hva(
        s, sq->gpa, (uint64_t)sq->size * sizeof(HostNvmeCmd));
    completions = host_cq_ring(s, cq);
    if (!ring || !completions) {
        return;
    }
    io_buf = s->scratch;

    struct {
        uint64_t deadline;
        uint32_t latency;
        uint16_t head, cid, status;
    } pending[HOST_QUEUE_DEPTH];
    unsigned count = 0;
    unsigned budget = (cq->head + cq->size - cq->tail - 1U) % cq->size;

    if (s->db && budget > 32) {
        budget = 32;
    }
    while (budget-- && sq->head != new_tail) {
        HostNvmeCmd cmd = ring[sq->head];
        FemuIssue iss;
        FtlResult res;

        sq->head = (uint16_t)((sq->head + 1U) % sq->size);
        memset(&iss, 0, sizeof(iss));
        memset(&res, 0, sizeof(res));
        s->seq++;
        iss.id = s->seq;
        iss.sequence = s->seq;
        iss.arrival_ns = transport_arrival(&s->sim_ns, 5000);
        iss.domain_id = 1;


        if (!femu_block_nsid_valid(cmd.opcode, cmd.nsid)) {
            res.status = 0x000b; /* Invalid Namespace or Format */
        } else if (cmd.opcode == 0x00) { /* Flush */
            res = ftl_flush(s->eng, &iss, iss.domain_id);
        } else if (cmd.opcode == 0x09) { /* Dataset Management */
            uint32_t nr = (cmd.cdw10 & 0xffU) + 1U;
            FtlDiscardRange ranges[FEMU_DSM_MAX_RANGES];

            if (cmd.cdw11 & FEMU_DSM_DEALLOCATE) {
                if (!host_prp_rw(s, cmd.prp1, cmd.prp2, io_buf,
                                 nr * FEMU_DSM_RANGE_BYTES, true)) {
                    res.status = FEMU_MODEL_ERR_INVALID;
                } else {
                    femu_block_decode_dsm(ranges, io_buf, nr);
                    res = ftl_discard(s->eng, &iss, iss.domain_id, ranges, nr);
                }
            }
        } else if (cmd.opcode == 0x01 || cmd.opcode == 0x02) {
            uint64_t slba = ((uint64_t)cmd.cdw11 << 32) | cmd.cdw10;
            uint32_t nlb = (cmd.cdw12 & 0xffffU) + 1U;
            uint64_t bytes = (uint64_t)nlb * s->cfg.lba_bytes;
            FtlIo io;

            if (bytes == 0 || bytes > 131072U) {
                res.status = FEMU_MODEL_ERR_INVALID;
            } else if (cmd.opcode == 0x01 &&
                       !host_prp_rw(s, cmd.prp1, cmd.prp2, io_buf,
                                    (uint32_t)bytes, true)) {
                res.status = FEMU_MODEL_ERR_INVALID;
            } else {
                memset(&io, 0, sizeof(io));
                io.op = (cmd.opcode == 0x01) ? FTL_OP_WRITE : FTL_OP_READ;
                if (io.op == FTL_OP_WRITE) {
                    femu_model_write_flags(&io, cmd.cdw12, cmd.cdw13);
                }
                io.nsid = iss.domain_id;
                io.slba = slba;
                io.nlb = nlb;
                io.write_buf = (cmd.opcode == 0x01) ? io_buf : NULL;
                io.read_buf = (cmd.opcode == 0x02) ? io_buf : NULL;
                res = ftl_submit(s->eng, &iss, &io);
                if (cmd.opcode == 0x02 && res.status == FEMU_MODEL_OK &&
                    !host_prp_rw(s, cmd.prp1, cmd.prp2, io_buf,
                                 (uint32_t)bytes, false)) {
                    res.status = FEMU_MODEL_ERR_INVALID;
                }
            }
        } else {
            res.status = FEMU_MODEL_ERR_INVALID;
        }
        if (res.status == FEMU_MODEL_OK) {
            if (cmd.opcode == 0x01) {
                s->write_cmds++;
                s->write_sectors += (cmd.cdw12 & 0xffffU) + 1U;
            } else if (cmd.opcode == 0x02) {
                s->read_cmds++;
                s->read_sectors += (cmd.cdw12 & 0xffffU) + 1U;
            }
        }
        s->total_io++;
        s->last_lat_ns = res.latency_ns;
        if (!transport_paced) {
            host_post_cqe(completions, cq, sqid, sq->head, cmd.cid, res.status,
                          (uint32_t)res.latency_ns);
            continue;
        }
        pending[count].deadline = res.completion_ns;
        pending[count].latency = res.latency_ns;
        pending[count].head = sq->head;
        pending[count].cid = cmd.cid;
        pending[count++].status = res.status;
    }
    /* Admit the whole ready batch before waiting for its deadlines. */
    for (unsigned i = 0; i < count; i++) {
        transport_complete(pending[i].deadline);
        host_post_cqe(completions, cq, sqid, pending[i].head, pending[i].cid,
                      pending[i].status, pending[i].latency);
    }
}

static bool send_vfu_msg(int fd, const VfuHdr *hdr, const void *payload,
                         size_t plen, int pass_fd)
{
    uint8_t frame[sizeof(*hdr) + 4096];
    size_t total = sizeof(*hdr) + plen;
    size_t sent = 0;

    if (plen > 4096) {
        return false;
    }
    memcpy(frame, hdr, sizeof(*hdr));
    if (plen > 0) {
        memcpy(frame + sizeof(*hdr), payload, plen);
    }
    while (sent < total) {
        struct msghdr msg;
        struct iovec iov = {
            .iov_base = frame + sent,
            .iov_len = total - sent,
        };
        char cbuf[CMSG_SPACE(sizeof(int))];
        ssize_t n;

        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        if (sent == 0 && pass_fd >= 0) {
            struct cmsghdr *cm;

            memset(cbuf, 0, sizeof(cbuf));
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
            cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &pass_fd, sizeof(int));
        }
        n = sendmsg(fd, &msg, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static bool host_wait_request(HostServer *s, int fd);

static bool recv_stream_exact(HostServer *s, int fd, uint8_t *buf,
                              size_t len, int *got_fd)
{
    size_t got = 0;

    while (got < len) {
        struct msghdr msg;
        struct iovec iov = {
            .iov_base = buf + got,
            .iov_len = len - got,
        };
        char cbuf[CMSG_SPACE(sizeof(int))];
        bool extra_fd = false;
        ssize_t n;

        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        bool mapped = s && s->db && (s->csts == 1U || s->csts == 5U);

        n = recvmsg(fd, &msg, mapped ? MSG_DONTWAIT : 0);
        if (n < 0 && mapped && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!host_wait_request(s, fd)) {
                return false;
            }
            continue;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm;
             cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                const int *fds = (const int *)CMSG_DATA(cm);

                for (size_t i = 0; i < nfds; i++) {
                    if (got_fd && *got_fd < 0) {
                        *got_fd = fds[i];
                    } else {
                        close(fds[i]);
                        extra_fd = true;
                    }
                }
            }
        }
        /* Account for every delivered descriptor before rejecting a frame. */
        if (extra_fd || (msg.msg_flags & MSG_CTRUNC)) {
            return false;
        }
        got += (size_t)n;
    }
    return true;
}

static bool recv_vfu_msg(HostServer *s, int fd, VfuHdr *hdr, uint8_t *payload,
                         size_t cap, size_t *plen_out, int *got_fd)
{
    size_t plen;

    *got_fd = -1;
    *plen_out = 0;
    if (!recv_stream_exact(s, fd, (uint8_t *)hdr, sizeof(*hdr), got_fd) ||
        hdr->msg_size < sizeof(*hdr)) {
        goto fail;
    }
    plen = hdr->msg_size - sizeof(*hdr);
    if (plen > cap || (plen && !recv_stream_exact(s, fd, payload, plen,
                                                  got_fd))) {
        goto fail;
    }
    *plen_out = plen;
    return true;

fail:
    /* SCM_RIGHTS can arrive with the first byte of a partial header. */
    if (*got_fd >= 0) {
        close(*got_fd);
        *got_fd = -1;
    }
    return false;
}

static size_t host_region_info(HostServer *s, VfuRegInfo ri, uint8_t *out,
                               int *reply_fd)
{
    uint32_t available = ri.argsz;
    size_t len = sizeof(ri);

    ri.size = ri.index == VFIO_REGION_BAR0 ? 16384 :
              ri.index == VFIO_REGION_PCI_CFG ? sizeof(s->pci_cfg) : 0;
    ri.flags = ri.size ? VFIO_REGION_INFO_FLAG_READ |
                         VFIO_REGION_INFO_FLAG_WRITE : 0;
    ri.offset = 0;
    ri.argsz = sizeof(ri);
    ri.cap_offset = 0;
    if (ri.index == VFIO_REGION_BAR0 && s->db) {
        struct vfio_region_info_cap_sparse_mmap cap = {
            .header = { .id = VFIO_REGION_INFO_CAP_SPARSE_MMAP, .version = 1 },
            .nr_areas = 1,
        };
        struct vfio_region_sparse_mmap_area area = {
            .offset = HOST_DB_OFFSET, .size = HOST_DB_BYTES,
        };

        ri.argsz += sizeof(cap) + sizeof(area);
        ri.flags |= VFIO_REGION_INFO_FLAG_CAPS | VFIO_REGION_INFO_FLAG_MMAP;
        if (available >= ri.argsz) {
            ri.cap_offset = sizeof(ri);
            memcpy(out + len, &cap, sizeof(cap));
            len += sizeof(cap);
            memcpy(out + len, &area, sizeof(area));
            len += sizeof(area);
            *reply_fd = s->db_fd;
        }
    }
    memcpy(out, &ri, sizeof(ri));
    return len;
}

/*
 * Keep the submitted tail across CQ backpressure. Reset and queue
 * deletion discard it with the rest of the submission queue state.
 */
static void host_dispatch_sq(HostServer *s, unsigned id, uint32_t tail)
{
    HostNvmeQueue *sq = id ? &s->iosq[id] : &s->asq;

    if ((id && !sq->active) || tail >= sq->size) {
        return;
    }
    sq->tail = tail;
    if (tail == sq->head) {
        return;
    }
    if (!id) {
        if (!host_cq_full(&s->acq)) {
            host_process_admin_sq(s, tail);
        }
    } else if (!host_cq_full(&s->iocq[sq->cqid])) {
        host_process_io_sq(s, id, tail);
    }
}

/*
 * Give the next producer first use of newly available space. Snapshot the
 * starting point because posting an entry updates last_sq.
 */
static void host_resume_io(HostServer *s, unsigned id)
{
    HostNvmeQueue *cq = &s->iocq[id];
    unsigned start = cq->last_sq;

    for (unsigned n = 0; n < HOST_MAX_IO_QS && !host_cq_full(cq); n++) {
        unsigned i = (start + n) % HOST_MAX_IO_QS + 1;
        HostNvmeQueue *sq = &s->iosq[i];

        if (sq->active && sq->cqid == id) {
            uint32_t tail = s->db ?
                __atomic_load_n(&s->db[2 * i], __ATOMIC_ACQUIRE) : sq->tail;

            host_dispatch_sq(s, i, tail);
        }
    }
}

static void host_resume_mapped_rings(HostServer *s)
{
    if (!s->db && (s->csts == 1U || s->csts == 5U)) {
        host_dispatch_sq(s, 0, s->asq.tail);
        for (uint32_t m = s->active_cq; m; m &= m - 1) {
            host_resume_io(s, __builtin_ctz(m));
        }
    }
}

static bool host_socket_doorbell(HostServer *s, unsigned slot, uint32_t value)
{
    unsigned id = slot / 2U;
    HostNvmeQueue *cq = id ? &s->iocq[id] : &s->acq;

    if (!(slot & 1U)) {
        HostNvmeQueue *sq = id ? &s->iosq[id] : &s->asq;

        if ((id && !sq->active) || value >= sq->size) {
            return false;
        }
        host_dispatch_sq(s, id, value);
        return true;
    }
    if ((id && !cq->active) || value >= cq->size) {
        return false;
    }
    if (value == cq->head) {
        return true;
    }
    if (!host_update_cq_head(cq, value)) {
        return false;
    }
    if (id) {
        host_resume_io(s, id);
    } else {
        host_dispatch_sq(s, 0, s->asq.tail);
    }
    return true;
}

/* DMA unmap, reset and queue dispatch all run on the socket owner. */
static void host_poll_doorbells(HostServer *s)
{
    /* Apply admin queue creation and deletion before dispatching I/O. */
    host_update_cq_head(&s->acq, __atomic_load_n(&s->db[1], __ATOMIC_ACQUIRE));
    host_dispatch_sq(s, 0, __atomic_load_n(&s->db[0], __ATOMIC_ACQUIRE));

    for (uint32_t mask = s->active_cq; mask; mask &= mask - 1) {
        unsigned i = __builtin_ctz(mask);

        HostNvmeQueue *cq = &s->iocq[i];

        if (cq->active) {
            uint32_t head =
                __atomic_load_n(&s->db[2 * i + 1], __ATOMIC_ACQUIRE);
            bool full = host_cq_full(cq);

            if (host_update_cq_head(cq, head) && full) {
                host_resume_io(s, i);
            }
        }
    }
    for (uint32_t mask = s->active_sq; mask; mask &= mask - 1) {
        unsigned i = __builtin_ctz(mask);

        if (s->iosq[i].active) {
            uint32_t tail = __atomic_load_n(&s->db[2 * i], __ATOMIC_ACQUIRE);

            host_dispatch_sq(s, i, tail);
        }
    }
}

/*
 * A budgeted pass may leave commands behind. Keep processing CQ head
 * updates and DMA mappings until all pre-shutdown submissions retire.
 */
static void host_shutdown_progress(HostServer *s)
{
    if (s->csts != 5U) {
        return;
    }
    if (s->db) {
        host_poll_doorbells(s);
    }
    if (s->asq.head != s->asq.tail) {
        return;
    }
    for (uint32_t mask = s->active_sq; mask; mask &= mask - 1) {
        HostNvmeQueue *sq = &s->iosq[__builtin_ctz(mask)];

        if (sq->head != sq->tail) {
            return;
        }
    }
    s->csts = 9U;
}

static bool host_wait_request(HostServer *s, int fd)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };

    unsigned idle = 0;

    host_shutdown_progress(s);
    while (s->db && (s->csts == 1U || s->csts == 5U)) {
        uint64_t before = s->total_io;

        if (s->csts == 5U) {
            host_shutdown_progress(s);
        } else {
            host_poll_doorbells(s);
        }
        if (before != s->total_io) {
            idle = 0;
        } else if (idle < 256) {
            idle++;
        } else {
            struct timespec delay = { .tv_nsec = 20000 };

            nanosleep(&delay, NULL);
        }
        int ret = poll(&pfd, 1, 0);
        if (ret > 0) {
            return (pfd.revents & POLLIN) != 0;
        }
        if (ret < 0 && errno != EINTR) {
            return false;
        }
    }
    return true;
}

static void host_read_regs(HostServer *s, uint64_t offset, uint8_t *out,
                           uint32_t count)
{
    /*
     * The caller zero-fills reserved bytes. Support split reads of CAP,
     * ASQ and ACQ as well as naturally aligned 64-bit requests.
     */
    uint8_t regs[0x38] = { 0 };
    /* NVM command set, TO=1, contiguous queues and zero-based MQES. */
    uint64_t cap = 0x0000002001010000ULL | (HOST_QUEUE_DEPTH - 1U);
    uint32_t vs = 0x00020100U;

    if (offset >= sizeof(regs)) {
        return;
    }
    memcpy(regs, &cap, sizeof(cap));
    memcpy(regs + 0x08, &vs, sizeof(vs));
    memcpy(regs + 0x14, &s->cc, sizeof(s->cc));
    memcpy(regs + 0x1c, &s->csts, sizeof(s->csts));
    memcpy(regs + 0x24, &s->aqa, sizeof(s->aqa));
    memcpy(regs + 0x28, &s->asq_gpa, sizeof(s->asq_gpa));
    memcpy(regs + 0x30, &s->acq_gpa, sizeof(s->acq_gpa));
    if (count > sizeof(regs) - offset) {
        count = sizeof(regs) - offset;
    }
    memcpy(out, regs + offset, count);
}

static void host_write_cc(HostServer *s, uint32_t cc)
{
    if (!(cc & 1U)) {
        host_reset_ctrl(s);
    } else if (!(s->cc & 1U)) {
        s->asq.gpa = s->asq_gpa;
        s->asq.size = (s->aqa & 0xfffU) + 1U;
        s->acq.gpa = s->acq_gpa;
        s->acq.size = ((s->aqa >> 16) & 0xfffU) + 1U;
        s->acq.phase = 1;
    }
    s->cc = cc;
    s->csts = cc & 1U;
    if (s->csts && (cc & (3U << 14))) {
        s->csts = (cc & (2U << 14)) ? 9U : 5U;
        host_shutdown_progress(s);
    }
}

static void host_serve_vfu_conn(HostServer *s, int conn_fd)
{
    uint8_t inbuf[4096];
    uint8_t outbuf[4096];
    VfuHdr hdr;
    size_t plen = 0;
    int got_fd = -1;

    while (host_wait_request(s, conn_fd) &&
           recv_vfu_msg(s, conn_fd, &hdr, inbuf, sizeof(inbuf), &plen,
                        &got_fd)) {
        VfuHdr rep = hdr;
        int reply_fd = -1;
        size_t rlen = 0;

        rep.flags = VFIO_USER_F_TYPE_REPLY;
        rep.error_no = 0;

        if (hdr.cmd == VFIO_USER_VERSION) {
            static const char caps[] =
                "{\"capabilities\":{\"max_msg_fds\":1,"
                "\"max_data_xfer_size\":4096}}";
            VfuVersion v = { .major = 0, .minor = 0 };

            memcpy(outbuf, &v, sizeof(v));
            memcpy(outbuf + sizeof(v), caps, sizeof(caps));
            rlen = sizeof(v) + sizeof(caps);
        } else if (hdr.cmd == VFIO_USER_DEVICE_GET_INFO) {
            VfuDevInfo di = {
                .argsz = sizeof(di),
                .flags = VFIO_DEVICE_FLAGS_RESET | VFIO_DEVICE_FLAGS_PCI,
                .num_regions = 8,
                .num_irqs = 5,
            };

            memcpy(outbuf, &di, sizeof(di));
            rlen = sizeof(di);
        } else if (hdr.cmd == VFIO_USER_DEVICE_GET_REGINFO &&
                   plen >= sizeof(VfuRegInfo)) {
            VfuRegInfo ri;

            memcpy(&ri, inbuf, sizeof(ri));
            if (ri.index >= 8 || ri.argsz < sizeof(ri)) {
                rep.flags |= VFIO_USER_F_ERROR;
                rep.error_no = EINVAL;
            } else {
                rlen = host_region_info(s, ri, outbuf, &reply_fd);
            }
        } else if (hdr.cmd == VFIO_USER_DEVICE_GET_IRQINFO &&
                   plen >= sizeof(VfuIrqInfo)) {
            VfuIrqInfo ii;

            memcpy(&ii, inbuf, sizeof(ii));
            ii.flags = 1; /* EVENTFD */
            ii.count = (ii.index == 2U) ? (HOST_MAX_IO_QS + 1U) : 1U;
            memcpy(outbuf, &ii, sizeof(ii));
            rlen = sizeof(ii);
        } else if (hdr.cmd == VFIO_USER_DEVICE_SET_IRQS) {
            rlen = 0;
        } else if (hdr.cmd == VFIO_USER_DEVICE_RESET) {
            host_reset_ctrl(s);
            rlen = 0;
        } else if (hdr.cmd == VFIO_USER_DMA_MAP &&
                   plen >= sizeof(VfuDmaMap) && got_fd >= 0 &&
                   s->ndma < HOST_MAX_DMA_REGIONS) {
            VfuDmaMap dm;
            struct stat st;
            void *p;

            memcpy(&dm, inbuf, sizeof(dm));
            if (fstat(got_fd, &st) != 0 || dm.size == 0 ||
                dm.offset > (uint64_t)st.st_size ||
                dm.size > (uint64_t)st.st_size - dm.offset) {
                rep.flags |= VFIO_USER_F_ERROR;
                rep.error_no = EINVAL;
                close(got_fd);
                got_fd = -1;
            } else {
                p = mmap(NULL, (size_t)dm.size, PROT_READ | PROT_WRITE,
                         MAP_SHARED, got_fd, (off_t)dm.offset);
                if (p == MAP_FAILED) {
                    rep.flags |= VFIO_USER_F_ERROR;
                    rep.error_no = (uint32_t)errno;
                    close(got_fd);
                } else {
                    s->dma[s->ndma++] = (HostDmaRegion) {
                        .gpa = dm.iova,
                        .size = dm.size,
                        .hva = (uint8_t *)p,
                        .fd = got_fd,
                    };
                    host_resume_mapped_rings(s);
                }
                got_fd = -1;
            }
        } else if (hdr.cmd == VFIO_USER_DMA_UNMAP &&
                   plen >= sizeof(VfuDmaUnmap)) {
            VfuDmaUnmap du;
            bool found = false;

            memcpy(&du, inbuf, sizeof(du));
            for (size_t i = 0; i < s->ndma; i++) {
                if (s->dma[i].gpa == du.iova && s->dma[i].size == du.size) {
                    munmap(s->dma[i].hva, (size_t)s->dma[i].size);
                    close(s->dma[i].fd);
                    s->dma[i] = s->dma[s->ndma - 1];
                    s->ndma--;
                    found = true;
                    break;
                }
            }
            if (!found) {
                rep.flags |= VFIO_USER_F_ERROR;
                rep.error_no = ENOENT;
            } else {
                memcpy(outbuf, &du, sizeof(du));
                rlen = sizeof(du);
            }
        } else if (hdr.cmd == VFIO_USER_REGION_READ &&
                   plen >= sizeof(VfuRegAccess)) {
            VfuRegAccess ra;

            memcpy(&ra, inbuf, sizeof(ra));
            if (ra.count > sizeof(outbuf) - sizeof(ra)) {
                rep.flags |= VFIO_USER_F_ERROR;
                rep.error_no = EINVAL;
            } else {
                memcpy(outbuf, &ra, sizeof(ra));
                rlen = sizeof(ra) + ra.count;
                memset(outbuf + sizeof(ra), 0, ra.count);
                if (ra.region == VFIO_REGION_PCI_CFG &&
                    ra.offset <= sizeof(s->pci_cfg) &&
                    ra.count <= sizeof(s->pci_cfg) - ra.offset) {
                    memcpy(outbuf + sizeof(ra), s->pci_cfg + ra.offset,
                           ra.count);
                } else if (ra.region == VFIO_REGION_BAR0) {
                    host_read_regs(s, ra.offset, outbuf + sizeof(ra), ra.count);
                }
            }
        } else if (hdr.cmd == VFIO_USER_REGION_WRITE &&
                   plen >= sizeof(VfuRegAccess)) {
            VfuRegAccess ra;
            const uint8_t *wdata = inbuf + sizeof(ra);

            memcpy(&ra, inbuf, sizeof(ra));
            if (ra.count > plen - sizeof(ra)) {
                rep.flags |= VFIO_USER_F_ERROR;
                rep.error_no = EINVAL;
            } else if (ra.region == VFIO_REGION_PCI_CFG &&
                       ra.offset == 4 && ra.count == 2) {
                memcpy(s->pci_cfg + 4, wdata, 2);
            } else if (ra.region == VFIO_REGION_BAR0) {
                if (ra.offset == 0x14 && ra.count == 4) {
                    uint32_t cc;

                    memcpy(&cc, wdata, sizeof(cc));
                    host_write_cc(s, cc);
                } else if (ra.offset == 0x24 && ra.count == 4) {
                    memcpy(&s->aqa, wdata, 4);
                } else if (ra.offset == 0x28 && ra.count == 8) {
                    memcpy(&s->asq_gpa, wdata, 8);
                } else if (ra.offset == 0x30 && ra.count == 8) {
                    memcpy(&s->acq_gpa, wdata, 8);
                } else if (ra.offset >= HOST_DB_OFFSET && ra.count == 4 &&
                           ra.offset < HOST_DB_OFFSET + HOST_DB_SLOTS * 4U &&
                           ra.offset % 4U == 0 &&
                           (s->csts == 1U || s->csts == 5U)) {
                    unsigned slot = (ra.offset - HOST_DB_OFFSET) / 4U;
                    uint32_t db;

                    memcpy(&db, wdata, sizeof(db));
                    if (s->db) {
                        host_store_db(s, slot, db);
                    } else if (!host_socket_doorbell(s, slot, db)) {
                        rep.flags |= VFIO_USER_F_ERROR;
                        rep.error_no = EINVAL;
                    }
                }
            }
            if (!(rep.flags & VFIO_USER_F_ERROR)) {
                memcpy(outbuf, &ra, sizeof(ra));
                rlen = sizeof(ra);
            }
        } else {
            rep.flags |= VFIO_USER_F_ERROR;
            rep.error_no = ENOTSUP;
        }
        if (got_fd >= 0) {
            close(got_fd);
            got_fd = -1;
        }
        if (hdr.flags & VFIO_USER_F_NO_REPLY) {
            continue;
        }
        rep.msg_size = (uint32_t)(sizeof(rep) + rlen);
        if (!send_vfu_msg(conn_fd, &rep, rlen ? outbuf : NULL, rlen,
                          reply_fd)) {
            break;
        }
    }
}

static void host_cleanup_dma(HostServer *s)
{
    for (size_t i = 0; i < s->ndma; i++) {
        munmap(s->dma[i].hva, (size_t)s->dma[i].size);
        close(s->dma[i].fd);
    }
    s->ndma = 0;
}

/* Dispatch one ublk I/O descriptor into libfemu-core. */
static FtlResult host_ublk_dispatch(HostServer *s, const HostUblkDesc *d)
{
    uint32_t op = d->op_flags & 0xffU;
    FemuIssue iss = {
        .id = ++s->seq,
        .sequence = s->seq,
        .arrival_ns = transport_arrival(&s->sim_ns, 5000),
        .domain_id = 1,
    };


    if (op == HOST_UBLK_IO_OP_FLUSH) {
        return ftl_flush(s->eng, &iss, 1);
    }
    if (op != HOST_UBLK_IO_OP_READ && op != HOST_UBLK_IO_OP_WRITE &&
        op != HOST_UBLK_IO_OP_DISCARD) {
        return (FtlResult){ .status = FEMU_MODEL_ERR_UNSUPPORTED };
    }
    if (op == HOST_UBLK_IO_OP_DISCARD) {
        FtlDiscardRange r = { .slba = d->start_sector, .nlb = d->nr_sectors };

        return ftl_discard(s->eng, &iss, 1, &r, 1);
    }
    {
        FtlIo io;
        void *buf = (void *)(uintptr_t)d->addr;

        memset(&io, 0, sizeof(io));
        io.op = (op == HOST_UBLK_IO_OP_WRITE) ? FTL_OP_WRITE : FTL_OP_READ;
        io.nsid = 1;
        io.flags = FTL_IO_F_NO_PLACEMENT;
        if (io.op == FTL_OP_WRITE && (d->op_flags & HOST_UBLK_IO_F_FUA)) {
            io.flags |= FTL_IO_F_FUA;
        }
        io.slba = d->start_sector;
        io.nlb = d->nr_sectors;
        io.write_buf = (op == HOST_UBLK_IO_OP_WRITE) ? buf : NULL;
        io.read_buf = (op == HOST_UBLK_IO_OP_READ) ? buf : NULL;
        return ftl_submit(s->eng, &iss, &io);
    }
}

#ifdef __linux__
/* Minimal pure-C11 io_uring wrapper (no liburing dependency). */
typedef struct MiniUring {
    int      ring_fd;
    uint8_t *sq_ring;
    size_t   sq_ring_sz;
    uint8_t *cq_ring;
    size_t   cq_ring_sz;
    uint8_t *sqes;
    size_t   sqes_sz;
    size_t   sqe_stride;
    uint32_t *sq_head;
    uint32_t *sq_tail;
    uint32_t *sq_mask;
    uint32_t *sq_array;
    uint32_t *cq_head;
    uint32_t *cq_tail;
    uint32_t *cq_mask;
    struct io_uring_cqe *cqes;
} MiniUring;

static void mini_uring_destroy(MiniUring *u);

static int mini_uring_init(MiniUring *u, uint32_t entries, uint32_t flags)
{
    struct io_uring_params p;

    memset(u, 0, sizeof(*u));
    u->ring_fd = -1;
    memset(&p, 0, sizeof(p));
    p.flags = flags;
    u->ring_fd = (int)syscall(__NR_io_uring_setup, entries, &p);
    if (u->ring_fd < 0) {
        return -errno;
    }
    u->sqe_stride = (flags & IORING_SETUP_SQE128) ? 128U : 64U;
    u->sq_ring_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    u->cq_ring_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    u->sqes_sz = p.sq_entries * u->sqe_stride;

    u->sq_ring = mmap(NULL, u->sq_ring_sz, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE, u->ring_fd,
                      IORING_OFF_SQ_RING);
    u->cq_ring = mmap(NULL, u->cq_ring_sz, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE, u->ring_fd,
                      IORING_OFF_CQ_RING);
    u->sqes = mmap(NULL, u->sqes_sz, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_POPULATE, u->ring_fd, IORING_OFF_SQES);
    if (u->sq_ring == MAP_FAILED || u->cq_ring == MAP_FAILED ||
        u->sqes == MAP_FAILED) {
        int err = -errno;

        mini_uring_destroy(u);
        return err;
    }
    u->sq_head = (uint32_t *)(u->sq_ring + p.sq_off.head);
    u->sq_tail = (uint32_t *)(u->sq_ring + p.sq_off.tail);
    u->sq_mask = (uint32_t *)(u->sq_ring + p.sq_off.ring_mask);
    u->sq_array = (uint32_t *)(u->sq_ring + p.sq_off.array);
    u->cq_head = (uint32_t *)(u->cq_ring + p.cq_off.head);
    u->cq_tail = (uint32_t *)(u->cq_ring + p.cq_off.tail);
    u->cq_mask = (uint32_t *)(u->cq_ring + p.cq_off.ring_mask);
    u->cqes = (struct io_uring_cqe *)(u->cq_ring + p.cq_off.cqes);
    return 0;
}

static void mini_uring_destroy(MiniUring *u)
{
    if (u->sqes && u->sqes != MAP_FAILED) {
        munmap(u->sqes, u->sqes_sz);
    }
    if (u->cq_ring && u->cq_ring != MAP_FAILED) {
        munmap(u->cq_ring, u->cq_ring_sz);
    }
    if (u->sq_ring && u->sq_ring != MAP_FAILED) {
        munmap(u->sq_ring, u->sq_ring_sz);
    }
    if (u->ring_fd >= 0) {
        close(u->ring_fd);
    }
}

static uint8_t *mini_uring_get_sqe(MiniUring *u)
{
    uint32_t tail = atomic_load_explicit((_Atomic uint32_t *)u->sq_tail,
                                         memory_order_relaxed);
    uint32_t idx = tail & *u->sq_mask;
    uint8_t *sqe = u->sqes + idx * u->sqe_stride;

    memset(sqe, 0, u->sqe_stride);
    u->sq_array[idx] = idx;
    return sqe;
}

static void mini_uring_advance_sq(MiniUring *u, uint32_t n)
{
    uint32_t tail = atomic_load_explicit((_Atomic uint32_t *)u->sq_tail,
                                         memory_order_relaxed);

    atomic_store_explicit((_Atomic uint32_t *)u->sq_tail, tail + n,
                          memory_order_release);
}

static int mini_uring_enter(MiniUring *u, uint32_t to_submit,
                            uint32_t min_complete)
{
    uint32_t left = to_submit;

    /* A positive submit count does not guarantee the wait completed. */
    while (left) {
        int n = syscall(__NR_io_uring_enter, u->ring_fd, left,
                        0, 0, NULL, 0);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (!n || (uint32_t)n > left) {
            errno = EIO;
            return -1;
        }
        left -= n;
    }
    while (min_complete) {
        uint32_t head = atomic_load_explicit((_Atomic uint32_t *)u->cq_head,
                                             memory_order_relaxed);
        uint32_t tail = atomic_load_explicit((_Atomic uint32_t *)u->cq_tail,
                                             memory_order_acquire);

        if (tail - head >= min_complete) {
            break;
        }
        if (syscall(__NR_io_uring_enter, u->ring_fd, 0, min_complete,
                    IORING_ENTER_GETEVENTS, NULL, 0) < 0 && errno != EINTR) {
            return -1;
        }
    }
    return to_submit;
}

static int ublk_ctrl_rpc(MiniUring *ctrl_ring, int ctrl_fd, uint32_t cmd_op,
                         const HostUblkCtrlCmd *ccmd)
{
    uint8_t *sqe = mini_uring_get_sqe(ctrl_ring);
    uint32_t head;
    uint32_t tail;
    int32_t res;

    sqe[0] = (uint8_t)IORING_OP_URING_CMD_NUM;
    memcpy(sqe + 4, &ctrl_fd, sizeof(int));
    memcpy(sqe + 8, &cmd_op, sizeof(uint32_t));
    memcpy(sqe + 48, ccmd, sizeof(*ccmd));
    mini_uring_advance_sq(ctrl_ring, 1);

    if (mini_uring_enter(ctrl_ring, 1, 1) < 0) {
        return -errno;
    }
    head = atomic_load_explicit((_Atomic uint32_t *)ctrl_ring->cq_head,
                                memory_order_relaxed);
    tail = atomic_load_explicit((_Atomic uint32_t *)ctrl_ring->cq_tail,
                                memory_order_acquire);
    if (head == tail) {
        return -EIO;
    }
    res = ctrl_ring->cqes[head & *ctrl_ring->cq_mask].res;
    atomic_store_explicit((_Atomic uint32_t *)ctrl_ring->cq_head, head + 1,
                          memory_order_release);
    return res;
}

typedef struct UblkStartArg {
    atomic_bool failed;
    MiniUring *ctrl_ring;
    int        ctrl_fd;
    uint32_t   dev_id;
    int        pid;
    uint64_t   size_mb;
    uint16_t   qdepth;
    int        rc;
} UblkStartArg;

static void *ublk_start_thread(void *opaque)
{
    UblkStartArg *a = opaque;
    HostUblkCtrlCmd cc;

    memset(&cc, 0, sizeof(cc));
    cc.dev_id = a->dev_id;
    cc.queue_id = 0xffffU;
    cc.data[0] = (uint64_t)a->pid;
    a->rc = ublk_ctrl_rpc(a->ctrl_ring, a->ctrl_fd, HOST_UBLK_U_CMD_START_DEV,
                          &cc);
    if (a->rc < 0) {
        fprintf(stderr, "femu-hostd: UBLK_U_CMD_START_DEV failed (%d)\n",
                a->rc);
        atomic_store(&a->failed, true);
    } else {
        fprintf(stderr, "femu-hostd: ublk ready at /dev/ublkb%u (%" PRIu64
                " MiB, qdepth=%u)\n", a->dev_id, a->size_mb, a->qdepth);
        fflush(stderr);
    }
    return NULL;
}

static int run_ublk_server(uint64_t size_mb)
{
    HostServer srv;
    MiniUring ctrl_ring;
    MiniUring io_ring;
    HostUblkDevInfo info;
    HostUblkCtrlCmd cc;
    HostUblkParams params;
    UblkStartArg sarg;
    bool failed = false;
    pthread_t sth;
    const uint16_t qdepth = HOST_QUEUE_DEPTH;
    const uint32_t max_io = 131072;
    int ctrl_fd = -1;
    int cdev_fd = -1;
    HostUblkDesc *iods = NULL;
    size_t iods_sz;
    uint8_t *io_pool = NULL;
    char cdev_path[64];
    char *err = NULL;
    int rc = 1;

    memset(&srv, 0, sizeof(srv));
    femu_block_config_default(&srv.cfg);
    srv.cfg.devsz_mb = size_mb;
    srv.cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    srv.eng = ftl_engine_create(&srv.cfg, &err);
    if (!srv.eng) {
        fprintf(stderr, "femu-hostd: %s\n", err ? err : "ftl init failed");
        free(err);
        return 1;
    }

    ctrl_fd = open("/dev/ublk-control", O_RDWR);
    if (ctrl_fd < 0) {
        perror("femu-hostd: open /dev/ublk-control (modprobe ublk_drv)");
        ftl_engine_destroy(srv.eng);
        return 1;
    }
    if (mini_uring_init(&ctrl_ring, 8, IORING_SETUP_SQE128) < 0) {
        perror("femu-hostd: io_uring_setup(ctrl)");
        close(ctrl_fd);
        ftl_engine_destroy(srv.eng);
        return 1;
    }

    memset(&info, 0, sizeof(info));
    info.nr_hw_queues = 1;
    info.queue_depth = qdepth;
    info.max_io_buf_bytes = max_io;
    info.dev_id = UINT32_MAX;
    info.ublksrv_pid = getpid();
    info.flags = HOST_UBLK_F_CMD_IOCTL_ENCODE;

    memset(&cc, 0, sizeof(cc));
    cc.dev_id = UINT32_MAX;
    cc.queue_id = 0xffffU;
    cc.len = sizeof(info);
    cc.addr = (uint64_t)(uintptr_t)&info;
    if (ublk_ctrl_rpc(&ctrl_ring, ctrl_fd, HOST_UBLK_U_CMD_ADD_DEV, &cc) < 0) {
        perror("femu-hostd: UBLK_U_CMD_ADD_DEV");
        goto out_ctrl;
    }

    memset(&params, 0, sizeof(params));
    params.len = sizeof(params);
    params.types = HOST_UBLK_PARAM_TYPE_BASIC | HOST_UBLK_PARAM_TYPE_DISCARD;
    params.basic.logical_bs_shift = 9;
    params.basic.physical_bs_shift = 12;
    params.basic.io_opt_shift = 12;
    params.basic.io_min_shift = 9;
    params.basic.max_sectors = max_io / 512U;
    params.basic.dev_sectors = (size_mb << 20) / 512ULL;
    params.discard.discard_granularity = 4096;
    params.discard.max_discard_sectors = max_io / 512U;
    params.discard.max_discard_segments = 1;

    memset(&cc, 0, sizeof(cc));
    cc.dev_id = info.dev_id;
    cc.queue_id = 0xffffU;
    cc.len = sizeof(params);
    cc.addr = (uint64_t)(uintptr_t)&params;
    if (ublk_ctrl_rpc(&ctrl_ring, ctrl_fd, HOST_UBLK_U_CMD_SET_PARAMS,
                      &cc) < 0) {
        perror("femu-hostd: UBLK_U_CMD_SET_PARAMS");
        goto out_del;
    }

    snprintf(cdev_path, sizeof(cdev_path), "/dev/ublkc%u", info.dev_id);
    cdev_fd = open(cdev_path, O_RDWR);
    if (cdev_fd < 0) {
        perror("femu-hostd: open /dev/ublkcN");
        goto out_del;
    }
    iods_sz = (size_t)qdepth * sizeof(HostUblkDesc);
    iods_sz = (iods_sz + 4095U) & ~4095U;
    iods = mmap(NULL, iods_sz, PROT_READ, MAP_SHARED, cdev_fd, 0);
    if (iods == MAP_FAILED) {
        perror("femu-hostd: mmap ublkc");
        iods = NULL;
        goto out_cdev;
    }
    if (posix_memalign((void **)&io_pool, 4096,
                       (size_t)qdepth * max_io) != 0) {
        goto out_cdev;
    }
    memset(io_pool, 0, (size_t)qdepth * max_io);

    if (mini_uring_init(&io_ring, qdepth * 2U, 0) < 0) {
        perror("femu-hostd: io_uring_setup(io)");
        goto out_cdev;
    }

    /* Queue initial UBLK_U_IO_FETCH_REQ for every tag before START_DEV. */
    for (uint16_t tag = 0; tag < qdepth; tag++) {
        uint8_t *sqe = mini_uring_get_sqe(&io_ring);
        uint32_t cmd_op = HOST_UBLK_U_IO_FETCH_REQ;
        uint64_t udata = tag;
        HostUblkIoCmd ic = {
            .q_id = 0,
            .tag = tag,
            .result = 0,
            .addr = (uint64_t)(uintptr_t)(io_pool + (size_t)tag * max_io),
        };

        sqe[0] = (uint8_t)IORING_OP_URING_CMD_NUM;
        memcpy(sqe + 4, &cdev_fd, sizeof(int));
        memcpy(sqe + 8, &cmd_op, sizeof(uint32_t));
        memcpy(sqe + 32, &udata, sizeof(uint64_t));
        memcpy(sqe + 48, &ic, sizeof(ic));
        mini_uring_advance_sq(&io_ring, 1);
    }
    if (mini_uring_enter(&io_ring, qdepth, 0) < 0) {
        perror("femu-hostd: submit initial FETCH_REQ");
        goto out_ioring;
    }

    /*
     * START_DEV invokes kernel add_disk(), which reads the partition table
     * through our io_ring before START_DEV returns. Run START_DEV on a helper
     * thread and enter the I/O loop immediately.
     */
    sarg.ctrl_ring = &ctrl_ring;
    sarg.ctrl_fd = ctrl_fd;
    sarg.dev_id = info.dev_id;
    sarg.pid = getpid();
    sarg.size_mb = size_mb;
    sarg.qdepth = qdepth;
    atomic_init(&sarg.failed, false);
    sarg.rc = -1;
    if (pthread_create(&sth, NULL, ublk_start_thread, &sarg) != 0) {
        goto out_ioring;
    }

    {
        struct sigaction sa;

        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = host_handle_sig;
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGTERM, &sa, NULL);
    }

    while (!g_host_stop && !failed && !atomic_load(&sarg.failed)) {
        struct pollfd pfd = { .fd = io_ring.ring_fd, .events = POLLIN };
        int ent = poll(&pfd, 1, 100);
        uint32_t head;
        uint32_t tail;
        uint32_t submitted = 0;
        uint64_t deadlines[HOST_QUEUE_DEPTH];

        if (ent < 0 && errno == EINTR) {
            continue;
        }
        if (!ent) {
            continue;
        }
        if (ent < 0 || !(pfd.revents & POLLIN)) {
            failed = true;
            break;
        }
        head = atomic_load_explicit((_Atomic uint32_t *)io_ring.cq_head,
                                    memory_order_relaxed);
        tail = atomic_load_explicit((_Atomic uint32_t *)io_ring.cq_tail,
                                    memory_order_acquire);
        while (head != tail) {
            struct io_uring_cqe *cqe = &io_ring.cqes[head & *io_ring.cq_mask];
            uint64_t tag = cqe->user_data;
            int32_t cres = cqe->res;

            head++;
            if (cres == HOST_UBLK_IO_RES_OK && tag < qdepth &&
                submitted < qdepth) {
                HostUblkDesc d = iods[tag];
                uint8_t *buf = io_pool + (size_t)tag * max_io;
                FtlResult fr;
                uint8_t *sqe = mini_uring_get_sqe(&io_ring);
                uint32_t cmd_op = HOST_UBLK_U_IO_COMMIT_FETCH;
                uint64_t udata = tag;
                HostUblkIoCmd ic = {
                    .q_id = 0,
                    .tag = tag,
                    .addr = (uint64_t)(uintptr_t)buf,
                };

                d.addr = (uint64_t)(uintptr_t)buf;
                fr = host_ublk_dispatch(&srv, &d);
                deadlines[submitted] = fr.completion_ns;
                ic.result = (fr.status == FEMU_MODEL_OK) ?
                            (int32_t)(d.nr_sectors * 512U) : -EIO;
                sqe[0] = (uint8_t)IORING_OP_URING_CMD_NUM;
                memcpy(sqe + 4, &cdev_fd, sizeof(int));
                memcpy(sqe + 8, &cmd_op, sizeof(uint32_t));
                memcpy(sqe + 32, &udata, sizeof(uint64_t));
                memcpy(sqe + 48, &ic, sizeof(ic));
                mini_uring_advance_sq(&io_ring, 1);
                submitted++;
            } else {
                failed = true;
                break;
            }
        }
        atomic_store_explicit((_Atomic uint32_t *)io_ring.cq_head, head,
                              memory_order_release);
        for (uint32_t i = 0; !failed && i < submitted; ) {
            uint32_t next = i + 1;

            transport_complete(deadlines[i]);
            while (next < submitted &&
                   (!transport_paced || deadlines[next] <= deadlines[i])) {
                next++;
            }
            if (mini_uring_enter(&io_ring, next - i, 0) < 0) {
                perror("femu-hostd: submit COMMIT_FETCH");
                failed = true;
            }
            i = next;
        }
    }

    /* Tear down io_ring + cdev before joining START_DEV so SIGINT never hangs. */
    mini_uring_destroy(&io_ring);
    memset(&io_ring, 0, sizeof(io_ring));
    io_ring.ring_fd = -1;
    if (iods) {
        munmap(iods, iods_sz);
        iods = NULL;
    }
    if (cdev_fd >= 0) {
        close(cdev_fd);
        cdev_fd = -1;
    }
    pthread_join(sth, NULL);
    memset(&cc, 0, sizeof(cc));
    cc.dev_id = info.dev_id;
    cc.queue_id = 0xffffU;
    (void)ublk_ctrl_rpc(&ctrl_ring, ctrl_fd, HOST_UBLK_U_CMD_STOP_DEV, &cc);
    rc = (!failed && sarg.rc == 0) ? 0 : 1;

out_ioring:
    mini_uring_destroy(&io_ring);
out_cdev:
    free(io_pool);
    if (iods) {
        munmap(iods, iods_sz);
    }
    if (cdev_fd >= 0) {
        close(cdev_fd);
    }
out_del:
    memset(&cc, 0, sizeof(cc));
    cc.dev_id = info.dev_id;
    cc.queue_id = 0xffffU;
    (void)ublk_ctrl_rpc(&ctrl_ring, ctrl_fd, HOST_UBLK_U_CMD_DEL_DEV, &cc);
out_ctrl:
    mini_uring_destroy(&ctrl_ring);
    close(ctrl_fd);
    ftl_engine_destroy(srv.eng);
    return rc;
}
#else
static int run_ublk_server(uint64_t size_mb)
{
    (void)size_mb;
    fprintf(stderr, "femu-hostd: ublk requires Linux 6.0+\n");
    return 1;
}
#endif

typedef struct SelfTestArg {
    HostServer *srv;
    int         fd;
} SelfTestArg;

static void *vfu_selftest_server_fn(void *opaque)
{
    SelfTestArg *a = opaque;

    host_serve_vfu_conn(a->srv, a->fd);
    return NULL;
}

static void vfu_client_rpc(int fd, uint16_t id, uint16_t cmd,
                           const void *req, size_t rlen, int pass_fd,
                           uint8_t *rep_buf, size_t *rep_len)
{
    VfuHdr h = {
        .msg_id = id,
        .cmd = cmd,
        .msg_size = (uint32_t)(sizeof(h) + rlen),
        .flags = VFIO_USER_F_TYPE_COMMAND,
    };
    VfuHdr rh;
    int unused_fd = -1;

    assert(send_vfu_msg(fd, &h, req, rlen, pass_fd));
    assert(recv_vfu_msg(NULL, fd, &rh, rep_buf, 4096, rep_len, &unused_fd));
    assert(rh.msg_id == id);
    assert((rh.flags & VFIO_USER_F_ERROR) == 0);
}

static void vfu_bar0_write(int fd, uint16_t id, uint64_t off,
                           const void *val, uint32_t sz)
{
    uint8_t buf[64];
    uint8_t rep[64];
    size_t rlen = 0;
    VfuRegAccess ra = { .offset = off, .region = VFIO_REGION_BAR0, .count = sz };

    memcpy(buf, &ra, sizeof(ra));
    memcpy(buf + sizeof(ra), val, sz);
    vfu_client_rpc(fd, id, VFIO_USER_REGION_WRITE, buf, sizeof(ra) + sz, -1,
                   rep, &rlen);
}

/* A pipe reports HUP only when every copy of its writer has closed. */
static void host_test_rights(size_t offset, unsigned count, bool complete)
{
    uint8_t frame[sizeof(VfuHdr) + 4] = { 0 };
    VfuHdr hdr = { .msg_size = sizeof(frame) };
    uint8_t payload[4];
    int sv[2], ends[2], fd, writers[4];
    struct iovec iov = { .iov_base = frame + offset, .iov_len = 1 };
    char control[CMSG_SPACE(sizeof(writers))] = { 0 };
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
        .msg_controllen = CMSG_SPACE(count * sizeof(int)),
    };
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    struct pollfd reader = { .events = POLLIN };
    size_t len;
    bool ok;

    assert(count && count <= 4 && offset < sizeof(frame));
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    assert(pipe(ends) == 0);
    reader.fd = ends[0];
    memcpy(frame, &hdr, sizeof(hdr));
    if (offset) {
        assert(write(sv[0], frame, offset) == (ssize_t)offset);
    }
    for (unsigned i = 0; i < count; i++) {
        writers[i] = ends[1];
    }
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(count * sizeof(int));
    memcpy(CMSG_DATA(cm), writers, count * sizeof(int));
    assert(sendmsg(sv[0], &msg, 0) == 1);
    close(ends[1]);
    if (complete) {
        size_t left = sizeof(frame) - offset - 1;

        assert(write(sv[0], frame + offset + 1, left) == (ssize_t)left);
    }
    close(sv[0]);
    ok = recv_vfu_msg(NULL, sv[1], &hdr, payload, sizeof(payload), &len, &fd);
    assert(ok == (complete && count == 1));
    if (ok) {
        assert(fd >= 0 && len == sizeof(payload));
        assert(poll(&reader, 1, 0) == 0);
        close(fd);
    } else {
        assert(fd == -1 && !len);
    }
    assert(poll(&reader, 1, 0) == 1 && (reader.revents & POLLHUP));
    close(sv[1]);
    close(ends[0]);
}

static void host_test_ring(HostServer *s, unsigned slot, uint32_t value)
{
    if (s->db) {
        host_store_db(s, slot, value);
        host_poll_doorbells(s);
    } else {
        assert(host_socket_doorbell(s, slot, value));
    }
}

static void host_test_queues(HostServer *s, bool mapped)
{
    HostNvmeCmd admin[16] = {
        { .opcode = 5, .cdw10 = 1 },
        { .opcode = 5, .cdw10 = 1 | HOST_QUEUE_DEPTH << 16 },
        { .opcode = 5, .cdw10 = 1 | 3 << 16, .prp1 = 16384 },
        { .opcode = 5, .cdw10 = 1 | 3 << 16, .prp1 = 20480 },
        { .opcode = 1, .cdw10 = 1, .cdw11 = 1 << 16 },
        { .opcode = 1, .cdw10 = 1 | HOST_QUEUE_DEPTH << 16, .cdw11 = 1 << 16 },
        { .opcode = 1, .cdw10 = 1 | 3 << 16, .cdw11 = 1 << 16, .prp1 = 12288 },
        { .opcode = 1, .cdw10 = 1 | 3 << 16, .cdw11 = 1 << 16, .prp1 = 20480 },
        { .opcode = 1, .cdw10 = 2 | 3 << 16, .cdw11 = 1 << 16, .prp1 = 20480 },
        { .opcode = 4, .cdw10 = 1 },
        { .opcode = 0, .cdw10 = 1 },
        { .opcode = 4, .cdw10 = 1 },
        { .opcode = 0, .cdw10 = 2 },
        { .opcode = 4, .cdw10 = 1 },
    };
    const uint16_t status[] = {
        0x102, 0x102, 0, 0x101, 0x102, 0x102, 0, 0x101, 0, 0x10c,
        0, 0x10c, 0, 0,
    };
    HostNvmeCqe replies[16] = { 0 }, cq[4] = { 0 };
    HostNvmeCmd sq[4] = { { .nsid = 1, .cid = 123 } };
    uint32_t db[HOST_DB_SLOTS] = { 0 };
    uint64_t seq = s->seq;

    host_reset_ctrl(s);
    s->db = mapped ? db : NULL;
    s->csts = 1;
    s->asq = (HostNvmeQueue){ .gpa = 4096, .size = 16 };
    s->acq = (HostNvmeQueue){ .gpa = 8192, .size = 16, .phase = 1 };
    s->dma[0] = (HostDmaRegion){ 4096, sizeof(admin), (uint8_t *)admin, -1 };
    s->dma[1] = (HostDmaRegion){
        8192, sizeof(replies), (uint8_t *)replies, -1
    };
    s->dma[2] = (HostDmaRegion){ 12288, sizeof(sq), (uint8_t *)sq, -1 };
    s->dma[3] = (HostDmaRegion){ 16384, sizeof(cq), (uint8_t *)cq, -1 };
    s->ndma = 3;
    host_test_ring(s, 0, 10);
    assert(s->iosq[1].gpa == 12288 && s->iocq[1].gpa == 16384);

    /* The tail survives a missing CQ. Mapping it must deliver exactly once. */
    host_test_ring(s, 2, 1);
    assert(s->seq == seq && !s->iosq[1].head);
    s->ndma = 4;
    for (int i = 0; i < 2; i++) {
        if (mapped) {
            host_poll_doorbells(s);
        } else {
            host_resume_mapped_rings(s);
        }
    }
    assert(s->seq == seq + 1 && s->iosq[1].head == 1);
    assert(cq[0].cid == 123 && cq[0].status == 1 && !cq[1].status);
    host_test_ring(s, 0, 14);
    for (unsigned i = 0; i < sizeof(status) / sizeof(status[0]); i++) {
        assert(replies[i].status == (status[i] << 1 | 1));
    }
    assert(!s->active_sq && !s->active_cq);
    s->ndma = 0;
    s->db = NULL;
    host_reset_ctrl(s);
}

static int run_self_test(void)
{
    HostServer srv;
    FemuBlockConfig cfg;
    int sv[2];
    int mfd;
    uint8_t *gram;
    pthread_t th;
    SelfTestArg arg;
    uint8_t rep[4096];
    size_t rlen = 0;
    uint16_t mid = 1;
    char *err = NULL;

    memset(&srv, 0, sizeof(srv));
    femu_block_config_default(&cfg);
    cfg.devsz_mb = 4;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 24;
    cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    srv.cfg = cfg;
    srv.eng = ftl_engine_create(&cfg, &err);
    assert(srv.eng && !err);
    host_init_pci_cfg(&srv);

    /* Spec mandates SOCK_STREAM for vfio-user! */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    arg.srv = &srv;
    arg.fd = sv[0];
    assert(pthread_create(&th, NULL, vfu_selftest_server_fn, &arg) == 0);

    /* 1. Negotiate vfio-user VERSION + JSON caps, IRQ info & PCIe header. */
    {
        VfuVersion v = { 0, 0 };
        VfuRegAccess ra = { .offset = 0, .region = VFIO_REGION_PCI_CFG,
                            .count = 16 };
        VfuIrqInfo ii = { .argsz = sizeof(ii), .index = 2 };

        vfu_client_rpc(sv[1], mid++, VFIO_USER_VERSION, &v, sizeof(v), -1,
                       rep, &rlen);
        assert(rlen > sizeof(v) &&
               strstr((const char *)(rep + sizeof(v)), "max_msg_fds") != NULL);
        vfu_client_rpc(sv[1], mid++, VFIO_USER_DEVICE_GET_IRQINFO, &ii,
                       sizeof(ii), -1, rep, &rlen);
        vfu_client_rpc(sv[1], mid++, VFIO_USER_REGION_READ, &ra, sizeof(ra),
                       -1, rep, &rlen);
        assert(rep[sizeof(ra) + 0] == 0x36 && rep[sizeof(ra) + 1] == 0x1b);
    }

    /* 2. Map 1 MiB shared guest RAM via memfd + SCM_RIGHTS DMA_MAP. */
    mfd = memfd_create("femu-vfu-ram", 0);
    assert(mfd >= 0);
    assert(ftruncate(mfd, 1024 * 1024) == 0);
    gram = mmap(NULL, 1024 * 1024, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    assert(gram != MAP_FAILED);
    {
        VfuDmaMap dm = {
            .argsz = sizeof(dm),
            .flags = 3,
            .offset = 0,
            .iova = 0x100000ULL,
            .size = 1024 * 1024,
        };

        vfu_client_rpc(sv[1], mid++, VFIO_USER_DMA_MAP, &dm, sizeof(dm), mfd,
                       rep, &rlen);
    }

    /* 3. Enable NVMe controller via BAR0, Identify, Create I/O CQ/SQ. */
    {
        uint32_t aqa = (15U << 16) | 15U;
        uint64_t asq = 0x100000ULL;
        uint64_t acq = 0x104000ULL;
        uint32_t cc = 1U;
        uint32_t db;
        HostNvmeCmd *asqe = (HostNvmeCmd *)(gram + 0x0000);
        HostNvmeCqe *acqe = (HostNvmeCqe *)(gram + 0x4000);

        vfu_bar0_write(sv[1], mid++, 0x24, &aqa, 4);
        vfu_bar0_write(sv[1], mid++, 0x28, &asq, 8);
        vfu_bar0_write(sv[1], mid++, 0x30, &acq, 8);
        vfu_bar0_write(sv[1], mid++, 0x14, &cc, 4);

        /* Identify Ctrl -> 0x110000 */
        memset(&asqe[0], 0, sizeof(asqe[0]));
        asqe[0].opcode = 0x06;
        asqe[0].cid = 10;
        asqe[0].prp1 = 0x110000ULL;
        asqe[0].cdw10 = 1;
        /* Create I/O CQ 1 at 0x10c000 */
        memset(&asqe[1], 0, sizeof(asqe[1]));
        asqe[1].opcode = 0x05;
        asqe[1].cid = 11;
        asqe[1].prp1 = 0x10c000ULL;
        asqe[1].cdw10 = (63U << 16) | 1U;
        /* Create I/O SQ 1 bound to CQ 1 at 0x108000 */
        memset(&asqe[2], 0, sizeof(asqe[2]));
        asqe[2].opcode = 0x01;
        asqe[2].cid = 12;
        asqe[2].prp1 = 0x108000ULL;
        asqe[2].cdw10 = (63U << 16) | 1U;
        asqe[2].cdw11 = (1U << 16);

        db = 3;
        vfu_bar0_write(sv[1], mid++, 0x1000, &db, 4);
        assert((acqe[0].status >> 1) == 0 && (acqe[2].status >> 1) == 0);
        assert(memcmp(gram + 0x10000 + 24, "FEMU-HOSTD-VFIO-USER", 20) == 0);
        assert(gram[0x10000 + 512] == 0x66 && gram[0x10000 + 513] == 0x44);
    }

    /* 4. Submit 16x4 KiB Writes + 12 KiB PRP-list Write/Read over I/O SQ 1. */
    {
        HostNvmeCmd *isqe = (HostNvmeCmd *)(gram + 0x8000);
        HostNvmeCqe *icqe = (HostNvmeCqe *)(gram + 0xc000);
        uint64_t *prpl = (uint64_t *)(gram + 0x60000);
        uint32_t tail = 0;

        for (uint32_t i = 0; i < 16; i++) {
            uint64_t w_gpa = 0x120000ULL + (uint64_t)i * 4096ULL;

            memset(gram + 0x20000 + i * 4096U, (int)(0x30 + i), 4096);
            memset(&isqe[tail], 0, sizeof(isqe[tail]));
            isqe[tail].opcode = 0x01;
            isqe[tail].cid = (uint16_t)(100 + i);
            isqe[tail].nsid = 1;
            isqe[tail].prp1 = w_gpa;
            isqe[tail].cdw10 = i * 8U;
            isqe[tail].cdw12 = 7U;
            tail++;
        }
        /* 12 KiB (3 pages) multi-page write via PRP1 + PRP-list */
        memset(gram + 0x70000, 0x7a, 4096);
        memset(gram + 0x71000, 0x7b, 4096);
        memset(gram + 0x72000, 0x7c, 4096);
        prpl[0] = 0x171000ULL;
        prpl[1] = 0x172000ULL;
        memset(&isqe[tail], 0, sizeof(isqe[tail]));
        isqe[tail].opcode = 0x01;
        isqe[tail].cid = 150;
        isqe[tail].nsid = 1;
        isqe[tail].prp1 = 0x170000ULL;
        isqe[tail].prp2 = 0x160000ULL;
        isqe[tail].cdw10 = 200U;
        isqe[tail].cdw12 = 23U; /* 24 sectors = 12 KiB */
        tail++;
        vfu_bar0_write(sv[1], mid++, 0x1008, &tail, 4);

        for (uint32_t i = 0; i < 16; i++) {
            uint64_t r_gpa = 0x140000ULL + (uint64_t)i * 4096ULL;

            memset(&isqe[tail], 0, sizeof(isqe[tail]));
            isqe[tail].opcode = 0x02;
            isqe[tail].cid = (uint16_t)(200 + i);
            isqe[tail].nsid = 1;
            isqe[tail].prp1 = r_gpa;
            isqe[tail].cdw10 = i * 8U;
            isqe[tail].cdw12 = 7U;
            tail++;
        }
        /* Read back 12 KiB via PRP-list into 0x180000..0x182fff */
        prpl[4] = 0x181000ULL;
        prpl[5] = 0x182000ULL;
        memset(&isqe[tail], 0, sizeof(isqe[tail]));
        isqe[tail].opcode = 0x02;
        isqe[tail].cid = 250;
        isqe[tail].nsid = 1;
        isqe[tail].prp1 = 0x180000ULL;
        isqe[tail].prp2 = 0x160020ULL;
        isqe[tail].cdw10 = 200U;
        isqe[tail].cdw12 = 23U;
        tail++;
        vfu_bar0_write(sv[1], mid++, 0x1008, &tail, 4);

        for (uint32_t i = 0; i < 16; i++) {
            assert((icqe[17 + i].status >> 1) == 0);
            assert(icqe[17 + i].dw0 >= (uint32_t)cfg.pg_rd_lat);
            assert(gram[0x40000 + i * 4096U] == (uint8_t)(0x30 + i));
        }
        assert((icqe[33].status >> 1) == 0);
        assert(gram[0x80000] == 0x7a && gram[0x81000] == 0x7b &&
               gram[0x82000] == 0x7c);
    }

    /* An outstanding AER must not stop discovery or consume a CQ slot. */
    {
        HostNvmeCmd *sq = (HostNvmeCmd *)gram;
        HostNvmeCqe *cq = (HostNvmeCqe *)(gram + 0x4000);
        uint8_t *smart = gram + 0x12000;
        uint32_t tail = 15;

        sq[3] = (HostNvmeCmd) { .opcode = 0x0c, .cid = 13 };
        sq[4] = (HostNvmeCmd) { .opcode = 0x06, .cid = 14, .nsid = 1,
                               .cdw10 = 3, .prp1 = 0x111000 };
        sq[5] = (HostNvmeCmd) { .opcode = 0x02, .cid = 15, .nsid = UINT32_MAX,
                               .cdw10 = (127U << 16) | 2, .prp1 = 0x112000 };
        sq[6] = (HostNvmeCmd) { .opcode = 0x02, .cid = 16, .nsid = UINT32_MAX,
                               .cdw10 = (127U << 16) | 3, .prp1 = 0x113000 };
        sq[7] = (HostNvmeCmd) { .opcode = 0x02, .cid = 17, .nsid = UINT32_MAX,
                               .cdw10 = (15U << 16) | 1, .prp1 = 0x114000 };
        sq[8] = (HostNvmeCmd) { .opcode = 0x0c, .cid = 18 };
        sq[9] = sq[5];
        sq[9].cid = 19;
        sq[9].cdw11 = 1; /* NUMDU exceeds the log length. */
        sq[10] = sq[7];
        sq[10].cid = 20;
        sq[10].cdw12 = 4; /* Log page offsets are not advertised. */
        sq[11] = sq[6];
        sq[11].cid = 21;
        sq[11].nsid = 0;
        sq[12] = sq[7];
        sq[12].cid = 22;
        sq[12].nsid = 0;
        sq[13] = sq[5];
        sq[13].cid = 23;
        sq[13].cdw11 = 1U << 16; /* Unsupported log specific identifier. */
        sq[14] = sq[5];
        sq[14].cid = 24;
        sq[14].cdw10 = (1023U << 16) | 5;
        memset(gram + 0x14000, 0xff, 65);
        vfu_bar0_write(sv[1], mid++, 0x1000, &tail, 4);
        for (unsigned i = 3; i < 7; i++) {
            assert(cq[i].cid == i + 11 && cq[i].status == 1);
        }
        assert(gram[0x11000] == 4 && gram[0x11001] == 1);
        assert(smart[32] == 1 && smart[48] == 1);
        assert(smart[64] == 17 && smart[80] == 17);
        assert(memcmp(gram + 0x13008, HOST_FW_REV, 8) == 0);
        assert(gram[0x14000] == 0 && gram[0x14040] == 0xff);
        assert(cq[7].cid == 18 && (cq[7].status >> 1) == 0x105);
        assert(cq[8].cid == 19 && (cq[8].status >> 1) == 2);
        assert(cq[9].cid == 20 && (cq[9].status >> 1) == 2);

        assert(cq[10].cid == 21 && cq[10].status == 1);
        assert(cq[11].cid == 22 && cq[11].status == 1);
        assert(cq[12].cid == 23 && (cq[12].status >> 1) == 2);
        assert(cq[13].cid == 24 && (cq[13].status >> 1) == 0x109);

        /* Exercise DEVICE_RESET and DMA_UNMAP. */
        vfu_client_rpc(sv[1], mid++, VFIO_USER_DEVICE_RESET, NULL, 0, -1,
                       rep, &rlen);
        {
            VfuDmaUnmap du = {
                .argsz = sizeof(du),
                .flags = 0,
                .iova = 0x100000ULL,
                .size = 1024 * 1024,
            };

            vfu_client_rpc(sv[1], mid++, VFIO_USER_DMA_UNMAP, &du, sizeof(du),
                           -1, rep, &rlen);
        }
    }

    close(sv[1]);
    pthread_join(th, NULL);
    assert(!srv.aer_pending);
    close(sv[0]);
    munmap(gram, 1024 * 1024);
    close(mfd);
    host_cleanup_dma(&srv);

    /*
     * More commands than the mapped dispatch budget, with a CQ that
     * fills before shutdown can complete.
     */
    {
        HostNvmeCmd sq[64] = { 0 };
        HostNvmeCqe cq[40] = { 0 };
        uint32_t db[HOST_DB_SLOTS] = { 0 };
        uint64_t before = srv.total_io;

        for (unsigned i = 0; i < 48; i++) {
            sq[i].nsid = 1;
            sq[i].cid = i;
        }
        srv.db = db;
        srv.ndma = 2;
        srv.dma[0] = (HostDmaRegion){ 4096, sizeof(sq), (uint8_t *)sq, -1 };
        srv.dma[1] = (HostDmaRegion){ 8192, sizeof(cq), (uint8_t *)cq, -1 };
        srv.active_sq = srv.active_cq = 1U << 1;
        srv.iosq[1] = (HostNvmeQueue){ .active = true, .size = 64,
                                      .gpa = 4096, .cqid = 1 };
        srv.iocq[1] = (HostNvmeQueue){ .active = true, .size = 40,
                                      .gpa = 8192, .phase = 1 };
        db[2] = 48;
        host_write_cc(&srv, 1U | (1U << 14));
        assert(srv.csts == 5 && srv.iosq[1].head == 32);
        host_shutdown_progress(&srv);
        assert(srv.csts == 5 && srv.iosq[1].head == 39);
        db[3] = 39;
        host_shutdown_progress(&srv);
        assert(srv.csts == 9 && srv.total_io == before + 48);
        assert(cq[7].cid == 47 && cq[7].status == 0);
        srv.db = NULL;
        srv.ndma = 0;
        host_reset_ctrl(&srv);
    }

    host_test_rights(1, 1, true);
    host_test_rights(sizeof(VfuHdr) + 1, 1, true);
    host_test_rights(0, 1, false);
    host_test_rights(sizeof(VfuHdr), 1, false);
    host_test_rights(0, 2, true);
    host_test_rights(0, 4, true);
    host_test_queues(&srv, false);
    host_test_queues(&srv, true);

    /* 5. Verify ublk descriptor dispatch path against libfemu-core. */
    {
        uint8_t ubuf[4096];
        uint8_t rbuf[4096];
        HostUblkDesc dw = {
            .op_flags = HOST_UBLK_IO_OP_WRITE,
            .nr_sectors = 8,
            .start_sector = 256,
            .addr = (uint64_t)(uintptr_t)ubuf,
        };
        HostUblkDesc dr = {
            .op_flags = HOST_UBLK_IO_OP_READ,
            .nr_sectors = 8,
            .start_sector = 256,
            .addr = (uint64_t)(uintptr_t)rbuf,
        };
        FtlResult rw, rr;

        memset(ubuf, 0x9c, sizeof(ubuf));
        memset(rbuf, 0, sizeof(rbuf));
        rw = host_ublk_dispatch(&srv, &dw);
        rr = host_ublk_dispatch(&srv, &dr);
        assert(rw.status == FEMU_MODEL_OK && rr.status == FEMU_MODEL_OK);
        assert(memcmp(ubuf, rbuf, sizeof(ubuf)) == 0);
        assert(rr.latency_ns >= (uint64_t)cfg.pg_rd_lat);
    }

    assert(ftl_engine_check_invariants(srv.eng, &err));
    assert(!err);
    ftl_engine_destroy(srv.eng);
    printf("femu-hostd: self-test ok (SOCK_STREAM vfio-user + PRP-list + "
           "ublk -> libfemu-core)\n");
    return 0;
}

/* The vfio-user server runs a single connection on the main thread. */
static volatile sig_atomic_t vfu_stop;
static volatile sig_atomic_t vfu_fd = -1;

static void vfu_request_stop(int sig)
{
    int saved = errno;

    (void)sig;
    vfu_stop = 1;
    if (vfu_fd >= 0) {
        shutdown(vfu_fd, SHUT_RDWR);
    }
    errno = saved;
}

static void vfu_release_socket(const char *path, const struct stat *bound)
{
    struct stat current;

    if (lstat(path, &current) == 0 && S_ISSOCK(current.st_mode) &&
        current.st_dev == bound->st_dev && current.st_ino == bound->st_ino &&
        unlink(path) < 0 && errno != ENOENT) {
        perror("femu-hostd: release socket");
    }
}

int main(int argc, char **argv)
{
    static const struct option opts[] = {
        { "pace", no_argument, NULL, 'P' },
        { "transport", required_argument, NULL, 't' },
        { "socket", required_argument, NULL, 's' },
        { "size-mb", required_argument, NULL, 'm' },
        { "mapped-doorbells", no_argument, NULL, 'd' },
        { "self-test", no_argument, NULL, 'T' },
        { NULL, 0, NULL, 0 },
    };
    const char *transport = "vfio-user";
    const char *sock_path = NULL;
    char default_sock[sizeof(((struct sockaddr_un *)0)->sun_path)];
    uint64_t size_mb = 64;
    bool self_test = false;
    bool mapped = false;
    int opt;

    while ((opt = getopt_long(argc, argv, "t:s:m:Td", opts, NULL)) != -1) {
        if (opt == 'P') {
            transport_paced = true;
            continue;
        }
        if (opt == 't') {
            transport = optarg;
        } else if (opt == 's') {
            sock_path = optarg;
        } else if (opt == 'm') {
            if (!femu_transport_u64(optarg, &size_mb) || !size_mb) {
                fprintf(stderr, "femu-hostd: bad --size-mb\n");
                return 2;
            }
        } else if (opt == 'd') {
            mapped = true;
        } else if (opt == 'T') {
            self_test = true;
        } else {
            return 2;
        }
    }

    if (mapped && (self_test || strcmp(transport, "vfio-user"))) {
        fprintf(stderr, "femu-hostd: --mapped-doorbells requires vfio-user\n");
        return 2;
    }
    if (self_test) {
        return run_self_test();
    }
    if (!strcmp(transport, "ublk")) {
        return run_ublk_server(size_mb);
    }
    if (!strcmp(transport, "vfio-user")) {
        HostServer srv;
        struct sockaddr_un sun;
        struct stat bound;
        struct sigaction sa = { .sa_handler = vfu_request_stop };
        int lfd, cfd;
        int result = 1;
        char *err = NULL;

        if (!sock_path) {
            const char *rt = getenv("XDG_RUNTIME_DIR");
            int len = snprintf(default_sock, sizeof(default_sock),
                               "%s/femu-hostd.sock", (rt && *rt) ? rt : "/tmp");

            if (len < 0 || (size_t)len >= sizeof(default_sock)) {
                fprintf(stderr, "femu-hostd: default socket path too long\n");
                return 2;
            }
            sock_path = default_sock;
        }
        if (!*sock_path || strlen(sock_path) >= sizeof(sun.sun_path)) {
            fprintf(stderr, "femu-hostd: invalid socket path\n");
            return 2;
        }
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGINT, &sa, NULL) || sigaction(SIGTERM, &sa, NULL)) {
            perror("femu-hostd: sigaction");
            return 1;
        }
        memset(&srv, 0, sizeof(srv));
        femu_block_config_default(&srv.cfg);
        srv.cfg.devsz_mb = size_mb;
        srv.cfg.payload_mode = FEMU_PAYLOAD_BYTES;
        srv.eng = ftl_engine_create(&srv.cfg, &err);
        if (!srv.eng) {
            fprintf(stderr, "femu-hostd: %s\n", err ? err : "init failed");
            free(err);
            return 1;
        }
        host_init_pci_cfg(&srv);
        lfd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (lfd < 0) {
            perror("femu-hostd: socket");
            goto out_engine;
        }
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        memcpy(sun.sun_path, sock_path, strlen(sock_path) + 1);

        /* Create the socket owner-only. Never replace an existing path. */
        mode_t mask = umask(0177);
        int rc = bind(lfd, (struct sockaddr *)&sun, sizeof(sun));
        int saved = errno;

        umask(mask);
        if (rc < 0) {
            errno = saved;
            perror("femu-hostd: bind");
            goto out_listener;
        }
        if (lstat(sock_path, &bound) < 0 || !S_ISSOCK(bound.st_mode)) {
            fprintf(stderr, "femu-hostd: cannot identify bound socket\n");
            goto out_listener;
        }
        if (listen(lfd, 4) < 0) {
            perror("femu-hostd: listen");
            goto out_socket;
        }
        if (mapped && !host_map_doorbells(&srv)) {
            perror("femu-hostd: map doorbells");
            goto out_socket;
        }
        fprintf(stderr, "femu-hostd: vfio-user (SOCK_STREAM) listening on %s\n",
                sock_path);
        vfu_fd = lfd;
        cfd = vfu_stop ? -1 : accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            vfu_fd = cfd;
            if (!vfu_stop) {
                host_serve_vfu_conn(&srv, cfd);
            }
            vfu_fd = -1;
            close(cfd);
        } else if (!vfu_stop) {
            perror("femu-hostd: accept");
            goto out_socket;
        }
        result = 0;
out_socket:
        vfu_fd = -1;
        vfu_release_socket(sock_path, &bound);
out_listener:
        close(lfd);
        if (srv.db) {
            munmap(srv.db, HOST_DB_BYTES);
            close(srv.db_fd);
        }
        host_cleanup_dma(&srv);
out_engine:
        ftl_engine_destroy(srv.eng);
        return result;
    }
    fprintf(stderr, "femu-hostd: unknown transport '%s'\n", transport);
    return 2;
}
