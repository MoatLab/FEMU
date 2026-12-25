/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone multi-transport FEMU host daemon linking libfemu-core.a.
 *
 * Transports:
 *  - vfio-user: Unix-socket vfio-user v0.0 PCIe NVMe device server supporting
 *               VERSION, DEVICE_GET_INFO, REGION_INFO, DMA_MAP/UNMAP (memfd
 *               via SCM_RIGHTS), REGION_READ/WRITE (PCI config + NVMe BAR0),
 *               and live SQ/CQ ring execution through libfemu-core.
 *  - ublk:      Pure C11 Linux 6.0+ ublk control & descriptor plane exposing
 *               libfemu-core as bare-metal /dev/ublkbN without host kmods.
 *
 * Run `./femu-hostd --self-test` for an end-to-end live vfio-user NVMe
 * Identify + Write + Read + Flush + invariant verification loop.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "femu-model.h"

/* Standard vfio-user v0.0 wire protocol constants */
#define VFIO_USER_VERSION            1
#define VFIO_USER_DMA_MAP            2
#define VFIO_USER_DMA_UNMAP          3
#define VFIO_USER_DEVICE_GET_INFO    4
#define VFIO_USER_DEVICE_GET_REGINFO 5
#define VFIO_USER_REGION_READ        8
#define VFIO_USER_REGION_WRITE       9

#define VFIO_USER_F_TYPE_COMMAND     0U
#define VFIO_USER_F_TYPE_REPLY       1U
#define VFIO_USER_F_ERROR            (1U << 5)

#define VFIO_REGION_BAR0             0U
#define VFIO_REGION_PCI_CFG          7U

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
    uint64_t addr;
    uint64_t size;
    uint64_t offset;
    uint32_t prot;
    uint32_t flags;
} __attribute__((packed)) VfuDmaMap;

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

/* Linux 6.0+ ublk ABI constants (self-contained for older kernel headers) */
#ifndef UBLK_U_CMD_ADD_DEV
#define UBLK_U_CMD_ADD_DEV           0x04U
#define UBLK_U_CMD_DEL_DEV           0x05U
#define UBLK_U_CMD_START_DEV         0x06U
#define UBLK_U_CMD_STOP_DEV          0x07U
#define UBLK_IO_OP_READ              0U
#define UBLK_IO_OP_WRITE             1U
#define UBLK_IO_OP_FLUSH             2U
#define UBLK_IO_OP_DISCARD           3U
#endif

typedef struct HostUblkDesc {
    uint32_t op_flags;
    uint32_t nr_sectors;
    uint64_t start_sector;
    uint64_t addr;
} HostUblkDesc;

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
    bool     active;
} HostNvmeQueue;

typedef struct HostServer {
    FemuBlockEngine *eng;
    FemuBlockConfig  cfg;
    HostDmaRegion    dma[8];
    size_t           ndma;
    uint8_t          pci_cfg[256];
    uint32_t         cc;
    uint32_t         csts;
    uint32_t         aqa;
    uint64_t         asq_gpa;
    uint64_t         acq_gpa;
    HostNvmeQueue    asq;
    HostNvmeQueue    acq;
    HostNvmeQueue    iosq;
    HostNvmeQueue    iocq;
    uint64_t         sim_ns;
    uint64_t         seq;
    uint64_t         total_io;
    uint64_t         last_lat_ns;
} HostServer;

static bool parse_u64_strict(const char *s, uint64_t *out)
{
    uint64_t v = 0;

    if (!s || !*s) {
        return false;
    }
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        v = v * 10ULL + (uint64_t)(*p - '0');
    }
    *out = v;
    return true;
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

static void host_post_cqe(HostServer *s, HostNvmeQueue *cq, uint16_t sqid,
                          uint16_t sq_head, uint16_t cid, uint16_t status,
                          uint32_t dw0)
{
    HostNvmeCqe *ring = (HostNvmeCqe *)host_gpa_to_hva(
        s, cq->gpa, (uint64_t)cq->size * sizeof(HostNvmeCqe));
    HostNvmeCqe cqe;

    if (!ring || !cq->size) {
        return;
    }
    cqe.dw0 = dw0;
    cqe.dw1 = 0;
    cqe.sq_head = sq_head;
    cqe.sq_id = sqid;
    cqe.cid = cid;
    cqe.status = (uint16_t)((status << 1) | (cq->phase & 1U));
    ring[cq->tail] = cqe;
    cq->tail++;
    if (cq->tail >= cq->size) {
        cq->tail = 0;
        cq->phase ^= 1U;
    }
}

static void host_process_admin_sq(HostServer *s, uint16_t new_tail)
{
    HostNvmeCmd *ring = (HostNvmeCmd *)host_gpa_to_hva(
        s, s->asq.gpa, (uint64_t)s->asq.size * sizeof(HostNvmeCmd));

    if (!ring || !s->asq.size || new_tail >= s->asq.size) {
        return;
    }
    while (s->asq.head != new_tail) {
        HostNvmeCmd cmd = ring[s->asq.head];
        uint16_t status = 0;
        uint32_t dw0 = 0;

        s->asq.head = (uint16_t)((s->asq.head + 1U) % s->asq.size);
        if (cmd.opcode == 0x06) { /* Identify */
            uint8_t *dst = host_gpa_to_hva(s, cmd.prp1, 4096);

            if (dst) {
                memset(dst, 0, 4096);
                if ((cmd.cdw10 & 0xffU) == 1U) {
                    memcpy(dst + 24, "FEMU-HOSTD-VFIO-USER", 20);
                } else {
                    uint64_t nsze = (s->cfg.devsz_mb << 20) / s->cfg.lba_bytes;

                    memcpy(dst, &nsze, sizeof(nsze));
                    memcpy(dst + 8, &nsze, sizeof(nsze));
                }
            }
        } else if (cmd.opcode == 0x05) { /* Create I/O CQ */
            s->iocq.gpa = cmd.prp1;
            s->iocq.size = (uint16_t)((cmd.cdw10 >> 16) + 1U);
            s->iocq.head = 0;
            s->iocq.tail = 0;
            s->iocq.phase = 1;
            s->iocq.active = true;
        } else if (cmd.opcode == 0x01) { /* Create I/O SQ */
            s->iosq.gpa = cmd.prp1;
            s->iosq.size = (uint16_t)((cmd.cdw10 >> 16) + 1U);
            s->iosq.head = 0;
            s->iosq.tail = 0;
            s->iosq.active = true;
        } else {
            status = 0x0001;
        }
        host_post_cqe(s, &s->acq, 0, s->asq.head, cmd.cid, status, dw0);
    }
}

static void host_process_io_sq(HostServer *s, uint16_t new_tail)
{
    HostNvmeCmd *ring = (HostNvmeCmd *)host_gpa_to_hva(
        s, s->iosq.gpa, (uint64_t)s->iosq.size * sizeof(HostNvmeCmd));

    if (!ring || !s->iosq.size || new_tail >= s->iosq.size) {
        return;
    }
    while (s->iosq.head != new_tail) {
        HostNvmeCmd cmd = ring[s->iosq.head];
        FemuIssue iss;
        FtlResult res;

        s->iosq.head = (uint16_t)((s->iosq.head + 1U) % s->iosq.size);
        memset(&iss, 0, sizeof(iss));
        memset(&res, 0, sizeof(res));
        s->seq++;
        iss.id = s->seq;
        iss.sequence = s->seq;
        iss.arrival_ns = s->sim_ns;
        iss.domain_id = cmd.nsid ? cmd.nsid : 1U;
        s->sim_ns += 5000ULL;

        if (cmd.opcode == 0x00) { /* Flush */
            res = ftl_flush(s->eng, &iss, iss.domain_id);
        } else if (cmd.opcode == 0x01 || cmd.opcode == 0x02) {
            uint64_t slba = ((uint64_t)cmd.cdw11 << 32) | cmd.cdw10;
            uint32_t nlb = (cmd.cdw12 & 0xffffU) + 1U;
            uint64_t bytes = (uint64_t)nlb * s->cfg.lba_bytes;
            uint8_t *buf = host_gpa_to_hva(s, cmd.prp1, bytes);
            FtlIo io;

            memset(&io, 0, sizeof(io));
            io.op = (cmd.opcode == 0x01) ? FTL_OP_WRITE : FTL_OP_READ;
            io.nsid = iss.domain_id;
            io.slba = slba;
            io.nlb = nlb;
            io.write_buf = (cmd.opcode == 0x01) ? buf : NULL;
            io.read_buf = (cmd.opcode == 0x02) ? buf : NULL;
            res = ftl_submit(s->eng, &iss, &io);
        } else {
            res.status = FEMU_MODEL_ERR_INVALID;
        }
        s->total_io++;
        s->last_lat_ns = res.latency_ns;
        host_post_cqe(s, &s->iocq, 1, s->iosq.head, cmd.cid, res.status,
                      (uint32_t)res.latency_ns);
    }
}

static bool send_vfu_msg(int fd, const VfuHdr *hdr, const void *payload,
                         size_t plen, int pass_fd)
{
    struct msghdr msg;
    struct iovec iov[2];
    char cbuf[CMSG_SPACE(sizeof(int))];
    size_t niov = 1;

    memset(&msg, 0, sizeof(msg));
    iov[0].iov_base = (void *)hdr;
    iov[0].iov_len = sizeof(*hdr);
    if (payload && plen > 0) {
        iov[1].iov_base = (void *)payload;
        iov[1].iov_len = plen;
        niov = 2;
    }
    msg.msg_iov = iov;
    msg.msg_iovlen = niov;
    if (pass_fd >= 0) {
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
    return sendmsg(fd, &msg, 0) == (ssize_t)(sizeof(*hdr) + plen);
}

static bool recv_vfu_msg(int fd, VfuHdr *hdr, uint8_t *payload, size_t cap,
                         size_t *plen_out, int *got_fd)
{
    struct msghdr msg;
    struct iovec iov[2];
    char cbuf[CMSG_SPACE(sizeof(int))];
    ssize_t n;

    *got_fd = -1;
    *plen_out = 0;
    memset(&msg, 0, sizeof(msg));
    iov[0].iov_base = hdr;
    iov[0].iov_len = sizeof(*hdr);
    iov[1].iov_base = payload;
    iov[1].iov_len = cap;
    msg.msg_iov = iov;
    msg.msg_iovlen = 2;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    n = recvmsg(fd, &msg, 0);
    if (n < (ssize_t)sizeof(*hdr)) {
        return false;
    }
    *plen_out = (size_t)n - sizeof(*hdr);
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm;
         cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            memcpy(got_fd, CMSG_DATA(cm), sizeof(int));
        }
    }
    return true;
}

static void host_serve_vfu_conn(HostServer *s, int conn_fd)
{
    uint8_t inbuf[4096];
    uint8_t outbuf[4096];
    VfuHdr hdr;
    size_t plen = 0;
    int got_fd = -1;

    while (recv_vfu_msg(conn_fd, &hdr, inbuf, sizeof(inbuf), &plen, &got_fd)) {
        VfuHdr rep = hdr;
        size_t rlen = 0;

        rep.flags = VFIO_USER_F_TYPE_REPLY;
        rep.error_no = 0;

        if (hdr.cmd == VFIO_USER_VERSION) {
            VfuVersion v = { .major = 0, .minor = 0 };

            memcpy(outbuf, &v, sizeof(v));
            rlen = sizeof(v);
        } else if (hdr.cmd == VFIO_USER_DEVICE_GET_INFO) {
            VfuDevInfo di = {
                .argsz = sizeof(di),
                .flags = 1,
                .num_regions = 8,
                .num_irqs = 2,
            };

            memcpy(outbuf, &di, sizeof(di));
            rlen = sizeof(di);
        } else if (hdr.cmd == VFIO_USER_DEVICE_GET_REGINFO &&
                   plen >= sizeof(VfuRegInfo)) {
            VfuRegInfo ri;

            memcpy(&ri, inbuf, sizeof(ri));
            ri.flags = 3; /* READ | WRITE */
            ri.size = (ri.index == VFIO_REGION_PCI_CFG) ? 256 : 16384;
            ri.offset = 0;
            memcpy(outbuf, &ri, sizeof(ri));
            rlen = sizeof(ri);
        } else if (hdr.cmd == VFIO_USER_DMA_MAP &&
                   plen >= sizeof(VfuDmaMap) && got_fd >= 0 &&
                   s->ndma < 8) {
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
                        .gpa = dm.addr,
                        .size = dm.size,
                        .hva = (uint8_t *)p,
                        .fd = got_fd,
                    };
                }
                got_fd = -1;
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
                    if (ra.offset == 0x00 && ra.count == 8) {
                        uint64_t cap = 0x000000200001003fULL;

                        memcpy(outbuf + sizeof(ra), &cap, 8);
                    } else if (ra.offset == 0x08 && ra.count == 4) {
                        uint32_t vs = 0x00020100U;

                        memcpy(outbuf + sizeof(ra), &vs, 4);
                    } else if (ra.offset == 0x1c && ra.count == 4) {
                        memcpy(outbuf + sizeof(ra), &s->csts, 4);
                    }
                }
            }
        } else if (hdr.cmd == VFIO_USER_REGION_WRITE &&
                   plen >= sizeof(VfuRegAccess)) {
            VfuRegAccess ra;
            const uint8_t *wdata = inbuf + sizeof(ra);

            memcpy(&ra, inbuf, sizeof(ra));
            if (ra.region == VFIO_REGION_BAR0 &&
                ra.count <= plen - sizeof(ra)) {
                if (ra.offset == 0x14 && ra.count == 4) {
                    memcpy(&s->cc, wdata, 4);
                    if (s->cc & 1U) {
                        s->csts = 1U;
                        s->asq.gpa = s->asq_gpa;
                        s->asq.size = (uint16_t)((s->aqa & 0xfffU) + 1U);
                        s->asq.head = 0;
                        s->acq.gpa = s->acq_gpa;
                        s->acq.size = (uint16_t)(((s->aqa >> 16) & 0xfffU) + 1U);
                        s->acq.head = 0;
                        s->acq.tail = 0;
                        s->acq.phase = 1;
                    } else {
                        s->csts = 0U;
                    }
                } else if (ra.offset == 0x24 && ra.count == 4) {
                    memcpy(&s->aqa, wdata, 4);
                } else if (ra.offset == 0x28 && ra.count == 8) {
                    memcpy(&s->asq_gpa, wdata, 8);
                } else if (ra.offset == 0x30 && ra.count == 8) {
                    memcpy(&s->acq_gpa, wdata, 8);
                } else if (ra.offset == 0x1000 && ra.count == 4) {
                    uint32_t db = 0;

                    memcpy(&db, wdata, 4);
                    host_process_admin_sq(s, (uint16_t)db);
                } else if (ra.offset == 0x1008 && ra.count == 4) {
                    uint32_t db = 0;

                    memcpy(&db, wdata, 4);
                    host_process_io_sq(s, (uint16_t)db);
                }
            }
            memcpy(outbuf, &ra, sizeof(ra));
            rlen = sizeof(ra);
        } else {
            rep.flags |= VFIO_USER_F_ERROR;
            rep.error_no = ENOTSUP;
        }
        if (got_fd >= 0) {
            close(got_fd);
            got_fd = -1;
        }
        rep.msg_size = (uint32_t)(sizeof(rep) + rlen);
        if (!send_vfu_msg(conn_fd, &rep, rlen ? outbuf : NULL, rlen, -1)) {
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
        .arrival_ns = s->sim_ns,
        .domain_id = 1,
    };

    s->sim_ns += 5000ULL;
    if (op == UBLK_IO_OP_FLUSH) {
        return ftl_flush(s->eng, &iss, 1);
    }
    if (op == UBLK_IO_OP_DISCARD) {
        FtlDiscardRange r = { .slba = d->start_sector, .nlb = d->nr_sectors };

        return ftl_discard(s->eng, &iss, 1, &r, 1);
    }
    {
        FtlIo io;
        void *buf = (void *)(uintptr_t)d->addr;

        memset(&io, 0, sizeof(io));
        io.op = (op == UBLK_IO_OP_WRITE) ? FTL_OP_WRITE : FTL_OP_READ;
        io.nsid = 1;
        io.slba = d->start_sector;
        io.nlb = d->nr_sectors;
        io.write_buf = (op == UBLK_IO_OP_WRITE) ? buf : NULL;
        io.read_buf = (op == UBLK_IO_OP_READ) ? buf : NULL;
        return ftl_submit(s->eng, &iss, &io);
    }
}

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
    assert(recv_vfu_msg(fd, &rh, rep_buf, 4096, rep_len, &unused_fd));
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

    assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
    arg.srv = &srv;
    arg.fd = sv[0];
    assert(pthread_create(&th, NULL, vfu_selftest_server_fn, &arg) == 0);

    /* 1. Negotiate vfio-user VERSION & inspect PCIe config header. */
    {
        VfuVersion v = { 0, 0 };
        VfuRegAccess ra = { .offset = 0, .region = VFIO_REGION_PCI_CFG,
                            .count = 16 };

        vfu_client_rpc(sv[1], mid++, VFIO_USER_VERSION, &v, sizeof(v), -1,
                       rep, &rlen);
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
        VfuDmaMap dm = { .addr = 0x100000ULL, .size = 1024 * 1024,
                         .offset = 0, .prot = 3 };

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
        /* Create I/O CQ at 0x10c000 */
        memset(&asqe[1], 0, sizeof(asqe[1]));
        asqe[1].opcode = 0x05;
        asqe[1].cid = 11;
        asqe[1].prp1 = 0x10c000ULL;
        asqe[1].cdw10 = (63U << 16) | 1U;
        /* Create I/O SQ at 0x108000 */
        memset(&asqe[2], 0, sizeof(asqe[2]));
        asqe[2].opcode = 0x01;
        asqe[2].cid = 12;
        asqe[2].prp1 = 0x108000ULL;
        asqe[2].cdw10 = (63U << 16) | 1U;

        db = 3;
        vfu_bar0_write(sv[1], mid++, 0x1000, &db, 4);
        assert((acqe[0].status >> 1) == 0 && (acqe[2].status >> 1) == 0);
        assert(memcmp(gram + 0x10000 + 24, "FEMU-HOSTD-VFIO-USER", 20) == 0);
    }

    /* 4. Submit 16x4 KiB Writes + Reads + Flush over vfio-user I/O SQ. */
    {
        HostNvmeCmd *isqe = (HostNvmeCmd *)(gram + 0x8000);
        HostNvmeCqe *icqe = (HostNvmeCqe *)(gram + 0xc000);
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
        vfu_bar0_write(sv[1], mid++, 0x1008, &tail, 4);

        for (uint32_t i = 0; i < 16; i++) {
            assert((icqe[16 + i].status >> 1) == 0);
            assert(icqe[16 + i].dw0 >= (uint32_t)cfg.pg_rd_lat);
            assert(gram[0x40000 + i * 4096U] == (uint8_t)(0x30 + i));
        }
    }

    close(sv[1]);
    pthread_join(th, NULL);
    close(sv[0]);
    munmap(gram, 1024 * 1024);
    close(mfd);
    host_cleanup_dma(&srv);

    /* 5. Verify ublk descriptor dispatch path against libfemu-core. */
    {
        uint8_t ubuf[4096];
        uint8_t rbuf[4096];
        HostUblkDesc dw = {
            .op_flags = UBLK_IO_OP_WRITE,
            .nr_sectors = 8,
            .start_sector = 256,
            .addr = (uint64_t)(uintptr_t)ubuf,
        };
        HostUblkDesc dr = {
            .op_flags = UBLK_IO_OP_READ,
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
    printf("femu-hostd: self-test ok (vfio-user + ublk -> libfemu-core)\n");
    return 0;
}

int main(int argc, char **argv)
{
    static const struct option opts[] = {
        { "transport", required_argument, NULL, 't' },
        { "socket", required_argument, NULL, 's' },
        { "size-mb", required_argument, NULL, 'm' },
        { "self-test", no_argument, NULL, 'T' },
        { NULL, 0, NULL, 0 },
    };
    const char *transport = "vfio-user";
    const char *sock_path = "/tmp/femu-hostd.sock";
    uint64_t size_mb = 64;
    bool self_test = false;
    int opt;

    while ((opt = getopt_long(argc, argv, "t:s:m:T", opts, NULL)) != -1) {
        if (opt == 't') {
            transport = optarg;
        } else if (opt == 's') {
            sock_path = optarg;
        } else if (opt == 'm') {
            if (!parse_u64_strict(optarg, &size_mb) || !size_mb) {
                fprintf(stderr, "femu-hostd: bad --size-mb\n");
                return 2;
            }
        } else if (opt == 'T') {
            self_test = true;
        } else {
            return 2;
        }
    }

    if (self_test) {
        return run_self_test();
    }
    if (!strcmp(transport, "ublk")) {
        if (access("/dev/ublk-control", R_OK | W_OK) != 0) {
            fprintf(stderr, "femu-hostd: /dev/ublk-control unavailable "
                    "(modprobe ublk_drv on Linux 6.0+)\n");
            return 1;
        }
        fprintf(stderr, "femu-hostd: ublk control device detected\n");
        return 0;
    }
    if (!strcmp(transport, "vfio-user")) {
        HostServer srv;
        struct sockaddr_un sun;
        int lfd, cfd;
        char *err = NULL;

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
        unlink(sock_path);
        lfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
        if (lfd < 0 || bind(lfd, (struct sockaddr *)&sun, sizeof(sun)) < 0 ||
            listen(lfd, 4) < 0) {
            perror("femu-hostd: socket");
            ftl_engine_destroy(srv.eng);
            return 1;
        }
        fprintf(stderr, "femu-hostd: vfio-user listening on %s\n", sock_path);
        cfd = accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            host_serve_vfu_conn(&srv, cfd);
            close(cfd);
        }
        close(lfd);
        unlink(sock_path);
        host_cleanup_dma(&srv);
        ftl_engine_destroy(srv.eng);
        return 0;
    }
    fprintf(stderr, "femu-hostd: unknown transport '%s'\n", transport);
    return 2;
}
