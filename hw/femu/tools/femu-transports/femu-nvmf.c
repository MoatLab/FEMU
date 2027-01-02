/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone NVMe-oF/TCP 1.1 target daemon backed by libfemu-core.a.
 *
 * Compatible with Linux kernel nvme-tcp (`nvme discover -t tcp` and
 * `nvme connect -t tcp`):
 *  - Multi-connection server supporting concurrent Admin (QID 0) and
 *    N I/O queues (QID 1..N) over TCP
 *  - Full ICReq/ICResp, Fabrics Connect (1024-byte payload), Property
 *    Get/Set (CAP/VS/CC/CSTS), Discovery Log Page (LID 0x70), Identify
 *    (CNS 00h/01h/02h/03h/1Ch), Get/Set Features, Keep Alive, AER hold
 *  - Inline CapsuleCmd AND R2T/H2CData writes, C2HData reads, Flush,
 *    and spec-compliant 16-byte range-list DSM Deallocate
 *  - FDP placement (DTYPE=2 / DSPEC) and shared JBOF DPU pacing
 *
 * Run `./femu-nvmf --self-test` for a multi-connection loopback TCP test.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "nvme-block.h"

/* NVMe/TCP 1.1 PDU types */
#define NVME_TCP_ICREQ        0x00U
#define NVME_TCP_ICRESP       0x01U
#define NVME_TCP_CMD          0x04U
#define NVME_TCP_RSP          0x05U
#define NVME_TCP_H2C_DATA     0x06U
#define NVME_TCP_C2H_DATA     0x07U
#define NVME_TCP_R2T          0x09U

#define NVME_TCP_F_DATA_LAST  (1U << 2)
#define NVME_TCP_F_DATA_SUCC  (1U << 3)

/* NVMe Fabrics command constants */
#define NVME_FABRICS_OPCODE   0x7fU
#define NVME_FCTYPE_PROP_SET  0x00U
#define NVME_FCTYPE_CONNECT   0x01U
#define NVME_FCTYPE_PROP_GET  0x04U

#define NVME_DISC_SUBSYS_NAME "nqn.2014-08.org.nvmexpress.discovery"
#define NVMF_MAX_CMDS         128U
#define NVMF_MAX_IO_BYTES     (128U * 1024U)
#define NVMF_MAX_IO_QUEUES    16U

typedef struct NvmeTcpHdr {
    uint8_t  type;
    uint8_t  flags;
    uint8_t  hlen;
    uint8_t  pdo;
    uint32_t plen;
} __attribute__((packed)) NvmeTcpHdr;

typedef struct NvmeTcpIcReq {
    NvmeTcpHdr hdr;
    uint16_t   pfv;
    uint8_t    hpda;
    uint8_t    digest;
    uint32_t   maxr2t;
    uint8_t    rsvd[112];
} __attribute__((packed)) NvmeTcpIcReq;

typedef struct NvmeTcpIcResp {
    NvmeTcpHdr hdr;
    uint16_t   pfv;
    uint8_t    cpda;
    uint8_t    digest;
    uint32_t   maxdata;
    uint8_t    rsvd[112];
} __attribute__((packed)) NvmeTcpIcResp;

typedef struct NvmfSglDesc {
    uint64_t addr;
    uint32_t length;
    uint8_t  rsvd[3];
    uint8_t  type;
} __attribute__((packed)) NvmfSglDesc;

typedef struct NvmfCmd {
    uint8_t     opcode;
    uint8_t     flags;
    uint16_t    cid;
    uint32_t    nsid;
    uint64_t    rsvd2;
    uint64_t    mptr;
    NvmfSglDesc sgl;
    uint32_t    cdw10;
    uint32_t    cdw11;
    uint32_t    cdw12;
    uint32_t    cdw13;
    uint32_t    cdw14;
    uint32_t    cdw15;
} __attribute__((packed)) NvmfCmd;

typedef struct NvmfCqe {
    uint32_t dw0;
    uint32_t dw1;
    uint16_t sq_head;
    uint16_t sq_id;
    uint16_t cid;
    uint16_t status;
} __attribute__((packed)) NvmfCqe;

typedef struct NvmeTcpCmdPdu {
    NvmeTcpHdr hdr;
    NvmfCmd    cmd;
} __attribute__((packed)) NvmeTcpCmdPdu;

typedef struct NvmeTcpRspPdu {
    NvmeTcpHdr hdr;
    NvmfCqe    cqe;
} __attribute__((packed)) NvmeTcpRspPdu;

typedef struct NvmeTcpDataPdu {
    NvmeTcpHdr hdr;
    uint16_t   cid;
    uint16_t   ttag;
    uint32_t   data_offset;
    uint32_t   data_length;
    uint32_t   rsvd2;
} __attribute__((packed)) NvmeTcpDataPdu;

typedef struct NvmeTcpR2tPdu {
    NvmeTcpHdr hdr;
    uint16_t   cid;
    uint16_t   ttag;
    uint32_t   r2t_offset;
    uint32_t   r2t_length;
    uint32_t   rsvd2;
} __attribute__((packed)) NvmeTcpR2tPdu;

typedef struct NvmfConnectData {
    uint8_t  hostid[16];
    uint16_t cntlid;
    uint8_t  rsvd1[238];
    char     subnqn[256];
    char     hostnqn[256];
    uint8_t  rsvd2[256];
} __attribute__((packed)) NvmfConnectData;

typedef struct NvmfDiscPageHdr {
    uint64_t genctr;
    uint64_t numrec;
    uint16_t recfmt;
    uint8_t  rsvd[1006];
} __attribute__((packed)) NvmfDiscPageHdr;

typedef struct NvmfDiscPageEntry {
    uint8_t  trtype;
    uint8_t  adrfam;
    uint8_t  subtype;
    uint8_t  treq;
    uint16_t portid;
    uint16_t cntlid;
    uint16_t asqsz;
    uint16_t eflags;
    uint8_t  rsvd1[20];
    char     trsvcid[32];
    uint8_t  rsvd2[192];
    char     subnqn[256];
    char     traddr[256];
    uint8_t  tsas[256];
} __attribute__((packed)) NvmfDiscPageEntry;

typedef struct NvmfDsmRange {
    uint32_t cattr;
    uint32_t nlb;
    uint64_t slba;
} __attribute__((packed)) NvmfDsmRange;

/* Keep an ID reserved until the last queue of its controller drains. */
#define NVMF_MAX_CTRLS 64
#define NVMF_MAX_DPU_CORES 32

typedef struct NvmfController {
    uint8_t hostid[16];
    char hostnqn[256];
    struct NvmfConn *queues[NVMF_MAX_IO_QUEUES + 1];
    /* Includes revoked workers until each drops its controller reference. */
    unsigned active;
} NvmfController;

typedef struct NvmfTarget {
    pthread_mutex_t  lock;
    pthread_cond_t   conns_done;
    uint32_t         active_conns;
    bool             stopping; /* protected by lock, like queue ownership */
    int              conn_fds[64];
    FemuBlockEngine *eng;
    FemuBlockConfig  cfg;
    uint32_t         dpu_cores;
    uint32_t         dpu_page_ns;
    uint64_t         dpu_avail[NVMF_MAX_DPU_CORES];
    NvmfController   controllers[NVMF_MAX_CTRLS];
    pthread_mutex_t  engine_lock;
    uint64_t         sim_ns;
    uint64_t         seq;
    uint64_t         tcp_cmds;
    uint16_t         port;
    uint32_t         max_io_queues;
    char             nqn[256];
    char             addr[64];
} NvmfTarget;

typedef struct NvmfConn {
    NvmfTarget *tgt;
    int         fd;
    uint16_t    qid;
    uint16_t    cntlid;
    uint32_t    cc;
    uint32_t    csts;
    uint16_t    sq_head;
    uint32_t    sq_size;
    bool        connected;
    bool        is_discovery;
    uint16_t    next_ttag;
    NvmeTcpCmdPdu pending[NVMF_MAX_CMDS];
    unsigned    first;
    unsigned    count;
} NvmfConn;

static volatile sig_atomic_t g_stop;

static void handle_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint16_t rd_le16(uint16_t v)
{
    return v;
}

static uint32_t rd_le32(uint32_t v)
{
    return v;
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void put_le64(uint8_t *p, uint64_t v)
{
    put_le32(p, (uint32_t)(v & 0xffffffffULL));
    put_le32(p + 4, (uint32_t)(v >> 32));
}

static bool io_all(int fd, void *buf, size_t len, bool is_write)
{
    uint8_t *p = buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = is_write ? send(fd, p + done, len - done, MSG_NOSIGNAL) :
                               recv(fd, p + done, len - done, 0);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        done += (size_t)n;
    }
    return true;
}

static bool skip_bytes(int fd, size_t len)
{
    uint8_t trash[256];

    while (len > 0) {
        size_t chunk = len > sizeof(trash) ? sizeof(trash) : len;

        if (!io_all(fd, trash, chunk, false)) {
            return false;
        }
        len -= chunk;
    }
    return true;
}

static uint64_t nvmf_dpu_book(NvmfTarget *t, uint64_t stime, uint32_t pages)
{
    uint32_t nc = t->dpu_cores;
    uint32_t best = 0;
    uint64_t cost;
    uint64_t avail;

    if (!nc || !t->dpu_page_ns || !pages) {
        return stime;
    }
    cost = (uint64_t)pages * t->dpu_page_ns;
    avail = t->dpu_avail[0];
    for (uint32_t i = 1; i < nc; i++) {
        if (t->dpu_avail[i] < avail) {
            avail = t->dpu_avail[i];
            best = i;
        }
    }
    if (avail > stime) {
        stime = avail;
    }
    t->dpu_avail[best] = stime + cost;
    return t->dpu_avail[best];
}

static bool nvmf_send_rsp64(NvmfConn *c, uint16_t cid, uint16_t status,
                            uint32_t dw0, uint32_t dw1)
{
    NvmeTcpRspPdu rsp;

    memset(&rsp, 0, sizeof(rsp));
    rsp.hdr.type = NVME_TCP_RSP;
    rsp.hdr.hlen = sizeof(rsp);
    rsp.hdr.plen = sizeof(rsp);
    rsp.cqe.dw0 = dw0;
    rsp.cqe.dw1 = dw1;
    rsp.cqe.sq_head = c->sq_head;
    rsp.cqe.sq_id = c->qid;
    rsp.cqe.cid = cid;
    rsp.cqe.status = (uint16_t)(status << 1);
    return io_all(c->fd, &rsp, sizeof(rsp), true);
}

static bool nvmf_send_rsp(NvmfConn *c, uint16_t cid, uint16_t status,
                          uint32_t dw0)
{
    return nvmf_send_rsp64(c, cid, status, dw0, 0);
}

static bool nvmf_send_c2h(NvmfConn *c, uint16_t cid, const void *data,
                          uint32_t len, bool with_success)
{
    NvmeTcpDataPdu dp;

    memset(&dp, 0, sizeof(dp));
    dp.hdr.type = NVME_TCP_C2H_DATA;
    dp.hdr.flags = NVME_TCP_F_DATA_LAST |
                   (with_success ? NVME_TCP_F_DATA_SUCC : 0U);
    dp.hdr.hlen = sizeof(dp);
    dp.hdr.pdo = sizeof(dp);
    dp.hdr.plen = (uint32_t)sizeof(dp) + len;
    dp.cid = cid;
    dp.data_offset = 0;
    dp.data_length = len;
    return io_all(c->fd, &dp, sizeof(dp), true) &&
           (len == 0 || io_all(c->fd, (void *)data, len, true));
}

/*
 * Pull remaining host-to-controller bytes via R2T + H2CData PDUs when the host
 * did not send all bytes inline inside the CapsuleCmd PDU.
 */
static bool nvmf_fetch_h2c(NvmfConn *c, uint16_t cid, uint8_t *buf,
                           uint32_t have, uint32_t need)
{
    NvmeTcpR2tPdu r2t;
    uint16_t ttag;
    uint32_t got = have;

    if (have >= need) {
        return true;
    }
    ttag = ++c->next_ttag;
    if (!ttag) {
        ttag = ++c->next_ttag;
    }
    memset(&r2t, 0, sizeof(r2t));
    r2t.hdr.type = NVME_TCP_R2T;
    r2t.hdr.hlen = sizeof(r2t);
    r2t.hdr.plen = sizeof(r2t);
    r2t.cid = cid;
    r2t.ttag = ttag;
    r2t.r2t_offset = have;
    r2t.r2t_length = need - have;
    if (!io_all(c->fd, &r2t, sizeof(r2t), true)) {
        return false;
    }

    while (got < need) {
        NvmeTcpDataPdu dp;
        uint32_t dlen;
        uint32_t doff;
        uint32_t pad;

        if (!io_all(c->fd, &dp.hdr, sizeof(dp.hdr), false)) {
            return false;
        }
        /*
         * Linux can pipeline more capsules before answering the R2T.
         * We advertise IOCCSZ=4 (command only). Hold those capsules in
         * SQ order and issue only one R2T at a time on this connection.
         */
        if (dp.hdr.type == NVME_TCP_CMD) {
            NvmeTcpCmdPdu *next;

            if (!c->connected || c->count + 1 >= c->sq_size ||
                c->count + 1 >= NVMF_MAX_CMDS ||
                dp.hdr.hlen != sizeof(*next) || dp.hdr.plen != sizeof(*next)) {
                return false;
            }
            next = &c->pending[(c->first + c->count) % NVMF_MAX_CMDS];
            next->hdr = dp.hdr;
            if (!io_all(c->fd, &next->cmd, sizeof(next->cmd), false)) {
                return false;
            }
            c->count++;
            continue;
        }
        if (!io_all(c->fd, (uint8_t *)&dp + sizeof(dp.hdr),
                    sizeof(dp) - sizeof(dp.hdr), false)) {
            return false;
        }
        if (dp.hdr.type != NVME_TCP_H2C_DATA || dp.hdr.hlen != sizeof(dp) ||
            dp.hdr.plen < dp.hdr.hlen || rd_le16(dp.cid) != cid ||
            rd_le16(dp.ttag) != ttag) {
            return false;
        }
        pad = dp.hdr.pdo > sizeof(dp) ? (uint32_t)(dp.hdr.pdo - sizeof(dp))
                                      : 0U;
        if (pad > 0 && !skip_bytes(c->fd, pad)) {
            return false;
        }
        dlen = rd_le32(dp.data_length);
        doff = rd_le32(dp.data_offset);
        if (dlen == 0 || doff != got || dlen > need - got ||
            dp.hdr.plen < sizeof(dp) + pad + dlen) {
            return false;
        }
        if (!io_all(c->fd, buf + doff, dlen, false)) {
            return false;
        }
        if (dp.hdr.plen > sizeof(dp) + pad + dlen) {
            if (!skip_bytes(c->fd, dp.hdr.plen - (sizeof(dp) + pad + dlen))) {
                return false;
            }
        }
        got += dlen;
    }
    return true;
}

static void nvmf_fill_id_ctrl(const NvmfConn *c, uint8_t *buf)
{
    const NvmfTarget *t = c->tgt;

    memset(buf, 0, 4096);
    put_le16(buf + 0, 0x1b36U);     /* VID */
    put_le16(buf + 2, 0x1b36U);     /* SSVID */
    memset(buf + 4, ' ', 20);
    memcpy(buf + 4, "FEMU00000001", 12);
    memset(buf + 24, ' ', 40);
    memcpy(buf + 24, "FEMU-NVMF-TCP-1.1", 17);
    memset(buf + 64, ' ', 8);
    memcpy(buf + 64, "1.1.0", 5);
    buf[72] = 0;                    /* RAB */
    buf[73] = 0x00;
    buf[74] = 0x02;
    buf[75] = 0xb3;                 /* IEEE */
    buf[77] = 5;                    /* MDTS: 2^5 * 4 KiB = 128 KiB */
    buf[76] = c->is_discovery ? 0 : 2; /* CMIC, multiple controllers */
    put_le16(buf + 78, c->cntlid);  /* CNTLID */
    put_le32(buf + 80, 0x00010400U); /* VER: NVMe 1.4 */
    buf[111] = c->is_discovery ? 2U : 1U; /* CNTRLTYPE: 2=Discovery, 1=IO */
    put_le16(buf + 256, 0U);        /* OACS */
    buf[258] = 3;                   /* ACL */
    buf[259] = 3;                   /* AERL */
    buf[260] = 1;                   /* FRMW */
    buf[261] = 0x04;                /* LPA: Extended data for Get Log Page */
    buf[262] = 63;                  /* ELPE */
    put_le16(buf + 320, 120U);      /* KAS: 100ms units */
    buf[512] = 0x66;                /* SQES: 64B min/max */
    buf[513] = 0x44;                /* CQES: 16B min/max */
    put_le16(buf + 514, NVMF_MAX_CMDS);      /* MAXCMD */
    put_le32(buf + 516, c->is_discovery ? 0U : 1U); /* NN */
    put_le16(buf + 520, 0x0004U);   /* ONCS: DSM */
    buf[525] = 0x01;                /* VWC: present */
    /* SGLS: SGL supported (bit 0) + keyed/offset optional */
    put_le32(buf + 536, 0x00000001U);
    snprintf((char *)(buf + 768), 256, "%s",
             c->is_discovery ? NVME_DISC_SUBSYS_NAME : t->nqn);
    put_le32(buf + 1792, 4U);       /* IOCCSZ: 64B / 16 */
    put_le32(buf + 1796, 1U);       /* IORCSZ: 16B / 16 */
    put_le16(buf + 1800, 0U);       /* ICDOFF */
    buf[1802] = 0;                  /* FCATT */
    buf[1803] = 1;                  /* MSDBD */
}

static void nvmf_fill_id_ns(const NvmfTarget *t, uint8_t *buf)
{
    uint64_t lba_bytes = t->cfg.lba_bytes ? t->cfg.lba_bytes : 512U;
    uint64_t nsze = (t->cfg.devsz_mb << 20) / lba_bytes;
    uint8_t lbads = 9;

    while ((1ULL << lbads) < lba_bytes && lbads < 16) {
        lbads++;
    }
    memset(buf, 0, 4096);
    put_le64(buf + 0, nsze);        /* NSZE */
    put_le64(buf + 8, nsze);        /* NCAP */
    put_le64(buf + 16, nsze);       /* NUSE */
    buf[25] = 0;                    /* NLBAF: 1 format */
    buf[26] = 0;                    /* FLBAS: format 0 */
    buf[30] = 1;                    /* NMIC, shared namespace */
    /* LBAF[0] at offset 128: ms=0, lbads, rp=0 */
    buf[128 + 2] = lbads;
}

/* The target lock serializes CC changes, queue ownership and FTL issue. */
static bool nvmf_io_ready(const NvmfController *ctrl)
{
    const NvmfConn *admin = ctrl->queues[0];

    return admin && (admin->cc & 1U) && !(admin->cc & (3U << 14));
}

/*
 * Make the QIDs reusable on re-enable without waiting for socket workers.
 * An old worker retains its controller reference but loses its slot, so
 * even a fully received command cannot cross a disable/enable cycle.
 */
static void nvmf_revoke_io(NvmfController *ctrl)
{
    for (unsigned i = 1; i <= NVMF_MAX_IO_QUEUES; i++) {
        NvmfConn *io = ctrl->queues[i];

        if (io) {
            ctrl->queues[i] = NULL;
            shutdown(io->fd, SHUT_RDWR);
        }
    }
}

/* Called under the target lock. Discovery has no associated I/O queues. */
static bool nvmf_attach_queue(NvmfConn *c, const NvmfConnectData *data)
{
    NvmfController *ctrl;
    unsigned id = rd_le16(data->cntlid);

    if (c->tgt->stopping) {
        return false;
    }
    if (c->is_discovery) {
        c->cntlid = 1;
        return true;
    }
    if (!c->qid) {
        for (id = 1; id <= NVMF_MAX_CTRLS; id++) {
            if (!c->tgt->controllers[id - 1].active) {
                break;
            }
        }
    }
    if (!id || id > NVMF_MAX_CTRLS) {
        return false;
    }
    ctrl = &c->tgt->controllers[id - 1];
    if (!c->qid) {
        memcpy(ctrl->hostid, data->hostid, sizeof(ctrl->hostid));
        memcpy(ctrl->hostnqn, data->hostnqn, sizeof(ctrl->hostnqn));
    } else if (!nvmf_io_ready(ctrl) || ctrl->queues[c->qid] ||
               memcmp(ctrl->hostid, data->hostid, sizeof(ctrl->hostid)) ||
               strncmp(ctrl->hostnqn, data->hostnqn, sizeof(ctrl->hostnqn))) {
        return false;
    }
    c->cntlid = id;
    ctrl->queues[c->qid] = c;
    ctrl->active++;
    return true;
}

static void nvmf_detach_queue(NvmfConn *c)
{
    NvmfController *ctrl;

    if (!c->connected || c->is_discovery) {
        return;
    }
    pthread_mutex_lock(&c->tgt->lock);
    ctrl = &c->tgt->controllers[c->cntlid - 1];
    /* A replacement queue may already own the same QID. */
    if (ctrl->queues[c->qid] == c) {
        ctrl->queues[c->qid] = NULL;
    }
    ctrl->active--;
    if (!c->qid) {
        nvmf_revoke_io(ctrl);
    }
    pthread_mutex_unlock(&c->tgt->lock);
}

static bool nvmf_handle_fabrics(NvmfConn *c, const NvmfCmd *cmd,
                                uint8_t *io_buf, uint32_t inline_len)
{
    NvmfTarget *t = c->tgt;
    uint8_t fctype = (uint8_t)(rd_le32(cmd->nsid) & 0xffU);
    uint16_t cid = rd_le16(cmd->cid);

    if (fctype == NVME_FCTYPE_CONNECT) {
        uint16_t qid = (uint16_t)((rd_le32(cmd->cdw10) >> 16) & 0xffffU);
        uint16_t sqsize = (uint16_t)(rd_le32(cmd->cdw11) & 0xffffU);
        uint32_t data_len = rd_le32(cmd->sgl.length);
        NvmfConnectData cdata;

        if (data_len == 0) {
            data_len = inline_len;
        }
        if (data_len < sizeof(cdata) || data_len > NVMF_MAX_IO_BYTES) {
            return nvmf_send_rsp(c, cid, 0x0002, 0);
        }
        if (data_len > inline_len) {
            if (!nvmf_fetch_h2c(c, cid, io_buf, inline_len, data_len)) {
                return false;
            }
        }
        memset(&cdata, 0, sizeof(cdata));
        memcpy(&cdata, io_buf, sizeof(cdata));
        cdata.subnqn[sizeof(cdata.subnqn) - 1] = '\0';
        if (c->connected || qid > t->max_io_queues || sqsize > 127U) {
            return nvmf_send_rsp(c, cid, 0x0002, 0);
        }
        if (!strcmp(cdata.subnqn, NVME_DISC_SUBSYS_NAME)) {
            if (qid != 0) {
                return nvmf_send_rsp(c, cid, 0x0182, 0);
            }
            c->is_discovery = true;
        } else if (strcmp(cdata.subnqn, t->nqn) != 0) {
            /* Invalid subnqn */
            return nvmf_send_rsp(c, cid, 0x0182, 0);
        }
        c->qid = qid;
        c->sq_size = (uint32_t)sqsize + 1U;
        pthread_mutex_lock(&t->lock);
        c->connected = nvmf_attach_queue(c, &cdata);
        pthread_mutex_unlock(&t->lock);
        if (!c->connected) {
            return nvmf_send_rsp(c, cid, 0x0182, 0);
        }
        return nvmf_send_rsp(c, cid, 0, c->cntlid);
    }

    if (!c->connected || c->qid) {
        return nvmf_send_rsp(c, cid, 0x000c, 0);
    }
    if (fctype == NVME_FCTYPE_PROP_SET) {
        uint32_t off = rd_le32(cmd->cdw11);
        uint32_t val = rd_le32(cmd->cdw12);

        if (off == 0x14U) { /* CC */
            pthread_mutex_lock(&t->lock);
            c->cc = val;
            c->csts = (val & 1U) ? 1U : 0U;
            if (((val >> 14) & 3U) != 0U) {
                c->csts |= (2U << 2); /* SHST = complete */
            }
            if (!c->is_discovery) {
                NvmfController *ctrl = &t->controllers[c->cntlid - 1];

                if (!nvmf_io_ready(ctrl)) {
                    nvmf_revoke_io(ctrl);
                }
            }
            pthread_mutex_unlock(&t->lock);
        }
        return nvmf_send_rsp(c, cid, 0, 0);
    }

    if (fctype == NVME_FCTYPE_PROP_GET) {
        uint32_t off = rd_le32(cmd->cdw11);
        uint32_t dw0 = 0;
        uint32_t dw1 = 0;

        if (off == 0x00U) { /* CAP (64-bit) */
            /* MQES=127 (0x7f), CQR=1, TO=30 (0x1e), CSS=NVM (bit 37) */
            uint64_t cap = 0x007fULL | (1ULL << 16) | (30ULL << 24) |
                           (1ULL << 37);

            dw0 = (uint32_t)(cap & 0xffffffffULL);
            dw1 = (uint32_t)(cap >> 32);
        } else if (off == 0x08U) { /* VS */
            dw0 = 0x00010400U;
        } else if (off == 0x14U) { /* CC */
            dw0 = c->cc;
        } else if (off == 0x1cU) { /* CSTS */
            dw0 = c->csts;
        }
        return nvmf_send_rsp64(c, cid, 0, dw0, dw1);
    }

    return nvmf_send_rsp(c, cid, 0x0002, 0);
}

static bool nvmf_handle_admin(NvmfConn *c, const NvmfCmd *cmd,
                              uint8_t *io_buf)
{
    NvmfTarget *t = c->tgt;
    uint16_t cid = rd_le16(cmd->cid);

    switch (cmd->opcode) {
    case 0x06U: { /* Identify */
        uint8_t cns = (uint8_t)(rd_le32(cmd->cdw10) & 0xffU);
        uint32_t nsid = rd_le32(cmd->nsid);

        memset(io_buf, 0, 4096);
        if (cns == 0x01U) {
            nvmf_fill_id_ctrl(c, io_buf);
        } else if (cns == 0x00U) {
            if (c->is_discovery || nsid != 1U) {
                return nvmf_send_rsp(c, cid, 0x000b, 0);
            }
            nvmf_fill_id_ns(t, io_buf);
        } else if (cns == 0x02U) { /* Active NS ID list */
            if (!c->is_discovery && nsid == 0) {
                put_le32(io_buf, 1U);
            }
        } else if (cns == 0x03U) { /* NS ID Descriptor list (UUID) */
            if (c->is_discovery || nsid != 1U) {
                return nvmf_send_rsp(c, cid, 0x000b, 0);
            }
            io_buf[0] = 3;  /* NIDT = UUID */
            io_buf[1] = 16; /* NIDL = 16 */
            memcpy(io_buf + 4, "FEMU-NVMF-NS0001", 16);
        } else if (cns == 0x1cU) { /* I/O Command Set data structure */
            put_le64(io_buf, 1ULL); /* NVM command set supported */
        } else {
            return nvmf_send_rsp(c, cid, 0x0002, 0);
        }
        return nvmf_send_c2h(c, cid, io_buf, 4096, true);
    }

    case 0x02U: { /* Get Log Page */
        uint32_t dw10 = rd_le32(cmd->cdw10);
        uint32_t dw11 = rd_le32(cmd->cdw11);
        uint8_t lid = (uint8_t)(dw10 & 0xffU);
        uint32_t numdl = (dw10 >> 16) & 0xffffU;
        uint32_t numdu = dw11 & 0xffffU;
        uint64_t len64 = ((((uint64_t)numdu << 16) | numdl) + 1ULL) * 4ULL;
        uint32_t len;
        uint64_t lpo = ((uint64_t)rd_le32(cmd->cdw13) << 32) |
                       rd_le32(cmd->cdw12);

        if (len64 > NVMF_MAX_IO_BYTES) {
            return nvmf_send_rsp(c, cid, 0x0002, 0);
        }
        len = (uint32_t)len64;
        memset(io_buf, 0, len);
        if (lid == 0x70U) { /* Discovery Log Page */
            uint8_t page[sizeof(NvmfDiscPageHdr) + sizeof(NvmfDiscPageEntry)];
            NvmfDiscPageHdr *dh = (NvmfDiscPageHdr *)page;
            NvmfDiscPageEntry *de =
                (NvmfDiscPageEntry *)(page + sizeof(NvmfDiscPageHdr));

            memset(page, 0, sizeof(page));
            dh->genctr = 1;
            dh->numrec = 1;
            dh->recfmt = 0;

            de->trtype = 3;      /* TCP */
            de->adrfam = 1;      /* IPv4 */
            de->subtype = 2;     /* NVMe subsystem */
            de->treq = 0;
            de->portid = 1;
            de->cntlid = 0xffffU;
            de->asqsz = 128;
            snprintf(de->trsvcid, sizeof(de->trsvcid), "%u", t->port);
            snprintf(de->subnqn, sizeof(de->subnqn), "%s", t->nqn);
            snprintf(de->traddr, sizeof(de->traddr), "%s", t->addr);

            if (lpo < sizeof(page)) {
                size_t avail = sizeof(page) - (size_t)lpo;
                size_t copy = len < avail ? len : avail;

                memcpy(io_buf, page + lpo, copy);
            }
            return nvmf_send_c2h(c, cid, io_buf, len, true);
        }
        if (lid == 0x02U && len >= 4) { /* SMART / Health */
            put_le16(io_buf + 1, 310U); /* Composite temp: 310 K */
            return nvmf_send_c2h(c, cid, io_buf, len, true);
        }
        if (lid == 0x01U || lid == 0x03U || lid == 0x04U || lid == 0x05U) {
            return nvmf_send_c2h(c, cid, io_buf, len, true);
        }
        return nvmf_send_rsp(c, cid, 0x0109, 0); /* Invalid Log Page */
    }

    case 0x09U: /* Set Features */
    case 0x0aU: { /* Get Features */
        uint8_t fid = (uint8_t)(rd_le32(cmd->cdw10) & 0xffU);
        uint32_t dw0 = 0;

        if (fid == 0x07U) { /* Number of Queues */
            uint32_t nq = t->max_io_queues > 0 ? t->max_io_queues - 1U : 0U;

            dw0 = (nq << 16) | nq;
        }
        return nvmf_send_rsp(c, cid, 0, dw0);
    }

    case 0x0cU: /* Async Event Request: hold silently until disconnect */
        return true;

    case 0x18U: /* Keep Alive */
        return nvmf_send_rsp(c, cid, 0, 0);

    default:
        return nvmf_send_rsp(c, cid, 0x0001, 0); /* Invalid Command Opcode */
    }
}

static bool nvmf_handle_io(NvmfConn *c, const NvmfCmd *cmd, uint8_t *io_buf,
                           uint32_t inline_len)
{
    NvmfTarget *t = c->tgt;
    uint16_t cid = rd_le16(cmd->cid);
    uint32_t nsid = rd_le32(cmd->nsid);
    NvmfController *ctrl;
    FtlDiscardRange ranges[FEMU_DSM_MAX_RANGES];
    FtlIo io = { .nsid = 1 };
    FemuIssue iss = { .domain_id = 1 };
    uint32_t nr = 0, pages = 1, read_bytes = 0;
    FtlResult res;

    if (c->is_discovery || !femu_block_nsid_valid(cmd->opcode, nsid)) {
        return nvmf_send_rsp(c, cid, 0x000b, 0);
    }

    /* Receive complete payloads before taking the shared engine lock. */
    switch (cmd->opcode) {
    case 0x00U: /* Flush, including broadcast */
        break;
    case 0x09U: { /* DSM Deallocate */
        uint32_t attr = rd_le32(cmd->cdw11);
        uint32_t bytes;

        nr = (rd_le32(cmd->cdw10) & 0xffU) + 1U;
        bytes = nr * FEMU_DSM_RANGE_BYTES;
        if (nr > FEMU_DSM_MAX_RANGES || bytes > NVMF_MAX_IO_BYTES) {
            return nvmf_send_rsp(c, cid, 0x0002, 0);
        }
        if (!nvmf_fetch_h2c(c, cid, io_buf, inline_len, bytes)) {
            return false;
        }
        if (!(attr & FEMU_DSM_DEALLOCATE)) {
            return nvmf_send_rsp(c, cid, 0, 0);
        }
        femu_block_decode_dsm(ranges, io_buf, nr);
        break;
    }
    case 0x01U: /* Write */
    case 0x02U: { /* Read */
        uint64_t bytes;

        io.slba = ((uint64_t)rd_le32(cmd->cdw11) << 32) |
                  rd_le32(cmd->cdw10);
        io.nlb = (rd_le32(cmd->cdw12) & 0xffffU) + 1U;
        bytes = (uint64_t)io.nlb * t->cfg.lba_bytes;
        if (!bytes || bytes > NVMF_MAX_IO_BYTES) {
            return nvmf_send_rsp(c, cid, 0x0002, 0);
        }
        pages = (bytes + 4095) / 4096;
        if (cmd->opcode == 0x01U) {
            if (!nvmf_fetch_h2c(c, cid, io_buf, inline_len, bytes)) {
                return false;
            }
            io.op = FTL_OP_WRITE;
            femu_model_write_flags(&io, rd_le32(cmd->cdw12),
                                   rd_le32(cmd->cdw13));
            io.write_buf = io_buf;
        } else {
            io.op = FTL_OP_READ;
            io.read_buf = io_buf;
            read_bytes = bytes;
        }
        break;
    }
    default:
        return nvmf_send_rsp(c, cid, 0x0001, 0);
    }

    /*
     * shutdown() wakes socket I/O but cannot cancel a received capsule
     * waiting for this lock. Serialize admission with admin detach and
     * target shutdown, before charging DPU time or changing the namespace.
     * The controller ID remains reserved until this worker detaches.
     */
    pthread_mutex_lock(&t->engine_lock);
    pthread_mutex_lock(&t->lock);
    ctrl = &t->controllers[c->cntlid - 1];
    if (t->stopping || !nvmf_io_ready(ctrl) || ctrl->queues[c->qid] != c) {
        pthread_mutex_unlock(&t->lock);
        pthread_mutex_unlock(&t->engine_lock);
        return false;
    }
    /* Admission is irrevocable. Detach may now shut down the socket. */
    pthread_mutex_unlock(&t->lock);
    iss.id = ++t->seq;
    iss.sequence = t->seq;
    iss.arrival_ns = nvmf_dpu_book(t, transport_arrival(&t->sim_ns, 4000),
                                   pages);
    if (cmd->opcode == 0x00U) {
        res = ftl_flush(t->eng, &iss, iss.domain_id);
    } else if (cmd->opcode == 0x09U) {
        res = ftl_discard(t->eng, &iss, iss.domain_id, ranges, nr);
    } else {
        res = ftl_submit(t->eng, &iss, &io);
    }
    pthread_mutex_unlock(&t->engine_lock);
    transport_complete(res.completion_ns);

    if (read_bytes && res.status == FEMU_MODEL_OK &&
        !nvmf_send_c2h(c, cid, io_buf, read_bytes, false)) {
        return false;
    }
    return nvmf_send_rsp(c, cid, res.status, (uint32_t)res.latency_ns);
}

static void nvmf_serve_conn(NvmfTarget *t, int fd)
{
    NvmfConn conn;
    NvmeTcpIcReq icreq;
    NvmeTcpIcResp icresp;
    uint8_t *io_buf = calloc(1, NVMF_MAX_IO_BYTES);
    int one = 1;

    if (!io_buf) {
        return;
    }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    memset(&conn, 0, sizeof(conn));
    conn.tgt = t;
    conn.fd = fd;
    conn.sq_size = 128;

    if (!io_all(fd, &icreq, sizeof(icreq), false) ||
        icreq.hdr.type != NVME_TCP_ICREQ) {
        free(io_buf);
        return;
    }
    memset(&icresp, 0, sizeof(icresp));
    icresp.hdr.type = NVME_TCP_ICRESP;
    icresp.hdr.hlen = sizeof(icresp);
    icresp.hdr.plen = sizeof(icresp);
    icresp.pfv = 0;
    icresp.cpda = 0;
    icresp.digest = 0;
    icresp.maxdata = NVMF_MAX_IO_BYTES;
    if (!io_all(fd, &icresp, sizeof(icresp), true)) {
        free(io_buf);
        return;
    }

    for (;;) {
        NvmeTcpCmdPdu pdu;
        uint32_t pad;
        uint32_t inline_len;
        bool ok;

        if (conn.count) {
            pdu = conn.pending[conn.first];
            conn.first = (conn.first + 1) % NVMF_MAX_CMDS;
            conn.count--;
        } else if (!io_all(fd, &pdu, sizeof(pdu), false)) {
            break;
        }
        if (pdu.hdr.type != NVME_TCP_CMD || pdu.hdr.plen < sizeof(pdu)) {
            break;
        }
        pad = (pdu.hdr.pdo > sizeof(pdu)) ?
              (uint32_t)(pdu.hdr.pdo - sizeof(pdu)) : 0U;
        if (pdu.hdr.plen < sizeof(pdu) + pad) {
            break;
        }
        inline_len = pdu.hdr.plen - (uint32_t)sizeof(pdu) - pad;
        if (inline_len > NVMF_MAX_IO_BYTES) {
            break;
        }
        if (pad > 0 && !skip_bytes(fd, pad)) {
            break;
        }
        if (inline_len > 0 && !io_all(fd, io_buf, inline_len, false)) {
            break;
        }
        conn.sq_head = (uint16_t)((conn.sq_head + 1U) % conn.sq_size);

        pthread_mutex_lock(&t->lock);
        t->tcp_cmds++;
        pthread_mutex_unlock(&t->lock);

        if (pdu.cmd.opcode == NVME_FABRICS_OPCODE) {
            ok = nvmf_handle_fabrics(&conn, &pdu.cmd, io_buf, inline_len);
        } else if (!conn.connected) {
            ok = nvmf_send_rsp(&conn, rd_le16(pdu.cmd.cid), 0x000c, 0);
        } else if (conn.qid == 0) {
            ok = nvmf_handle_admin(&conn, &pdu.cmd, io_buf);
        } else {
            ok = nvmf_handle_io(&conn, &pdu.cmd, io_buf, inline_len);
        }
        if (!ok) {
            break;
        }
    }
    nvmf_detach_queue(&conn);
    free(io_buf);
}

typedef struct NvmfWorkerArg {
    NvmfTarget *tgt;
    int         cfd;
    int         slot;
} NvmfWorkerArg;

static void *nvmf_conn_thread(void *opaque)
{
    NvmfWorkerArg *wa = opaque;
    NvmfTarget *t = wa->tgt;
    int cfd = wa->cfd;
    int slot = wa->slot;

    free(wa);
    nvmf_serve_conn(t, cfd);
    pthread_mutex_lock(&t->lock);
    if (slot >= 0 && slot < 64) {
        t->conn_fds[slot] = -1;
    }
    if (t->active_conns > 0) {
        t->active_conns--;
        if (t->active_conns == 0) {
            pthread_cond_broadcast(&t->conns_done);
        }
    }
    pthread_mutex_unlock(&t->lock);
    close(cfd);
    return NULL;
}

typedef struct NvmfTestSrv {
    NvmfTarget *tgt;
    int         lfd;
    int         nconns;
} NvmfTestSrv;

static void *nvmf_test_srv_fn(void *opaque)
{
    NvmfTestSrv *ts = opaque;
    pthread_t workers[9];
    int spawned = 0;

    assert(ts->nconns <= (int)(sizeof(workers) / sizeof(workers[0])));
    for (int i = 0; i < ts->nconns; i++) {
        int cfd = accept(ts->lfd, NULL, NULL);
        NvmfWorkerArg *wa;

        if (cfd < 0) {
            break;
        }
        wa = calloc(1, sizeof(*wa));
        assert(wa);
        wa->tgt = ts->tgt;
        wa->cfd = cfd;
        wa->slot = -1;
        pthread_mutex_lock(&ts->tgt->lock);
        ts->tgt->active_conns++;
        pthread_mutex_unlock(&ts->tgt->lock);
        assert(pthread_create(&workers[spawned++], NULL,
                              nvmf_conn_thread, wa) == 0);
    }
    for (int i = 0; i < spawned; i++) {
        pthread_join(workers[i], NULL);
    }
    return NULL;
}

static void nvmf_cli_cmd(int fd, const NvmfCmd *cmd, const void *wdata,
                         uint32_t wlen)
{
    NvmeTcpCmdPdu pdu;

    memset(&pdu, 0, sizeof(pdu));
    pdu.hdr.type = NVME_TCP_CMD;
    pdu.hdr.hlen = sizeof(pdu);
    pdu.hdr.pdo = wlen ? sizeof(pdu) : 0;
    pdu.hdr.plen = (uint32_t)sizeof(pdu) + wlen;
    pdu.cmd = *cmd;
    assert(io_all(fd, &pdu, sizeof(pdu), true));
    if (wlen > 0) {
        assert(io_all(fd, (void *)wdata, wlen, true));
    }
}

static int nvmf_cli_connect_queue(const struct sockaddr_in *sin,
                                  uint16_t qid, const char *subnqn,
                                  uint16_t controller, uint16_t expected)
{
    NvmeTcpIcReq icreq;
    NvmeTcpIcResp icresp;
    NvmeTcpRspPdu rsp;
    NvmfCmd cmd;
    NvmfConnectData cd;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    assert(fd >= 0);
    assert(connect(fd, (const struct sockaddr *)sin, sizeof(*sin)) == 0);

    memset(&icreq, 0, sizeof(icreq));
    icreq.hdr.type = NVME_TCP_ICREQ;
    icreq.hdr.hlen = sizeof(icreq);
    icreq.hdr.plen = sizeof(icreq);
    assert(io_all(fd, &icreq, sizeof(icreq), true));
    assert(io_all(fd, &icresp, sizeof(icresp), false));
    assert(icresp.hdr.type == NVME_TCP_ICRESP);

    memset(&cd, 0, sizeof(cd));
    cd.cntlid = qid == 0 ? 0xffffU : controller;
    cd.hostid[0] = controller;
    snprintf(cd.subnqn, sizeof(cd.subnqn), "%s", subnqn);
    snprintf(cd.hostnqn, sizeof(cd.hostnqn),
             "nqn.2014-08.org.nvmexpress:uuid:selftest-%u", controller);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_FABRICS_OPCODE;
    cmd.nsid = NVME_FCTYPE_CONNECT;
    cmd.cid = (uint16_t)(1 + qid);
    cmd.sgl.length = sizeof(cd);
    cmd.cdw10 = ((uint32_t)qid << 16);
    cmd.cdw11 = 127U;
    nvmf_cli_cmd(fd, &cmd, &cd, sizeof(cd));
    assert(io_all(fd, &rsp, sizeof(rsp), false));
    assert((rsp.cqe.status >> 1) == expected);
    if (!expected && strcmp(subnqn, NVME_DISC_SUBSYS_NAME)) {
        assert(rsp.cqe.dw0 == controller);
    }
    return fd;
}

static void nvmf_test_enable(int fd, bool enabled)
{
    NvmfCmd cmd = { .opcode = NVME_FABRICS_OPCODE, .cid = 250,
                    .nsid = NVME_FCTYPE_PROP_SET, .cdw11 = 0x14,
                    .cdw12 = enabled };
    NvmeTcpRspPdu rsp;

    nvmf_cli_cmd(fd, &cmd, NULL, 0);
    assert(io_all(fd, &rsp, sizeof(rsp), false));
    assert((rsp.cqe.status >> 1) == 0);
}

/* The engine lock is held by the test until the queue is revoked. */
static void nvmf_test_pending(NvmfTarget *t, int fd, const NvmfCmd *cmd,
                              const void *data, uint32_t len)
{
    uint64_t prior;

    pthread_mutex_lock(&t->lock);
    prior = t->tcp_cmds;
    pthread_mutex_unlock(&t->lock);
    nvmf_cli_cmd(fd, cmd, data, len);
    for (unsigned i = 0; ; i++) {
        pthread_mutex_lock(&t->lock);
        bool received = t->tcp_cmds > prior;
        pthread_mutex_unlock(&t->lock);
        if (received) {
            break;
        }
        assert(i < 5000);
        usleep(1000);
    }
}

/*
 * Hold model admission until the old queue loses its slot. A command
 * waiting with a full payload must not use the replacement queue.
 */
static int nvmf_test_reenable(NvmfTarget *t, struct sockaddr_in *sin,
                              int admin, int old)
{
    int second = nvmf_cli_connect_queue(sin, 0, t->nqn, 2, 0);
    int pending = nvmf_cli_connect_queue(sin, 3, t->nqn, 1, 0);
    int other, replacement;
    NvmfCmd write = { .opcode = 1, .cid = 210, .nsid = 1, .cdw12 = 7 };
    NvmfCmd flush = { .cid = 211, .nsid = 1 };
    NvmeTcpRspPdu rsp;
    NvmeTcpR2tPdu r2t;
    uint8_t data[4096] = { 0 };
    NvmfCmd trim = { .opcode = 9, .cid = 212, .nsid = 1,
                     .cdw11 = FEMU_DSM_DEALLOCATE };
    NvmfDsmRange range = { .slba = 8, .nlb = 8 };
    uint64_t seq;

    nvmf_test_enable(second, true);
    other = nvmf_cli_connect_queue(sin, 1, t->nqn, 2, 0);
    nvmf_cli_cmd(pending, &write, NULL, 0);
    assert(io_all(pending, &r2t, sizeof(r2t), false));
    assert(r2t.hdr.type == NVME_TCP_R2T);

    pthread_mutex_lock(&t->engine_lock);
    nvmf_test_pending(t, old, &write, data, sizeof(data));
    nvmf_test_enable(admin, false);
    nvmf_test_enable(admin, true);
    replacement = nvmf_cli_connect_queue(sin, 1, t->nqn, 1, 0);
    pthread_mutex_unlock(&t->engine_lock);
    assert(recv(old, &rsp, sizeof(rsp), 0) == 0);
    assert(recv(pending, &rsp, sizeof(rsp), 0) == 0);
    close(old);
    close(pending);
    nvmf_cli_cmd(other, &flush, NULL, 0);
    assert(io_all(other, &rsp, sizeof(rsp), false));
    assert(rsp.cqe.cid == flush.cid && !(rsp.cqe.status >> 1));

    /* An admin disconnect revokes a fully received discard as well. */
    pthread_mutex_lock(&t->engine_lock);
    seq = t->seq;
    nvmf_test_pending(t, other, &trim, &range, sizeof(range));
    close(second);
    assert(recv(other, &rsp, sizeof(rsp), 0) == 0);
    close(other);
    pthread_mutex_unlock(&t->engine_lock);
    for (unsigned i = 0; ; i++) {
        pthread_mutex_lock(&t->lock);
        bool detached = !t->controllers[1].active;
        pthread_mutex_unlock(&t->lock);
        if (detached) {
            break;
        }
        assert(i < 5000);
        usleep(1000);
    }
    pthread_mutex_lock(&t->engine_lock);
    assert(t->seq == seq);
    pthread_mutex_unlock(&t->engine_lock);

    nvmf_cli_cmd(replacement, &flush, NULL, 0);
    assert(io_all(replacement, &rsp, sizeof(rsp), false));
    assert(rsp.cqe.cid == flush.cid && !(rsp.cqe.status >> 1));
    return replacement;
}

static int run_self_test(void)
{
    NvmfTarget tgt;
    int lfd;
    int disc_fd;
    int adm_fd;
    int io_fd;
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    pthread_t th;
    NvmfTestSrv ts;
    NvmeTcpRspPdu rsp;
    NvmeTcpDataPdu dp;
    NvmeTcpR2tPdu r2t;
    uint8_t buf[4096];
    uint8_t rbuf[4096];
    FtlEngineStats st;
    char *err = NULL;

    memset(&tgt, 0, sizeof(tgt));
    pthread_mutex_init(&tgt.lock, NULL);
    pthread_mutex_init(&tgt.engine_lock, NULL);
    pthread_cond_init(&tgt.conns_done, NULL);
    for (int i = 0; i < 64; i++) {
        tgt.conn_fds[i] = -1;
    }
    femu_block_config_default(&tgt.cfg);
    tgt.cfg.devsz_mb = 4;
    tgt.cfg.nchs = 2;
    tgt.cfg.luns_per_ch = 2;
    tgt.cfg.pgs_per_blk = 16;
    tgt.cfg.blks_per_pl = 24;
    tgt.cfg.fdp_enabled = true;
    tgt.cfg.fdp_nrg = 1;
    tgt.cfg.fdp_nruhs = 2;
    tgt.cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    tgt.dpu_cores = 2;
    tgt.dpu_page_ns = 1500;
    tgt.max_io_queues = 4;
    snprintf(tgt.addr, sizeof(tgt.addr), "127.0.0.1");
    snprintf(tgt.nqn, sizeof(tgt.nqn),
             "nqn.2019-08.org.qemu:femu-nvmf-selftest");
    tgt.eng = ftl_engine_create(&tgt.cfg, &err);
    assert(tgt.eng && !err);

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(getsockname(lfd, (struct sockaddr *)&sin, &slen) == 0);
    tgt.port = ntohs(sin.sin_port);
    assert(listen(lfd, 8) == 0);

    ts.tgt = &tgt;
    ts.lfd = lfd;
    ts.nconns = 9; /* Discovery, two admins, six I/O connection attempts */
    assert(pthread_create(&th, NULL, nvmf_test_srv_fn, &ts) == 0);

    /* 1. Discovery controller session: Get Log Page LID=70h */
    disc_fd = nvmf_cli_connect_queue(&sin, 0, NVME_DISC_SUBSYS_NAME, 1, 0);
    {
        NvmfCmd cmd;
        uint8_t disc_buf[2048];
        char service[32];
        NvmfDiscPageHdr *dh = (NvmfDiscPageHdr *)disc_buf;
        NvmfDiscPageEntry *de =
            (NvmfDiscPageEntry *)(disc_buf + sizeof(NvmfDiscPageHdr));

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x02; /* Get Log Page on Admin queue */
        cmd.cid = 5;
        cmd.cdw10 = 0x70U | ((2048U / 4U - 1U) << 16);
        nvmf_cli_cmd(disc_fd, &cmd, NULL, 0);
        assert(io_all(disc_fd, &dp, sizeof(dp), false));
        assert(dp.hdr.type == NVME_TCP_C2H_DATA && dp.data_length == 2048);
        assert(io_all(disc_fd, disc_buf, sizeof(disc_buf), false));
        snprintf(service, sizeof(service), "%u", ntohs(sin.sin_port));
        assert(tgt.port && !strcmp(de->trsvcid, service));
        assert(!strcmp(de->traddr, tgt.addr));
        assert(dh->numrec == 1);
        assert(de->trtype == 3 && strcmp(de->subnqn, tgt.nqn) == 0);
    }
    close(disc_fd);

    /* 2. Concurrent Admin QID 0 + I/O QID 1 TCP sessions */
    adm_fd = nvmf_cli_connect_queue(&sin, 0, tgt.nqn, 1, 0);
    close(nvmf_cli_connect_queue(&sin, 1, tgt.nqn, 1, 0x0182));
    {
        NvmfCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_FABRICS_OPCODE;
        cmd.nsid = NVME_FCTYPE_PROP_GET;
        cmd.cid = 2;
        cmd.cdw11 = 0x00U; /* CAP */
        nvmf_cli_cmd(adm_fd, &cmd, NULL, 0);
        assert(io_all(adm_fd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0 && (rsp.cqe.dw0 & 0xffffU) == 127U);

        cmd.nsid = NVME_FCTYPE_PROP_SET;
        cmd.cid = 3;
        cmd.cdw11 = 0x14U;
        cmd.cdw12 = 1U;
        nvmf_cli_cmd(adm_fd, &cmd, NULL, 0);
        assert(io_all(adm_fd, &rsp, sizeof(rsp), false));

        cmd.nsid = NVME_FCTYPE_PROP_GET;
        cmd.cid = 4;
        cmd.cdw11 = 0x1cU;
        nvmf_cli_cmd(adm_fd, &cmd, NULL, 0);
        assert(io_all(adm_fd, &rsp, sizeof(rsp), false));
        assert(rsp.cqe.dw0 == 1U);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x06; /* Identify Ctrl */
        cmd.cid = 5;
        cmd.cdw10 = 1;
        nvmf_cli_cmd(adm_fd, &cmd, NULL, 0);
        assert(io_all(adm_fd, &dp, sizeof(dp), false));
        assert(dp.hdr.type == NVME_TCP_C2H_DATA && dp.data_length == 4096);
        assert(io_all(adm_fd, rbuf, 4096, false));
        assert(memcmp(rbuf + 24, "FEMU-NVMF-TCP-1.1", 17) == 0);
        assert(rbuf[512] == 0x66 && rbuf[513] == 0x44);

        /* Keep Alive on Admin queue */
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x18;
        cmd.cid = 6;
        nvmf_cli_cmd(adm_fd, &cmd, NULL, 0);
        assert(io_all(adm_fd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);
    }

    io_fd = nvmf_cli_connect_queue(&sin, 1, tgt.nqn, 1, 0);

    /* 3. Inline FDP Writes + R2T/H2CData non-inline Write + Readbacks */
    for (uint32_t i = 0; i < 32; i++) {
        NvmfCmd cmd;

        memset(buf, (int)(0x40 + i), sizeof(buf));
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x01;
        cmd.cid = (uint16_t)(10 + i);
        cmd.nsid = 1;
        cmd.cdw10 = i * 8U;
        cmd.cdw12 = (2U << 20) | 7U; /* DTYPE=2 (FDP), NLB=8 */
        cmd.cdw13 = (i & 1U) << 16;  /* DSPEC = RUH 0 or 1 */
        if (i == 31) {
            /* Exercise R2T -> H2CData path (0 inline bytes) */
            NvmeTcpDataPdu h2c;
            NvmfCmd flush = { .opcode = 0, .cid = 77, .nsid = 1 };

            nvmf_cli_cmd(io_fd, &cmd, NULL, 0);
            assert(io_all(io_fd, &r2t, sizeof(r2t), false));
            assert(r2t.hdr.type == NVME_TCP_R2T &&
                   r2t.r2t_length == sizeof(buf));
            nvmf_cli_cmd(io_fd, &flush, NULL, 0);
            flush.cid++;
            nvmf_cli_cmd(io_fd, &flush, NULL, 0);
            memset(&h2c, 0, sizeof(h2c));
            h2c.hdr.type = NVME_TCP_H2C_DATA;
            h2c.hdr.flags = NVME_TCP_F_DATA_LAST;
            h2c.hdr.hlen = sizeof(h2c);
            h2c.hdr.pdo = sizeof(h2c);
            h2c.hdr.plen = (uint32_t)sizeof(h2c) + sizeof(buf);
            h2c.cid = cmd.cid;
            h2c.ttag = r2t.ttag;
            h2c.data_offset = 0;
            h2c.data_length = sizeof(buf);
            assert(io_all(io_fd, &h2c, sizeof(h2c), true));
            assert(io_all(io_fd, buf, sizeof(buf), true));
        } else {
            nvmf_cli_cmd(io_fd, &cmd, buf, sizeof(buf));
        }
        assert(io_all(io_fd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);
        assert(rsp.cqe.cid == cmd.cid);
        if (i == 31) {
            for (unsigned id = 77; id <= 78; id++) {
                assert(io_all(io_fd, &rsp, sizeof(rsp), false));
                assert(rsp.cqe.cid == id && (rsp.cqe.status >> 1) == 0);
            }
        }
    }

    /* Interrupt an overwrite after half of H2CData. Queue 1 stays live. */
    {
        int peer = nvmf_cli_connect_queue(&sin, 2, tgt.nqn, 1, 0);
        NvmfCmd write = { .opcode = 1, .cid = 90, .nsid = 1, .cdw12 = 7 };
        NvmfCmd flush = { .cid = 91, .nsid = 1 };
        NvmeTcpDataPdu h2c = { 0 };

        nvmf_cli_cmd(peer, &write, NULL, 0);
        assert(io_all(peer, &r2t, sizeof(r2t), false));
        assert(r2t.hdr.type == NVME_TCP_R2T && r2t.r2t_length == sizeof(buf));
        nvmf_cli_cmd(peer, &flush, NULL, 0);
        h2c.hdr.type = NVME_TCP_H2C_DATA;
        h2c.hdr.flags = NVME_TCP_F_DATA_LAST;
        h2c.hdr.hlen = sizeof(h2c);
        h2c.hdr.pdo = sizeof(h2c);
        h2c.hdr.plen = sizeof(h2c) + sizeof(buf);
        h2c.cid = write.cid;
        h2c.ttag = r2t.ttag;
        h2c.data_length = sizeof(buf);
        assert(io_all(peer, &h2c, sizeof(h2c), true));
        assert(io_all(peer, buf, sizeof(buf) / 2, true));
        nvmf_cli_cmd(io_fd, &flush, NULL, 0);
        assert(io_all(io_fd, &rsp, sizeof(rsp), false));
        assert(rsp.cqe.cid == flush.cid && (rsp.cqe.status >> 1) == 0);
        assert(shutdown(peer, SHUT_WR) == 0);
        assert(recv(peer, &rsp, sizeof(rsp), 0) == 0);
        close(peer);
    }

    for (uint32_t i = 0; i < 32; i++) {
        NvmfCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x02;
        cmd.cid = (uint16_t)(100 + i);
        cmd.nsid = 1;
        cmd.cdw10 = i * 8U;
        cmd.cdw12 = 7U;
        nvmf_cli_cmd(io_fd, &cmd, NULL, 0);
        assert(io_all(io_fd, &dp, sizeof(dp), false));
        assert(dp.hdr.type == NVME_TCP_C2H_DATA && dp.data_length == 4096);
        assert(io_all(io_fd, rbuf, 4096, false));
        assert(io_all(io_fd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);
        assert(rsp.cqe.dw0 >= (uint32_t)tgt.cfg.pg_rd_lat);
        memset(buf, 0x40 + i, sizeof(buf));
        assert(memcmp(buf, rbuf, sizeof(buf)) == 0);
    }

    /* 4. Spec-compliant 16-byte DSM Deallocate + Flush */
    {
        NvmfCmd cmd;
        NvmfDsmRange dr = { .cattr = 0, .nlb = 8, .slba = 0 };

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x09;
        cmd.cid = 200;
        cmd.nsid = 1;
        cmd.cdw10 = 0; /* 1 range (0-based) */
        cmd.cdw11 = (1U << 2); /* AD */
        nvmf_cli_cmd(io_fd, &cmd, &dr, sizeof(dr));
        assert(io_all(io_fd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x00;
        cmd.cid = 201;
        cmd.nsid = 1;
        nvmf_cli_cmd(io_fd, &cmd, NULL, 0);
        assert(io_all(io_fd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);
    }

    io_fd = nvmf_test_reenable(&tgt, &sin, adm_fd, io_fd);

    /* Losing the admin connection must also release its live I/O queue. */
    close(adm_fd);
    assert(recv(io_fd, &rsp, sizeof(rsp), 0) == 0);
    close(io_fd);
    pthread_join(th, NULL);
    assert(tgt.active_conns == 0);
    for (unsigned i = 0; i < NVMF_MAX_CTRLS; i++) {
        assert(tgt.controllers[i].active == 0);
    }
    close(lfd);

    ftl_engine_stats(tgt.eng, &st);
    assert(st.host_write_pages == 32);
    assert(ftl_engine_check_invariants(tgt.eng, &err));
    assert(!err);
    ftl_engine_destroy(tgt.eng);
    pthread_cond_destroy(&tgt.conns_done);
    pthread_mutex_destroy(&tgt.lock);
    pthread_mutex_destroy(&tgt.engine_lock);
    printf("femu-nvmf: self-test ok (multi-queue NVMe-oF/TCP 1.1 + Discovery "
           "+ R2T/H2C + FDP -> libfemu-core)\n");
    return 0;
}

int main(int argc, char **argv)
{
    static const struct option opts[] = {
        { "pace", no_argument, NULL, 'P' },
        { "listen", required_argument, NULL, 'l' },
        { "port", required_argument, NULL, 'p' },
        { "size-mb", required_argument, NULL, 'm' },
        { "dpu-cores", required_argument, NULL, 'c' },
        { "dpu-page-ns", required_argument, NULL, 'd' },
        { "nqn", required_argument, NULL, 'n' },
        { "fdp", no_argument, NULL, 'f' },
        { "self-test", no_argument, NULL, 'T' },
        { NULL, 0, NULL, 0 },
    };
    const char *address = "127.0.0.1";
    struct in_addr local;
    uint64_t port = 4420;
    uint64_t size_mb = 64;
    uint64_t dpu_cores = 2;
    uint64_t dpu_page_ns = 1000;
    const char *nqn = "nqn.2019-08.org.qemu:femu-nvmf";
    bool fdp = false;
    bool self_test = false;
    int opt;

    while ((opt = getopt_long(argc, argv,
                              "l:p:m:c:d:n:fT", opts, NULL)) != -1) {
        if (opt == 'P') {
            transport_paced = true;
            continue;
        }
        if (opt == 'l') {
            address = optarg;
        } else if (opt == 'p') {
            if (!femu_transport_u64(optarg, &port) || port > 65535) {
                return 2;
            }
        } else if (opt == 'm') {
            if (!femu_transport_u64(optarg, &size_mb) || !size_mb) {
                return 2;
            }
        } else if (opt == 'c') {
            if (!femu_transport_u64(optarg, &dpu_cores) ||
                dpu_cores > NVMF_MAX_DPU_CORES) {
                fprintf(stderr, "femu-nvmf: --dpu-cores must be 0..32\n");
                return 2;
            }
        } else if (opt == 'd') {
            if (!femu_transport_u64(optarg, &dpu_page_ns) ||
                dpu_page_ns > UINT32_MAX) {
                fprintf(stderr, "femu-nvmf: invalid --dpu-page-ns\n");
                return 2;
            }
        } else if (opt == 'n') {
            nqn = optarg;
        } else if (opt == 'f') {
            fdp = true;
        } else if (opt == 'T') {
            self_test = true;
        } else {
            return 2;
        }
    }

    if (inet_pton(AF_INET, address, &local) != 1 ||
        local.s_addr == htonl(INADDR_ANY) ||
        local.s_addr == htonl(INADDR_BROADCAST) ||
        IN_MULTICAST(ntohl(local.s_addr))) {
        fprintf(stderr, "femu-nvmf: --listen requires a local IPv4 address\n");
        return 2;
    }
    if (!*nqn || strlen(nqn) >= sizeof(((NvmfTarget *)0)->nqn) ||
        !strcmp(nqn, NVME_DISC_SUBSYS_NAME)) {
        fprintf(stderr, "femu-nvmf: invalid subsystem name\n");
        return 2;
    }
    if (self_test) {
        return run_self_test();
    }

    {
        struct sigaction sa;

        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = handle_sig;
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGTERM, &sa, NULL);
        sa.sa_handler = SIG_IGN;
        sigaction(SIGPIPE, &sa, NULL);
    }

    {
        NvmfTarget tgt;
        struct sockaddr_in sin;
        socklen_t addrlen = sizeof(sin);
        int lfd;
        int reuse = 1;
        int result = 0;
        char *err = NULL;

        memset(&tgt, 0, sizeof(tgt));
        pthread_mutex_init(&tgt.lock, NULL);
        pthread_mutex_init(&tgt.engine_lock, NULL);
        pthread_cond_init(&tgt.conns_done, NULL);
        for (int i = 0; i < 64; i++) {
            tgt.conn_fds[i] = -1;
        }
        femu_block_config_default(&tgt.cfg);
        tgt.cfg.devsz_mb = size_mb;
        tgt.cfg.fdp_enabled = fdp;
        tgt.cfg.payload_mode = FEMU_PAYLOAD_BYTES;
        tgt.dpu_cores = (uint32_t)dpu_cores;
        tgt.dpu_page_ns = (uint32_t)dpu_page_ns;
        tgt.port = (uint16_t)port;
        tgt.max_io_queues = NVMF_MAX_IO_QUEUES;
        snprintf(tgt.addr, sizeof(tgt.addr), "%s", address);
        snprintf(tgt.nqn, sizeof(tgt.nqn), "%s", nqn);
        tgt.eng = ftl_engine_create(&tgt.cfg, &err);
        if (!tgt.eng) {
            fprintf(stderr, "femu-nvmf: %s\n", err ? err : "init failed");
            free(err);
            pthread_cond_destroy(&tgt.conns_done);
            pthread_mutex_destroy(&tgt.lock);
            pthread_mutex_destroy(&tgt.engine_lock);
            return 1;
        }
        lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (lfd < 0) {
            perror("femu-nvmf: socket");
            ftl_engine_destroy(tgt.eng);
            pthread_cond_destroy(&tgt.conns_done);
            pthread_mutex_destroy(&tgt.lock);
            pthread_mutex_destroy(&tgt.engine_lock);
            return 1;
        }
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr = local;
        sin.sin_port = htons((uint16_t)port);
        if (bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
            getsockname(lfd, (struct sockaddr *)&sin, &addrlen) < 0 ||
            listen(lfd, 32) < 0) {
            perror("femu-nvmf: listen");
            close(lfd);
            ftl_engine_destroy(tgt.eng);
            pthread_cond_destroy(&tgt.conns_done);
            pthread_mutex_destroy(&tgt.lock);
            pthread_mutex_destroy(&tgt.engine_lock);
            return 1;
        }
        /* Discovery must report the actual port even with --port 0. */
        tgt.port = ntohs(sin.sin_port);
        fprintf(stderr, "femu-nvmf: listening on %s:%u (nqn=%s)\n",
                tgt.addr, tgt.port, tgt.nqn);
        while (!g_stop) {
            struct pollfd listener = { .fd = lfd, .events = POLLIN };
            NvmfWorkerArg *wa;
            pthread_t th;
            int slot = -1;
            int cfd;

            /*
             * A worker may receive SIGTERM while the listener is idle.
             * Bound the wait and recheck stop before admitting a client.
             * Linux accepted sockets stay blocking for the frame reader.
             */
            int ready = poll(&listener, 1, 250);

            if (!ready || (ready < 0 && errno == EINTR)) {
                continue;
            }
            if (g_stop) {
                break;
            }
            if (ready < 0) {
                perror("femu-nvmf: poll");
                result = 1;
                break;
            }
            cfd = accept(lfd, NULL, NULL);
            if (cfd < 0) {
                if (errno == EINTR || errno == EAGAIN ||
                    errno == EWOULDBLOCK || errno == ECONNABORTED) {
                    continue;
                }
                perror("femu-nvmf: accept");
                result = 1;
                break;
            }
            pthread_mutex_lock(&tgt.lock);
            for (int i = 0; i < 64; i++) {
                if (tgt.conn_fds[i] < 0) {
                    slot = i;
                    tgt.conn_fds[i] = cfd;
                    tgt.active_conns++;
                    break;
                }
            }
            pthread_mutex_unlock(&tgt.lock);
            if (slot < 0) {
                close(cfd);
                continue;
            }
            wa = calloc(1, sizeof(*wa));
            if (!wa) {
                pthread_mutex_lock(&tgt.lock);
                tgt.conn_fds[slot] = -1;
                tgt.active_conns--;
                if (tgt.active_conns == 0) {
                    pthread_cond_broadcast(&tgt.conns_done);
                }
                pthread_mutex_unlock(&tgt.lock);
                close(cfd);
                continue;
            }
            wa->tgt = &tgt;
            wa->cfd = cfd;
            wa->slot = slot;
            if (pthread_create(&th, NULL, nvmf_conn_thread, wa) == 0) {
                pthread_detach(th);
            } else {
                free(wa);
                pthread_mutex_lock(&tgt.lock);
                tgt.conn_fds[slot] = -1;
                tgt.active_conns--;
                if (tgt.active_conns == 0) {
                    pthread_cond_broadcast(&tgt.conns_done);
                }
                pthread_mutex_unlock(&tgt.lock);
                close(cfd);
            }
        }
        close(lfd);
        pthread_mutex_lock(&tgt.lock);
        tgt.stopping = true;
        for (int i = 0; i < 64; i++) {
            if (tgt.conn_fds[i] >= 0) {
                shutdown(tgt.conn_fds[i], SHUT_RDWR);
            }
        }
        while (tgt.active_conns > 0) {
            pthread_cond_wait(&tgt.conns_done, &tgt.lock);
        }
        pthread_mutex_unlock(&tgt.lock);
        ftl_engine_destroy(tgt.eng);
        pthread_cond_destroy(&tgt.conns_done);
        pthread_mutex_destroy(&tgt.lock);
        pthread_mutex_destroy(&tgt.engine_lock);
        return result;
    }
}
