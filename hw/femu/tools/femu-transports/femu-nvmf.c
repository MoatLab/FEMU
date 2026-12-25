/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone NVMe-oF/TCP 1.1 target daemon backed by libfemu-core.a.
 *
 * Implements standard NVMe/TCP PDUs (ICReq, ICResp, CapsuleCmd, CapsuleResp,
 * C2HData), Fabrics Connect/Property Get/Set, Identify, FDP Write
 * (DTYPE=2 / DSPEC placement), Read, Flush, DSM Deallocate, and shared JBOF
 * DPU pacing across controllers/namespaces.
 *
 * Run `./femu-nvmf --self-test` for a full live loopback TCP session.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "femu-model.h"

/* NVMe/TCP 1.1 PDU types (Figure 5) */
#define NVME_TCP_ICREQ        0x00U
#define NVME_TCP_ICRESP       0x01U
#define NVME_TCP_CMD          0x04U
#define NVME_TCP_RSP          0x05U
#define NVME_TCP_C2H_DATA     0x07U
#define NVME_TCP_F_DATA_LAST  (1U << 2)
#define NVME_TCP_F_DATA_SUCC  (1U << 3)

/* NVMe Fabrics command constants */
#define NVME_FABRICS_OPCODE   0x7fU
#define NVME_FCTYPE_PROP_SET  0x00U
#define NVME_FCTYPE_CONNECT   0x01U
#define NVME_FCTYPE_PROP_GET  0x04U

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

typedef struct NvmfCmd {
    uint8_t  opcode;
    uint8_t  flags;
    uint16_t cid;
    uint32_t nsid;
    uint64_t rsvd2;
    uint64_t mptr;
    uint8_t  dptr[16];
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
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
    uint16_t   rsvd;
    uint32_t   data_offset;
    uint32_t   data_length;
    uint32_t   rsvd2;
} __attribute__((packed)) NvmeTcpDataPdu;

typedef struct NvmfTarget {
    FemuBlockEngine *eng;
    FemuBlockConfig  cfg;
    uint32_t         dpu_cores;
    uint32_t         dpu_page_ns;
    uint64_t         dpu_avail[32];
    uint32_t         cc;
    uint32_t         csts;
    uint64_t         sim_ns;
    uint64_t         seq;
    uint64_t         tcp_cmds;
    char             nqn[128];
} NvmfTarget;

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

static bool io_all(int fd, void *buf, size_t len, bool is_write)
{
    uint8_t *p = buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = is_write ? send(fd, p + done, len - done, 0) :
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

static uint64_t nvmf_dpu_book(NvmfTarget *t, uint64_t stime, uint32_t pages)
{
    uint32_t nc = t->dpu_cores > 32 ? 32 : t->dpu_cores;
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

static bool nvmf_send_rsp(int fd, uint16_t cid, uint16_t status, uint32_t dw0)
{
    NvmeTcpRspPdu rsp;

    memset(&rsp, 0, sizeof(rsp));
    rsp.hdr.type = NVME_TCP_RSP;
    rsp.hdr.hlen = sizeof(rsp);
    rsp.hdr.plen = sizeof(rsp);
    rsp.cqe.dw0 = dw0;
    rsp.cqe.cid = cid;
    rsp.cqe.status = (uint16_t)(status << 1);
    return io_all(fd, &rsp, sizeof(rsp), true);
}

static bool nvmf_send_c2h(int fd, uint16_t cid, const void *data, uint32_t len,
                          bool with_success)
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
    return io_all(fd, &dp, sizeof(dp), true) &&
           io_all(fd, (void *)data, len, true);
}

static void nvmf_serve_conn(NvmfTarget *t, int fd)
{
    NvmeTcpIcReq icreq;
    NvmeTcpIcResp icresp;
    uint8_t *io_buf = malloc(131072);

    if (!io_buf) {
        return;
    }
    if (!io_all(fd, &icreq, sizeof(icreq), false) ||
        icreq.hdr.type != NVME_TCP_ICREQ) {
        free(io_buf);
        return;
    }
    memset(&icresp, 0, sizeof(icresp));
    icresp.hdr.type = NVME_TCP_ICRESP;
    icresp.hdr.hlen = sizeof(icresp);
    icresp.hdr.plen = sizeof(icresp);
    icresp.maxdata = 131072U;
    if (!io_all(fd, &icresp, sizeof(icresp), true)) {
        free(io_buf);
        return;
    }

    for (;;) {
        NvmeTcpCmdPdu pdu;
        uint32_t inline_len;
        FemuIssue iss;
        FtlResult res;

        if (!io_all(fd, &pdu, sizeof(pdu), false)) {
            break;
        }
        if (pdu.hdr.type != NVME_TCP_CMD || pdu.hdr.plen < sizeof(pdu)) {
            break;
        }
        inline_len = pdu.hdr.plen - (uint32_t)sizeof(pdu);
        if (inline_len > 131072U) {
            break;
        }
        if (inline_len > 0 && !io_all(fd, io_buf, inline_len, false)) {
            break;
        }
        t->tcp_cmds++;

        /* NVMe Fabrics Connect / Property Get / Property Set */
        if (pdu.cmd.opcode == NVME_FABRICS_OPCODE) {
            uint8_t fctype = (uint8_t)(pdu.cmd.nsid & 0xffU);

            if (fctype == NVME_FCTYPE_CONNECT) {
                nvmf_send_rsp(fd, pdu.cmd.cid, 0, 1);
            } else if (fctype == NVME_FCTYPE_PROP_SET) {
                if (pdu.cmd.cdw11 == 0x14U) {
                    t->cc = pdu.cmd.cdw12;
                    t->csts = (t->cc & 1U) ? 1U : 0U;
                }
                nvmf_send_rsp(fd, pdu.cmd.cid, 0, 0);
            } else if (fctype == NVME_FCTYPE_PROP_GET) {
                uint32_t val = (pdu.cmd.cdw11 == 0x1cU) ? t->csts : 0U;

                nvmf_send_rsp(fd, pdu.cmd.cid, 0, val);
            } else {
                nvmf_send_rsp(fd, pdu.cmd.cid, 0x0002, 0);
            }
            continue;
        }

        if (pdu.cmd.opcode == 0x06) { /* Identify */
            memset(io_buf, 0, 4096);
            if ((pdu.cmd.cdw10 & 0xffU) == 1U) {
                memcpy(io_buf + 24, "FEMU-NVMF-TCP-1.1", 17);
                snprintf((char *)(io_buf + 768), 128, "%s", t->nqn);
            } else {
                uint64_t nsze = (t->cfg.devsz_mb << 20) / t->cfg.lba_bytes;

                memcpy(io_buf, &nsze, sizeof(nsze));
            }
            nvmf_send_c2h(fd, pdu.cmd.cid, io_buf, 4096, true);
            continue;
        }

        memset(&iss, 0, sizeof(iss));
        memset(&res, 0, sizeof(res));
        t->seq++;
        iss.id = t->seq;
        iss.sequence = t->seq;
        iss.domain_id = pdu.cmd.nsid ? pdu.cmd.nsid : 1U;
        iss.arrival_ns = nvmf_dpu_book(t, t->sim_ns,
                                       inline_len ? (inline_len / 4096U + 1U) :
                                                    1U);
        t->sim_ns += 4000ULL;

        if (pdu.cmd.opcode == 0x00) { /* Flush */
            res = ftl_flush(t->eng, &iss, iss.domain_id);
            nvmf_send_rsp(fd, pdu.cmd.cid, res.status,
                          (uint32_t)res.latency_ns);
        } else if (pdu.cmd.opcode == 0x09) { /* DSM Deallocate */
            FtlDiscardRange dr = {
                .slba = ((uint64_t)pdu.cmd.cdw11 << 32) | pdu.cmd.cdw10,
                .nlb = pdu.cmd.cdw12 ? pdu.cmd.cdw12 : 8U,
            };

            res = ftl_discard(t->eng, &iss, iss.domain_id, &dr, 1);
            nvmf_send_rsp(fd, pdu.cmd.cid, res.status,
                          (uint32_t)res.latency_ns);
        } else if (pdu.cmd.opcode == 0x01) { /* Write (+ FDP DTYPE=2/DSPEC) */
            uint64_t slba = ((uint64_t)pdu.cmd.cdw11 << 32) | pdu.cmd.cdw10;
            uint32_t nlb = (pdu.cmd.cdw12 & 0xffffU) + 1U;
            uint64_t bytes = (uint64_t)nlb * t->cfg.lba_bytes;
            uint8_t dtype = (uint8_t)((pdu.cmd.cdw12 >> 20) & 0xfU);
            uint16_t dspec = (uint16_t)(pdu.cmd.cdw13 >> 16);
            FtlIo io;

            if (bytes > 131072U || bytes > inline_len) {
                nvmf_send_rsp(fd, pdu.cmd.cid, 0x0002, 0);
                continue;
            }
            memset(&io, 0, sizeof(io));
            io.op = FTL_OP_WRITE;
            io.nsid = iss.domain_id;
            io.slba = slba;
            io.nlb = nlb;
            io.placement_id = (dtype == 2U) ? dspec : 0U;
            io.write_buf = io_buf;
            res = ftl_submit(t->eng, &iss, &io);
            nvmf_send_rsp(fd, pdu.cmd.cid, res.status,
                          (uint32_t)res.latency_ns);
        } else if (pdu.cmd.opcode == 0x02) { /* Read */
            uint64_t slba = ((uint64_t)pdu.cmd.cdw11 << 32) | pdu.cmd.cdw10;
            uint32_t nlb = (pdu.cmd.cdw12 & 0xffffU) + 1U;
            uint64_t bytes = (uint64_t)nlb * t->cfg.lba_bytes;
            FtlIo io;

            if (bytes > 131072U) {
                nvmf_send_rsp(fd, pdu.cmd.cid, 0x0002, 0);
                continue;
            }
            memset(&io, 0, sizeof(io));
            io.op = FTL_OP_READ;
            io.nsid = iss.domain_id;
            io.slba = slba;
            io.nlb = nlb;
            io.read_buf = io_buf;
            res = ftl_submit(t->eng, &iss, &io);
            if (res.status == FEMU_MODEL_OK) {
                nvmf_send_c2h(fd, pdu.cmd.cid, io_buf, (uint32_t)bytes, false);
            }
            nvmf_send_rsp(fd, pdu.cmd.cid, res.status,
                          (uint32_t)res.latency_ns);
        } else {
            nvmf_send_rsp(fd, pdu.cmd.cid, FEMU_MODEL_ERR_INVALID, 0);
        }
    }
    free(io_buf);
}

typedef struct NvmfTestSrv {
    NvmfTarget *tgt;
    int         lfd;
} NvmfTestSrv;

static void *nvmf_test_srv_fn(void *opaque)
{
    NvmfTestSrv *ts = opaque;
    int cfd = accept(ts->lfd, NULL, NULL);

    if (cfd >= 0) {
        nvmf_serve_conn(ts->tgt, cfd);
        close(cfd);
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
    pdu.hdr.pdo = sizeof(pdu);
    pdu.hdr.plen = (uint32_t)sizeof(pdu) + wlen;
    pdu.cmd = *cmd;
    assert(io_all(fd, &pdu, sizeof(pdu), true));
    if (wlen > 0) {
        assert(io_all(fd, (void *)wdata, wlen, true));
    }
}

static int run_self_test(void)
{
    NvmfTarget tgt;
    int lfd;
    int cfd;
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    pthread_t th;
    NvmfTestSrv ts;
    NvmeTcpIcReq icreq;
    NvmeTcpIcResp icresp;
    NvmeTcpRspPdu rsp;
    NvmeTcpDataPdu dp;
    uint8_t buf[4096];
    uint8_t rbuf[4096];
    FtlEngineStats st;
    char *err = NULL;

    memset(&tgt, 0, sizeof(tgt));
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
    assert(listen(lfd, 2) == 0);

    ts.tgt = &tgt;
    ts.lfd = lfd;
    assert(pthread_create(&th, NULL, nvmf_test_srv_fn, &ts) == 0);

    cfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(cfd >= 0);
    assert(connect(cfd, (struct sockaddr *)&sin, sizeof(sin)) == 0);

    /* 1. ICReq / ICResp handshake */
    memset(&icreq, 0, sizeof(icreq));
    icreq.hdr.type = NVME_TCP_ICREQ;
    icreq.hdr.hlen = sizeof(icreq);
    icreq.hdr.plen = sizeof(icreq);
    assert(io_all(cfd, &icreq, sizeof(icreq), true));
    assert(io_all(cfd, &icresp, sizeof(icresp), false));
    assert(icresp.hdr.type == NVME_TCP_ICRESP);

    /* 2. Fabrics Connect -> CC.EN -> CSTS.RDY -> Identify */
    {
        NvmfCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_FABRICS_OPCODE;
        cmd.nsid = NVME_FCTYPE_CONNECT;
        cmd.cid = 1;
        nvmf_cli_cmd(cfd, &cmd, NULL, 0);
        assert(io_all(cfd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);

        cmd.nsid = NVME_FCTYPE_PROP_SET;
        cmd.cid = 2;
        cmd.cdw11 = 0x14U;
        cmd.cdw12 = 1U;
        nvmf_cli_cmd(cfd, &cmd, NULL, 0);
        assert(io_all(cfd, &rsp, sizeof(rsp), false));

        cmd.nsid = NVME_FCTYPE_PROP_GET;
        cmd.cid = 3;
        cmd.cdw11 = 0x1cU;
        nvmf_cli_cmd(cfd, &cmd, NULL, 0);
        assert(io_all(cfd, &rsp, sizeof(rsp), false));
        assert(rsp.cqe.dw0 == 1U);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x06;
        cmd.cid = 4;
        cmd.cdw10 = 1;
        nvmf_cli_cmd(cfd, &cmd, NULL, 0);
        assert(io_all(cfd, &dp, sizeof(dp), false));
        assert(dp.hdr.type == NVME_TCP_C2H_DATA && dp.data_length == 4096);
        assert(io_all(cfd, rbuf, 4096, false));
        assert(memcmp(rbuf + 24, "FEMU-NVMF-TCP-1.1", 17) == 0);
    }

    /* 3. FDP Writes across RUH 0 and RUH 1 + Readback verification */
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
        nvmf_cli_cmd(cfd, &cmd, buf, sizeof(buf));
        assert(io_all(cfd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);
    }

    for (uint32_t i = 0; i < 32; i++) {
        NvmfCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x02;
        cmd.cid = (uint16_t)(100 + i);
        cmd.nsid = 1;
        cmd.cdw10 = i * 8U;
        cmd.cdw12 = 7U;
        nvmf_cli_cmd(cfd, &cmd, NULL, 0);
        assert(io_all(cfd, &dp, sizeof(dp), false));
        assert(dp.hdr.type == NVME_TCP_C2H_DATA && dp.data_length == 4096);
        assert(io_all(cfd, rbuf, 4096, false));
        assert(io_all(cfd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);
        assert(rsp.cqe.dw0 >= (uint32_t)tgt.cfg.pg_rd_lat);
        assert(rbuf[0] == (uint8_t)(0x40 + i) &&
               rbuf[4095] == (uint8_t)(0x40 + i));
    }

    /* 4. DSM Deallocate + Flush */
    {
        NvmfCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x09;
        cmd.cid = 200;
        cmd.nsid = 1;
        cmd.cdw10 = 0;
        cmd.cdw12 = 8;
        nvmf_cli_cmd(cfd, &cmd, NULL, 0);
        assert(io_all(cfd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0x00;
        cmd.cid = 201;
        cmd.nsid = 1;
        nvmf_cli_cmd(cfd, &cmd, NULL, 0);
        assert(io_all(cfd, &rsp, sizeof(rsp), false));
        assert((rsp.cqe.status >> 1) == 0);
    }

    close(cfd);
    pthread_join(th, NULL);
    close(lfd);

    ftl_engine_stats(tgt.eng, &st);
    assert(st.host_write_pages == 32);
    assert(ftl_engine_check_invariants(tgt.eng, &err));
    assert(!err);
    ftl_engine_destroy(tgt.eng);
    printf("femu-nvmf: self-test ok (NVMe-oF/TCP 1.1 + FDP + DPU -> "
           "libfemu-core)\n");
    return 0;
}

int main(int argc, char **argv)
{
    static const struct option opts[] = {
        { "port", required_argument, NULL, 'p' },
        { "size-mb", required_argument, NULL, 'm' },
        { "dpu-cores", required_argument, NULL, 'c' },
        { "dpu-page-ns", required_argument, NULL, 'd' },
        { "fdp", no_argument, NULL, 'f' },
        { "self-test", no_argument, NULL, 'T' },
        { NULL, 0, NULL, 0 },
    };
    uint64_t port = 4420;
    uint64_t size_mb = 64;
    uint64_t dpu_cores = 2;
    uint64_t dpu_page_ns = 1000;
    bool fdp = false;
    bool self_test = false;
    int opt;

    while ((opt = getopt_long(argc, argv, "p:m:c:d:fT", opts, NULL)) != -1) {
        if (opt == 'p') {
            if (!parse_u64_strict(optarg, &port) || port > 65535) {
                return 2;
            }
        } else if (opt == 'm') {
            if (!parse_u64_strict(optarg, &size_mb) || !size_mb) {
                return 2;
            }
        } else if (opt == 'c') {
            if (!parse_u64_strict(optarg, &dpu_cores)) {
                return 2;
            }
        } else if (opt == 'd') {
            if (!parse_u64_strict(optarg, &dpu_page_ns)) {
                return 2;
            }
        } else if (opt == 'f') {
            fdp = true;
        } else if (opt == 'T') {
            self_test = true;
        } else {
            return 2;
        }
    }

    if (self_test) {
        return run_self_test();
    }

    {
        NvmfTarget tgt;
        struct sockaddr_in sin;
        int lfd;
        int reuse = 1;
        char *err = NULL;

        memset(&tgt, 0, sizeof(tgt));
        femu_block_config_default(&tgt.cfg);
        tgt.cfg.devsz_mb = size_mb;
        tgt.cfg.fdp_enabled = fdp;
        tgt.cfg.payload_mode = FEMU_PAYLOAD_BYTES;
        tgt.dpu_cores = (uint32_t)dpu_cores;
        tgt.dpu_page_ns = (uint32_t)dpu_page_ns;
        snprintf(tgt.nqn, sizeof(tgt.nqn),
                 "nqn.2019-08.org.qemu:femu-nvmf");
        tgt.eng = ftl_engine_create(&tgt.cfg, &err);
        if (!tgt.eng) {
            fprintf(stderr, "femu-nvmf: %s\n", err ? err : "init failed");
            free(err);
            return 1;
        }
        lfd = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons((uint16_t)port);
        if (lfd < 0 || bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
            listen(lfd, 8) < 0) {
            perror("femu-nvmf: listen");
            ftl_engine_destroy(tgt.eng);
            return 1;
        }
        fprintf(stderr, "femu-nvmf: listening on 127.0.0.1:%" PRIu64 "\n",
                port);
        for (;;) {
            int cfd = accept(lfd, NULL, NULL);
            struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };

            if (cfd < 0) {
                break;
            }
            setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            nvmf_serve_conn(&tgt, cfd);
            close(cfd);
        }
        close(lfd);
        ftl_engine_destroy(tgt.eng);
    }
    return 0;
}
