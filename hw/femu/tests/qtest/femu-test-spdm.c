/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * SPDM over DOE (spdm_port): a fake responder thread in this process
 * speaks the spdm-socket wire format at an ephemeral loopback port.
 * The tests drive the DOE mailbox through q35's ECAM window.
 *
 *   test --ECAM--> QEMU (femu, DOE) --TCP--> fake responder thread
 *
 * The fake keeps a session marker: request code E4h sets it, and
 * GET_VERSION (84h) clears it, as a libspdm context reset does. Each
 * reply carries the marker, so a test sees which resets reached the
 * responder. The fake checks no cryptography.
 */

#include "qemu/osdep.h"
#include <poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <glib-unix.h>
#include "femu-test.h"

#define SP_ECAM         0xb0000000ULL
#define SP_BAR0         0xc0000000ULL
#define SP_DOE_ID       0x2e
#define SP_CTRL         0x08
#define SP_STATUS       0x0c
#define SP_WR           0x10
#define SP_RD           0x14
#define SP_GO           (1u << 31)
#define SP_ABORT        1u
#define SP_ST_ERROR     (1u << 2)
#define SP_ST_READY     (1u << 31)
#define SP_CMA          0x00010001u
#define SP_SECURED      0x00020001u
#define SP_TIMEOUT_MS   300
#define FEMU_SPDM_GEO \
    "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80," \
    "pls_per_lun=1,luns_per_ch=4,nchs=4"

enum {
    SP_F_OK,
    SP_F_STALL,         /* no reply for 3 s, then close */
    SP_F_DRIP,          /* a 64-byte reply, one byte each 100 ms */
    SP_F_BADCMD,        /* reply command DEADh */
    SP_F_BADTRANS,      /* reply transport MCTP */
    SP_F_BIG,           /* reply length past the FEMU buffer */
    SP_F_UNALIGNED,     /* a 10-byte object */
    SP_F_BADLEN,        /* DOE Length field one DWORD long */
    SP_F_EOF,           /* half a header, then close */
    SP_F_EOF2,          /* a header and half the object, then close */
    SP_F_SHORT,         /* a DOE header with no SPDM message */
    SP_F_BADTYPE,       /* DOE object type 3 */
    SP_F_ERROR,         /* an SPDM ERROR message, a valid object */
    SP_F_FRAG,          /* the reply one byte per send */
    SP_F_BADVER,        /* VERSION with no entries */
};

/* storage (spdm_trans=nvme) replies */
enum {
    SP_S_OK,
    SP_S_HDR,           /* replies start with an E8h, SPSP header */
    SP_S_BADDISC,       /* Discovery with binding major version 2 */
    SP_S_DISCERR,       /* Discovery gets an error ACK */
    SP_S_BADVER,        /* VERSION with no entries */
    SP_S_STALL,         /* no ACK for 3 s, then close */
    SP_S_SLOW,          /* Discovery and VERSION each 2/3 of the deadline */
    SP_S_ACKDNR,        /* a Message Send gets ACK status DNR with SC 0 */
    SP_S_ACKCMD,        /* a Message Receive: the ACK has command 2 */
    SP_S_ACKTRANS,      /* a Message Receive: the ACK has transport 1 */
    SP_S_ACKLEN,        /* a Message Receive: the ACK has length 3 */
    SP_S_DATACMD,       /* a Message Receive: the data frame has command 2 */
    SP_S_DATABIG,       /* a Message Receive: a data frame of 4609 bytes */
};

typedef struct SpFake {
    int lfd;
    uint16_t port;
    GThread *th;
    GMutex m;
    int mode;           /* replies to requests other than GET_VERSION */
    int vmode;          /* replies to GET_VERSION */
    int session;
    int requests;
    int versions;
    int accepts;
    int eofs;
    int stop;
    int smode;          /* storage reply mode */
    int max_cid;        /* storage Discovery ConnParams */
    int discoveries;
    int cid_versions[4];
    int last_spsp;
    uint8_t pend[16];   /* the reply the next IF_RECV gets */
    int pend_len;
} SpFake;

static int sp_get(SpFake *f, int *v)
{
    int r;

    g_mutex_lock(&f->m);
    r = *v;
    g_mutex_unlock(&f->m);
    return r;
}

static void sp_set(SpFake *f, int *v, int x)
{
    g_mutex_lock(&f->m);
    *v = x;
    g_mutex_unlock(&f->m);
}

/* read @len bytes; false at EOF, an error, or a stop */
static bool sp_read(SpFake *f, int fd, void *buf, size_t len)
{
    uint8_t *p = buf;

    while (len) {
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        ssize_t r;

        if (sp_get(f, &f->stop)) {
            return false;
        }
        if (poll(&pf, 1, 100) <= 0) {
            continue;
        }
        r = recv(fd, p, len, 0);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            return false;
        }
        p += r;
        len -= r;
    }
    return true;
}

static bool sp_write(int fd, const void *buf, size_t len, bool frag)
{
    const uint8_t *p = buf;

    while (len) {
        ssize_t r = send(fd, p, frag ? 1 : len, MSG_NOSIGNAL);

        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            return false;
        }
        p += r;
        len -= r;
    }
    return true;
}

/* one reply frame: command, transport, length, then @obj */
static bool sp_reply(int fd, uint32_t cmd, uint32_t trans, const void *obj,
                     uint32_t len, bool frag)
{
    uint32_t hdr[3] = { htonl(cmd), htonl(trans), htonl(len) };

    return sp_write(fd, hdr, sizeof(hdr), frag) &&
           sp_write(fd, obj, len, frag);
}

/* wait for FEMU to close the connection */
static void sp_drain(SpFake *f, int fd)
{
    uint8_t b;

    while (sp_read(f, fd, &b, 1)) {
    }
}

static bool sp_ack(int fd, uint16_t st)
{
    uint32_t h[3] = { htonl(4), htonl(4), htonl(2) };
    uint16_t b = htons(st);

    return sp_write(fd, h, sizeof(h), false) &&
           sp_write(fd, &b, sizeof(b), false);
}

static bool sp_sto_data(int fd, const void *d, uint32_t len)
{
    uint32_t h[3] = { htonl(3), htonl(4), htonl(len) };

    return sp_write(fd, h, sizeof(h), false) && sp_write(fd, d, len, false);
}

/*
 * The storage side of the fake: IF_SEND (2) and IF_RECV (3) with the
 * 7-byte header (E8h, SPSP, TL or AL), decoded here by hand. Each gets
 * an ACK; an IF_RECV with a success ACK also gets a data frame.
 */
static bool sp_serve_sto(SpFake *f, int fd, uint32_t cmd, uint8_t *req,
                         uint32_t len)
{
    uint16_t spsp;
    uint8_t op;
    uint8_t cid;
    uint8_t out[3 + sizeof(f->pend)];
    int smode;
    int n;

    g_assert_cmpuint(len, >=, 7);
    g_assert_cmphex(req[0], ==, 0xe8);
    spsp = req[1] | req[2] << 8;
    op = (spsp & 0xff) >> 2;
    cid = spsp & 3;
    g_mutex_lock(&f->m);
    f->last_spsp = spsp;
    smode = f->smode;
    g_mutex_unlock(&f->m);
    if (smode == SP_S_STALL) {
        for (int i = 0; i < 30 && !sp_get(f, &f->stop); i++) {
            struct pollfd pf = { .fd = fd, .events = POLLIN };

            if (poll(&pf, 1, 100) > 0) {
                break;
            }
        }
        return false;
    }
    if (smode == SP_S_SLOW && (op == 1 || cmd == 3)) {
        g_usleep(SP_TIMEOUT_MS * 2 / 3 * 1000);
    }
    if (cmd == 2) {
        uint8_t *m = req + 7;

        g_assert_cmpuint(req[3] | req[4] << 8 | req[5] << 16 | req[6] << 24,
                         ==, len - 7);
        g_mutex_lock(&f->m);
        if (op == 5 && len >= 9 && m[1] == 0x84) {
            f->versions++;
            f->cid_versions[cid]++;
            f->session = 0;
            memcpy(f->pend, (uint8_t[]){ 0x10, 0x04, 0, 0, 0, 1, 0, 0x12 },
                   8);
            f->pend[5] = smode == SP_S_BADVER ? 0 : 1;
            f->pend_len = 8;
        } else if (smode == SP_S_ACKDNR) {
            g_mutex_unlock(&f->m);
            return sp_ack(fd, 0x4000);
        } else {
            f->requests++;
            if (len >= 9 && m[1] == 0xe4) {
                f->session = 1;
            }
            f->pend[0] = 0x12;
            f->pend[1] = len >= 9 ? m[1] & 0x7f : 0;
            f->pend[2] = f->session;
            f->pend[3] = f->requests;
            f->pend_len = 4;
        }
        g_mutex_unlock(&f->m);
        return sp_ack(fd, 0);
    }
    if (op == 1) {
        uint8_t d[32] = { 32, 0, 0x00, 0x10 };

        g_mutex_lock(&f->m);
        f->discoveries++;
        d[4] = f->max_cid;
        g_mutex_unlock(&f->m);
        if (smode == SP_S_DISCERR) {
            return sp_ack(fd, 0x4002);
        }
        if (smode == SP_S_BADDISC) {
            d[3] = 0x20;
        }
        d[8] = 1 << 1 | 1 << 2 | 1 << 5 | 1 << 6;
        return sp_ack(fd, 0) && sp_sto_data(fd, d, sizeof(d));
    }
    if (op == 2) {
        uint8_t d[12] = { 12, 0, 0x00, 0x10 };

        g_mutex_lock(&f->m);
        d[4] = !!f->pend_len;
        d[8] = f->pend_len;
        g_mutex_unlock(&f->m);
        return sp_ack(fd, 0) && sp_sto_data(fd, d, sizeof(d));
    }
    if (smode >= SP_S_ACKCMD && smode <= SP_S_ACKLEN) {
        uint32_t h[3] = { htonl(smode == SP_S_ACKCMD ? 2 : 4),
                          htonl(smode == SP_S_ACKTRANS ? 1 : 4),
                          htonl(smode == SP_S_ACKLEN ? 3 : 2) };
        uint8_t b[3] = { 0 };

        return sp_write(fd, h, sizeof(h), false) &&
               sp_write(fd, b, ntohl(h[2]), false);
    }
    if (smode == SP_S_DATACMD) {
        uint32_t h[3] = { htonl(2), htonl(4), htonl(4) };

        return sp_ack(fd, 0) && sp_write(fd, h, sizeof(h), false) &&
               sp_write(fd, f->pend, 4, false);
    }
    if (smode == SP_S_DATABIG) {
        uint32_t h[3] = { htonl(3), htonl(4), htonl(0x1201) };

        return sp_ack(fd, 0) && sp_write(fd, h, sizeof(h), false);
    }
    g_mutex_lock(&f->m);
    n = f->pend_len;
    f->pend_len = 0;
    out[0] = 0xe8;
    out[1] = spsp;
    out[2] = spsp >> 8;
    memcpy(out + 3, f->pend, n);
    g_mutex_unlock(&f->m);
    if (!n) {
        return sp_ack(fd, 0x4002);
    }
    return sp_ack(fd, 0) &&
           (smode == SP_S_HDR ? sp_sto_data(fd, out, n + 3) :
                                sp_sto_data(fd, out + 3, n));
}

static bool sp_serve_one(SpFake *f, int fd)
{
    uint32_t hdr[3];
    uint32_t req[0x2000 / 4];
    uint32_t len;
    uint32_t obj[4];
    uint8_t *m = (uint8_t *)&obj[2];
    uint8_t code;
    int mode;

    if (!sp_read(f, fd, hdr, sizeof(hdr))) {
        return false;
    }
    len = ntohl(hdr[2]);
    if (ntohl(hdr[1]) == 4) {                   /* NVME */
        g_assert_cmpuint(len, <=, sizeof(req));
        return sp_read(f, fd, req, len) &&
               sp_serve_sto(f, fd, ntohl(hdr[0]), (uint8_t *)req, len);
    }
    g_assert_cmpuint(ntohl(hdr[0]), ==, 1);     /* NORMAL */
    g_assert_cmpuint(ntohl(hdr[1]), ==, 2);     /* PCI_DOE */
    g_assert_cmpuint(len, <=, sizeof(req));
    g_assert_cmpuint(len, >=, 12);
    if (!sp_read(f, fd, req, len)) {
        return false;
    }
    code = ((uint8_t *)req)[9];
    g_mutex_lock(&f->m);
    if (code == 0x84) {
        f->versions++;
        f->session = 0;
        mode = f->vmode;
    } else {
        f->requests++;
        if (code == 0xe4) {
            f->session = 1;
        }
        mode = f->mode;
    }
    obj[0] = req[0];
    obj[1] = cpu_to_le32(code == 0x84 ? 4 : 3);
    obj[2] = 0;
    obj[3] = 0;
    if (code == 0x84) {
        m[0] = 0x10;
        m[1] = 0x04;
        m[5] = mode == SP_F_BADVER ? 0 : 1;
        m[6] = 0x00;
        m[7] = 0x12;
    } else {
        m[0] = 0x12;
        m[1] = code & 0x7f;
        m[2] = f->session;
        m[3] = f->requests;
    }
    g_mutex_unlock(&f->m);
    if (mode == SP_F_ERROR) {
        obj[1] = cpu_to_le32(3);
        m[0] = 0x12;
        m[1] = 0x7f;
        m[2] = 0x01;
        m[3] = 0x00;
    }
    switch (mode) {
    case SP_F_STALL:
        /* bounded: a FEMU with no deadline fails the time check */
        for (int i = 0; i < 30 && !sp_get(f, &f->stop); i++) {
            struct pollfd pf = { .fd = fd, .events = POLLIN };

            if (poll(&pf, 1, 100) > 0) {
                break;
            }
        }
        return false;
    case SP_F_DRIP: {
        /* a 64-byte reply, one byte each 100 ms: 7.6 s in all */
        uint8_t d[12 + 64] = { 0 };
        uint32_t dh[3] = { htonl(1), htonl(2), htonl(64) };

        memcpy(d, dh, sizeof(dh));
        for (int i = 0; i < sizeof(d) && !sp_get(f, &f->stop); i++) {
            if (send(fd, &d[i], 1, MSG_NOSIGNAL) != 1) {
                break;
            }
            g_usleep(100 * 1000);
        }
        sp_drain(f, fd);
        return false;
    }
    case SP_F_BADCMD:
        return sp_reply(fd, 0xdead, 2, obj, le32_to_cpu(obj[1]) * 4, false);
    case SP_F_BADTRANS:
        return sp_reply(fd, 1, 1, obj, le32_to_cpu(obj[1]) * 4, false);
    case SP_F_BIG: {
        /* a whole CMA object of 2000h bytes, past the 1200h-byte buffer */
        g_autofree uint32_t *big = g_new0(uint32_t, 0x2000 / 4);

        big[0] = obj[0];
        big[1] = cpu_to_le32(0x2000 / 4);
        big[2] = obj[2];
        sp_reply(fd, 1, 2, big, 0x2000, false);
        return false;
    }
    case SP_F_UNALIGNED:
        /* 14 bytes: Length 3 matches 14 / 4, only the size check fails */
        return sp_reply(fd, 1, 2, obj, 14, false);
    case SP_F_SHORT:
        obj[1] = cpu_to_le32(2);
        return sp_reply(fd, 1, 2, obj, 8, false);
    case SP_F_BADTYPE:
        obj[0] = cpu_to_le32(0x00030001);
        return sp_reply(fd, 1, 2, obj, le32_to_cpu(obj[1]) * 4, false);
    case SP_F_BADLEN:
        obj[1] = cpu_to_le32(le32_to_cpu(obj[1]) + 1);
        return sp_reply(fd, 1, 2, obj, (le32_to_cpu(obj[1]) - 1) * 4,
                        false);
    case SP_F_EOF: {
        uint32_t h[3] = { htonl(1), htonl(2), htonl(12) };

        sp_write(fd, h, 6, false);
        shutdown(fd, SHUT_WR);
        return false;
    }
    case SP_F_EOF2: {
        uint32_t h[3] = { htonl(1), htonl(2), htonl(12) };

        sp_write(fd, h, sizeof(h), false);
        sp_write(fd, obj, 6, false);
        shutdown(fd, SHUT_WR);
        return false;
    }
    default:
        return sp_reply(fd, 1, 2, obj, le32_to_cpu(obj[1]) * 4,
                        mode == SP_F_FRAG);
    }
}

static gpointer sp_thread(gpointer opaque)
{
    SpFake *f = opaque;

    while (!sp_get(f, &f->stop)) {
        struct pollfd pf = { .fd = f->lfd, .events = POLLIN };
        int fd;

        if (poll(&pf, 1, 100) <= 0) {
            continue;
        }
        fd = accept(f->lfd, NULL, NULL);
        if (fd < 0) {
            continue;
        }
        /* the served socket blocks; sp_read() polls it */
        g_assert_true(g_unix_set_fd_nonblocking(fd, false, NULL));
        /* small frames go out at once, with no delayed-ACK wait */
        g_assert_cmpint(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &(int){ 1 },
                                   sizeof(int)), ==, 0);
        g_mutex_lock(&f->m);
        f->accepts++;
        g_mutex_unlock(&f->m);
        while (sp_serve_one(f, fd)) {
        }
        /* a failed serve leaves the rest unread: wait for the close */
        sp_drain(f, fd);
        close(fd);
        g_mutex_lock(&f->m);
        f->eofs++;
        g_mutex_unlock(&f->m);
    }
    return NULL;
}

static SpFake *sp_fake_new(void)
{
    SpFake *f = g_new0(SpFake, 1);
    struct sockaddr_in a = { .sin_family = AF_INET,
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof(a);

    g_mutex_init(&f->m);
    f->lfd = socket(AF_INET, SOCK_STREAM, 0);
    g_assert_cmpint(f->lfd, >=, 0);
    g_assert_cmpint(bind(f->lfd, (struct sockaddr *)&a, sizeof(a)), ==, 0);
    g_assert_cmpint(listen(f->lfd, 4), ==, 0);
    /* accept() must not block the stop check */
    g_assert_true(g_unix_set_fd_nonblocking(f->lfd, true, NULL));
    g_assert_cmpint(getsockname(f->lfd, (struct sockaddr *)&a, &al), ==, 0);
    f->port = ntohs(a.sin_port);
    f->th = g_thread_new("spdm-fake", sp_thread, f);
    return f;
}

static void sp_fake_free(SpFake *f)
{
    sp_set(f, &f->stop, true);
    g_thread_join(f->th);
    close(f->lfd);
    g_mutex_clear(&f->m);
    g_free(f);
}

/* wait up to 5 s for the counter @v of @f to reach @want */
static void sp_wait_for(SpFake *f, int *v, int want)
{
    for (int i = 0; i < 500 && sp_get(f, v) < want; i++) {
        g_usleep(10 * 1000);
    }
    g_assert_cmpint(sp_get(f, v), ==, want);
}

static void sp_ecam_on(QTestState *qts)
{
    qtest_outl(qts, 0xcf8, 0x80000000 | 0x60);
    qtest_outl(qts, 0xcfc, SP_ECAM | 1);
}

static uint64_t sp_cfg(int slot)
{
    return SP_ECAM + ((uint64_t)slot << 15);
}

/* the offset of the DOE capability of the function at @cfg, or 0 */
static uint32_t sp_find_doe(QTestState *qts, uint64_t cfg)
{
    uint32_t off = 0x100;

    for (int i = 0; off && i < 16; i++) {
        uint32_t h = qtest_readl(qts, cfg + off);

        if ((h & 0xffff) == SP_DOE_ID) {
            return off;
        }
        off = h >> 20;
    }
    return 0;
}

/*
 * One DOE exchange: write @ndw DWORDs, GO, then read the reply into @rsp.
 * Returns the reply DWORDs, -1 with no Data Object Ready, or -2 with
 * DOE Error.
 */
static int sp_doe(QTestState *qts, uint64_t doe, const uint32_t *req,
                  int ndw, uint32_t *rsp, int max)
{
    uint32_t st;
    int n = 0;
    int len = 2;

    for (int i = 0; i < ndw; i++) {
        qtest_writel(qts, doe + SP_WR, req[i]);
    }
    qtest_writel(qts, doe + SP_CTRL, SP_GO);
    st = qtest_readl(qts, doe + SP_STATUS);
    if (st & SP_ST_ERROR) {
        g_assert_cmphex(st & SP_ST_READY, ==, 0);
        return -2;
    }
    if (!(st & SP_ST_READY)) {
        return -1;
    }
    while (n < len && n < max) {
        rsp[n] = qtest_readl(qts, doe + SP_RD);
        qtest_writel(qts, doe + SP_RD, 0);
        if (++n == 2) {
            len = rsp[1] & 0x3ffff;
        }
    }
    return n;
}

/* an SPDM 1.2 request with @code in a @type object; reply word 2 */
static int sp_req(QTestState *qts, uint64_t doe, uint32_t type,
                  uint8_t code, uint32_t *word)
{
    uint32_t req[3] = { type, 3, 0x12 | (uint32_t)code << 8 };
    uint32_t rsp[8];
    int n = sp_doe(qts, doe, req, 3, rsp, 8);

    if (n == 3) {
        g_assert_cmphex(rsp[0], ==, type);
        *word = rsp[2];
    }
    return n;
}

/* the session marker the responder reports, by a request with code E0h */
static int sp_marker(QTestState *qts, uint64_t doe)
{
    uint32_t w = 0;

    g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0xe0, &w), ==, 3);
    return (w >> 16) & 0xff;
}

static void sp_abort(QTestState *qts, uint64_t doe)
{
    qtest_writel(qts, doe + SP_CTRL, SP_ABORT);
    g_assert_cmphex(qtest_readl(qts, doe + SP_STATUS) &
                    (SP_ST_ERROR | SP_ST_READY), ==, 0);
}

static QTestState *sp_start_t(SpFake *f, int timeout_ms, const char *extra)
{
    QTestState *qts = qtest_initf("-machine q35 -m 128M -device femu,"
                                  "id=sp0,addr=04.0,femu_mode=1,devsz_mb=16,"
                                  "spdm_port=%u,x-spdm-timeout-ms=%d%s",
                                  f->port, timeout_ms, extra);

    sp_ecam_on(qts);
    return qts;
}

static QTestState *sp_start(SpFake *f, const char *extra)
{
    return sp_start_t(f, SP_TIMEOUT_MS, extra);
}

/*
 * spdm-doe-chain: DOE at 100h without ocp, and after AER (100h) and DSN
 * (148h) at 154h with ocp. The DOE capability has no interrupt, and a
 * controller without spdm_port at 05.0 has no DOE. Realize sends one
 * GET_VERSION.
 */
void femu_test_spdm_chain(void *obj, void *data, QGuestAllocator *alloc)
{
    for (int ocp = 0; ocp < 2; ocp++) {
        SpFake *f = sp_fake_new();
        QTestState *qts = qtest_initf("-machine q35 -m 128M -device femu,"
                                      "addr=04.0,femu_mode=1,devsz_mb=16,"
                                      "spdm_port=%u%s -device femu,"
                                      "addr=05.0,femu_mode=1,devsz_mb=16%s",
                                      f->port, ocp ? ",ocp=on" : "",
                                      ocp ? ",ocp=on" : "");
        uint64_t cfg = sp_cfg(4);
        uint32_t h;

        sp_ecam_on(qts);
        g_assert_cmpint(sp_get(f, &f->versions), ==, 1);
        h = qtest_readl(qts, cfg + 0x100);
        if (ocp) {
            g_assert_cmphex(h & 0xffff, ==, 0x0001);              /* AER */
            g_assert_cmphex(h >> 20, ==, 0x148);
            h = qtest_readl(qts, cfg + 0x148);
            g_assert_cmphex(h & 0xffff, ==, 0x0003);              /* DSN */
            g_assert_cmphex(h >> 20, ==, 0x154);
            g_assert_cmphex(qtest_readl(qts, cfg + 0x14c) |
                            qtest_readl(qts, cfg + 0x150), !=, 0);
            h = qtest_readl(qts, cfg + 0x154);
        }
        g_assert_cmphex(h & 0xffff, ==, SP_DOE_ID);
        g_assert_cmphex((h >> 16) & 0xf, ==, 1);
        g_assert_cmphex(h >> 20, ==, 0);
        g_assert_cmpuint(sp_find_doe(qts, cfg), ==, ocp ? 0x154 : 0x100);
        /* DOE Capabilities: no interrupt support */
        g_assert_cmphex(qtest_readl(qts, cfg + sp_find_doe(qts, cfg) + 4),
                        ==, 0);
        g_assert_cmpuint(sp_find_doe(qts, sp_cfg(5)), ==, 0);
        qtest_quit(qts);
        sp_fake_free(f);
    }
}

/*
 * spdm-doe-mailbox: Discovery lists Discovery, CMA and Secured CMA, then
 * ends at index 0. A CMA and a Secured CMA exchange reach the responder.
 * A partial read, an Abort, then a new exchange gets a whole new reply.
 * A request whose Length does not match its DWORDs never reaches the
 * responder. A request past the socket buffer, one with no SPDM message
 * header, and one with reserved Length bits get DOE Error and never reach
 * the responder; after an Abort the endpoint still works. A request of
 * exactly 1200h bytes reaches it. A read past a reply gets DOE Error.
 */
void femu_test_spdm_mailbox(void *obj, void *data, QGuestAllocator *alloc)
{
    SpFake *f = sp_fake_new();
    QTestState *qts = sp_start(f, "");
    uint64_t doe = sp_cfg(4) + sp_find_doe(qts, sp_cfg(4));
    static const uint8_t want[] = { 0, 1, 2 };
    uint32_t rsp[8];
    uint32_t w = 0;
    uint32_t idx = 0;

    for (int i = 0; i < 3; i++) {
        uint32_t req[3] = { 0x00000001, 3, idx };

        g_assert_cmpint(sp_doe(qts, doe, req, 3, rsp, 8), ==, 3);
        g_assert_cmphex(rsp[2] & 0xffff, ==, 0x0001);
        g_assert_cmphex((rsp[2] >> 16) & 0xff, ==, want[i]);
        idx = rsp[2] >> 24;
        g_assert_cmpuint(idx, ==, (i + 1) % 3);
    }
    g_assert_cmpint(sp_get(f, &f->requests), ==, 0);

    g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==, 3);
    g_assert_cmphex(w & 0xffff, ==, 0x0112);
    g_assert_cmpint(sp_req(qts, doe, SP_SECURED, 0x82, &w), ==, 3);
    g_assert_cmphex(w & 0xffff, ==, 0x0212);
    g_assert_cmpint(sp_get(f, &f->requests), ==, 2);

    /* a partial read, an Abort, then a new whole reply */
    {
        uint32_t req[3] = { SP_CMA, 3, 0x8312 };

        for (int i = 0; i < 3; i++) {
            qtest_writel(qts, doe + SP_WR, req[i]);
        }
        qtest_writel(qts, doe + SP_CTRL, SP_GO);
        g_assert_cmphex(qtest_readl(qts, doe + SP_RD), ==, SP_CMA);
        qtest_writel(qts, doe + SP_RD, 0);
        sp_abort(qts, doe);
        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x84 ^ 0x01, &w), ==, 3);
        g_assert_cmphex(w & 0xffff, ==, 0x0512);
        g_assert_cmpuint(w >> 24, ==, 4);
    }

    /* Length 4 with 3 DWORDs written: the core drops it */
    {
        uint32_t req[3] = { SP_CMA, 4, 0x8612 };

        g_assert_cmpint(sp_doe(qts, doe, req, 3, rsp, 8), ==, -1);
        g_assert_cmpint(sp_get(f, &f->requests), ==, 4);
        sp_abort(qts, doe);
    }

    /* 481h DWORDs (1204h bytes): past the 1200h-byte socket buffer */
    {
        int ndw = 0x1204 / 4;
        g_autofree uint32_t *req = g_new0(uint32_t, ndw);

        req[0] = SP_CMA;
        req[1] = ndw;
        req[2] = 0x8712;
        g_assert_cmpint(sp_doe(qts, doe, req, ndw, rsp, 8), ==, -2);
        g_assert_cmpint(sp_get(f, &f->requests), ==, 4);
        sp_abort(qts, doe);
        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x88, &w), ==, 3);
        g_assert_cmpint(sp_get(f, &f->requests), ==, 5);

        /* exactly 1200h bytes reach the responder */
        ndw = 0x1200 / 4;
        req[1] = ndw;
        g_assert_cmpint(sp_doe(qts, doe, req, ndw, rsp, 8), ==, 3);
        g_assert_cmpint(sp_get(f, &f->requests), ==, 6);
    }

    /*
     * No SPDM message header (2 DWORDs), and reserved Length bits set:
     * DOE Error, nothing sent, and the endpoint still works.
     */
    {
        uint32_t empty[2] = { SP_CMA, 2 };
        uint32_t rsvd[3] = { SP_CMA, 0x00040003, 0x8912 };

        g_assert_cmpint(sp_doe(qts, doe, empty, 2, rsp, 8), ==, -2);
        sp_abort(qts, doe);
        g_assert_cmpint(sp_doe(qts, doe, rsvd, 3, rsp, 8), ==, -2);
        sp_abort(qts, doe);
        g_assert_cmpint(sp_get(f, &f->requests), ==, 6);
        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x8a, &w), ==, 3);
        g_assert_cmpint(sp_get(f, &f->requests), ==, 7);
    }

    /* a read past the reply: DOE Error, then an Abort clears it */
    qtest_writel(qts, doe + SP_RD, 0);
    g_assert_cmphex(qtest_readl(qts, doe + SP_STATUS) & SP_ST_ERROR, ==,
                    SP_ST_ERROR);
    sp_abort(qts, doe);
    g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x8b, &w), ==, 3);
    qtest_quit(qts);
    sp_fake_free(f);
}

/*
 * spdm-doe-framing: a reply sent one byte per send works, and an SPDM
 * ERROR message is a valid reply. Each bad frame gets DOE Error at once,
 * well before the 5 s deadline, and closes the socket; after an Abort
 * the next request also gets DOE Error, and the responder sees no new
 * request.
 */
void femu_test_spdm_framing(void *obj, void *data, QGuestAllocator *alloc)
{
    static const int bad[] = {
        SP_F_BADCMD, SP_F_BADTRANS, SP_F_BIG, SP_F_UNALIGNED, SP_F_BADLEN,
        SP_F_EOF, SP_F_EOF2, SP_F_SHORT, SP_F_BADTYPE,
    };
    SpFake *f = sp_fake_new();
    QTestState *qts = sp_start(f, "");
    uint64_t doe = sp_cfg(4) + sp_find_doe(qts, sp_cfg(4));
    uint32_t w = 0;

    sp_set(f, &f->mode, SP_F_FRAG);
    g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==, 3);
    g_assert_cmphex(w & 0xffff, ==, 0x0112);
    sp_set(f, &f->mode, SP_F_ERROR);
    g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==, 3);
    g_assert_cmphex(w, ==, 0x00017f12);
    qtest_quit(qts);
    sp_fake_free(f);

    for (int i = 0; i < ARRAY_SIZE(bad); i++) {
        int64_t t0;

        f = sp_fake_new();
        qts = sp_start_t(f, 5000, "");
        doe = sp_cfg(4) + sp_find_doe(qts, sp_cfg(4));
        sp_set(f, &f->mode, bad[i]);
        t0 = g_get_monotonic_time();
        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==, -2);
        g_test_message("mode %d: DOE Error after %" PRId64 " ms", bad[i],
                       (g_get_monotonic_time() - t0) / 1000);
        g_assert_cmpint(g_get_monotonic_time() - t0, <, 2500 * 1000);
        sp_wait_for(f, &f->eofs, 1);
        g_assert_cmpint(sp_get(f, &f->requests), ==, 1);
        sp_abort(qts, doe);
        sp_set(f, &f->mode, SP_F_OK);
        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==, -2);
        g_assert_cmpint(sp_get(f, &f->requests), ==, 1);
        g_assert_cmpint(sp_get(f, &f->accepts), ==, 1);
        qtest_quit(qts);
        sp_fake_free(f);
    }
}

/*
 * spdm-doe-deadline: a responder that never replies, and one that sends
 * a byte each 100 ms, each end at x-spdm-timeout-ms (300 ms) with DOE
 * Error and a closed socket. After an Abort the next request fails at
 * once. QMP answers after that.
 */
void femu_test_spdm_deadline(void *obj, void *data, QGuestAllocator *alloc)
{
    static const int modes[] = { SP_F_STALL, SP_F_DRIP };

    for (int i = 0; i < ARRAY_SIZE(modes); i++) {
        SpFake *f = sp_fake_new();
        QTestState *qts = sp_start(f, "");
        uint64_t doe = sp_cfg(4) + sp_find_doe(qts, sp_cfg(4));
        uint32_t w = 0;
        int64_t t0;
        int64_t ms;
        QDict *r;

        sp_set(f, &f->mode, modes[i]);
        t0 = g_get_monotonic_time();
        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==, -2);
        ms = (g_get_monotonic_time() - t0) / 1000;
        g_test_message("mode %d: DOE Error after %" PRId64 " ms",
                       modes[i], ms);
        g_assert_cmpint(ms, >=, SP_TIMEOUT_MS - 50);
        g_assert_cmpint(ms, <, SP_TIMEOUT_MS + 500);
        sp_wait_for(f, &f->eofs, 1);
        /* the endpoint failed: the next request fails at once */
        sp_abort(qts, doe);
        t0 = g_get_monotonic_time();
        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==, -2);
        g_assert_cmpint(g_get_monotonic_time() - t0, <,
                        SP_TIMEOUT_MS / 2 * 1000);
        r = qtest_qmp(qts, "{'execute':'query-status'}");
        g_assert(qdict_haskey(r, "return"));
        qobject_unref(r);
        qtest_quit(qts);
        sp_fake_free(f);
    }
}

/* map BAR0 of the function at slot 4 and set CC.EN to @en */
static void sp_cc_en(QTestState *qts, bool en)
{
    uint64_t cfg = sp_cfg(4);

    if (en) {
        qtest_writel(qts, cfg + 0x10, (uint32_t)SP_BAR0);
        qtest_writel(qts, cfg + 0x14, 0);
        qtest_writew(qts, cfg + 4, qtest_readw(qts, cfg + 4) | 0x6);
        qtest_writel(qts, SP_BAR0 + 0x24, 0x000f000f);
        qtest_writeq(qts, SP_BAR0 + 0x28, 0x100000);
        qtest_writeq(qts, SP_BAR0 + 0x30, 0x200000);
        qtest_writel(qts, SP_BAR0 + 0x14, 0x00460001);
    } else {
        qtest_writel(qts, SP_BAR0 + 0x14, 0x00460000);
    }
    for (int i = 0; i < 5000; i++) {
        if ((qtest_readl(qts, SP_BAR0 + 0x1c) & 1) == en) {
            return;
        }
        g_usleep(1000);
    }
    g_assert_not_reached();
}

static void sp_system_reset(QTestState *qts)
{
    qtest_qmp_assert_success(qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(qts, "RESET");
    sp_ecam_on(qts);
}

/*
 * spdm-doe-reset: CC.EN 1 to 0 keeps the session and an unread reply.
 * A machine reset (ocp off and on), an FLR (ocp on) and a power cut
 * (power_loss, ocp off) clear the mailbox and send one GET_VERSION,
 * which ends the session; the guest
 * never sees its VERSION reply. A reset with no SPDM traffic since the
 * last one sends nothing.
 */
void femu_test_spdm_reset(void *obj, void *data, QGuestAllocator *alloc)
{
    for (int ocp = 0; ocp < 2; ocp++) {
        SpFake *f = sp_fake_new();
        QTestState *qts = sp_start(f, ocp ? ",ocp=on" :
                                   ",buffer_size=16,vwc=1,power_loss=on");
        uint64_t cfg = sp_cfg(4);
        uint64_t doe = cfg + sp_find_doe(qts, cfg);
        uint32_t w = 0;

        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0xe4, &w), ==, 3);
        g_assert_cmpint(sp_marker(qts, doe), ==, 1);

        /* an unread reply over CC.EN 1 to 0 */
        {
            uint32_t req[3] = { SP_CMA, 3, 0x8112 };

            for (int i = 0; i < 3; i++) {
                qtest_writel(qts, doe + SP_WR, req[i]);
            }
            qtest_writel(qts, doe + SP_CTRL, SP_GO);
        }
        sp_cc_en(qts, true);
        sp_cc_en(qts, false);
        g_assert_cmphex(qtest_readl(qts, doe + SP_STATUS) & SP_ST_READY,
                        ==, SP_ST_READY);
        sp_abort(qts, doe);
        g_assert_cmpint(sp_marker(qts, doe), ==, 1);
        g_assert_cmpint(sp_get(f, &f->versions), ==, 1);

        /* a machine reset, with a reply left unread */
        {
            uint32_t req[3] = { SP_CMA, 3, 0x8112 };

            for (int i = 0; i < 3; i++) {
                qtest_writel(qts, doe + SP_WR, req[i]);
            }
            qtest_writel(qts, doe + SP_CTRL, SP_GO);
        }
        sp_system_reset(qts);
        g_assert_cmpint(sp_get(f, &f->versions), ==, 2);
        g_assert_cmphex(qtest_readl(qts, doe + SP_STATUS), ==, 0);
        g_assert_cmphex(qtest_readl(qts, doe + SP_RD), ==, 0);
        g_assert_cmpint(sp_marker(qts, doe), ==, 0);

        /* traffic since: one GET_VERSION; none: no GET_VERSION */
        sp_system_reset(qts);
        g_assert_cmpint(sp_get(f, &f->versions), ==, 3);
        sp_system_reset(qts);
        g_assert_cmpint(sp_get(f, &f->versions), ==, 3);

        if (ocp) {
            g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0xe4, &w), ==, 3);
            /* Device Control: Initiate Function Level Reset */
            qtest_writew(qts, cfg + 0x80 + 8,
                         qtest_readw(qts, cfg + 0x80 + 8) | 0x8000);
            g_assert_cmpint(sp_get(f, &f->versions), ==, 4);
            g_assert_cmpint(sp_marker(qts, doe), ==, 0);
        } else {
            g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0xe4, &w), ==, 3);
            qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                                     "'path':'/machine/peripheral/sp0',"
                                     "'property':'simulate-power-loss',"
                                     "'value':true}}");
            g_assert_cmpint(sp_get(f, &f->versions), ==, 4);
            g_assert_cmpint(sp_marker(qts, doe), ==, 0);
        }
        g_assert_cmpint(sp_get(f, &f->accepts), ==, 1);
        qtest_quit(qts);
        sp_fake_free(f);
    }
}

/*
 * spdm-doe-reset-failure: when the GET_VERSION of a reset gets an SPDM
 * ERROR, a VERSION with no entries, or no reply, the endpoint fails: the
 * next request gets DOE Error, an Abort does not revive it, and the
 * responder sees no new request. The control: a VERSION reply passes.
 */
void femu_test_spdm_reset_fail(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    static const int vmodes[] = { SP_F_OK, SP_F_ERROR, SP_F_BADVER,
                                  SP_F_STALL };

    for (int i = 0; i < ARRAY_SIZE(vmodes); i++) {
        SpFake *f = sp_fake_new();
        QTestState *qts = sp_start(f, "");
        uint64_t doe = sp_cfg(4) + sp_find_doe(qts, sp_cfg(4));
        uint32_t w = 0;
        int ok = vmodes[i] == SP_F_OK;

        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0xe4, &w), ==, 3);
        sp_set(f, &f->vmode, vmodes[i]);
        sp_system_reset(qts);
        sp_wait_for(f, &f->versions, 2);
        g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==,
                        ok ? 3 : -2);
        if (!ok) {
            sp_wait_for(f, &f->eofs, 1);
            sp_abort(qts, doe);
            g_assert_cmpint(sp_req(qts, doe, SP_CMA, 0x81, &w), ==, -2);
        }
        g_assert_cmpint(sp_get(f, &f->requests), ==, ok ? 2 : 1);
        qtest_quit(qts);
        sp_fake_free(f);
    }
}

/*
 * spdm-doe-isolation: two controllers, each with its own responder. An
 * FLR of the first ends only its session. x-opal-power-cycle of an
 * x-opal controller keeps its SPDM session.
 */
void femu_test_spdm_isolation(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    SpFake *a = sp_fake_new();
    SpFake *b = sp_fake_new();
    QTestState *qts = qtest_initf("-machine q35 -m 128M "
                                  "-device femu,id=spa,addr=04.0,femu_mode=1,"
                                  "devsz_mb=16,ocp=on,spdm_port=%u "
                                  "-device femu,id=spb,addr=05.0,femu_mode=2,"
                                  "devsz_mb=16,x-opal=on,serial=spdm-b,"
                                  "spdm_port=%u",
                                  a->port, b->port);
    uint64_t da;
    uint64_t db;
    uint32_t w = 0;

    sp_ecam_on(qts);
    da = sp_cfg(4) + sp_find_doe(qts, sp_cfg(4));
    db = sp_cfg(5) + sp_find_doe(qts, sp_cfg(5));
    g_assert_cmpuint(da, !=, sp_cfg(4));
    g_assert_cmpuint(db, !=, sp_cfg(5));
    g_assert_cmpint(sp_req(qts, da, SP_CMA, 0xe4, &w), ==, 3);
    g_assert_cmpint(sp_req(qts, db, SP_CMA, 0xe4, &w), ==, 3);
    qtest_writew(qts, sp_cfg(4) + 0x80 + 8,
                 qtest_readw(qts, sp_cfg(4) + 0x80 + 8) | 0x8000);
    g_assert_cmpint(sp_get(a, &a->versions), ==, 2);
    g_assert_cmpint(sp_get(b, &b->versions), ==, 1);
    g_assert_cmpint(sp_marker(qts, da), ==, 0);
    g_assert_cmpint(sp_marker(qts, db), ==, 1);

    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/spb',"
                             "'property':'x-opal-power-cycle',"
                             "'value':true}}");
    g_assert_cmpint(sp_get(b, &b->versions), ==, 1);
    g_assert_cmpint(sp_marker(qts, db), ==, 1);
    qtest_quit(qts);
    sp_fake_free(a);
    sp_fake_free(b);
}

/*
 * Unplug @id while QEMU runs. With no guest to answer the request, a
 * system reset completes it, as in device-plug-test.
 */
static void sp_unplug(QTestState *qts, const char *id)
{
    qtest_qmp_device_del_send(qts, id);
    qtest_system_reset_nowait(qts);
    for (;;) {
        QDict *r = qtest_qmp_eventwait_ref(qts, "DEVICE_DELETED");
        QDict *d = qdict_get_qdict(r, "data");
        bool hit = d && qdict_haskey(d, "device") &&
                   !strcmp(qdict_get_str(d, "device"), id);

        qobject_unref(r);
        if (hit) {
            return;
        }
    }
}

/* device_add of a femu controller; @msg NULL: it must realize */
static void sp_add(QTestState *qts, const char *opts, const char *msg)
{
    g_autofree char *cmd = g_strdup_printf(
        "{'execute':'device_add','arguments':{'driver':'femu',%s}}", opts);
    QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

    if (msg) {
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", opts, desc);
        g_assert_nonnull(strstr(desc, msg));
    } else {
        g_assert_true(qdict_haskey(rsp, "return"));
    }
    qobject_unref(rsp);
}

/*
 * spdm-doe-lifecycle: refused settings: spdm_trans mctp, a
 * conventional PCI bus, x-spdm-timeout-ms 0, x-fuzz, no responder, and
 * mem_limit too small for the mailboxes. None of them connects to the
 * responder. A controller that fails after its DOE came up (a second
 * controller in an rrl subsystem) closes its socket. The control: the
 * same controller in an empty subsystem realizes. Two unplug cycles of
 * it each close the socket while QEMU runs.
 */
void femu_test_spdm_lifecycle(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    SpFake *f = sp_fake_new();
    QTestState *qts = qtest_initf(
        "-machine q35 -m 256M "
        "-device pcie-root-port,id=rp1,chassis=1,addr=06.0 "
        "-device pcie-root-port,id=rp2,chassis=2,addr=07.0 "
        "-device femu-subsys,id=rrlsub,nqn=rrlsub "
        "-device femu-subsys,id=rrlsub-c,nqn=rrlsub-c "
        "-device femu,addr=04.0,femu_mode=1,rrl=on,subsys=rrlsub,"
        "devsz_mb=64," FEMU_SPDM_GEO);
    g_autofree char *base = g_strdup_printf("'id':'spx','bus':'rp1',"
                                            "'femu_mode':2,'devsz_mb':16,"
                                            "'spdm_port':%u", f->port);
    struct {
        const char *opts;
        const char *msg;
    } refused[] = {
        { "'spdm_trans':'mctp'", "spdm_trans supports only doe and nvme" },
        { "'x-spdm-timeout-ms':0", "x-spdm-timeout-ms must be 1 to 60000" },
        { "'x-fuzz':true", "spdm_port does not work with x-fuzz" },
        { "'mem_limit':17825792", "for SPDM mailboxes" },
    };
    QTestState *pc;
    g_autofree char *nobody = NULL;

    sp_ecam_on(qts);
    for (int i = 0; i < ARRAY_SIZE(refused); i++) {
        g_autofree char *o = g_strdup_printf("%s,%s", base, refused[i].opts);

        sp_add(qts, o, refused[i].msg);
    }
    g_assert_cmpint(sp_get(f, &f->versions), ==, 0);
    g_assert_cmpint(sp_get(f, &f->requests), ==, 0);

    /* a bound port with no listener: connect is refused */
    {
        struct sockaddr_in a = { .sin_family = AF_INET,
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        socklen_t al = sizeof(a);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        uint16_t port;

        g_assert_cmpint(bind(fd, (struct sockaddr *)&a, sizeof(a)), ==, 0);
        g_assert_cmpint(getsockname(fd, (struct sockaddr *)&a, &al), ==, 0);
        port = ntohs(a.sin_port);
        nobody = g_strdup_printf("'id':'spx','bus':'rp1','femu_mode':2,"
                                 "'devsz_mb':16,'spdm_port':%u", port);
        sp_add(qts, nobody, "no SPDM responder at port");
        close(fd);
    }

    /* the DOE came up, then the rrl subsystem refused it: socket closed */
    {
        g_autofree char *o = g_strdup_printf("%s,'subsys':'rrlsub'", base);
        g_autofree char *ok = g_strdup_printf("'id':'spy','bus':'rp2',"
                                              "'femu_mode':2,'devsz_mb':16,"
                                              "'subsys':'rrlsub-c',"
                                              "'spdm_port':%u", f->port);

        sp_add(qts, o, "a subsystem with rrl takes a single controller");
        sp_wait_for(f, &f->eofs, 1);
        g_assert_cmpint(sp_get(f, &f->versions), ==, 1);
        sp_add(qts, ok, NULL);
        sp_wait_for(f, &f->accepts, 2);
        g_assert_cmpint(sp_get(f, &f->versions), ==, 2);
        g_assert_cmpint(sp_get(f, &f->eofs), ==, 1);
        sp_unplug(qts, "spy");
        sp_wait_for(f, &f->eofs, 2);
        sp_add(qts, ok, NULL);
        sp_wait_for(f, &f->accepts, 3);
        sp_unplug(qts, "spy");
        sp_wait_for(f, &f->eofs, 3);
        g_assert_cmpint(sp_get(f, &f->versions), ==, 3);
    }
    qtest_quit(qts);

    /* a conventional PCI bus has no extended configuration space */
    pc = qtest_init("-machine pc -m 128M");
    {
        g_autofree char *o = g_strdup_printf("'id':'spx','femu_mode':2,"
                                             "'devsz_mb':16,'spdm_port':%u",
                                             f->port);

        sp_add(pc, o, "spdm_port needs a PCI Express bus");
    }
    qtest_quit(pc);
    g_assert_cmpint(sp_get(f, &f->accepts), ==, 3);
    sp_fake_free(f);
}

/*
 * spdm-nvme-probe: with spdm_trans=nvme, realize runs one storage
 * Discovery, then one GET_VERSION on each ConnectionID up to the
 * advertised maximum (0 and 3), and adds no DOE capability. A reply with
 * an E8h, SPSP header works. A bad Discovery, an error ACK, a VERSION
 * with no entries and a stalled peer each refuse realize and close the
 * socket; the stalled peer fails at the deadline. So does a peer whose
 * Discovery and VERSION each fit the deadline but together do not.
 */
void femu_test_spdm_nvme_probe(void *obj, void *data, QGuestAllocator *alloc)
{
    static const struct {
        int smode;
        int max_cid;
    } ok[] = {
        { SP_S_OK, 0 }, { SP_S_OK, 3 }, { SP_S_HDR, 2 },
    };
    static const int bad[] = {
        SP_S_BADDISC, SP_S_DISCERR, SP_S_BADVER, SP_S_STALL, SP_S_SLOW,
    };

    for (int i = 0; i < ARRAY_SIZE(ok); i++) {
        SpFake *f = sp_fake_new();
        QTestState *qts;

        sp_set(f, &f->smode, ok[i].smode);
        sp_set(f, &f->max_cid, ok[i].max_cid);
        qts = sp_start(f, ",spdm_trans=nvme");
        g_assert_cmpint(sp_get(f, &f->discoveries), ==, 1);
        g_assert_cmpint(sp_get(f, &f->versions), ==, ok[i].max_cid + 1);
        for (int c = 0; c < 4; c++) {
            g_assert_cmpint(sp_get(f, &f->cid_versions[c]), ==,
                            c <= ok[i].max_cid);
        }
        g_assert_cmpuint(sp_find_doe(qts, sp_cfg(4)), ==, 0);
        qtest_quit(qts);
        sp_fake_free(f);
    }

    for (int i = 0; i < ARRAY_SIZE(bad); i++) {
        SpFake *f = sp_fake_new();
        QTestState *qts = qtest_initf(
            "-machine q35 -m 128M "
            "-device pcie-root-port,id=rp1,chassis=1,addr=06.0");
        g_autofree char *o = g_strdup_printf(
            "'id':'spn','bus':'rp1','femu_mode':1,'devsz_mb':16,"
            "'spdm_port':%u,'spdm_trans':'nvme','x-spdm-timeout-ms':%d",
            f->port, SP_TIMEOUT_MS);
        int64_t t0 = g_get_monotonic_time();

        sp_set(f, &f->smode, bad[i]);
        sp_add(qts, o, "no valid storage Discovery or VERSION reply");
        g_assert_cmpint(g_get_monotonic_time() - t0, <,
                        (SP_TIMEOUT_MS + 500) * 1000);
        sp_wait_for(f, &f->eofs, 1);
        qtest_quit(qts);
        sp_fake_free(f);
    }
}

/*
 * spdm-nvme-lifecycle: spdm_trans=nvme works on a conventional PCI bus
 * (the pc machine) and charges no DOE mailboxes, so a mem_limit too small
 * for them still realizes. Two unplug cycles below a root port each
 * close the socket while QEMU runs.
 */
void femu_test_spdm_nvme_lifecycle(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    SpFake *f = sp_fake_new();
    QTestState *qts = qtest_initf(
        "-machine pc -m 128M -device femu,femu_mode=2,devsz_mb=16,"
        "spdm_port=%u,spdm_trans=nvme,mem_limit=17825792", f->port);
    g_autofree char *o = NULL;

    g_assert_cmpint(sp_get(f, &f->versions), ==, 1);
    qtest_quit(qts);
    sp_wait_for(f, &f->eofs, 1);

    qts = qtest_initf("-machine q35 -m 128M "
                      "-device pcie-root-port,id=rp2,chassis=2,addr=07.0");
    o = g_strdup_printf("'id':'spy','bus':'rp2','femu_mode':1,"
                        "'devsz_mb':16,'spdm_port':%u,'spdm_trans':'nvme'",
                        f->port);
    for (int i = 0; i < 2; i++) {
        sp_add(qts, o, NULL);
        sp_wait_for(f, &f->accepts, 2 + i);
        sp_unplug(qts, "spy");
        sp_wait_for(f, &f->eofs, 2 + i);
    }
    g_assert_cmpint(sp_get(f, &f->versions), ==, 3);
    qtest_quit(qts);
    sp_fake_free(f);
}

/* Security Send (81h) or Receive (82h) with an explicit PRP2 */
static uint16_t sp_sec2(FemuCtrlState *c, bool send, uint8_t secp,
                        uint16_t spsp, uint8_t nssf, uint64_t buf,
                        uint64_t prp2, uint32_t len)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = send ? 0x81 : 0x82;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.dptr.prp2 = cpu_to_le64(prp2);
    cmd.cdw10 = cpu_to_le32((uint32_t)secp << 24 | spsp << 8 | nssf);
    cmd.cdw11 = cpu_to_le32(len);
    return femu_admin(c, &cmd) & 0xc7ff;
}

/* the same; @buf is page aligned and two pages long */
static uint16_t sp_sec(FemuCtrlState *c, bool send, uint8_t secp,
                       uint16_t spsp, uint8_t nssf, uint64_t buf,
                       uint32_t len)
{
    return sp_sec2(c, send, secp, spsp, nssf, buf,
                   len > 4096 ? buf + 4096 : 0, len);
}

/* storage SPSP: operation in bits 7:2, ConnectionID in bits 1:0 */
#define SP_SPSP(op, cid)    ((op) << 2 | (cid))
#define SP_OP_DISC          1
#define SP_OP_MSG           5
#define SP_INVALID_FIELD    0x4002
#define SP_INTERNAL         0x4006
#define SP_INVALID_OPCODE   0x4001

typedef struct SpNvme {
    QTestState *qts;
    QGuestAllocator al;
    QPCIBus *bus;
    QPCIDevice *pdev[4];
    FemuCtrlState c[4];
    uint64_t buf;
} SpNvme;

/*
 * A pc machine with four controllers at slots 4 to 7: spdm_trans=nvme
 * alone, with x-opal, with kpio, and one with no SPDM.
 */
static void sp_nvme_start_opts(SpNvme *t, SpFake **f, const char *opts)
{
    t->qts = qtest_initf(
        "-machine pc -m 256M "
        "-device femu,id=sp0,addr=04.0,femu_mode=1,devsz_mb=16,spdm_port=%u,"
        "spdm_trans=nvme,x-spdm-timeout-ms=%d,buffer_size=16,vwc=1,"
        "power_loss=on%s "
        "-device femu,addr=05.0,femu_mode=2,devsz_mb=16,x-opal=on,"
        "spdm_port=%u,spdm_trans=nvme "
        "-device femu,addr=06.0,femu_mode=2,devsz_mb=16,kpio=on,"
        "serial=sp-kpio,spdm_port=%u,spdm_trans=nvme "
        "-device femu,addr=07.0,femu_mode=1,devsz_mb=16",
        f[0]->port, SP_TIMEOUT_MS, opts, f[1]->port, f[2]->port);
    pc_alloc_init(&t->al, t->qts, ALLOC_NO_FLAGS);
    t->bus = qpci_new_pc(t->qts, &t->al);
    for (int i = 0; i < 4; i++) {
        t->pdev[i] = qpci_device_find(t->bus, QPCI_DEVFN(4 + i, 0));
        g_assert_nonnull(t->pdev[i]);
        femu_enable(&t->c[i], t->pdev[i], &t->al);
    }
    t->buf = guest_alloc(&t->al, 3 * 4096);
    t->buf = QEMU_ALIGN_UP(t->buf, 4096);
}

static void sp_nvme_start(SpNvme *t, SpFake **f)
{
    sp_nvme_start_opts(t, f, "");
}

static void sp_nvme_stop(SpNvme *t)
{
    for (int i = 0; i < 4; i++) {
        femu_disable(&t->c[i]);
        g_free(t->pdev[i]);
    }
    qpci_free_pc(t->bus);
    alloc_destroy(&t->al);
    qtest_quit(t->qts);
}

/*
 * spdm-nvme-caps: Identify OACS bit 0 and the Commands Supported and
 * Effects entries of 81h and 82h are set with spdm_trans=nvme, also with
 * no TPer, and clear on a controller with no SPDM, which refuses the
 * commands as Invalid Opcode. Protocol 00h lists 00h E8h, 00h 01h 02h
 * E8h with x-opal, and 00h 01h 02h 03h E8h with kpio. With no TPer, the
 * certificate query returns zeros and a Send of 00h is Invalid Field.
 */
void femu_test_spdm_nvme_caps(void *obj, void *data, QGuestAllocator *alloc)
{
    static const uint8_t want[3][6] = {
        { 2, 0x00, 0xe8 },
        { 4, 0x00, 0x01, 0x02, 0xe8 },
        { 5, 0x00, 0x01, 0x02, 0x03, 0xe8 },
    };
    SpFake *f[3] = { sp_fake_new(), sp_fake_new(), sp_fake_new() };
    SpNvme t = { 0 };
    uint8_t d[4096];

    sp_nvme_start(&t, f);
    for (int i = 0; i < 4; i++) {
        bool on = i < 3;
        uint32_t cse;

        g_assert_cmphex(femu_identify(&t.c[i], 0, 1, 0, t.buf), ==, 0);
        qtest_memread(t.qts, t.buf + 256, d, 2);
        g_assert_cmphex(d[0] & 1, ==, on);
        g_assert_cmphex(femu_get_log(&t.c[i], 0x05, t.buf, 4096, 0), ==, 0);
        qtest_memread(t.qts, t.buf, d, 4096);
        for (int op = 0x81; op <= 0x82; op++) {
            cse = ldl_le_p(&d[4 * op]);
            g_assert_cmphex(cse & 1, ==, on);
        }
        if (!on) {
            g_assert_cmphex(sp_sec(&t.c[i], false, 0, 0, 0, t.buf, 64), ==,
                            SP_INVALID_OPCODE);
            continue;
        }
        qtest_memset(t.qts, t.buf, 0xa5, 64);
        g_assert_cmphex(sp_sec(&t.c[i], false, 0, 0, 0, t.buf, 64), ==, 0);
        qtest_memread(t.qts, t.buf, d, 64);
        g_assert_cmphex(d[6] << 8 | d[7], ==, want[i][0]);
        g_assert_cmpmem(&d[8], want[i][0], &want[i][1], want[i][0]);
        for (int k = 8 + want[i][0]; k < 64; k++) {
            g_assert_cmphex(d[k], ==, 0);
        }
    }
    /* no TPer: certificate query is empty; a Send of 00h is refused */
    qtest_memset(t.qts, t.buf, 0xa5, 16);
    g_assert_cmphex(sp_sec(&t.c[0], false, 0, 1, 0, t.buf, 16), ==, 0);
    qtest_memread(t.qts, t.buf, d, 16);
    for (int k = 0; k < 16; k++) {
        g_assert_cmphex(d[k], ==, 0);
    }
    g_assert_cmphex(sp_sec(&t.c[0], true, 0, 0, 0, t.buf, 16), ==,
                    SP_INVALID_FIELD);
    /* E8h on a controller with no SPDM: Invalid Opcode; none reach a peer */
    g_assert_cmphex(sp_sec(&t.c[3], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                           t.buf, 4), ==, SP_INVALID_OPCODE);
    for (int i = 0; i < 3; i++) {
        g_assert_cmpint(sp_get(f[i], &f[i]->requests), ==, 0);
    }
    sp_nvme_stop(&t);
    for (int i = 0; i < 3; i++) {
        sp_fake_free(f[i]);
    }
}

/*
 * spdm-nvme-exchange: a Security Send of E8h reaches the responder with
 * all 16 SPSP bits, and NSSF is not checked. The Receive gets the reply
 * and zeros after it. A Discovery Receive with AL 8 gets the first 8
 * bytes. An error ACK comes back as its status and keeps the endpoint.
 * A Send past the socket frame is Invalid Field and reaches no peer;
 * the largest Send that fits goes out. A Receive with a bad PRP list
 * fails and the reply still waits. A Message reply longer than AL
 * fails the endpoint for good, and so does an ACK status with DNR set
 * and a zero SC.
 */
void femu_test_spdm_nvme_exchange(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    static const uint8_t caps[4] = { 0x12, 0xe1, 0x00, 0x00 };
    SpFake *f[3] = { sp_fake_new(), sp_fake_new(), sp_fake_new() };
    SpNvme t = { 0 };
    FemuCtrlState *c;
    uint8_t d[64];

    sp_nvme_start(&t, f);
    c = &t.c[0];

    qtest_memwrite(t.qts, t.buf, caps, sizeof(caps));
    g_assert_cmphex(sp_sec(c, true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           4), ==, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->requests), ==, 1);
    g_assert_cmphex(sp_get(f[0], &f[0]->last_spsp), ==, 0x14);
    qtest_memset(t.qts, t.buf, 0xa5, sizeof(d));
    g_assert_cmphex(sp_sec(c, false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           sizeof(d)), ==, 0);
    qtest_memread(t.qts, t.buf, d, sizeof(d));
    g_assert_cmphex(d[0], ==, 0x12);
    g_assert_cmphex(d[1], ==, 0x61);
    g_assert_cmphex(d[3], ==, 1);
    for (int k = 4; k < sizeof(d); k++) {
        g_assert_cmphex(d[k], ==, 0);
    }

    /* reserved SPSP1 bits go out; NSSF is not checked */
    g_assert_cmphex(sp_sec(c, true, 0xe8, 0x0200 | SP_SPSP(SP_OP_MSG, 0),
                           0x7f, t.buf, 4), ==, 0);
    g_assert_cmphex(sp_get(f[0], &f[0]->last_spsp), ==, 0x0214);
    g_assert_cmphex(sp_sec(c, false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           sizeof(d)), ==, 0);

    /* Discovery with AL 8: the first 8 bytes */
    qtest_memset(t.qts, t.buf, 0xa5, 16);
    g_assert_cmphex(sp_sec(c, false, 0xe8, SP_SPSP(SP_OP_DISC, 0), 0, t.buf,
                           8), ==, 0);
    qtest_memread(t.qts, t.buf, d, 16);
    g_assert_cmphex(d[0], ==, 32);
    g_assert_cmphex(d[3], ==, 0x10);
    g_assert_cmphex(d[8], ==, 0xa5);

    /* no reply waits: the error ACK comes back, the endpoint stays */
    g_assert_cmphex(sp_sec(c, false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           sizeof(d)), ==, SP_INVALID_FIELD);

    /* past the socket frame: refused in FEMU; the largest one goes out */
    g_assert_cmphex(sp_sec(c, true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           0x1200 - 6), ==, SP_INVALID_FIELD);
    g_assert_cmpint(sp_get(f[0], &f[0]->requests), ==, 2);
    /* no data transfer first: PRP1 off a dword is never mapped */
    g_assert_cmphex(sp_sec(c, true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                           t.buf + 2, 0x1200 - 6), ==, SP_INVALID_FIELD);
    g_assert_cmphex(sp_sec(c, true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           0x1200 - 7), ==, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->requests), ==, 3);

    /* a Receive with a bad PRP list fails and leaves the reply waiting */
    g_assert_cmphex(sp_sec2(c, false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                            0, 8192), !=, 0);
    g_assert_cmphex(sp_sec(c, false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           sizeof(d)), ==, 0);
    qtest_memread(t.qts, t.buf, d, 4);
    g_assert_cmphex(d[3], ==, 3);

    /* a 4-byte Message reply into AL 2: the endpoint fails */
    g_assert_cmphex(sp_sec(c, true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           4), ==, 0);
    g_assert_cmphex(sp_sec(c, false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           2), ==, SP_INTERNAL);
    sp_wait_for(f[0], &f[0]->eofs, 1);
    g_assert_cmphex(sp_sec(c, true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                           4), ==, SP_INTERNAL);
    g_assert_cmpint(sp_get(f[0], &f[0]->requests), ==, 4);
    g_assert_cmpint(sp_get(f[0], &f[0]->accepts), ==, 1);

    /* an ACK with DNR and a zero SC is no valid status: the endpoint fails */
    sp_set(f[2], &f[2]->smode, SP_S_ACKDNR);
    g_assert_cmphex(sp_sec(&t.c[2], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                           t.buf, 4), ==, SP_INTERNAL);
    sp_wait_for(f[2], &f[2]->eofs, 1);

    /* the other controllers still work */
    g_assert_cmphex(sp_sec(&t.c[1], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                           t.buf, 4), ==, 0);
    g_assert_cmpint(sp_get(f[1], &f[1]->requests), ==, 1);
    sp_nvme_stop(&t);
    for (int i = 0; i < 3; i++) {
        sp_fake_free(f[i]);
    }
}

/* CC.EN 1 to 0, then enable again with fresh queues */
static void sp_nvme_cycle(SpNvme *t, int i)
{
    femu_disable(&t->c[i]);
    memset(&t->c[i], 0, sizeof(t->c[i]));
    femu_enable(&t->c[i], t->pdev[i], &t->al);
}

/* a Message to ConnectionID @cid and its reply; the session byte */
static int sp_nvme_msg(SpNvme *t, int i, int cid, uint8_t code)
{
    uint8_t m[4] = { 0x12, code, 0, 0 };

    qtest_memwrite(t->qts, t->buf, m, sizeof(m));
    g_assert_cmphex(sp_sec(&t->c[i], true, 0xe8, SP_SPSP(SP_OP_MSG, cid), 0,
                           t->buf, 4), ==, 0);
    g_assert_cmphex(sp_sec(&t->c[i], false, 0xe8, SP_SPSP(SP_OP_MSG, cid), 0,
                           t->buf, 64), ==, 0);
    qtest_memread(t->qts, t->buf, m, sizeof(m));
    return m[2];
}

/*
 * spdm-nvme-reset: with four ConnectionIDs, a CC.EN 1 to 0 after traffic
 * on ConnectionID 3 sends one GET_VERSION there and none on 0 to 2; the
 * session ends. A second CC.EN reset with no traffic sends nothing. A
 * machine reset after traffic on ConnectionID 0 sends one GET_VERSION
 * there. Traffic on a ConnectionID above the advertised maximum sends
 * none. The guest never sees a VERSION reply.
 */
void femu_test_spdm_nvme_reset(void *obj, void *data, QGuestAllocator *alloc)
{
    SpFake *f[3] = { sp_fake_new(), sp_fake_new(), sp_fake_new() };
    SpNvme t = { 0 };

    sp_set(f[0], &f[0]->max_cid, 3);
    sp_nvme_start(&t, f);
    for (int c = 0; c < 4; c++) {
        g_assert_cmpint(sp_get(f[0], &f[0]->cid_versions[c]), ==, 1);
    }
    /* KEY_EXCHANGE (E4h) opens the session of the fake */
    g_assert_cmpint(sp_nvme_msg(&t, 0, 3, 0xe4), ==, 1);
    sp_nvme_cycle(&t, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->cid_versions[3]), ==, 2);
    for (int c = 0; c < 3; c++) {
        g_assert_cmpint(sp_get(f[0], &f[0]->cid_versions[c]), ==, 1);
    }
    g_assert_cmpint(sp_get(f[0], &f[0]->session), ==, 0);
    /* the next Message sees no session, and no VERSION waits for it */
    g_assert_cmpint(sp_nvme_msg(&t, 0, 3, 0x81), ==, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->versions), ==, 5);

    /* traffic since the reset: one more; then an idle reset sends none */
    sp_nvme_cycle(&t, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->versions), ==, 6);
    sp_nvme_cycle(&t, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->versions), ==, 6);

    /* ConnectionID 3 on a responder with one: no GET_VERSION at reset */
    g_assert_cmpint(sp_nvme_msg(&t, 1, 3, 0x81), ==, 0);
    sp_nvme_cycle(&t, 1);
    g_assert_cmpint(sp_get(f[1], &f[1]->versions), ==, 1);

    /* a machine reset after traffic on ConnectionID 0 */
    g_assert_cmpint(sp_nvme_msg(&t, 0, 0, 0xe4), ==, 1);
    qtest_qmp_assert_success(t.qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(t.qts, "RESET");
    g_assert_cmpint(sp_get(f[0], &f[0]->cid_versions[0]), ==, 2);
    g_assert_cmpint(sp_get(f[0], &f[0]->versions), ==, 7);
    g_assert_cmpint(sp_get(f[0], &f[0]->session), ==, 0);
    for (int i = 0; i < 4; i++) {
        g_free(t.pdev[i]);
    }
    qpci_free_pc(t.bus);
    alloc_destroy(&t.al);
    qtest_quit(t.qts);
    for (int i = 0; i < 3; i++) {
        sp_fake_free(f[i]);
    }
}

/*
 * FLR reaches both the PCI and controller reset hooks. The two hooks
 * must send just one GET_VERSION on CID 3 and none on the idle CIDs.
 * A second FLR without traffic leaves every count unchanged.
 */
void femu_test_spdm_nvme_flr(void *obj, void *data, QGuestAllocator *alloc)
{
    SpFake *f[3] = { sp_fake_new(), sp_fake_new(), sp_fake_new() };
    SpNvme t = { 0 };

    sp_set(f[0], &f[0]->max_cid, 3);
    sp_nvme_start_opts(&t, f, ",ocp=on");
    for (int cid = 0; cid < 4; cid++) {
        g_assert_cmpint(sp_get(f[0], &f[0]->cid_versions[cid]), ==, 1);
    }
    g_assert_cmpint(sp_nvme_msg(&t, 0, 3, 0xe4), ==, 1);
    g_assert_cmpint(sp_nvme_msg(&t, 1, 0, 0xe4), ==, 1);
    for (int i = 0; i < 2; i++) {
        femu_flr_reenable(&t.c[0], true);
        for (int cid = 0; cid < 4; cid++) {
            g_assert_cmpint(sp_get(f[0], &f[0]->cid_versions[cid]), ==,
                            cid == 3 ? 2 : 1);
        }
        g_assert_cmpint(sp_get(f[0], &f[0]->session), ==, 0);
        g_assert_cmpint(sp_get(f[1], &f[1]->versions), ==, 1);
        g_assert_cmpint(sp_nvme_msg(&t, 1, 0, 0x81), ==, 1);
    }
    g_assert_cmpint(sp_nvme_msg(&t, 0, 3, 0x81), ==, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->accepts), ==, 1);
    g_assert_cmpint(sp_get(f[1], &f[1]->accepts), ==, 1);
    sp_nvme_stop(&t);
    for (int i = 0; i < 3; i++) {
        sp_fake_free(f[i]);
    }
}

/*
 * spdm-nvme-reset-failure: a VERSION reply with no entries at a CC.EN
 * reset fails the endpoint, and the NVMe reset still ends. A peer that
 * stalls at a reset holds it no longer than the deadline. A peer that
 * stalls on a Security Send gets Internal Error at the deadline. In each
 * case later E8h commands fail at once, nothing reconnects, and the
 * controllers with their own responders still work.
 */
void femu_test_spdm_nvme_reset_fail(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    static const int modes[] = { SP_S_BADVER, SP_S_STALL, -1 };

    for (int i = 0; i < ARRAY_SIZE(modes); i++) {
        SpFake *f[3] = { sp_fake_new(), sp_fake_new(), sp_fake_new() };
        SpNvme t = { 0 };
        int64_t t0;
        uint16_t st;

        sp_nvme_start(&t, f);
        if (modes[i] >= 0) {
            g_assert_cmpint(sp_nvme_msg(&t, 0, 0, 0xe4), ==, 1);
            sp_set(f[0], &f[0]->smode, modes[i]);
            t0 = g_get_monotonic_time();
            sp_nvme_cycle(&t, 0);
        } else {
            sp_set(f[0], &f[0]->smode, SP_S_STALL);
            t0 = g_get_monotonic_time();
            st = sp_sec(&t.c[0], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, t.buf,
                        4);
            g_assert_cmphex(st, ==, SP_INTERNAL);
        }
        g_test_message("case %d: %" PRId64 " ms", i,
                       (g_get_monotonic_time() - t0) / 1000);
        g_assert_cmpint(g_get_monotonic_time() - t0, <,
                        (SP_TIMEOUT_MS + 500) * 1000);
        sp_wait_for(f[0], &f[0]->eofs, 1);
        t0 = g_get_monotonic_time();
        g_assert_cmphex(sp_sec(&t.c[0], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                               t.buf, 4), ==, SP_INTERNAL);
        g_assert_cmphex(sp_sec(&t.c[0], false, 0xe8, SP_SPSP(SP_OP_MSG, 0),
                               0, t.buf, 64), ==, SP_INTERNAL);
        g_assert_cmpint(g_get_monotonic_time() - t0, <,
                        SP_TIMEOUT_MS / 2 * 1000);
        g_assert_cmpint(sp_get(f[0], &f[0]->accepts), ==, 1);
        /* the NVMe side and the other endpoints still work */
        g_assert_cmphex(femu_identify(&t.c[0], 0, 1, 0, t.buf), ==, 0);
        g_assert_cmpint(sp_nvme_msg(&t, 1, 0, 0x81), ==, 0);
        sp_nvme_stop(&t);
        for (int k = 0; k < 3; k++) {
            sp_fake_free(f[k]);
        }
    }
}

/*
 * spdm-nvme-coexist: on a controller with x-opal and spdm_trans=nvme, a
 * TCG reply that waits for its Security Receive stays through an E8h
 * exchange; E8h never goes to the TPer. Level 0 Discovery still works.
 */
void femu_test_spdm_nvme_coexist(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    SpFake *f[3] = { sp_fake_new(), sp_fake_new(), sp_fake_new() };
    SpNvme t = { 0 };
    FemuTb tb = { .n = 0 };
    uint8_t pkt[2048] = { 0 };
    uint8_t r[2048];
    uint32_t pad;

    sp_nvme_start(&t, f);
    /* Properties on the Session Manager: a reply then waits */
    femu_tb_call(&tb, 0xFF, 0xFF01);
    femu_tb_end(&tb);
    pad = -tb.n & 3;
    pkt[4] = 0x10;
    stl_be_p(pkt + 16, 24 + 12 + tb.n + pad);
    stl_be_p(pkt + 40, 12 + tb.n + pad);
    stl_be_p(pkt + 52, tb.n);
    memcpy(pkt + 56, tb.b, tb.n);
    qtest_memwrite(t.qts, t.buf, pkt, sizeof(pkt));
    g_assert_cmphex(sp_sec(&t.c[1], true, 1, 0x1000, 0, t.buf, 2048), ==, 0);

    g_assert_cmpint(sp_nvme_msg(&t, 1, 0, 0x81), ==, 0);

    qtest_memset(t.qts, t.buf, 0, 2048);
    g_assert_cmphex(sp_sec(&t.c[1], false, 1, 0x1000, 0, t.buf, 2048), ==,
                    0);
    qtest_memread(t.qts, t.buf, r, sizeof(r));
    g_assert_cmpuint(femu_be32(r + 16), >, 0);
    g_assert_cmpuint(femu_be32(r + 52), >, 0);
    /* Level 0 Discovery */
    g_assert_cmphex(sp_sec(&t.c[1], false, 1, 1, 0, t.buf, 512), ==, 0);
    qtest_memread(t.qts, t.buf, r, 64);
    g_assert_cmpuint(femu_be32(r), >, 0);
    sp_nvme_stop(&t);
    for (int i = 0; i < 3; i++) {
        sp_fake_free(f[i]);
    }
}

#define SP_OP_PEND          2
#define SP_OP_SEC           6

/*
 * spdm-nvme-ops: Pending Info goes to the responder and is cut to AL.
 * A Discovery with AL 0 succeeds and moves no data, also with PRP1 0. A
 * Message Send with TL 0 reaches the responder. A Secured Message Send
 * marks its ConnectionID for the reset, and its reply must fit in AL. A
 * power cut sends GET_VERSION after E8h traffic.
 */
void femu_test_spdm_nvme_ops(void *obj, void *data, QGuestAllocator *alloc)
{
    SpFake *f[3] = { sp_fake_new(), sp_fake_new(), sp_fake_new() };
    SpNvme t = { 0 };
    uint8_t d[16];

    sp_nvme_start(&t, f);

    /* a reply waits: Pending Info says so; AL 8 cuts the 12 bytes */
    g_assert_cmphex(sp_sec(&t.c[0], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                           t.buf, 4), ==, 0);
    qtest_memset(t.qts, t.buf, 0xa5, sizeof(d));
    g_assert_cmphex(sp_sec(&t.c[0], false, 0xe8, SP_SPSP(SP_OP_PEND, 0), 0,
                           t.buf, 8), ==, 0);
    qtest_memread(t.qts, t.buf, d, sizeof(d));
    g_assert_cmphex(d[0], ==, 12);
    g_assert_cmphex(d[4], ==, 1);
    g_assert_cmphex(d[8], ==, 0xa5);
    g_assert_cmphex(sp_sec(&t.c[0], false, 0xe8, SP_SPSP(SP_OP_PEND, 0), 0,
                           t.buf, 12), ==, 0);
    qtest_memread(t.qts, t.buf, d, 12);
    g_assert_cmphex(d[8], ==, 4);
    g_assert_cmphex(sp_sec(&t.c[0], false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                           t.buf, 16), ==, 0);

    /* AL 0: success, no mapping and no data */
    g_assert_cmphex(sp_sec(&t.c[0], false, 0xe8, SP_SPSP(SP_OP_DISC, 0), 0,
                           0, 0), ==, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->discoveries), ==, 2);

    /* TL 0 goes out */
    g_assert_cmphex(sp_sec(&t.c[0], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0, 0,
                           0), ==, 0);
    g_assert_cmpint(sp_get(f[0], &f[0]->requests), ==, 2);
    g_assert_cmphex(sp_sec(&t.c[0], false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                           t.buf, 16), ==, 0);

    /* a power cut after E8h traffic ends the sessions */
    qtest_qmp_assert_success(t.qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/sp0',"
                             "'property':'simulate-power-loss',"
                             "'value':true}}");
    g_assert_cmpint(sp_get(f[0], &f[0]->versions), ==, 2);

    /* Secured Message: the CC.EN reset sends GET_VERSION */
    g_assert_cmphex(sp_sec(&t.c[1], true, 0xe8, SP_SPSP(SP_OP_SEC, 0), 0,
                           t.buf, 4), ==, 0);
    g_assert_cmphex(sp_sec(&t.c[1], false, 0xe8, SP_SPSP(SP_OP_SEC, 0), 0,
                           t.buf, 16), ==, 0);
    femu_disable(&t.c[1]);
    memset(&t.c[1], 0, sizeof(t.c[1]));
    femu_enable(&t.c[1], t.pdev[1], &t.al);
    g_assert_cmpint(sp_get(f[1], &f[1]->versions), ==, 2);

    /* a Secured Message reply longer than AL fails the endpoint */
    g_assert_cmphex(sp_sec(&t.c[2], true, 0xe8, SP_SPSP(SP_OP_SEC, 0), 0,
                           t.buf, 4), ==, 0);
    g_assert_cmphex(sp_sec(&t.c[2], false, 0xe8, SP_SPSP(SP_OP_SEC, 0), 0,
                           t.buf, 2), ==, SP_INTERNAL);
    sp_wait_for(f[2], &f[2]->eofs, 1);

    for (int i = 0; i < 4; i++) {
        g_free(t.pdev[i]);
    }
    qpci_free_pc(t.bus);
    alloc_destroy(&t.al);
    qtest_quit(t.qts);
    for (int i = 0; i < 3; i++) {
        sp_fake_free(f[i]);
    }
}

/*
 * spdm-nvme-framing: on a Message Receive, an ACK with the wrong command,
 * transport or length, a data frame with the wrong command, and a data
 * frame past 4608 bytes each give Internal Error, close the socket, and
 * fail the endpoint. Another controller still works.
 */
void femu_test_spdm_nvme_framing(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    static const int modes[] = {
        SP_S_ACKCMD, SP_S_ACKTRANS, SP_S_ACKLEN, SP_S_DATACMD, SP_S_DATABIG,
    };

    for (int i = 0; i < ARRAY_SIZE(modes); i++) {
        SpFake *f[3] = { sp_fake_new(), sp_fake_new(), sp_fake_new() };
        SpNvme t = { 0 };

        sp_nvme_start(&t, f);
        g_assert_cmphex(sp_sec(&t.c[0], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                               t.buf, 4), ==, 0);
        sp_set(f[0], &f[0]->smode, modes[i]);
        g_assert_cmphex(sp_sec(&t.c[0], false, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                               t.buf, 64), ==, SP_INTERNAL);
        sp_wait_for(f[0], &f[0]->eofs, 1);
        g_assert_cmphex(sp_sec(&t.c[0], true, 0xe8, SP_SPSP(SP_OP_MSG, 0), 0,
                               t.buf, 4), ==, SP_INTERNAL);
        g_assert_cmpint(sp_get(f[0], &f[0]->requests), ==, 1);
        g_assert_cmpint(sp_nvme_msg(&t, 1, 0, 0x81), ==, 0);
        sp_nvme_stop(&t);
        for (int k = 0; k < 3; k++) {
            sp_fake_free(f[k]);
        }
    }
}
