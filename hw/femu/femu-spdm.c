/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * SPDM over PCIe DOE (DMTF DSP0274, PCIe DOE CMA) with spdm_port set: the
 * controller gets a DOE extended capability, and each CMA or Secured CMA
 * data object goes to an SPDM responder in another process, for example
 * the DMTF spdm_responder_emu, over a loopback TCP socket.
 *
 *   host: DOE write mailbox, GO
 *     --> femu_spdm_doe_rsp(): check the request size
 *     --> socket: NORMAL, PCI_DOE, length, object   (one deadline)
 *     <-- socket: NORMAL, PCI_DOE, length, object
 *     --> check the frame and the DOE object, then copy it to the
 *         read mailbox (Data Object Ready)
 *
 * The wire format is that of QEMU's spdm-socket backend. FEMU has its own
 * client here, because the exchange must end at a deadline, check the
 * transport and command of the reply, and close the socket after a frame
 * it cannot read to the end.
 *
 * The responder keeps the SPDM state. Realize sends it an SPDM 1.0
 * GET_VERSION, and fails without a valid VERSION reply. After guest
 * traffic, a PCI function reset (FLR, a machine reset) or a power cut
 * sends one more; a libspdm responder resets its context on it, so every
 * session ends. An NVMe controller reset (CC.EN to 0) is not a PCI
 * function reset and keeps the DOE state. A responder that times out or
 * sends a bad frame leaves the endpoint failed: each later request gets
 * DOE Error, and nothing reconnects or replays.
 *
 * The exchange runs in the config write of DOE GO and blocks the vCPU and
 * the main loop until the reply or the deadline (x-spdm-timeout-ms).
 */

#include "qemu/osdep.h"
#include <poll.h>
#include <netinet/tcp.h>
#include "qemu/sockets.h"
#include "qemu/bswap.h"
#include "qapi/error.h"
#include "hw/pci/pci_ids.h"
#include "hw/pci/pcie_doe.h"
#include "hw/pci/pcie_regs.h"
#include "system/spdm-socket.h"
#include "nvme.h"

#define FEMU_SPDM_MSG_MAX   SPDM_SOCKET_MAX_MESSAGE_BUFFER_SIZE
#define FEMU_SPDM_MBOX_SIZE (2ULL * PCI_DOE_DW_SIZE_MAX * sizeof(uint32_t))

typedef struct FemuSpdm FemuSpdm;

/* storage operations of DSP0286, in SPSP0 bits 7:2 */
#define FEMU_SPDM_OP_DISCOVERY  0x01
#define FEMU_SPDM_OP_MESSAGE    0x05
#define FEMU_SPDM_OP_SECURED    0x06

/* the packed storage header of spdm-socket: SECP, SPSP, then TL or AL */
#define FEMU_SPDM_STO_HDR       7
#define FEMU_SPDM_DISCOVERY_LEN 32

struct FemuSpdm {
    /* NULL with spdm_trans=nvme */
    DOECap *doe;
    int fd;
    /* the highest ConnectionID; 0 for DOE */
    uint8_t max_cid;
    /*
     * One bit for each ConnectionID with guest SPDM traffic since its
     * last GET_VERSION. DOE uses bit 0.
     */
    uint8_t dirty;
    /* a timeout or a bad frame: every later request fails */
    bool failed;
    uint32_t timeout_ms;
    uint32_t tx[FEMU_SPDM_MSG_MAX / sizeof(uint32_t)];
    /* one whole outgoing frame: socket header, storage header, body */
    uint8_t out[12 + FEMU_SPDM_STO_HDR + FEMU_SPDM_MSG_MAX];
    uint8_t buf[FEMU_SPDM_MSG_MAX];
};

static int64_t femu_spdm_left_ms(int64_t deadline_us)
{
    int64_t left = deadline_us - g_get_monotonic_time();

    return left <= 0 ? 0 : MAX(1, left / 1000);
}

/* false when @fd has no @events by @deadline_us or reports an error */
static bool femu_spdm_wait(int fd, short events, int64_t deadline_us)
{
    for (;;) {
        struct pollfd p = { .fd = fd, .events = events };
        int64_t left = femu_spdm_left_ms(deadline_us);
        int r;

        if (!left) {
            return false;
        }
        r = poll(&p, 1, MIN(left, INT_MAX));
        if (r > 0) {
            /*
             * Only the asked event counts. A closed peer with data left
             * reports POLLIN too, and recv() then sees the end.
             */
            return p.revents & events;
        }
        if (r < 0 && errno != EINTR) {
            return false;
        }
    }
}

static bool femu_spdm_send_all(int fd, const void *buf, size_t len,
                               int64_t deadline_us)
{
    const uint8_t *p = buf;

    while (len) {
        ssize_t r;

        /* the deadline holds also when each call makes progress */
        if (g_get_monotonic_time() >= deadline_us) {
            return false;
        }
        r = send(fd, p, len, MSG_NOSIGNAL);

        if (r > 0) {
            p += r;
            len -= r;
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!femu_spdm_wait(fd, POLLOUT, deadline_us)) {
                return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

static bool femu_spdm_recv_all(int fd, void *buf, size_t len,
                               int64_t deadline_us)
{
    uint8_t *p = buf;

    while (len) {
        ssize_t r;

        if (g_get_monotonic_time() >= deadline_us) {
            return false;
        }
        r = recv(fd, p, len, 0);
        if (r > 0) {
#ifdef TCP_QUICKACK
            /*
             * A peer with Nagle on holds its next small frame until FEMU
             * acknowledges the last one; a delayed ACK would cost about
             * 40 ms for each exchange. Linux clears the flag, so set it
             * again after each read.
             */
            setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &(int){ 1 },
                       sizeof(int));
#endif
            p += r;
            len -= r;
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!femu_spdm_wait(fd, POLLIN, deadline_us)) {
                return false;
            }
        } else {
            /* EOF in the middle of a frame, or an error */
            return false;
        }
    }
    return true;
}

static void femu_spdm_fail(FemuSpdm *s)
{
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    s->failed = true;
}

static int64_t femu_spdm_deadline(FemuSpdm *s)
{
    return g_get_monotonic_time() + (int64_t)s->timeout_ms * 1000;
}

/*
 * One frame: command, transport and length (big-endian), then @a and @b.
 * The frame goes out in one send, so a responder that reads the body in
 * one read gets all of it, and no small write waits for a delayed ACK.
 */
static bool femu_spdm_put(FemuSpdm *s, uint32_t cmd, uint32_t trans,
                          const void *a, uint32_t alen, const void *b,
                          uint32_t blen, int64_t deadline)
{
    g_assert(12 + alen + blen <= sizeof(s->out));
    stl_be_p(&s->out[0], cmd);
    stl_be_p(&s->out[4], trans);
    stl_be_p(&s->out[8], alen + blen);
    memcpy(&s->out[12], a, alen);
    if (blen) {
        memcpy(&s->out[12 + alen], b, blen);
    }
    return femu_spdm_send_all(s->fd, s->out, 12 + alen + blen, deadline);
}

/*
 * One frame into s->buf. Another command or transport, or a body longer
 * than s->buf, is a bad frame; FEMU never reads past it.
 */
static bool femu_spdm_get(FemuSpdm *s, uint32_t cmd, uint32_t trans,
                          uint32_t *len, int64_t deadline)
{
    uint32_t hdr[3];

    if (!femu_spdm_recv_all(s->fd, hdr, sizeof(hdr), deadline)) {
        return false;
    }
    *len = be32_to_cpu(hdr[2]);
    return be32_to_cpu(hdr[0]) == cmd && be32_to_cpu(hdr[1]) == trans &&
           *len <= sizeof(s->buf) &&
           femu_spdm_recv_all(s->fd, s->buf, *len, deadline);
}

/**
 * femu_spdm_xfer - one NORMAL exchange over DOE
 * @s: the endpoint
 * @req: the request, @req_len bytes
 * @rsp_len: the reply length in s->buf on success
 *
 * One deadline covers the request and the whole reply. Any failure
 * closes the socket and marks the endpoint failed.
 */
static bool femu_spdm_xfer(FemuSpdm *s, const void *req, uint32_t req_len,
                           uint32_t *rsp_len)
{
    int64_t deadline = femu_spdm_deadline(s);

    if (s->failed || s->fd < 0) {
        return false;
    }
    if (!femu_spdm_put(s, SPDM_SOCKET_COMMAND_NORMAL,
                       SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE, req, req_len,
                       NULL, 0, deadline) ||
        !femu_spdm_get(s, SPDM_SOCKET_COMMAND_NORMAL,
                       SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE, rsp_len,
                       deadline)) {
        femu_spdm_fail(s);
        return false;
    }
    return true;
}

/**
 * femu_spdm_sto - one storage command (IF_SEND or IF_RECV) and its ACK
 * @s: the endpoint
 * @cmd: SPDM_SOCKET_STORAGE_CMD_IF_SEND or SPDM_SOCKET_STORAGE_CMD_IF_RECV
 * @spsp: the Security Protocol Specific field, all 16 bits
 * @len: TL for IF_SEND, AL for IF_RECV
 * @data: the IF_SEND payload, @len bytes; NULL for IF_RECV
 * @status: the NVMe status of the ACK
 * @deadline: the end of the whole exchange
 *
 * The ACK is a 2-byte big-endian NVMe status with no phase bit. False on
 * a bad frame, a bad ACK, EOF or the deadline; the caller fails the
 * endpoint.
 */
static bool femu_spdm_sto(FemuSpdm *s, uint32_t cmd, uint16_t spsp,
                          uint32_t len, const void *data, uint16_t *status,
                          int64_t deadline)
{
    uint8_t h[FEMU_SPDM_STO_HDR];
    uint32_t alen;

    h[0] = 0xe8;
    stw_le_p(&h[1], spsp);
    stl_le_p(&h[3], len);
    if (!femu_spdm_put(s, cmd, SPDM_SOCKET_TRANSPORT_TYPE_NVME, h, sizeof(h),
                       data, data ? len : 0, deadline) ||
        !femu_spdm_get(s, SOCKET_SPDM_STORAGE_ACK_STATUS,
                       SPDM_SOCKET_TRANSPORT_TYPE_NVME, &alen, deadline) ||
        alen != 2) {
        return false;
    }
    *status = lduw_be_p(s->buf);
    /*
     * The NVMe Status Field without the phase bit, so bit 15 stays
     * clear. CRD, M and DNR need a nonzero SCT or SC.
     */
    return !(*status & 0x8000) && (!*status || (*status & 0x7ff));
}

/**
 * femu_spdm_sto_recv - IF_RECV, its ACK and, on success, its data frame
 * @s: the endpoint
 * @spsp: the Security Protocol Specific field
 * @al: the allocation length
 * @status: the NVMe status of the ACK
 * @len: the data length in s->buf when @status is 0
 * @deadline: the end of the whole exchange
 *
 * A data frame comes only after a success ACK, with command IF_RECV.
 */
static bool femu_spdm_sto_recv(FemuSpdm *s, uint16_t spsp, uint32_t al,
                               uint16_t *status, uint32_t *len,
                               int64_t deadline)
{
    *len = 0;
    if (!femu_spdm_sto(s, SPDM_SOCKET_STORAGE_CMD_IF_RECV, spsp, al, NULL,
                       status, deadline)) {
        return false;
    }
    return *status || femu_spdm_get(s, SPDM_SOCKET_STORAGE_CMD_IF_RECV,
                                    SPDM_SOCKET_TRANSPORT_TYPE_NVME, len,
                                    deadline);
}

/*
 * A DOE data object FEMU may publish: whole DWORDs, a PCI-SIG CMA or
 * Secured CMA header with a zero reserved byte, and a Length field equal
 * to its size.
 */
static bool femu_spdm_doe_ok(const uint8_t *obj, uint32_t len)
{
    const DOEHeader *h = (const DOEHeader *)obj;

    /* the DOE header and at least the 4-byte SPDM message header */
    if (len < sizeof(*h) + 4 || len % sizeof(uint32_t)) {
        return false;
    }
    return le16_to_cpu(h->vendor_id) == PCI_VENDOR_ID_PCI_SIG &&
           (h->data_obj_type == PCI_SIG_DOE_CMA ||
            h->data_obj_type == PCI_SIG_DOE_SECURED_CMA) &&
           h->reserved == 0 &&
           le32_to_cpu(h->length) == len / sizeof(uint32_t);
}

/* an SPDM VERSION response: version 10h, code 04h, and its entries */
static bool femu_spdm_version_ok(const uint8_t *m, uint32_t len)
{
    return len >= 6 && m[0] == 0x10 && m[1] == 0x04 && m[5] &&
           6 + 2u * m[5] <= len;
}

/*
 * SPDM 1.0 GET_VERSION in a CMA object. A libspdm responder resets its
 * context on it, so every session ends; the VERSION reply stays inside
 * FEMU. True when the reply is a VERSION response with its entries.
 */
static bool femu_spdm_doe_version(FemuSpdm *s)
{
    static const uint32_t req[3] = {
        DATA_OBJ_BUILD_HEADER1(PCI_VENDOR_ID_PCI_SIG, PCI_SIG_DOE_CMA),
        3,
        0x00008410,     /* version 10h, GET_VERSION (84h) */
    };
    uint32_t req_le[3];
    uint32_t len;
    const uint8_t *m = s->buf + sizeof(DOEHeader);

    for (int i = 0; i < 3; i++) {
        req_le[i] = cpu_to_le32(req[i]);
    }
    if (!femu_spdm_xfer(s, req_le, sizeof(req_le), &len)) {
        return false;
    }
    if (!femu_spdm_doe_ok(s->buf, len) ||
        ((DOEHeader *)s->buf)->data_obj_type != PCI_SIG_DOE_CMA ||
        !femu_spdm_version_ok(m, len - sizeof(DOEHeader))) {
        femu_spdm_fail(s);
        return false;
    }
    s->dirty = 0;
    return true;
}

/*
 * GET_VERSION on storage ConnectionID @cid: IF_SEND of the request, then
 * IF_RECV of the VERSION reply, which stays inside FEMU. Some responders
 * put the 3-byte libspdm storage header (E8h, SPSP) before the message;
 * FEMU accepts the reply with or without it.
 */
static bool femu_spdm_sto_version(FemuSpdm *s, uint8_t cid,
                                  int64_t deadline)
{
    static const uint8_t req[4] = { 0x10, 0x84, 0x00, 0x00 };
    uint16_t spsp = FEMU_SPDM_OP_MESSAGE << 2 | cid;
    uint16_t st;
    uint32_t len;
    const uint8_t *m = s->buf;

    if (!femu_spdm_sto(s, SPDM_SOCKET_STORAGE_CMD_IF_SEND, spsp,
                       sizeof(req), req, &st, deadline) || st ||
        !femu_spdm_sto_recv(s, spsp, FEMU_SPDM_MSG_MAX, &st, &len,
                            deadline) || st) {
        return false;
    }
    if (len >= 3 && m[0] == 0xe8 && lduw_le_p(&m[1]) == spsp) {
        m += 3;
        len -= 3;
    }
    if (!femu_spdm_version_ok(m, len)) {
        return false;
    }
    s->dirty &= ~(1u << cid);
    return true;
}

/*
 * Storage Discovery on ConnectionID 0 (DSP0286 5.3): a 32-byte response
 * with binding major version 1. ConnParams bits 1:0 give the highest
 * ConnectionID.
 */
static bool femu_spdm_discover(FemuSpdm *s, int64_t deadline)
{
    uint16_t st;
    uint32_t len;

    if (!femu_spdm_sto_recv(s, FEMU_SPDM_OP_DISCOVERY << 2,
                            FEMU_SPDM_DISCOVERY_LEN, &st, &len, deadline) ||
        st || len < FEMU_SPDM_DISCOVERY_LEN ||
        lduw_le_p(&s->buf[2]) >> 12 != 1) {
        return false;
    }
    s->max_cid = s->buf[4] & 3;
    return true;
}

/*
 * End the sessions of every dirty ConnectionID (all of them with @all)
 * by @deadline. A failure leaves the endpoint failed.
 */
static bool femu_spdm_sto_reset(FemuSpdm *s, bool all, int64_t deadline)
{
    for (uint8_t cid = 0; cid <= s->max_cid; cid++) {
        if ((all || s->dirty & (1u << cid)) &&
            !femu_spdm_sto_version(s, cid, deadline)) {
            femu_spdm_fail(s);
            return false;
        }
    }
    return true;
}

/* GET_VERSION of the transport in use */
static bool femu_spdm_get_version(FemuSpdm *s, bool all)
{
    if (s->failed || s->fd < 0) {
        return false;
    }
    return s->doe ? femu_spdm_doe_version(s) :
                    femu_spdm_sto_reset(s, all, femu_spdm_deadline(s));
}

/* the DOE handler of CMA and Secured CMA: see the file comment */
static bool femu_spdm_doe_rsp(DOECap *doe)
{
    FemuCtrl *n = FEMU(doe->pdev);
    FemuSpdm *s = n->spdm;
    uint32_t *req = pcie_doe_get_write_mbox_ptr(doe);
    uint32_t ndw = pcie_doe_get_obj_len(req);
    uint32_t len;

    /*
     * A request too long for the responder, with no SPDM message header,
     * or with reserved Length bits set never reaches the responder; the
     * socket stays open.
     */
    if (s->failed || ndw * sizeof(uint32_t) > FEMU_SPDM_MSG_MAX ||
        ndw < 3 || req[1] != ndw) {
        goto error;
    }
    /* the mailbox holds host-order DWORDs; the wire is little-endian */
    for (uint32_t i = 0; i < ndw; i++) {
        s->tx[i] = cpu_to_le32(req[i]);
    }
    /* the responder may change state even if its reply never arrives */
    s->dirty = 1;
    if (!femu_spdm_xfer(s, s->tx, ndw * sizeof(uint32_t), &len) ||
        !femu_spdm_doe_ok(s->buf, len)) {
        femu_spdm_fail(s);
        goto error;
    }
    for (uint32_t i = 0; i < len / sizeof(uint32_t); i++) {
        doe->read_mbox[i] = ldl_le_p(s->buf + i * sizeof(uint32_t));
    }
    doe->read_mbox_idx = 0;
    doe->read_mbox_len = len / sizeof(uint32_t);
    return true;

error:
    /* the core drops the object; Error stays until an Abort */
    doe->status.error = true;
    doe->status.ready = false;
    return false;
}

static DOEProtocol femu_spdm_doe_prot[] = {
    { PCI_VENDOR_ID_PCI_SIG, PCI_SIG_DOE_CMA, femu_spdm_doe_rsp },
    { PCI_VENDOR_ID_PCI_SIG, PCI_SIG_DOE_SECURED_CMA, femu_spdm_doe_rsp },
    { }
};

/**
 * femu_spdm_check - validate spdm_port at realize
 * @n: the controller
 * @errp: set on a refusal
 */
bool femu_spdm_check(FemuCtrl *n, Error **errp)
{
    if (!n->spdm_port) {
        return true;
    }
    if (n->spdm_trans != SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE &&
        n->spdm_trans != SPDM_SOCKET_TRANSPORT_TYPE_NVME) {
        error_setg(errp, "spdm_trans supports only doe and nvme");
        return false;
    }
    if (n->spdm_trans == SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE &&
        !pci_bus_is_express(pci_get_bus(&n->parent_obj))) {
        error_setg(errp, "spdm_port needs a PCI Express bus");
        return false;
    }
    if (n->test_fuzz) {
        error_setg(errp, "spdm_port does not work with x-fuzz");
        return false;
    }
    if (!n->spdm_timeout_ms || n->spdm_timeout_ms > 60000) {
        error_setg(errp, "x-spdm-timeout-ms must be 1 to 60000");
        return false;
    }
    return true;
}

static int femu_spdm_connect(uint16_t port, uint32_t timeout_ms,
                             Error **errp)
{
    struct sockaddr_in a = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port),
    };
    int64_t deadline = g_get_monotonic_time() + (int64_t)timeout_ms * 1000;
    int fd = qemu_socket(AF_INET, SOCK_STREAM, 0);
    int err = 0;
    socklen_t el = sizeof(err);

    if (fd < 0) {
        error_setg_errno(errp, errno, "spdm_port: cannot create a socket");
        return -1;
    }
    if (!qemu_set_blocking(fd, false, errp)) {
        goto fail;
    }
    socket_set_nodelay(fd);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
        /* an interrupted connect goes on in the background */
        if ((errno != EINPROGRESS && errno != EINTR) ||
            !femu_spdm_wait(fd, POLLOUT, deadline) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
            error_setg(errp, "spdm_port: no SPDM responder at port %u",
                       port);
            goto fail;
        }
    }
    return fd;

fail:
    close(fd);
    return -1;
}

/**
 * femu_spdm_init - connect to the responder and add the transport
 * @n: the controller, with spdm_port set
 * @offset: the config space offset of the DOE capability
 * @errp: set on a failure
 *
 * The first GET_VERSION proves the peer speaks SPDM and starts it from
 * a known state. With DOE, the two mailboxes count against mem_limit.
 * With nvme, a storage Discovery gives the ConnectionIDs, and each gets
 * a GET_VERSION; one deadline covers them all.
 */
bool femu_spdm_init(FemuCtrl *n, uint16_t offset, Error **errp)
{
    bool doe = n->spdm_trans == SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE;
    FemuSpdm *s;

    if (!n->spdm_port) {
        return true;
    }
    if (!doe) {
        int64_t deadline;

        s = g_new0(FemuSpdm, 1);
        s->timeout_ms = n->spdm_timeout_ms;
        s->fd = femu_spdm_connect(n->spdm_port, s->timeout_ms, errp);
        if (s->fd < 0) {
            g_free(s);
            return false;
        }
        /* one deadline covers the Discovery and every VERSION probe */
        deadline = femu_spdm_deadline(s);
        if (!femu_spdm_discover(s, deadline) ||
            !femu_spdm_sto_reset(s, true, deadline)) {
            error_setg(errp, "spdm_port: the peer at port %u gave no valid "
                       "storage Discovery or VERSION reply", n->spdm_port);
            if (s->fd >= 0) {
                close(s->fd);
            }
            g_free(s);
            return false;
        }
        n->spdm = s;
        return true;
    }
    if (!femu_mem_take(&n->budget, FEMU_SPDM_MBOX_SIZE, "SPDM mailboxes")) {
        femu_mem_budget_error(&n->budget, errp);
        return false;
    }
    s = g_new0(FemuSpdm, 1);
    s->timeout_ms = n->spdm_timeout_ms;
    s->fd = femu_spdm_connect(n->spdm_port, s->timeout_ms, errp);
    if (s->fd < 0) {
        femu_mem_give(&n->budget, FEMU_SPDM_MBOX_SIZE);
        g_free(s);
        return false;
    }
    if (!femu_spdm_doe_version(s)) {
        error_setg(errp, "spdm_port: the peer at port %u gave no SPDM "
                   "VERSION reply", n->spdm_port);
        if (s->fd >= 0) {
            close(s->fd);
        }
        femu_mem_give(&n->budget, FEMU_SPDM_MBOX_SIZE);
        g_free(s);
        return false;
    }
    /* pcie_doe_fini() frees the DOECap itself */
    s->doe = g_new0(DOECap, 1);
    pcie_doe_init(&n->parent_obj, s->doe, offset, femu_spdm_doe_prot,
                  false, 0);
    n->spdm = s;
    femu_mem_charge(&n->mem, FEMU_MEM_OTHER, FEMU_SPDM_MBOX_SIZE);
    return true;
}

/**
 * femu_spdm_exit - close the socket and free the mailboxes
 * @n: the controller
 *
 * The responder process keeps running; FEMU sends it no SHUTDOWN.
 */
void femu_spdm_exit(FemuCtrl *n)
{
    FemuSpdm *s = n->spdm;

    if (!s) {
        return;
    }
    if (s->fd >= 0) {
        close(s->fd);
    }
    if (s->doe) {
        pcie_doe_fini(s->doe);
        femu_mem_release(&n->mem, FEMU_MEM_OTHER, FEMU_SPDM_MBOX_SIZE);
    }
    g_free(s);
    n->spdm = NULL;
}

/**
 * femu_spdm_reset - a PCI function reset of the SPDM state
 * @n: the controller
 *
 * With DOE, the mailboxes, Ready, Error, Busy and the interrupt bits
 * clear. After guest traffic, a GET_VERSION ends the sessions in the
 * responder; when it fails, the endpoint stays failed.
 */
void femu_spdm_reset(FemuCtrl *n)
{
    FemuSpdm *s = n->spdm;
    DOECap *doe;

    if (!s) {
        return;
    }
    doe = s->doe;
    if (doe) {
        pcie_doe_write_config(doe, doe->offset + PCI_EXP_DOE_CTRL,
                              FIELD_DP32(0, PCI_DOE_CAP_CONTROL, DOE_ABORT,
                                         1), 4);
        doe->ctrl.intr = false;
        doe->status.intr = false;
        doe->status.busy = false;
    }
    if (s->dirty && !s->failed) {
        femu_spdm_get_version(s, false);
    }
}

/**
 * femu_spdm_ctrl_reset - an NVMe Controller Level Reset (CC.EN 1 to 0)
 * @n: the controller
 *
 * With spdm_trans=nvme, the reset ends the SPDM sessions of each
 * ConnectionID with traffic. DOE is a PCI function feature, so its
 * sessions live on.
 */
void femu_spdm_ctrl_reset(FemuCtrl *n)
{
    FemuSpdm *s = n->spdm;

    if (s && !s->doe && s->dirty && !s->failed) {
        femu_spdm_get_version(s, false);
    }
}

bool femu_spdm_nvme(const FemuCtrl *n)
{
    return n->spdm_port &&
           n->spdm_trans == SPDM_SOCKET_TRANSPORT_TYPE_NVME;
}

/* Message and Secured Message carry SPDM; they may change its state */
static bool femu_spdm_op_msg(uint16_t spsp)
{
    uint8_t op = (spsp & 0xff) >> 2;

    return op == FEMU_SPDM_OP_MESSAGE || op == FEMU_SPDM_OP_SECURED;
}

/**
 * femu_spdm_nvme_send - Security Send of protocol E8h
 * @n: the controller, with spdm_trans=nvme
 * @spsp: the Security Protocol Specific field, all 16 bits
 * @data: the host data, @len bytes
 * @len: the transfer length
 *
 * Returns the NVMe status of the responder ACK. A transfer longer than
 * the socket frame gets Invalid Field and stays in FEMU. A failed
 * endpoint, a bad frame or the deadline gets Internal Error.
 */
uint16_t femu_spdm_nvme_send(FemuCtrl *n, uint16_t spsp, const uint8_t *data,
                             uint32_t len)
{
    FemuSpdm *s = n->spdm;
    uint16_t st;

    if (len > FEMU_SPDM_MSG_MAX - FEMU_SPDM_STO_HDR) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!s || s->failed) {
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    /* the responder may change state even if its ACK never arrives */
    if (femu_spdm_op_msg(spsp)) {
        s->dirty |= 1u << (spsp & 3);
    }
    if (!femu_spdm_sto(s, SPDM_SOCKET_STORAGE_CMD_IF_SEND, spsp, len, data,
                       &st, femu_spdm_deadline(s))) {
        femu_spdm_fail(s);
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    return st;
}

/**
 * femu_spdm_nvme_recv - Security Receive of protocol E8h
 * @n: the controller, with spdm_trans=nvme
 * @spsp: the Security Protocol Specific field, all 16 bits
 * @al: the allocation length
 * @data: the reply, valid until the next exchange
 * @len: the reply length
 *
 * Returns the NVMe status of the ACK. A Discovery or Pending Info reply
 * longer than @al is cut to @al by the caller (DSP0286 5.2). A Message
 * or Secured Message reply must fit in @al (DSP0286 5.5.2); a longer one
 * fails the endpoint.
 */
uint16_t femu_spdm_nvme_recv(FemuCtrl *n, uint16_t spsp, uint32_t al,
                             const uint8_t **data, uint32_t *len)
{
    FemuSpdm *s = n->spdm;
    uint16_t st;

    *data = NULL;
    *len = 0;
    if (!s || s->failed) {
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    if (!femu_spdm_sto_recv(s, spsp, al, &st, len, femu_spdm_deadline(s)) ||
        (!st && femu_spdm_op_msg(spsp) && *len > al)) {
        femu_spdm_fail(s);
        *len = 0;
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    *data = s->buf;
    return st;
}

bool femu_spdm_read_config(FemuCtrl *n, uint32_t addr, int len,
                           uint32_t *val)
{
    return n->spdm && n->spdm->doe &&
           pcie_doe_read_config(n->spdm->doe, addr, len, val);
}

void femu_spdm_write_config(FemuCtrl *n, uint32_t addr, uint32_t val,
                            int len)
{
    if (n->spdm && n->spdm->doe) {
        pcie_doe_write_config(n->spdm->doe, addr, val, len);
    }
}
