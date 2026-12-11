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

struct FemuSpdm {
    DOECap *doe;
    int fd;
    /* the guest sent SPDM traffic since the last GET_VERSION */
    bool dirty;
    /* a timeout or a bad frame: every later request fails */
    bool failed;
    uint32_t timeout_ms;
    uint32_t tx[FEMU_SPDM_MSG_MAX / sizeof(uint32_t)];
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

/**
 * femu_spdm_xfer - one NORMAL exchange with the responder
 * @s: the endpoint
 * @req: the request, @req_len bytes
 * @rsp_len: the reply length in s->buf on success
 *
 * One deadline covers the request and the whole reply. A reply with
 * another command or transport, or longer than s->buf, is a bad frame.
 * Any failure closes the socket and marks the endpoint failed.
 */
static bool femu_spdm_xfer(FemuSpdm *s, const void *req, uint32_t req_len,
                           uint32_t *rsp_len)
{
    int64_t deadline = g_get_monotonic_time() +
                       (int64_t)s->timeout_ms * 1000;
    uint32_t hdr[3] = {
        cpu_to_be32(SPDM_SOCKET_COMMAND_NORMAL),
        cpu_to_be32(SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE),
        cpu_to_be32(req_len),
    };
    uint32_t len;

    if (s->failed || s->fd < 0) {
        return false;
    }
    if (!femu_spdm_send_all(s->fd, hdr, sizeof(hdr), deadline) ||
        !femu_spdm_send_all(s->fd, req, req_len, deadline) ||
        !femu_spdm_recv_all(s->fd, hdr, sizeof(hdr), deadline)) {
        goto fail;
    }
    len = be32_to_cpu(hdr[2]);
    if (be32_to_cpu(hdr[0]) != SPDM_SOCKET_COMMAND_NORMAL ||
        be32_to_cpu(hdr[1]) != SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE ||
        len > sizeof(s->buf) ||
        !femu_spdm_recv_all(s->fd, s->buf, len, deadline)) {
        goto fail;
    }
    *rsp_len = len;
    return true;

fail:
    femu_spdm_fail(s);
    return false;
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

/*
 * SPDM 1.0 GET_VERSION in a CMA object. A libspdm responder resets its
 * context on it, so every session ends; the VERSION reply stays inside
 * FEMU. True when the reply is a VERSION response with its entries.
 */
static bool femu_spdm_get_version(FemuSpdm *s)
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
    /* VERSION: version, code 04h, 2 params, reserved, count, entries */
    if (!femu_spdm_doe_ok(s->buf, len) ||
        ((DOEHeader *)s->buf)->data_obj_type != PCI_SIG_DOE_CMA ||
        len < sizeof(DOEHeader) + 6 ||
        m[0] != 0x10 || m[1] != 0x04 || m[5] == 0 ||
        sizeof(DOEHeader) + 6 + 2u * m[5] > len) {
        femu_spdm_fail(s);
        return false;
    }
    s->dirty = false;
    return true;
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
    s->dirty = true;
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
    if (n->spdm_trans != SPDM_SOCKET_TRANSPORT_TYPE_PCI_DOE) {
        error_setg(errp, "spdm_trans supports only doe");
        return false;
    }
    if (!pci_bus_is_express(pci_get_bus(&n->parent_obj))) {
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
 * femu_spdm_init - connect to the responder and add the DOE capability
 * @n: the controller, with spdm_port set
 * @offset: the config space offset of the DOE capability
 * @errp: set on a failure
 *
 * The first GET_VERSION proves the peer speaks SPDM and starts it from
 * a known state. The two DOE mailboxes count against mem_limit.
 */
bool femu_spdm_init(FemuCtrl *n, uint16_t offset, Error **errp)
{
    FemuSpdm *s;

    if (!n->spdm_port) {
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
        g_free(s);
        return false;
    }
    if (!femu_spdm_get_version(s)) {
        error_setg(errp, "spdm_port: the peer at port %u gave no SPDM "
                   "VERSION reply", n->spdm_port);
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
    pcie_doe_fini(s->doe);
    g_free(s);
    n->spdm = NULL;
    femu_mem_release(&n->mem, FEMU_MEM_OTHER, FEMU_SPDM_MBOX_SIZE);
}

/**
 * femu_spdm_reset - a PCI function reset of the DOE state
 * @n: the controller
 *
 * The mailboxes, Ready, Error, Busy and the interrupt bits clear. After
 * guest traffic, a GET_VERSION ends the sessions in the responder; when
 * it fails, the endpoint stays failed.
 */
void femu_spdm_reset(FemuCtrl *n)
{
    FemuSpdm *s = n->spdm;
    DOECap *doe;

    if (!s) {
        return;
    }
    doe = s->doe;
    pcie_doe_write_config(doe, doe->offset + PCI_EXP_DOE_CTRL,
                          FIELD_DP32(0, PCI_DOE_CAP_CONTROL, DOE_ABORT, 1),
                          4);
    doe->ctrl.intr = false;
    doe->status.intr = false;
    doe->status.busy = false;
    if (s->dirty && !s->failed) {
        femu_spdm_get_version(s);
    }
}

bool femu_spdm_read_config(FemuCtrl *n, uint32_t addr, int len,
                           uint32_t *val)
{
    return n->spdm && pcie_doe_read_config(n->spdm->doe, addr, len, val);
}

void femu_spdm_write_config(FemuCtrl *n, uint32_t addr, uint32_t val,
                            int len)
{
    if (n->spdm) {
        pcie_doe_write_config(n->spdm->doe, addr, val, len);
    }
}
