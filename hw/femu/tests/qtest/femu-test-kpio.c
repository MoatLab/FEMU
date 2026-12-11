/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * TCG Key Per I/O (kpio=on) on a NoSSD namespace: the host flow of the
 * TCG application note through Security Send and Receive, then I/O with
 * key tags.
 *
 *   Admin SP (SID)  --> Activate the KPIO SP
 *   KPIO SP (Admin1) --> KeyTagAllocation row 0: Managed, tags, allowed KEK
 *   Protocol 03h     --> KMIP Import: KEK1 plaintext, MEK pairs wrapped
 *   I/O              --> CETYPE 1h (CDW12 19:16), KEYTAG (CDW13 15:0)
 */

#include "qemu/osdep.h"
#include <glib/gstdio.h>
#include "femu-test.h"
#include "hw/femu/femu-kmip.h"
#include "hw/femu/tests/unit/kpio-an-vectors.h"

#define KQ_ADMINSP      0x0000020500000001ull
#define KQ_KPIOSP       0x0000020500000003ull
#define KQ_SID          0x0000000900000006ull
#define KQ_ADMIN1       0x0000000900010001ull
#define KQ_ACTIVATE     0x0000000600000203ull
#define KQ_SET          0x0000000600000017ull
#define KQ_KTA(r)       (0x0000120100000001ull + (r))
#define KQ_KEK(r)       (0x0000120200010001ull + (r))
#define KQ_KTA_MANAGED  4
#define KQ_KTA_COUNT    5
#define KQ_KTA_KEKS     6
#define KQ_COMID_KMIP   0x0801
#define KQ_KEK1_UID     "c51a6ce0-e11c-4320-80c2-f1f270d2368e"
/* Invalid Key Tag (Base 2.3 Figure 102); the QEMU header lacks it */
#define NVME_INVALID_KEY_TAG 0x0025

/*
 * The MSID PIN is "FEMU-MSID-" and the serial of the device line. Each
 * test has its own serial, so qos starts a new QEMU for it.
 */
static const char *kq_msid = "FEMU-MSID-kpio";

/* one MEK half of an Import: the AN shape, wrapped by KEK1 */
typedef struct KqHalf {
    char uid[40];
    uint32_t ns;
    uint32_t tag;
    uint32_t link;              /* 10Ah Previous, 10Bh Next */
    const char *linked;
    uint8_t wrapped[40];
} KqHalf;

/* Set column @col of @obj to the UID list @u */
static uint8_t kq_set_uids(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                           uint32_t tsn, uint64_t obj, int col,
                           const uint64_t *u, int nu)
{
    FemuTb t = { .n = 0 };
    int i;

    femu_tb_call(&t, obj, KQ_SET);
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 1;
    t.b[t.n++] = 0xF0;
    t.b[t.n++] = 0xF2;
    femu_tb_u(&t, col);
    t.b[t.n++] = 0xF0;
    for (i = 0; i < nu; i++) {
        femu_tb_uid(&t, u[i]);
    }
    t.b[t.n++] = 0xF1;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF1;
    t.b[t.n++] = 0xF3;
    return femu_opal_run(c, qts, buf, &t, tsn);
}

/* Set one uint column of KeyTagAllocation row 0 */
static uint8_t kq_kta(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                      uint32_t tsn, int col, uint64_t v)
{
    const int cols[] = { col, -1 };

    return femu_opal_lset(c, qts, buf, tsn, KQ_KTA(0), cols, &v);
}

/* an open Admin1 session to the KPIO SP */
static uint32_t kq_admin1(FemuCtrlState *c, QTestState *qts, uint64_t buf)
{
    uint32_t tsn = 0;

    g_assert_cmpuint(femu_opal_open(c, qts, buf, KQ_KPIOSP, KQ_ADMIN1,
                                    kq_msid, &tsn), ==, 0);
    return tsn;
}

/*
 * Activate the KPIO SP, then give namespace 1 Managed True, @tags key
 * tags and KEK1 as its only allowed KEK.
 */
static void kq_own(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                   int tags)
{
    const uint64_t kek1 = KQ_KEK(0);
    FemuTb t = { .n = 0 };
    uint32_t tsn = 0;

    g_assert_cmpuint(femu_opal_open(c, qts, buf, KQ_ADMINSP, KQ_SID,
                                    kq_msid, &tsn), ==, 0);
    femu_tb_call(&t, KQ_KPIOSP, KQ_ACTIVATE);
    g_assert_cmpuint(femu_opal_run(c, qts, buf, &t, tsn), ==, 0);
    femu_opal_eos(c, qts, buf, tsn);

    /* the count and the KEK list take a Set only on a managed row */
    tsn = kq_admin1(c, qts, buf);
    g_assert_cmpuint(kq_kta(c, qts, buf, tsn, KQ_KTA_MANAGED, 1), ==, 0);
    g_assert_cmpuint(kq_kta(c, qts, buf, tsn, KQ_KTA_COUNT, tags), ==, 0);
    g_assert_cmpuint(kq_set_uids(c, qts, buf, tsn, KQ_KTA(0), KQ_KTA_KEKS,
                                 &kek1, 1), ==, 0);
    femu_opal_eos(c, qts, buf, tsn);
}

/*
 * One Protocol 03h exchange: Send @n bytes of KMIP on ComID 0801h, then
 * Receive the response. Gives the Result Reason of each Batch Item in
 * @rs (0: success) and returns the item count.
 */
static int kq_xchg(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                   const uint8_t *msg, uint32_t n, uint32_t *rs)
{
    static FemuKmipMsg m;
    uint8_t p[2048] = { 0 };
    uint32_t len;
    int k;
    int b;

    g_assert_cmpuint(n + 20, <=, sizeof(p));
    p[4] = KQ_COMID_KMIP >> 8;
    p[5] = KQ_COMID_KMIP & 0xff;
    stl_be_p(p + 16, n);
    memcpy(p + 20, msg, n);
    qtest_memwrite(qts, buf, p, n + 20);
    g_assert_cmphex(femu_sec(c, true, 3, KQ_COMID_KMIP, buf, n + 20), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, buf, 0, sizeof(p));
    g_assert_cmphex(femu_sec(c, false, 3, KQ_COMID_KMIP, buf, sizeof(p)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    len = femu_be32(p + 16);
    g_assert_cmpuint(len, >, 0);
    g_assert_cmpuint(len + 20, <=, sizeof(p));
    g_assert_cmpint(femu_kmip_parse(&m, p + 20, len), ==, FEMU_KMIP_OK);
    for (k = 0; (b = femu_kmip_child(&m, 0, FEMU_KMIP_T_BATCH_ITEM, k)) >= 0;
         k++) {
        uint32_t st;

        g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, b,
                                    FEMU_KMIP_T_RESULT_STATUS, 0),
                                    FEMU_KMIP_ENUM, &st));
        rs[k] = 0;
        if (st) {
            g_assert_true(femu_kmip_u32(&m, femu_kmip_child(&m, b,
                                        FEMU_KMIP_T_RESULT_REASON, 0),
                                        FEMU_KMIP_ENUM, &rs[k]));
        }
    }
    return k;
}

static void kq_attr(FemuKmipEnc *e, const char *name)
{
    femu_kmip_open(e, FEMU_KMIP_T_ATTRIBUTE);
    femu_kmip_put_text(e, FEMU_KMIP_T_VENDOR_ID, "TCG-SWG", 7);
    femu_kmip_put_text(e, FEMU_KMIP_T_ATTR_NAME, name, strlen(name));
}

/* one Import Batch Item for MEK half @h */
static void kq_half(FemuKmipEnc *e, int id, const KqHalf *h)
{
    uint8_t idb = id;

    femu_kmip_open(e, FEMU_KMIP_T_BATCH_ITEM);
    femu_kmip_put_enum(e, FEMU_KMIP_T_OPERATION, 0x2A);
    femu_kmip_put_bytes(e, FEMU_KMIP_T_BATCH_ITEM_ID, &idb, 1);
    femu_kmip_open(e, FEMU_KMIP_T_REQ_PAYLOAD);
    femu_kmip_put_text(e, FEMU_KMIP_T_UNIQUE_ID, h->uid, strlen(h->uid));
    femu_kmip_put_enum(e, FEMU_KMIP_T_OBJECT_TYPE, 2);
    femu_kmip_open(e, FEMU_KMIP_T_ATTRIBUTES);
    femu_kmip_open(e, FEMU_KMIP_T_CRYPTO_PARAMS);
    femu_kmip_put_enum(e, FEMU_KMIP_T_KEY_ROLE, 0x03);
    femu_kmip_put_enum(e, FEMU_KMIP_T_CRYPTO_ALG, 3);
    femu_kmip_put_int(e, FEMU_KMIP_T_CRYPTO_LEN, 256);
    femu_kmip_close(e);
    kq_attr(e, "NamespaceID");
    femu_kmip_put_int(e, FEMU_KMIP_T_ATTR_VALUE, h->ns);
    femu_kmip_close(e);
    kq_attr(e, "KeyTag");
    femu_kmip_put_int(e, FEMU_KMIP_T_ATTR_VALUE, h->tag);
    femu_kmip_close(e);
    femu_kmip_open(e, FEMU_KMIP_T_LINK);
    femu_kmip_put_enum(e, FEMU_KMIP_T_LINK_TYPE, h->link);
    femu_kmip_put_text(e, FEMU_KMIP_T_LINKED_ID, h->linked,
                       strlen(h->linked));
    femu_kmip_close(e);
    femu_kmip_close(e);
    femu_kmip_open(e, FEMU_KMIP_T_SYMMETRIC_KEY);
    femu_kmip_open(e, FEMU_KMIP_T_KEY_BLOCK);
    femu_kmip_put_enum(e, FEMU_KMIP_T_KEY_FORMAT, 1);
    femu_kmip_put_bytes(e, FEMU_KMIP_T_KEY_VALUE, h->wrapped, 40);
    femu_kmip_open(e, FEMU_KMIP_T_KEY_WRAP_DATA);
    femu_kmip_put_enum(e, FEMU_KMIP_T_WRAP_METHOD, 1);
    femu_kmip_open(e, FEMU_KMIP_T_ENC_KEY_INFO);
    femu_kmip_put_text(e, FEMU_KMIP_T_UNIQUE_ID, KQ_KEK1_UID,
                       strlen(KQ_KEK1_UID));
    femu_kmip_open(e, FEMU_KMIP_T_CRYPTO_PARAMS);
    femu_kmip_put_enum(e, FEMU_KMIP_T_CRYPTO_ALG, 3);
    femu_kmip_put_enum(e, FEMU_KMIP_T_BLOCK_MODE, 0x0D);
    femu_kmip_close(e);
    femu_kmip_close(e);
    femu_kmip_close(e);
    femu_kmip_close(e);
    femu_kmip_close(e);
    femu_kmip_close(e);
    femu_kmip_close(e);
}

/*
 * Import the MEK @seed into tag @tag of namespace @ns: two halves, each
 * 32 bytes from @seed, wrapped by KEK1 (bytes 00h to 1Fh). Returns the
 * Result Reason of the pair, 0 on success.
 */
static uint32_t kq_mek(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                       uint32_t ns, uint32_t tag, uint8_t seed)
{
    uint8_t kek[32];
    uint8_t key[32];
    uint8_t msg[2048];
    uint32_t rs[2] = { 0, 0 };
    KqHalf h[2];
    FemuKmipEnc e;
    int i;
    int j;

    for (i = 0; i < 32; i++) {
        kek[i] = i;
    }
    for (i = 0; i < 2; i++) {
        h[i] = (KqHalf) { .ns = ns, .tag = tag };
        snprintf(h[i].uid, sizeof(h[i].uid), "mek-%02x-%u-%u-%d", seed, ns,
                 tag, i);
        for (j = 0; j < 32; j++) {
            key[j] = seed * 0x3B + i * 0x71 + j;
        }
        g_assert_true(femu_aes_kw_wrap(kek, 32, key, 32, h[i].wrapped));
    }
    h[0].link = 0x10B;
    h[0].linked = h[1].uid;
    h[1].link = 0x10A;
    h[1].linked = h[0].uid;

    femu_kmip_enc_init(&e, msg, sizeof(msg) - 20);
    femu_kmip_open(&e, FEMU_KMIP_T_REQ_MESSAGE);
    femu_kmip_open(&e, FEMU_KMIP_T_REQ_HEADER);
    femu_kmip_open(&e, FEMU_KMIP_T_PROTO_VERSION);
    femu_kmip_put_int(&e, FEMU_KMIP_T_PROTO_MAJOR, 2);
    femu_kmip_put_int(&e, FEMU_KMIP_T_PROTO_MINOR, 1);
    femu_kmip_close(&e);
    femu_kmip_put_int(&e, FEMU_KMIP_T_BATCH_COUNT, 2);
    femu_kmip_close(&e);
    kq_half(&e, 1, &h[0]);
    kq_half(&e, 2, &h[1]);
    femu_kmip_close(&e);
    g_assert_false(e.overflow);
    g_assert_cmpint(kq_xchg(c, qts, buf, msg, e.len, rs), ==, 2);
    g_assert_cmphex(rs[0], ==, rs[1]);
    return rs[0];
}

/* KEK1 as plaintext into row 1 (AN 3.4.2.2) */
static void kq_kek1(FemuCtrlState *c, QTestState *qts, uint64_t buf)
{
    uint32_t rs[1];

    g_assert_cmpint(kq_xchg(c, qts, buf, an_kek_plain_req,
                            sizeof(an_kek_plain_req), rs), ==, 1);
    g_assert_cmphex(rs[0], ==, 0);
}

/*
 * One 4 KiB I/O on namespace 1 with CETYPE @cetype and KEYTAG @tag.
 * Returns the full status (SC, SCT and DNR).
 */
static uint16_t kq_io_ns(FemuCtrlState *c, uint32_t nsid, uint8_t opc,
                         uint64_t slba, uint64_t data, uint8_t cetype,
                         uint16_t tag)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = opc;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(data);
    cmd.cdw10 = cpu_to_le32((uint32_t)slba);
    cmd.cdw11 = cpu_to_le32((uint32_t)(slba >> 32));
    cmd.cdw12 = cpu_to_le32((FEMU_DATA_SIZE / 512 - 1) |
                            (uint32_t)(cetype & 0xf) << 16);
    if (cetype) {
        cmd.cdw13 = cpu_to_le32(tag);
    }
    femu_io(c, &cmd);
    return femu_io_status & 0xc7ff;
}

static uint16_t kq_io(FemuCtrlState *c, uint8_t opc, uint64_t slba,
                      uint64_t data, uint8_t cetype, uint16_t tag)
{
    return kq_io_ns(c, 1, opc, slba, data, cetype, tag);
}

/*
 * @nlb blocks of @opc at @slba with CETYPE 1h and @tag. @cmd may hold a
 * data pointer already. Returns the full status (SC, SCT and DNR).
 */
static uint16_t kq_cmd(FemuCtrlState *c, NvmeCmd *cmd, uint8_t opc,
                       uint64_t slba, uint32_t nlb, uint16_t tag)
{
    cmd->opcode = opc;
    cmd->nsid = cpu_to_le32(1);
    cmd->cdw10 = cpu_to_le32((uint32_t)slba);
    cmd->cdw11 = cpu_to_le32((uint32_t)(slba >> 32));
    cmd->cdw12 = cpu_to_le32((nlb - 1) | 1u << 16);
    cmd->cdw13 = cpu_to_le32(tag);
    femu_io(c, cmd);
    return femu_io_status & 0xc7ff;
}

/* Write Zeroes of 4 KiB at @slba with @tag, Deallocate when @deac */
static uint16_t kq_wz(FemuCtrlState *c, uint64_t slba, uint16_t tag,
                      bool deac)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_CMD_WRITE_ZEROES;
    cmd.nsid = cpu_to_le32(1);
    cmd.cdw10 = cpu_to_le32((uint32_t)slba);
    cmd.cdw12 = cpu_to_le32((FEMU_DATA_SIZE / 512 - 1) | 1u << 16 |
                            (deac ? 1u << 25 : 0));
    cmd.cdw13 = cpu_to_le32(tag);
    femu_io(c, &cmd);
    return femu_io_status & 0xc7ff;
}

/*
 * Clear Single MEK (@code 3) or Clear All MEKs (@code 4) on namespace
 * @nsid (KPIO SSC 3.2.4, 3.2.5). Returns the payload status.
 */
static uint32_t kq_clear(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                         uint32_t code, uint32_t nsid, uint16_t tag)
{
    NvmeCmd cmd = { 0 };
    uint8_t m[32] = { 0 };

    stl_be_p(m, (uint32_t)KQ_COMID_KMIP << 16);
    stl_be_p(m + 4, code);
    m[8] = tag >> 8;
    m[9] = tag;
    qtest_memwrite(qts, buf, m, 16);
    cmd.opcode = 0x81;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(2u << 24 | (uint32_t)KQ_COMID_KMIP << 8);
    cmd.cdw11 = cpu_to_le32(16);
    g_assert_cmphex(femu_admin(c, &cmd), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0, sizeof(m));
    g_assert_cmphex(femu_sec(c, false, 2, KQ_COMID_KMIP, buf, sizeof(m)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, m, sizeof(m));
    g_assert_cmpuint(femu_be32(m + 4), ==, code);
    g_assert_cmpuint((m[10] << 8) | m[11], ==, 4);
    return femu_be32(m + 12);
}

/* write 4 KiB of @v at @slba with @tag */
static void kq_fill(FemuCtrlState *c, QTestState *qts, uint64_t io,
                    uint64_t slba, uint16_t tag, uint8_t v)
{
    qtest_memset(qts, io, v, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io(c, NVME_CMD_WRITE, slba, io, 1, tag), ==, 0);
}

/* read 4 KiB at @slba with @tag into @got */
static void kq_get(FemuCtrlState *c, QTestState *qts, uint64_t io,
                   uint64_t slba, uint16_t tag, uint8_t *got)
{
    qtest_memset(qts, io, 0x5A, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io(c, NVME_CMD_READ, slba, io, 1, tag), ==, 0);
    qtest_memread(qts, io, got, FEMU_DATA_SIZE);
}

static bool kq_all(const uint8_t *p, uint8_t v)
{
    for (int i = 0; i < FEMU_DATA_SIZE; i++) {
        if (p[i] != v) {
            return false;
        }
    }
    return true;
}

/*
 * The host flow (matrix H1, H2, H5, H6): own, KEK1, an MEK in tag 1,
 * write, read with the right tag and another, Clear, then the same MEK
 * again gives the old bytes back.
 */
void femu_test_kpio_flow(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint8_t a[FEMU_DATA_SIZE];
    uint8_t b[FEMU_DATA_SIZE];

    kq_msid = "FEMU-MSID-kpio";
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    kq_own(&c, qts, buf, 4);
    kq_kek1(&c, qts, buf);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 2, 0x22), ==, 0);

    kq_fill(&c, qts, io, 64, 1, 0xA5);
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0xA5));
    /* another key: other bytes, the same on each read */
    kq_get(&c, qts, io, 64, 2, a);
    g_assert_false(kq_all(a, 0xA5));
    kq_get(&c, qts, io, 64, 2, b);
    g_assert_cmpmem(a, sizeof(a), b, sizeof(b));

    /* Clear Single MEK: the tag is empty, the data stays */
    g_assert_cmpuint(kq_clear(&c, qts, buf, 3, 1, 1), ==, 0);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    /* the same MEK in another tag reads the old bytes */
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 3, 0x11), ==, 0);
    kq_get(&c, qts, io, 64, 3, a);
    g_assert_true(kq_all(a, 0xA5));
    /* Clear All MEKs empties every tag */
    g_assert_cmpuint(kq_clear(&c, qts, buf, 4, 1, 0), ==, 0);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 1, 3), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 1, 2), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
}

/*
 * Set Managed of KeyTagAllocation row 0 to @v inside a transaction, then
 * end it with @et (0: commit, 1: abort). @io runs between the two.
 */
static void kq_managed_txn(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                           uint64_t v, uint8_t et,
                           void (*io)(FemuCtrlState *, QTestState *,
                                      uint64_t),
                           uint64_t io_buf)
{
    FemuTb t = { .n = 0 };
    uint8_t r[2048];
    uint32_t tsn = kq_admin1(c, qts, buf);

    t.b[t.n++] = 0xFB;
    t.b[t.n++] = 0;
    femu_tb_call(&t, KQ_KTA(0), KQ_SET);
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 1;
    t.b[t.n++] = 0xF0;
    t.b[t.n++] = 0xF2;
    femu_tb_u(&t, KQ_KTA_MANAGED);
    femu_tb_u(&t, v);
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF1;
    t.b[t.n++] = 0xF3;
    g_assert_cmpuint(femu_opal_run(c, qts, buf, &t, tsn), ==, 0);
    io(c, qts, io_buf);
    t.n = 0;
    t.b[t.n++] = 0xFC;
    t.b[t.n++] = et;
    g_assert_cmpuint(femu_opal_xfer(c, qts, buf, &t, tsn, r), ==, 2);
    g_assert_cmphex(r[56], ==, 0xFC);
    g_assert_cmphex(r[57], ==, et);
    femu_opal_eos(c, qts, buf, tsn);
}

/* the committed view still says managed: tags only */
static void kq_still_managed(FemuCtrlState *c, QTestState *qts, uint64_t io)
{
    g_assert_cmphex(kq_io(c, NVME_CMD_WRITE, 256, io, 0, 0), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_io(c, NVME_CMD_WRITE, 256, io, 1, 1), ==, 0);
}

/* the Identify Key Per I/O fields (matrix F1 to F3) */
static void kq_id(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                  uint8_t ns81, uint8_t ns15, uint16_t maxkt)
{
    g_assert_cmphex(femu_identify(c, 0, 1, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readb(qts, buf + 358), ==, 0x1);
    g_assert_cmphex(femu_identify(c, 0, 6, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readb(qts, buf + 16), ==, 0x1);
    g_assert_cmphex(femu_identify(c, 1, 0, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readb(qts, buf + 81), ==, ns81);
    g_assert_cmphex(qtest_readl(qts, buf + 84), ==, 0);
    g_assert_cmphex(femu_identify(c, 1, 8, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readb(qts, buf + 15), ==, ns15);
    g_assert_cmphex(qtest_readw(qts, buf + 16), ==, maxkt);
}

/*
 * The command rules (matrix G, H): tag checks, the opcodes KPIO takes
 * away, Compare, Verify, Write Zeroes and Format.
 */
void femu_test_kpio_rules(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint8_t a[FEMU_DATA_SIZE];
    NvmeCmd cmd = { 0 };

    kq_msid = "FEMU-MSID-kpio-r";
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    /* not managed yet: CETYPE 0 only */
    kq_id(&c, qts, buf, 0x2, 0x2, 0);
    qtest_memset(qts, io, 0x3C, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 8, io, 0, 0), ==, 0);
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 8, io, 1, 0), ==,
                    NVME_INVALID_FIELD | NVME_DNR);

    /* oncs=415 asks for Copy and Write Uncorrectable; kpio drops both */
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readw(qts, buf + 520) & 0x102, ==, 0);
    g_assert_cmphex(qtest_readw(qts, buf + 520) & 0x89, ==, 0x89);
    /* SANICAP: Block Erase only, without sanitize_ops */
    g_assert_cmphex(qtest_readl(qts, buf + 328), ==, 0x2);
    cmd.opcode = NVME_CMD_WRITE_UNCOR;
    cmd.nsid = cpu_to_le32(1);
    femu_io(&c, &cmd);
    g_assert_cmphex(femu_io_status & 0x7ff, ==, NVME_INVALID_OPCODE);
    /* the KPIO SP is Inactive, so a Block Erase runs (KPIO 5.9) */
    g_assert_cmphex(femu_sanitize(&c, 2), ==, 0);
    /* crypto_mbps sets CRYES: an unmanaged namespace takes SES 2h */
    g_assert_cmphex(femu_format_dw10(&c, 2u << 9), ==, 0);

    kq_own(&c, qts, buf, 4);
    kq_kek1(&c, qts, buf);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 2, 0x22), ==, 0);
    kq_id(&c, qts, buf, 0x3, 0x3, 3);

    /* CETYPE: 1h only; KEYTAG: below the count, with an MEK */
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 8, io, 0, 0), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 8, io, 2, 1), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 8, io, 0xf, 1), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 8, io, 1, 0), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 8, io, 1, 4), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_VERIFY, 8, io, 1, 3), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_VERIFY, 8, io, 1, 1), ==, 0);
    /* data of the time before Managed has key id 0: it reads as zeros */
    kq_get(&c, qts, io, 8, 1, a);
    g_assert_true(kq_all(a, 0));

    /* Compare: no data to the host; the other key does not match */
    kq_fill(&c, qts, io, 64, 1, 0xA5);
    g_assert_cmphex(kq_io(&c, NVME_CMD_COMPARE, 64, io, 1, 1), ==, 0);
    qtest_memread(qts, io, a, sizeof(a));
    g_assert_true(kq_all(a, 0xA5));
    g_assert_cmphex(kq_io(&c, NVME_CMD_COMPARE, 64, io, 1, 2), ==,
                    NVME_CMP_FAILURE | NVME_DNR);
    qtest_memread(qts, io, a, sizeof(a));
    g_assert_true(kq_all(a, 0xA5));

    /* Write Zeroes keeps the key id; Deallocate clears it */
    g_assert_cmphex(kq_wz(&c, 64, 1, false), ==, 0);
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0));
    kq_get(&c, qts, io, 64, 2, a);
    g_assert_false(kq_all(a, 0));
    g_assert_cmphex(kq_wz(&c, 64, 1, true), ==, 0);
    kq_get(&c, qts, io, 64, 2, a);
    g_assert_true(kq_all(a, 0));
    g_assert_cmphex(kq_wz(&c, 64, 4, false), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    /* DSM sets key id 0: zeros with another key too (DULBE is off) */
    kq_fill(&c, qts, io, 64, 1, 0xA5);
    g_assert_cmphex(femu_dealloc_pages(&c, 64 / 8, 1, buf), ==, 0);
    kq_get(&c, qts, io, 64, 2, a);
    g_assert_true(kq_all(a, 0));

    /* Format: no cryptographic erase; a user data erase keeps the slots */
    kq_fill(&c, qts, io, 64, 2, 0x77);
    g_assert_cmphex(femu_format_dw10(&c, 2u << 9), ==, NVME_INVALID_FORMAT);
    kq_get(&c, qts, io, 64, 2, a);
    g_assert_true(kq_all(a, 0x77));
    g_assert_cmphex(femu_format_dw10(&c, 1u << 9), ==, 0);
    /* key id 0 after the Format: zeros with each key */
    kq_get(&c, qts, io, 64, 2, a);
    g_assert_true(kq_all(a, 0));
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0));
    kq_fill(&c, qts, io, 64, 2, 0x78);
    kq_get(&c, qts, io, 64, 2, a);
    g_assert_true(kq_all(a, 0x78));
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_false(kq_all(a, 0x78));
}

/* Security Receive of Namespace Level 0 (ComID 0002h) for @nsid */
static uint16_t kq_nsl0(FemuCtrlState *c, uint32_t nsid, uint64_t buf,
                        uint32_t len)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = 0x82;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(1u << 24 | 0x0002u << 8);
    cmd.cdw11 = cpu_to_le32(len);
    return femu_admin(c, &cmd) & 0xc7ff;
}

/* Security Send or Receive at ComID 0002h with a raw PRP 1 and length */
static uint16_t kq_nsl0_raw(FemuCtrlState *c, bool send, uint32_t nsid,
                            uint64_t prp1, uint64_t prp2, uint32_t len)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = send ? 0x81 : 0x82;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(prp1);
    cmd.dptr.prp2 = cpu_to_le64(prp2);
    cmd.cdw10 = cpu_to_le32(1u << 24 | 0x0002u << 8);
    cmd.cdw11 = cpu_to_le32(len);
    return femu_admin(c, &cmd) & 0xc7ff;
}

/* descriptor 040Ah of namespace 1: Managed and NumberOfKeyTags */
static void kq_nsl0_is(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                       uint8_t managed, uint16_t ntags)
{
    uint8_t d[80];

    qtest_memset(qts, buf, 0xa5, sizeof(d));
    g_assert_cmphex(kq_nsl0(c, 1, buf, sizeof(d)), ==, 0);
    qtest_memread(qts, buf, d, sizeof(d));
    g_assert_cmphex(femu_be32(d), ==, 0x4c);
    g_assert_cmphex(femu_be32(d + 4), ==, 1);
    g_assert_cmphex(d[48] << 8 | d[49], ==, 0x040a);
    g_assert_cmphex(d[50], ==, 0x10);
    g_assert_cmphex(d[51], ==, 0x1c);
    g_assert_cmphex(d[52], ==, managed);
    g_assert_cmphex(d[53] << 8 | d[54], ==, ntags);
    g_assert_cmphex(d[79], ==, 0);
}

/* bytes 4 and 5 of Level 0 descriptor 0402h (Block SID) */
static uint16_t kq_bsid(FemuCtrlState *c, QTestState *qts, uint64_t buf)
{
    uint8_t d[512];
    uint32_t end;

    qtest_memset(qts, buf, 0, sizeof(d));
    g_assert_cmphex(femu_sec(c, false, 1, 1, buf, sizeof(d)), ==, 0);
    qtest_memread(qts, buf, d, sizeof(d));
    end = MIN(femu_be32(d) + 4, sizeof(d));
    for (uint32_t i = 48; i + 6 <= end; i += 4 + d[i + 3]) {
        if ((d[i] << 8 | d[i + 1]) == 0x0402) {
            return d[i + 4] << 8 | d[i + 5];
        }
    }
    g_assert_not_reached();
}

/*
 * Namespace Level 0 over NVMe, then the reset rules (D 1.7): a controller
 * reset and a system reset keep the MEKs. A TCG power cycle clears them
 * and keeps Managed and the KEK, so the same MEK reads the old bytes.
 */
void femu_test_kpio_reset(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t big = guest_alloc(alloc, 17 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint8_t a[FEMU_DATA_SIZE];
    QDict *rsp;

    kq_msid = "FEMU-MSID-kpio-x";
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    /* NSID 0 and 2 are not allocated; FFFFFFFFh gets the header alone */
    g_assert_cmphex(kq_nsl0(&c, 0, buf, 80), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_nsl0(&c, 2, buf, 80), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    /* transport edges: length 0, above the 64 KiB cap, a bad PRP */
    g_assert_cmphex(kq_nsl0_raw(&c, false, 1, buf, 0, 0), ==, 0);
    g_assert_cmphex(kq_nsl0_raw(&c, false, 2, buf, 0, 0), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_nsl0_raw(&c, true, 1, buf, 0, 0), ==, 0);
    /* a valid PRP list of 17 pages: only the 64 KiB cap refuses it */
    g_assert_cmphex(big & 4095, ==, 0);
    for (int i = 1; i <= 16; i++) {
        qtest_writeq(qts, list + 8 * (i - 1), big + 4096ull * i);
    }
    g_assert_cmphex(kq_nsl0_raw(&c, true, 1, big, list, 65536), ==, 0);
    g_assert_cmphex(kq_nsl0_raw(&c, true, 1, big, list, 65537), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_nsl0_raw(&c, false, 1, big, list, 65537), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_nsl0_raw(&c, false, 1, 0xffffffff00000000ull, 0, 512),
                    ==, NVME_DATA_TRAS_ERROR | NVME_DNR);
    g_assert_cmphex(kq_nsl0_raw(&c, true, 1, 0xffffffff00000000ull, 0, 512),
                    ==, NVME_DATA_TRAS_ERROR | NVME_DNR);
    qtest_memset(qts, buf, 0xa5, 80);
    g_assert_cmphex(kq_nsl0(&c, 0xffffffff, buf, 80), ==, 0);
    qtest_memread(qts, buf, a, 80);
    g_assert_cmphex(femu_be32(a), ==, 0x2c);
    g_assert_cmphex(a[48], ==, 0);
    kq_nsl0_is(&c, qts, buf, 0, 8);
    /* a Send to ComID 0002h is taken and dropped */
    g_assert_cmphex(femu_sec(&c, true, 1, 2, buf, 64) & 0xc7ff, ==, 0);

    kq_own(&c, qts, buf, 4);
    kq_nsl0_is(&c, qts, buf, 1, 4);
    kq_kek1(&c, qts, buf);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    kq_fill(&c, qts, io, 64, 1, 0x5C);

    /* Block SID with the Hardware Reset flag (Clear Events bit 0) */
    qtest_memset(qts, buf, 0, 512);
    qtest_memwrite(qts, buf, (uint8_t[]){ 0x01 }, 1);
    g_assert_cmphex(femu_sec(&c, true, 2, 0x0005, buf, 512), ==, 0);
    g_assert_cmphex(kq_bsid(&c, qts, buf) & 0x0201, ==, 0x0201);

    /* controller reset: CC.EN to 0, then to 1; Block SID stays */
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0x5C));
    g_assert_cmphex(kq_bsid(&c, qts, buf) & 0x0201, ==, 0x0201);

    /* system reset: the hardware reset of the TPer clears Block SID */
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    qtest_qmp_assert_success(qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(qts, "RESET");
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0x5C));
    g_assert_cmphex(kq_bsid(&c, qts, buf) & 0x0201, ==, 0);

    /* TCG power cycle: no MEK, the data and Managed stay */
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/kpx',"
                    "'property':'x-opal-power-cycle','value':true}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    qtest_memset(qts, io, 0x77, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    qtest_memread(qts, io, a, sizeof(a));
    g_assert_true(kq_all(a, 0x77));
    kq_nsl0_is(&c, qts, buf, 1, 4);
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 256, io, 0, 0), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0x5C));
}

/* kpio refuses the configurations it does not support yet */
void femu_test_kpio_refused(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'kpio':true", NULL },
        { "'kpio':true,'x-opal':true", "kpio does not work with x-opal" },
        { "'kpio':true,'kpio_tags':0", "kpio_tags" },
        { "'kpio':true,'kpio_tags':1025", "kpio_tags" },
        { "'kpio':true,'femu_mode':1", "a mode other than NoSSD" },
        { "'kpio':true,'fused_cw':true", "fused_cw" },
        { "'kpio':true,'streams':true,'streams.max':4", "streams" },
        /* one KPIO row per namespace: up to 4, each NoSSD */
        { "'kpio':true,'namespaces':5", "more than 4 namespaces" },
        { "'kpio':true,'namespaces':2,'namespace_modes':'nossd,nossd'",
          NULL },
        { "'kpio':true,'namespaces':2,'namespace_modes':'nossd,bbssd'",
          "a mode other than NoSSD" },
        { "'kpio':true,'namespaces':2,'namespace_modes':'bbssd,nossd'",
          "a mode other than NoSSD" },
        { "'kpio':true,'ns_mgmt':true", "ns_mgmt" },
        /* the NoSSD rule and their own checks refuse these first */
        { "'kpio':true,'power_loss':true", "power_loss requires bbssd" },
        { "'kpio':true,'durable_at_done':true",
          "durable_at_done needs power_loss" },
        { "'kpio':true,'sanitize_ns':true", "sanitize_ns needs sanitize_ops" },
        /* Sanitize works; it fails only while the KPIO SP is owned */
        { "'kpio':true,'sanitize_ops':true,'sanitize_ns':true", NULL },
        { "'x-opal':true,'namespace_modes':'nossd'",
          "x-opal does not work with namespace_modes" },
        { "'kpio':true,'x-opal-mpa':true", "x-opal-mpa needs x-opal" },
        { "'kpio':true,'ns_wp':true", "ns_wp" },
        { "'x-opal':true,'persist_file':'/nonexistent/x-opal.img'",
          "x-opal does not work with persist_file" },
        { "'kpio':true,'pi':true", "metadata or protection information" },
        { "'kpio':true,'meta':8,'mc':2",
          "metadata or protection information" },
        /* mem_limit counts 8 bytes of key id for each of 4096 blocks */
        { "'kpio':true,'mem_limit':2098152",
          ": 33792 more bytes for namespace bitmaps and metadata" },
        { "'mem_limit':2098152",
          ": 1024 more bytes for namespace bitmaps and metadata" },
        /* no 32 GiB cap: the backend take refuses before any allocation */
        { "'kpio':true,'devsz_mb':32769,'mem_limit':1",
          ": 34360786944 more bytes for memory backend" },
        /* fdpsub: a subsystem of the femu-tests command line */
        { "'kpio':true,'subsys':'fdpsub'", "kpio does not work with FDP" },
    };

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = NULL;
        const char *size;
        QDict *rsp;

        /* 2 MiB unless the case sets its own size */
        size = "'devsz_mb':2,";
        if (strstr(cases[i].opts, "devsz_mb")) {
            size = "";
        }
        cmd = g_strdup_printf("{'execute':'device_add','arguments':{"
                              "'driver':'femu','id':'kpr%d','addr':'%x',"
                              "%s%s}}", i, 5 + i, size, cases[i].opts);
        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        if (!cases[i].msg) {
            g_assert_false(qdict_haskey(rsp, "error"));
        } else {
            const char *desc;

            g_assert_true(qdict_haskey(rsp, "error"));
            desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
            g_test_message("%s: %s", cases[i].opts, desc);
            g_assert_nonnull(strstr(desc, cases[i].msg));
            /* x-opal has a refusal of its own, which names no CXL */
            if (strstr(cases[i].opts, "x-opal")) {
                g_assert_null(strstr(desc, "CXL"));
            }
        }
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/* an SGL of two data blocks of @len bytes each, at @data1 and @data2 */
static void kq_sgl2(FemuCtrlState *c, NvmeCmd *cmd, uint64_t list,
                    uint64_t data1, uint64_t data2, uint32_t len)
{
    NvmeSglDescriptor d[2] = { { 0 } };
    NvmeSglDescriptor seg = { 0 };

    d[0].addr = cpu_to_le64(data1);
    d[0].len = cpu_to_le32(len);
    d[1].addr = cpu_to_le64(data2);
    d[1].len = cpu_to_le32(len);
    qtest_memwrite(c->pdev->bus->qts, list, d, sizeof(d));
    seg.addr = cpu_to_le64(list);
    seg.len = cpu_to_le32(sizeof(d));
    seg.type = NVME_SGL_DESCR_TYPE_LAST_SEGMENT << 4;
    cmd->flags = 1 << 6;
    memcpy(&cmd->dptr.sgl, &seg, sizeof(seg));
}

/*
 * The status of a 4 KiB Write through an SGL of two 4 KiB data blocks.
 * The second block is past the transfer: Read and Write take the SGL
 * length exactly, so it fails.
 */
static uint16_t kq_long_sgl(FemuCtrlState *c, uint64_t list, uint64_t io,
                            uint8_t cetype)
{
    NvmeCmd cmd = { 0 };

    kq_sgl2(c, &cmd, list, io, io + FEMU_DATA_SIZE, FEMU_DATA_SIZE);
    if (!cetype) {
        cmd.opcode = NVME_CMD_WRITE;
        cmd.nsid = cpu_to_le32(1);
        cmd.cdw10 = cpu_to_le32(320);
        cmd.cdw12 = cpu_to_le32(FEMU_DATA_SIZE / 512 - 1);
        femu_io(c, &cmd);
        return femu_io_status & 0xc7ff;
    }
    return kq_cmd(c, &cmd, NVME_CMD_WRITE, 320, FEMU_DATA_SIZE / 512, 1);
}

/*
 * The key state across the Managed changes, the DMA rules and the
 * commands that clear key ids (matrix G, H and I): removal on each
 * Managed change, a staged Managed in a transaction, DSM, Write Zeroes
 * with another key, Verify and Write Zeroes above MDTS, DULBE, and SGLs.
 */
void femu_test_kpio_state(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, 2 * FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 64);
    uint8_t a[FEMU_DATA_SIZE];
    NvmeCmd cmd = { 0 };
    uint16_t long0;
    uint32_t big = 65536;

    kq_msid = "FEMU-MSID-kpio-s";
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, NVME_ERROR_RECOVERY, false,
                                             1, 1 << 16, NULL)), ==, 0);

    /* not managed: plain data, and the plain answer to a long SGL */
    qtest_memset(qts, io, 0x3C, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 8, io, 0, 0), ==, 0);
    long0 = kq_long_sgl(&c, list, io, 0);
    g_assert_cmphex(long0, ==, NVME_DATA_SGL_LEN_INVALID | NVME_DNR);

    /* Managed True removes the data: the block is deallocated (DULBE) */
    kq_own(&c, qts, buf, 4);
    kq_kek1(&c, qts, buf);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 2, 0x22), ==, 0);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 8, io, 1, 1), ==,
                    NVME_DULB | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_VERIFY, 8, io, 1, 1), ==,
                    NVME_DULB | NVME_DNR);

    /* a managed long SGL fails as the plain one does */
    g_assert_cmphex(kq_long_sgl(&c, list, io, 1), ==, long0);

    /* a Write whose second SGL block fails keeps the old bytes and key */
    kq_fill(&c, qts, io, 192, 1, 0x55);
    qtest_memset(qts, io, 0x66, FEMU_DATA_SIZE);
    memset(&cmd, 0, sizeof(cmd));
    kq_sgl2(&c, &cmd, list, io, 0xfffffff000ull, 2048);
    g_assert_cmphex(kq_cmd(&c, &cmd, NVME_CMD_WRITE, 192,
                           FEMU_DATA_SIZE / 512, 2), !=, 0);
    kq_get(&c, qts, io, 192, 1, a);
    g_assert_true(kq_all(a, 0x55));

    /* DSM deallocates: key id 0, no data */
    kq_fill(&c, qts, io, 64, 1, 0xA5);
    g_assert_cmphex(femu_dealloc_pages(&c, 64 / 8, 1, buf), ==, 0);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 1, 2), ==,
                    NVME_DULB | NVME_DNR);

    /* Write Zeroes takes the key id of its own tag */
    kq_fill(&c, qts, io, 128, 1, 0xA5);
    g_assert_cmphex(kq_wz(&c, 128, 2, false), ==, 0);
    kq_get(&c, qts, io, 128, 2, a);
    g_assert_true(kq_all(a, 0));
    kq_get(&c, qts, io, 128, 1, a);
    g_assert_false(kq_all(a, 0));

    /* Write Zeroes and Verify above MDTS (4 MiB) keep their own limits */
    memset(&cmd, 0, sizeof(cmd));
    g_assert_cmphex(kq_cmd(&c, &cmd, NVME_CMD_WRITE_ZEROES, 4096, big, 1),
                    ==, 0);
    memset(&cmd, 0, sizeof(cmd));
    g_assert_cmphex(kq_cmd(&c, &cmd, NVME_CMD_VERIFY, 4096, big, 1), ==, 0);
    memset(&cmd, 0, sizeof(cmd));
    g_assert_cmphex(kq_cmd(&c, &cmd, NVME_CMD_VERIFY, 4096, big, 3), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);

    /* a staged Managed False changes nothing until the commit */
    kq_managed_txn(&c, qts, buf, 0, 1, kq_still_managed, io);
    kq_still_managed(&c, qts, io);
    kq_fill(&c, qts, io, 64, 2, 0x77);
    kq_managed_txn(&c, qts, buf, 0, 0, kq_still_managed, io);

    /* Managed False removes the data again: plain reads see DULBE */
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 1, 2), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 0, 0), ==,
                    NVME_DULB | NVME_DNR);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 256, io, 0, 0), ==,
                    NVME_DULB | NVME_DNR);
}

/* the resident size of the QEMU process */
static uint64_t kq_rss_kb(QTestState *qts)
{
    g_autofree char *path = g_strdup_printf("/proc/%d/status", qtest_pid(qts));
    g_autofree char *text = NULL;
    const char *line;

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    line = strstr(text, "VmRSS:");
    g_assert_nonnull(line);
    return g_ascii_strtoull(line + strlen("VmRSS:"), NULL, 10);
}

/*
 * A 40 GiB namespace, past the old 32 GiB limit: I/O at the first block,
 * at the 32 GiB point and at the last 4 KiB. Managed keys zero the whole
 * namespace, so QEMU touches about 40 GiB. It runs only with
 * FEMU_TEST_BIG=1, on a host with that much free memory.
 */
void femu_test_kpio_big(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t nsze;
    uint64_t lba[3];
    uint8_t a[FEMU_DATA_SIZE];

    kq_msid = "FEMU-MSID-kpio-b";
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 1, 0, 0, buf), ==, 0);
    nsze = qtest_readq(qts, buf);
    g_assert_cmpuint(nsze, ==, 40960ull << 11);
    lba[0] = 0;
    lba[1] = 1ull << 26;
    lba[2] = nsze - FEMU_DATA_SIZE / 512;

    kq_own(&c, qts, buf, 4);
    kq_kek1(&c, qts, buf);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 2, 0x22), ==, 0);
    for (int i = 0; i < 3; i++) {
        kq_fill(&c, qts, io, lba[i], 1, 0x40 + i);
    }
    for (int i = 0; i < 3; i++) {
        kq_get(&c, qts, io, lba[i], 1, a);
        g_assert_true(kq_all(a, 0x40 + i));
        kq_get(&c, qts, io, lba[i], 2, a);
        g_assert_false(kq_all(a, 0x40 + i));
    }
    /* one block past the end */
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, nsze, io, 1, 1), ==,
                    NVME_LBA_RANGE | NVME_DNR);
    /* Format, user data erase: key id 0 everywhere, so each key reads 0 */
    g_assert_cmphex(femu_format_dw10(&c, 1u << 9), ==, 0);
    for (int i = 0; i < 3; i++) {
        kq_get(&c, qts, io, lba[i], 1, a);
        g_assert_true(kq_all(a, 0));
        kq_get(&c, qts, io, lba[i], 2, a);
        g_assert_true(kq_all(a, 0));
    }
    g_test_message("kpio-big rss %" PRIu64 " KiB", kq_rss_kb(qts));
}

#define KQ_KPOL         0x0000120300000001ull
#define KQ_KPOL_IFL_EN  6
#define KQ_KPOL_IFL     7

/* hot-add kpio device @id at slot 5 with @extra, and enable it */
static QPCIDevice *kq_ckpt_dev(QTestState *qts, QPCIBus *bus,
                               FemuCtrlState *c, QGuestAllocator *alloc,
                               const char *id, const char *extra)
{
    QPCIDevice *pdev;

    femu_ckpt_add(qts, id, 5, extra);
    pdev = qpci_device_find(bus, QPCI_DEVFN(5, 0));
    memset(c, 0, sizeof(*c));
    femu_enable(c, pdev, alloc);
    femu_create_io_queues(c);
    return pdev;
}

static void kq_ckpt_del(QTestState *qts, FemuCtrlState *c, QPCIDevice *pdev,
                        const char *id)
{
    femu_disable(c);
    femu_queue_free(c, &c->io);
    qpci_unplug_acpi_device_test(qts, id, 5);
    g_free(pdev);
}

/* device_add at slot 6 with @extra fails with @msg in its error */
static void kq_ckpt_refused(QTestState *qts, const char *extra,
                            const char *msg)
{
    g_autofree char *err = femu_ckpt_try_add(qts, "kpio-bad", 6, extra);

    g_assert_nonnull(err);
    g_test_message("%s: %s", extra, err);
    g_assert_nonnull(strstr(err, msg));
}

/* Set KPIOPolicies column @col to @v as KPIO Admin1 */
static void kq_pol(FemuCtrlState *c, QTestState *qts, uint64_t buf, int col,
                   uint64_t v)
{
    const int cols[] = { col, -1 };
    uint32_t tsn = kq_admin1(c, qts, buf);

    g_assert_cmpuint(femu_opal_lset(c, qts, buf, tsn, KQ_KPOL, cols, &v),
                     ==, 0);
    femu_opal_eos(c, qts, buf, tsn);
}

/*
 * persist_file keeps the KPIO SP tables, the KEK and the key id of each
 * block; a load is a Power Cycle (KPIO 2.2.3.1, 2.2.4):
 *   save: owned, KEK1, an MEK in tag 1, LBA 64 written, interface lock
 *         enabled with LockOnReset {Power Cycle} but not locked
 *   load: tag 1 empty, the interface locked; Admin1 unlocks it; the same
 *         MEK in tag 1 reads the old bytes, another MEK does not
 * Then a file goes only to a device of the same kind and config.
 */
void femu_test_kpio_persist(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QPCIBus *bus = femu->dev.bus;
    g_autofree char *dir = g_dir_make_tmp("femu-kpio-XXXXXX", NULL);
    g_autofree char *f = g_build_filename(dir, "kpio.img", NULL);
    g_autofree char *plain = g_build_filename(dir, "plain.img", NULL);
    g_autofree char *dev = g_strdup_printf(
        ",'kpio':true,'kpio_tags':8,'serial':'kpio-p','persist_file':'%s'",
        f);
    g_autofree char *mis = NULL;
    g_autofree char *xerr = NULL;
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint8_t a[FEMU_DATA_SIZE];
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;

    kq_msid = "FEMU-MSID-kpio-p";
    pdev = kq_ckpt_dev(qts, bus, &c, alloc, "kpio-a", dev);
    kq_own(&c, qts, buf, 4);
    kq_kek1(&c, qts, buf);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    kq_fill(&c, qts, io, 64, 1, 0x41);
    kq_pol(&c, qts, buf, KQ_KPOL_IFL_EN, 1);
    g_assert_null(femu_save_data(qts, "kpio-a", f));
    /* a save is no reset: the live device keeps its slot and lock */
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0x41));
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 2, 0x22), ==, 0);
    kq_ckpt_del(qts, &c, pdev, "kpio-a");

    pdev = kq_ckpt_dev(qts, bus, &c, alloc, "kpio-b", dev);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    /* the Power Cycle locked the key injection interface */
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), !=, 0);
    kq_pol(&c, qts, buf, KQ_KPOL_IFL, 0);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0x41));
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 2, 0x22), ==, 0);
    kq_get(&c, qts, io, 64, 2, a);
    g_assert_false(kq_all(a, 0x41));
    /* Managed is kept: a write without a key tag is refused */
    kq_still_managed(&c, qts, io);
    kq_ckpt_del(qts, &c, pdev, "kpio-b");

    /* a file goes only to a device of the same kind and config */
    mis = g_strdup_printf(",'persist_file':'%s'", f);
    kq_ckpt_refused(qts, mis, "has Key Per I/O state");
    g_free(mis);
    mis = g_strdup_printf(",'kpio':true,'kpio_tags':4,'serial':'kpio-p',"
                          "'persist_file':'%s'", f);
    kq_ckpt_refused(qts, mis, "other key tags");
    g_free(mis);
    mis = g_strdup_printf(",'kpio':true,'kpio_tags':8,'serial':'kpio-q',"
                          "'persist_file':'%s'", f);
    kq_ckpt_refused(qts, mis, "another serial");
    g_free(mis);
    femu_ckpt_add(qts, "plain", 5, "");
    g_assert_null(femu_save_data(qts, "plain", plain));
    qpci_unplug_acpi_device_test(qts, "plain", 5);
    mis = g_strdup_printf(",'kpio':true,'kpio_tags':8,'serial':'kpio-p',"
                          "'persist_file':'%s'", plain);
    kq_ckpt_refused(qts, mis, "has no Key Per I/O state");
    /* x-opal state is not kept, so no x-opal checkpoint either */
    femu_ckpt_add(qts, "xopal", 5, ",'x-opal':true");
    xerr = femu_save_data(qts, "xopal", plain);
    g_assert_nonnull(strstr(xerr ?: "", "x-opal"));
    qpci_unplug_acpi_device_test(qts, "xopal", 5);

    g_unlink(f);
    g_unlink(plain);
    g_rmdir(dir);
    qos_invalidate_command_line();
}

/* Sanitize (84h) or Sanitize Namespace (8Ch) with @dw10; the full status */
static uint16_t kq_sanitize(FemuCtrlState *c, uint8_t opc, uint32_t dw10)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = opc;
    cmd.nsid = cpu_to_le32(opc == FEMU_ADM_SANITIZE_NS ? 1 : 0);
    cmd.cdw10 = cpu_to_le32(dw10);
    return femu_admin(c, &cmd);
}

/*
 * KPIO SSC 5.9 choice b: Sanitize is supported, and fails with Access
 * Denied while the KPIO SP is owned (SIIS 10.1.4, Table 25).
 *   SP Inactive: a block erase runs and the data reads as zeros
 *   SP owned:    block erase, crypto erase and Sanitize Namespace each
 *                fail with 86h and DNR, and the keyed data stays
 */
void femu_test_kpio_sanitize(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint8_t a[FEMU_DATA_SIZE];
    NvmeIdCtrl id;
    uint32_t tsn;

    kq_msid = "FEMU-MSID-kpio-z";
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, 0);
    qtest_memread(qts, buf, &id, sizeof(id));
    g_assert_cmphex(le32_to_cpu(id.sanicap), !=, 0);

    /* Inactive: the sanitize runs */
    qtest_memset(qts, io, 0x37, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io(&c, NVME_CMD_WRITE, 64, io, 0, 0), ==, 0);
    g_assert_cmphex(kq_sanitize(&c, FEMU_ADM_SANITIZE, 0x2), ==, 0);
    g_assert_cmphex(femu_sstat(&c, buf, NULL) & 7, ==, 1);
    qtest_memset(qts, io, 0x5A, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io(&c, NVME_CMD_READ, 64, io, 0, 0), ==, 0);
    qtest_memread(qts, io, a, sizeof(a));
    g_assert_true(kq_all(a, 0));

    /* owned: every sanitize fails and changes nothing */
    kq_own(&c, qts, buf, 4);
    kq_kek1(&c, qts, buf);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    kq_fill(&c, qts, io, 64, 1, 0x41);
    g_assert_cmphex(kq_sanitize(&c, FEMU_ADM_SANITIZE, 0x2), ==,
                    NVME_ACCESS_DENIED | NVME_DNR);
    g_assert_cmphex(kq_sanitize(&c, FEMU_ADM_SANITIZE, 0x4), ==,
                    NVME_ACCESS_DENIED | NVME_DNR);
    g_assert_cmphex(kq_sanitize(&c, FEMU_ADM_SANITIZE_NS, 0x4), ==,
                    NVME_ACCESS_DENIED | NVME_DNR);
    /* Exit Failure Mode too: choice b has no SANACT exception */
    g_assert_cmphex(kq_sanitize(&c, FEMU_ADM_SANITIZE, 0x1), ==,
                    NVME_ACCESS_DENIED | NVME_DNR);
    g_assert_cmphex(kq_sanitize(&c, FEMU_ADM_SANITIZE_NS, 0x1), ==,
                    NVME_ACCESS_DENIED | NVME_DNR);
    kq_get(&c, qts, io, 64, 1, a);
    g_assert_true(kq_all(a, 0x41));
    /* the SP owns the device, not the namespace: Managed False refuses too */
    tsn = kq_admin1(&c, qts, buf);
    g_assert_cmpuint(kq_kta(&c, qts, buf, tsn, KQ_KTA_MANAGED, 0), ==, 0);
    femu_opal_eos(&c, qts, buf, tsn);
    g_assert_cmphex(kq_sanitize(&c, FEMU_ADM_SANITIZE, 0x2), ==,
                    NVME_ACCESS_DENIED | NVME_DNR);
    g_assert_cmphex(kq_sanitize(&c, FEMU_ADM_SANITIZE_NS, 0x4), ==,
                    NVME_ACCESS_DENIED | NVME_DNR);
    /* SANICAP still reports Sanitize */
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, 0);
    qtest_memread(qts, buf, &id, sizeof(id));
    g_assert_cmphex(le32_to_cpu(id.sanicap), !=, 0);
    qos_invalidate_command_line();
}

/* 4 KiB of @v at @slba of namespace @nsid with @tag */
static void kq_fill_ns(FemuCtrlState *c, QTestState *qts, uint64_t io,
                       uint32_t nsid, uint64_t slba, uint16_t tag, uint8_t v)
{
    qtest_memset(qts, io, v, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io_ns(c, nsid, NVME_CMD_WRITE, slba, io, 1, tag), ==,
                    0);
}

/* true when 4 KiB at @slba of @nsid, read with @tag, is all @v */
static bool kq_is_ns(FemuCtrlState *c, QTestState *qts, uint64_t io,
                     uint32_t nsid, uint64_t slba, uint16_t tag, uint8_t v)
{
    uint8_t a[FEMU_DATA_SIZE];

    qtest_memset(qts, io, 0x5A, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io_ns(c, nsid, NVME_CMD_READ, slba, io, 1, tag), ==,
                    0);
    qtest_memread(qts, io, a, sizeof(a));
    return kq_all(a, v);
}

/* KPIOS of Identify Namespace (byte 81) and of CNS 08h (byte 15) */
static uint8_t kq_kpios(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                        uint32_t nsid, uint16_t *maxkt)
{
    uint8_t a;

    g_assert_cmphex(femu_identify(c, nsid, 0, 0, buf), ==, 0);
    a = qtest_readb(qts, buf + 81);
    g_assert_cmphex(femu_identify(c, nsid, 8, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readb(qts, buf + 15), ==, a);
    *maxkt = qtest_readw(qts, buf + 16);
    return a;
}

/* Managed @m, then @tags key tags and KEK1, on KPIO row @row */
static void kq_row(FemuCtrlState *c, QTestState *qts, uint64_t buf, int row,
                   bool m, int tags)
{
    const uint64_t kek1 = KQ_KEK(0);
    const int cm[] = { KQ_KTA_MANAGED, -1 };
    const int cc[] = { KQ_KTA_COUNT, -1 };
    uint64_t v = m;
    uint64_t t = tags;
    uint32_t tsn = kq_admin1(c, qts, buf);

    g_assert_cmpuint(femu_opal_lset(c, qts, buf, tsn, KQ_KTA(row), cm, &v),
                     ==, 0);
    if (m) {
        g_assert_cmpuint(femu_opal_lset(c, qts, buf, tsn, KQ_KTA(row), cc,
                                        &t), ==, 0);
        g_assert_cmpuint(kq_set_uids(c, qts, buf, tsn, KQ_KTA(row),
                                     KQ_KTA_KEKS, &kek1, 1), ==, 0);
    }
    femu_opal_eos(c, qts, buf, tsn);
}

/* Format NVM of @nsid with SES @ses, LBA format 0; the full status */
static uint16_t kq_format(FemuCtrlState *c, uint32_t nsid, uint32_t ses)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_FORMAT_NVM;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.cdw10 = cpu_to_le32(ses << 9);
    return femu_admin(c, &cmd);
}

/*
 * Two namespaces, one KPIO row each (KPIO 4.3.5.2), kpio_tags=4:
 *   row 0 Managed with 4 tags, row 1 Managed with 2 (a total of 8)
 *   each namespace keeps its own MEKs, data, Managed and MAXKT
 *   a Managed change and a Clear touch their own namespace only
 *   Format SES 2h: refused on a Managed target, broadcast included
 */
void femu_test_kpio_multi(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint16_t mk;

    kq_msid = "FEMU-MSID-kpio-m";
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(kq_kpios(&c, qts, buf, 2, &mk), ==, 0x2);

    /* row 0 only: NS 1 is Managed, NS 2 is not */
    kq_own(&c, qts, buf, 4);
    kq_kek1(&c, qts, buf);
    g_assert_cmphex(kq_kpios(&c, qts, buf, 1, &mk), ==, 0x3);
    g_assert_cmphex(mk, ==, 3);
    g_assert_cmphex(kq_kpios(&c, qts, buf, 2, &mk), ==, 0x2);
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    kq_fill_ns(&c, qts, io, 1, 64, 1, 0x41);
    qtest_memset(qts, io, 0x22, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io_ns(&c, 2, NVME_CMD_WRITE, 64, io, 0, 0), ==, 0);

    /* row 1 Managed: NS 2 loses its data, NS 1 keeps its own */
    kq_row(&c, qts, buf, 1, true, 2);
    g_assert_cmphex(kq_kpios(&c, qts, buf, 2, &mk), ==, 0x3);
    g_assert_cmphex(mk, ==, 1);
    g_assert_true(kq_is_ns(&c, qts, io, 1, 64, 1, 0x41));
    g_assert_cmphex(kq_mek(&c, qts, buf, 2, 1, 0x22), ==, 0);
    g_assert_true(kq_is_ns(&c, qts, io, 2, 64, 1, 0));
    kq_fill_ns(&c, qts, io, 2, 64, 1, 0x42);
    g_assert_true(kq_is_ns(&c, qts, io, 1, 64, 1, 0x41));
    g_assert_true(kq_is_ns(&c, qts, io, 2, 64, 1, 0x42));
    /* each row has its own count (MAXKT above): tag 3 exists in NS 1 */
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 3, 0x33), ==, 0);

    /* Clear MEK of NS 1 tag 1: NS 2 tag 1 still reads */
    g_assert_cmpuint(kq_clear(&c, qts, buf, 3, 1, 1), ==, 0);
    g_assert_cmphex(kq_io_ns(&c, 1, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_true(kq_is_ns(&c, qts, io, 2, 64, 1, 0x42));
    g_assert_cmphex(kq_mek(&c, qts, buf, 1, 1, 0x11), ==, 0);
    g_assert_true(kq_is_ns(&c, qts, io, 1, 64, 1, 0x41));

    /* Format SES 2h: any Managed target refuses it, before any change */
    g_assert_cmphex(kq_format(&c, NVME_NSID_BROADCAST, 2), ==,
                    NVME_INVALID_FORMAT | NVME_DNR);
    kq_row(&c, qts, buf, 1, false, 0);
    g_assert_true(kq_is_ns(&c, qts, io, 1, 64, 1, 0x41));
    g_assert_cmphex(kq_format(&c, NVME_NSID_BROADCAST, 2), ==,
                    NVME_INVALID_FORMAT | NVME_DNR);
    g_assert_cmphex(kq_format(&c, 2, 2), ==, 0);
    g_assert_cmphex(kq_format(&c, 1, 2), ==,
                    NVME_INVALID_FORMAT | NVME_DNR);
    g_assert_true(kq_is_ns(&c, qts, io, 1, 64, 1, 0x41));
    qos_invalidate_command_line();
}

/*
 * Key Per I/O in a femu-subsys with ns_mgmt=off: each controller has
 * namespaces of its own, so each keeps a TPer of its own.
 *   A (the main controller) and B (hot-plugged) join kpsub
 *   ownership, a KEK and a MEK on A leave the SP of B Inactive
 *   B takes ownership with its own MSID; tag 1 on each reads its own data
 */
void femu_test_kpio_subsys(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QPCIBus *bus = femu->dev.bus;
    FemuCtrlState a = { 0 };
    FemuCtrlState b;
    QPCIDevice *pdev;
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint16_t mk;

    kq_msid = "FEMU-MSID-kpio-s";
    femu_enable(&a, &femu->dev, alloc);
    femu_create_io_queues(&a);
    kq_own(&a, qts, buf, 4);
    kq_kek1(&a, qts, buf);
    g_assert_cmphex(kq_mek(&a, qts, buf, 1, 1, 0x11), ==, 0);
    kq_fill_ns(&a, qts, io, 1, 64, 1, 0x41);
    g_assert_cmphex(kq_kpios(&a, qts, buf, 1, &mk), ==, 0x3);

    pdev = kq_ckpt_dev(qts, bus, &b, alloc, "kpio-sb",
                       ",'kpio':true,'kpio_tags':4,'serial':'kpio-t',"
                       "'subsys':'kpsub'");
    /* B has a TPer of its own: Inactive, so its namespace is not Managed */
    g_assert_cmphex(kq_kpios(&b, qts, buf, 1, &mk), ==, 0x2);
    g_assert_cmphex(kq_io_ns(&b, 1, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    kq_msid = "FEMU-MSID-kpio-t";
    kq_own(&b, qts, buf, 4);
    kq_kek1(&b, qts, buf);
    g_assert_cmphex(kq_mek(&b, qts, buf, 1, 1, 0x22), ==, 0);
    kq_fill_ns(&b, qts, io, 1, 64, 1, 0x42);
    g_assert_true(kq_is_ns(&b, qts, io, 1, 64, 1, 0x42));
    g_assert_true(kq_is_ns(&a, qts, io, 1, 64, 1, 0x41));
    /* a Clear on B leaves the MEK of A */
    g_assert_cmpuint(kq_clear(&b, qts, buf, 3, 1, 1), ==, 0);
    g_assert_cmphex(kq_io_ns(&b, 1, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_true(kq_is_ns(&a, qts, io, 1, 64, 1, 0x41));
    kq_ckpt_del(qts, &b, pdev, "kpio-sb");
    g_assert_true(kq_is_ns(&a, qts, io, 1, 64, 1, 0x41));

    kq_msid = "FEMU-MSID-kpio";
    qos_invalidate_command_line();
}

/* hot-plug a kpio controller at @slot and enable it */
static QPCIDevice *kq_sh_dev(QTestState *qts, QPCIBus *bus, FemuCtrlState *c,
                             QGuestAllocator *alloc, const char *id, int slot,
                             const char *extra)
{
    QPCIDevice *pdev;

    femu_ckpt_add(qts, id, slot, extra);
    pdev = qpci_device_find(bus, QPCI_DEVFN(slot, 0));
    memset(c, 0, sizeof(*c));
    femu_enable(c, pdev, alloc);
    femu_create_io_queues(c);
    return pdev;
}

static void kq_sh_del(QTestState *qts, FemuCtrlState *c, QPCIDevice *pdev,
                      const char *id, int slot)
{
    femu_disable(c);
    femu_queue_free(c, &c->io);
    qpci_unplug_acpi_device_test(qts, id, slot);
    g_free(pdev);
}

/* an admin command with only an opcode and NSID; the full status */
static uint16_t kq_op(FemuCtrlState *c, uint8_t opc, uint32_t nsid)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = opc;
    cmd.nsid = cpu_to_le32(nsid);
    return femu_admin(c, &cmd);
}

/* true when 4 KiB at @slba of @nsid, read with no key tag, is all @v */
static bool kq_plain_is(FemuCtrlState *c, QTestState *qts, uint64_t io,
                        uint32_t nsid, uint64_t slba, uint8_t v)
{
    uint8_t a[FEMU_DATA_SIZE];

    qtest_memset(qts, io, 0x5A, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io_ns(c, nsid, NVME_CMD_READ, slba, io, 0, 0), ==,
                    0);
    qtest_memread(qts, io, a, sizeof(a));
    return kq_all(a, v);
}

/* read 4 KiB at @slba of NS 1 with @tag, into a buffer filled with @fill */
static void kq_read_over(FemuCtrlState *c, QTestState *qts, uint64_t io,
                         uint64_t slba, uint16_t tag, uint8_t fill,
                         uint8_t *out)
{
    qtest_memset(qts, io, fill, FEMU_DATA_SIZE);
    g_assert_cmphex(kq_io_ns(c, 1, NVME_CMD_READ, slba, io, 1, tag), ==, 0);
    qtest_memread(qts, io, out, FEMU_DATA_SIZE);
}

/* true when 4 KiB of the CXL window at the byte of @lba are all @v */
static bool kq_cxl_is(QTestState *qts, uint64_t lba, uint32_t lba_size,
                      uint8_t v)
{
    uint8_t a[FEMU_DATA_SIZE];

    qtest_memread(qts, FEMU_CXL_WINDOW + lba * lba_size, a, sizeof(a));
    return kq_all(a, v);
}

/*
 * A kpio controller beside a femu-cxl-ssd and its linked controller: no
 * link, so each has its own backend. Key changes, a power cycle and a
 * Format stay on the kpio side; CXL.mem stores stay on the CXL side.
 *
 *   femu (kp, kpio, NoSSD)       femu (lnk) --cxl_ssd--> femu-cxl-ssd
 *   own backend                  the backend of the CXL medium
 */
void femu_test_kpio_cxl(void *obj, void *data, QGuestAllocator *alloc)
{
    QTestState *qts = qtest_init(
        "-machine q35,cxl=on -m 128M "
        "-device pxb-cxl,id=cxl.0,bus=pcie.0,bus_nr=52 "
        "-M cxl-fmw.0.targets.0=cxl.0,cxl-fmw.0.size=256M "
        "-device cxl-rp,id=rp0,bus=cxl.0,chassis=0,slot=0 "
        "-object memory-backend-ram,id=mem,size=256M "
        "-device femu-cxl-ssd,id=ssd,bus=rp0,volatile-memdev=mem "
        "-device femu,id=lnk,bus=pcie.0,addr=0x10,femu_mode=1,cxl_ssd=ssd "
        "-device femu,id=kp,bus=pcie.0,addr=0x11,femu_mode=2,devsz_mb=16,"
        "kpio=on,kpio_tags=4,serial=kpio-x");
    QGuestAllocator al;
    QPCIBus *bus;
    QPCIDevice *pl;
    QPCIDevice *pk;
    FemuCtrlState l = { 0 };
    FemuCtrlState k = { 0 };
    QDict *rsp;
    uint64_t buf;
    uint64_t io;
    uint8_t r1[FEMU_DATA_SIZE];
    uint8_t r2[FEMU_DATA_SIZE];

    pc_alloc_init(&al, qts, ALLOC_NO_FLAGS);
    bus = qpci_new_pc(qts, &al);
    pl = qpci_device_find(bus, QPCI_DEVFN(0x10, 0));
    pk = qpci_device_find(bus, QPCI_DEVFN(0x11, 0));
    g_assert_nonnull(pl);
    g_assert_nonnull(pk);
    femu_enable(&l, pl, &al);
    femu_create_io_queues(&l);
    femu_enable(&k, pk, &al);
    femu_create_io_queues(&k);
    femu_cxl_decode(qts);
    buf = guest_alloc(&al, 8192);
    io = guest_alloc(&al, FEMU_DATA_SIZE);

    /* the CXL medium, through its linked controller */
    qtest_memset(qts, io, 0xA7, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_rw(&l, NVME_CMD_WRITE, 64, io)), ==, 0);
    g_assert_true(kq_cxl_is(qts, 64, l.lba_size, 0xA7));

    kq_msid = "FEMU-MSID-kpio-x";
    kq_own(&k, qts, buf, 4);
    kq_kek1(&k, qts, buf);
    g_assert_cmphex(kq_mek(&k, qts, buf, 1, 1, 0x11), ==, 0);
    kq_fill_ns(&k, qts, io, 1, 64, 1, 0x41);
    g_assert_true(kq_is_ns(&k, qts, io, 1, 64, 1, 0x41));
    /* another MEK reads other data; an empty tag fails */
    g_assert_cmphex(kq_mek(&k, qts, buf, 1, 2, 0x22), ==, 0);
    kq_read_over(&k, qts, io, 64, 2, 0x00, r1);
    kq_read_over(&k, qts, io, 64, 2, 0xFF, r2);
    g_assert_cmpmem(r1, sizeof(r1), r2, sizeof(r2));
    g_assert_false(kq_all(r1, 0x41));
    g_assert_cmphex(kq_io_ns(&k, 1, NVME_CMD_READ, 64, io, 1, 3), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_true(kq_plain_is(&l, qts, io, 1, 64, 0xA7));

    /* Format: the kpio controller has it, the linked one does not */
    g_assert_cmphex(femu_identify(&k, 0, 1, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & NVME_OACS_FORMAT, ==,
                    NVME_OACS_FORMAT);
    g_assert_cmphex(femu_identify(&l, 0, 1, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & NVME_OACS_FORMAT, ==, 0);

    /* a power cycle of the kpio TPer leaves the CXL medium as it is */
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/kp',"
                    "'property':'x-opal-power-cycle','value':true}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    g_assert_cmphex(kq_io_ns(&k, 1, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_true(kq_plain_is(&l, qts, io, 1, 64, 0xA7));

    /* a CXL.mem store leaves the kpio data as it is */
    qtest_memset(qts, FEMU_CXL_WINDOW + 64 * l.lba_size, 0xB3,
                 FEMU_DATA_SIZE);
    g_assert_cmphex(kq_mek(&k, qts, buf, 1, 1, 0x11), ==, 0);
    g_assert_true(kq_is_ns(&k, qts, io, 1, 64, 1, 0x41));
    g_assert_true(kq_plain_is(&l, qts, io, 1, 64, 0xB3));

    /* a Format of the kpio namespace leaves the CXL medium as it is */
    g_assert_cmphex(kq_format(&k, 1, 1), ==, 0);
    g_assert_true(kq_is_ns(&k, qts, io, 1, 64, 1, 0x00));
    g_assert_true(kq_plain_is(&l, qts, io, 1, 64, 0xB3));
    g_assert_true(kq_cxl_is(qts, 64, l.lba_size, 0xB3));

    kq_msid = "FEMU-MSID-kpio";
    femu_disable(&k);
    femu_disable(&l);
    g_free(pk);
    g_free(pl);
    qpci_free_pc(bus);
    alloc_destroy(&al);
    qtest_quit(qts);
}

/*
 * Key Per I/O on shared namespaces (kpsh, ns_mgmt=on): one TPer, kept by
 * the storage object of the subsystem, serves every controller.
 *   A (the first, 2 namespaces) and B share keys, rows and data
 *   a power cycle through A stops B too, and clears the MEKs of both
 *   with A gone, a Managed change through B removes the data of NS 2
 *   with no controller left, a reset keeps the TPer; C then uses it
 *   no Namespace Management or Attachment; kpio settings must match
 */
void femu_test_kpio_shared(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QPCIBus *bus = femu->dev.bus;
    FemuCtrlState a;
    FemuCtrlState b;
    FemuCtrlState c;
    QPCIDevice *pa;
    QPCIDevice *pb;
    QPCIDevice *pc;
    QDict *rsp;
    char *err;
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint16_t mk;

    kq_msid = "FEMU-MSID-kpio-h";
    /* a first controller that PCI refuses takes its namespaces along */
    err = femu_ckpt_try_add(qts, "kpio-hx", 5,
                            ",'kpio':true,'kpio_tags':8,'subsys':'kpsh',"
                            "'romfile':'/nonexistent'");
    g_assert_nonnull(err);
    g_free(err);
    pa = kq_sh_dev(qts, bus, &a, alloc, "kpio-ha", 5,
                   ",'kpio':true,'kpio_tags':4,'serial':'kpio-h',"
                   "'namespaces':2,'subsys':'kpsh'");
    kq_own(&a, qts, buf, 4);
    kq_kek1(&a, qts, buf);
    g_assert_cmphex(kq_mek(&a, qts, buf, 1, 1, 0x11), ==, 0);
    kq_fill_ns(&a, qts, io, 1, 64, 1, 0x41);

    /* B sees both namespaces with no attach, and the keys of A */
    pb = kq_sh_dev(qts, bus, &b, alloc, "kpio-hb", 6,
                   ",'kpio':true,'kpio_tags':4,'namespaces':3,"
                   "'subsys':'kpsh'");
    g_assert_true(kq_is_ns(&b, qts, io, 1, 64, 1, 0x41));
    g_assert_cmphex(kq_kpios(&b, qts, buf, 1, &mk), ==, 0x3);
    g_assert_cmphex(kq_kpios(&b, qts, buf, 2, &mk), ==, 0x2);

    /* row 1 through B: A sees NS 2 Managed and reads its data */
    kq_row(&b, qts, buf, 1, true, 2);
    g_assert_cmphex(kq_mek(&b, qts, buf, 2, 1, 0x22), ==, 0);
    kq_fill_ns(&b, qts, io, 2, 64, 1, 0x42);
    g_assert_cmphex(kq_kpios(&a, qts, buf, 2, &mk), ==, 0x3);
    g_assert_cmphex(mk, ==, 1);
    g_assert_true(kq_is_ns(&a, qts, io, 2, 64, 1, 0x42));

    /* Clear MEK through B; A injects the same MEK again */
    g_assert_cmpuint(kq_clear(&b, qts, buf, 3, 1, 1), ==, 0);
    g_assert_cmphex(kq_io_ns(&a, 1, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_cmphex(kq_mek(&a, qts, buf, 1, 1, 0x11), ==, 0);
    g_assert_true(kq_is_ns(&b, qts, io, 1, 64, 1, 0x41));

    /* a power cycle through A, with B running: no MEK on either */
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/kpio-ha',"
                    "'property':'x-opal-power-cycle','value':true}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    g_assert_cmphex(kq_io_ns(&b, 1, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_cmphex(kq_io_ns(&a, 2, NVME_CMD_READ, 64, io, 1, 1), ==,
                    NVME_INVALID_KEY_TAG | NVME_DNR);
    g_assert_cmphex(kq_mek(&a, qts, buf, 1, 1, 0x11), ==, 0);
    g_assert_true(kq_is_ns(&b, qts, io, 1, 64, 1, 0x41));

    /* A, the first controller, goes; B removes the data of NS 2 */
    kq_sh_del(qts, &a, pa, "kpio-ha", 5);
    kq_row(&b, qts, buf, 1, false, 0);
    g_assert_cmphex(kq_kpios(&b, qts, buf, 2, &mk), ==, 0x2);
    g_assert_true(kq_plain_is(&b, qts, io, 2, 64, 0));
    g_assert_true(kq_is_ns(&b, qts, io, 1, 64, 1, 0x41));

    /*
     * No controller left: a hardware reset keeps the TPer and MEKs, and
     * ends the session that B left open (one session at a time).
     */
    kq_admin1(&b, qts, buf);
    kq_sh_del(qts, &b, pb, "kpio-hb", 6);
    qtest_qmp_assert_success(qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(qts, "RESET");
    pc = kq_sh_dev(qts, bus, &c, alloc, "kpio-hc", 5,
                   ",'kpio':true,'kpio_tags':4,'subsys':'kpsh'");
    femu_opal_eos(&c, qts, buf, kq_admin1(&c, qts, buf));
    g_assert_cmphex(kq_kpios(&c, qts, buf, 1, &mk), ==, 0x3);
    g_assert_true(kq_is_ns(&c, qts, io, 1, 64, 1, 0x41));

    /* the two fixed namespaces only: NN 2, no notices, no NSID 3 */
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, 0);
    g_assert_cmpuint(qtest_readl(qts, buf + 516), ==, 2);
    g_assert_cmphex(qtest_readl(qts, buf + 92) & 0x100, ==, 0);
    g_assert_cmphex(femu_identify(&c, NVME_NSID_BROADCAST, 0, 0, buf), ==,
                    NVME_INVALID_NSID);
    g_assert_cmphex(femu_identify(&c, 0, 9, 0, buf), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(kq_io_ns(&c, 3, NVME_CMD_READ, 64, io, 0, 0), ==,
                    NVME_INVALID_NSID | NVME_DNR);
    g_assert_cmphex(femu_changed_ns_log(&c, buf, false), ==,
                    NVME_INVALID_LOG_ID);

    /* no Namespace Management or Attachment: OACS bit 3 clear */
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, 0);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & 0x8, ==, 0);
    g_assert_cmphex(kq_op(&c, 0x0d, 0), ==, NVME_INVALID_OPCODE | NVME_DNR);
    g_assert_cmphex(kq_op(&c, 0x15, 1), ==, NVME_INVALID_OPCODE | NVME_DNR);

    /* every controller of the namespaces agrees on kpio, both ways */
    kq_ckpt_refused(qts, ",'subsys':'kpsh'", "kpio and kpio_tags must match");
    kq_ckpt_refused(qts, ",'kpio':true,'kpio_tags':8,'subsys':'kpsh'",
                    "kpio and kpio_tags must match");
    femu_ckpt_add(qts, "kpio-hp", 7, ",'subsys':'kpsh2'");
    kq_ckpt_refused(qts, ",'kpio':true,'subsys':'kpsh2'",
                    "kpio and kpio_tags must match");
    /* kpio_tags means nothing with kpio=off */
    femu_ckpt_add(qts, "kpio-hq", 6, ",'kpio_tags':8,'subsys':'kpsh2'");
    qpci_unplug_acpi_device_test(qts, "kpio-hq", 6);
    qpci_unplug_acpi_device_test(qts, "kpio-hp", 7);
    kq_sh_del(qts, &c, pc, "kpio-hc", 5);
    kq_msid = "FEMU-MSID-kpio";
    qos_invalidate_command_line();
}
