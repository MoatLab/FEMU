/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * NVMe-MI over the in-band tunnel (nvme_mi=on): admin NVMe-MI Send (1Dh)
 * and NVMe-MI Receive (1Eh), NVMe-MI 2.1 section 4.3.
 *
 *   SQE: CDW10 header, CDW11 opcode, CDW12 NMD0, CDW13 NMD1, DPTR data
 *   CQE: NVMe status; DW0 = MI status (7:0) | response (31:8)
 *
 * The expected values are written out here, not taken from the device
 * code: PEL words, the CCSF bit map and the FRU checks.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "libqtest.h"
#include "libqos/pci-pc.h"
#include "libqos/malloc-pc.h"
#include "qobject/qdict.h"
#include "femu-test.h"

#define MI_NMH          0x0804          /* MT 4h, NMIMT 1h */
#define MI_NOWHERE      (1ULL << 40)    /* no guest RAM: DMA fails */

typedef struct MiRig {
    QTestState *qts;
    QGuestAllocator al;
    QPCIBus *bus;
    QPCIDevice *pdev[4];
    FemuCtrlState c[4];
    uint64_t buf;
} MiRig;

/*
 * Slot 4: mi0, nvme_mi=on with firmware slots. Slot 5: mioff, nvme_mi
 * off. Slots 6 and 7: ms0 and ms1, two controllers of one femu-subsys.
 */
static void mi_start_opts(MiRig *t, const char *opts)
{
    t->qts = qtest_initf(
        "-machine pc -m 256M "
        "-device femu,id=mi0,addr=04.0,femu_mode=1,devsz_mb=16,nvme_mi=on,"
        "fw_slots=3%s "
        "-device femu,id=mioff,addr=05.0,femu_mode=1,devsz_mb=16 "
        "-device femu-subsys,id=msub,nqn=msub "
        "-device femu,id=ms0,addr=06.0,femu_mode=1,devsz_mb=16,subsys=msub,"
        "nvme_mi=on "
        "-device femu,id=ms1,addr=07.0,femu_mode=1,devsz_mb=16,subsys=msub,"
        "nvme_mi=on", opts);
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

static void mi_start(MiRig *t)
{
    mi_start_opts(t, "");
}

static void mi_stop(MiRig *t)
{
    for (int i = 0; i < 4; i++) {
        femu_disable(&t->c[i]);
        g_free(t->pdev[i]);
    }
    qpci_free_pc(t->bus);
    alloc_destroy(&t->al);
    qtest_quit(t->qts);
}

/* one NVMe-MI Send or Receive; returns the NVMe status, DW0 in @dw0 */
static uint16_t mi_cmd_ex(FemuCtrlState *c, uint8_t opcode, uint8_t flags,
                          uint32_t nmh, uint32_t cdw11, uint32_t nmd0,
                          uint32_t nmd1, uint64_t prp1, uint32_t *dw0)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = opcode;
    cmd.flags = flags;
    cmd.dptr.prp1 = cpu_to_le64(prp1);
    cmd.dptr.prp2 = cpu_to_le64(prp1 + 4096);
    cmd.cdw10 = cpu_to_le32(nmh);
    cmd.cdw11 = cpu_to_le32(cdw11);
    cmd.cdw12 = cpu_to_le32(nmd0);
    cmd.cdw13 = cpu_to_le32(nmd1);
    *dw0 = 0xdeadbeef;
    return FEMU_SC(femu_admin_result(c, &cmd, dw0));
}

static uint16_t mi_recv(FemuCtrlState *c, uint8_t opc, uint32_t nmd0,
                        uint32_t nmd1, uint64_t buf, uint32_t *dw0)
{
    return mi_cmd_ex(c, 0x1e, 0, MI_NMH, opc, nmd0, nmd1, buf, dw0);
}

static uint16_t mi_send(FemuCtrlState *c, uint8_t opc, uint32_t nmd0,
                        uint32_t nmd1, uint32_t *dw0)
{
    return mi_cmd_ex(c, 0x1d, 0, MI_NMH, opc, nmd0, nmd1, 0, dw0);
}

/* MI 04h with the request byte and bit of the field it names */
static uint32_t mi_pel(uint32_t byte, uint32_t bit)
{
    return 0x04 | bit << 8 | byte << 16;
}

/* NVM Subsystem Health Status Poll: the 8 byte NSHDS into @d */
static void mi_nshds(MiRig *t, int i, bool cs, uint8_t *d)
{
    uint32_t dw0;

    g_assert_cmphex(mi_recv(&t->c[i], 0x01, 0, cs ? 1u << 31 : 0, t->buf,
                            &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0);
    qtest_memread(t->qts, t->buf, d, 8);
}

static uint16_t mi_ccs(MiRig *t, int i)
{
    uint8_t d[8];

    mi_nshds(t, i, false, d);
    return lduw_le_p(&d[4]);
}

/* Controller Health Status Poll with @nmd0/@nmd1; returns RENT */
static int mi_chsp(MiRig *t, int i, uint32_t nmd0, uint32_t nmd1,
                   uint8_t *d)
{
    uint32_t dw0;

    g_assert_cmphex(mi_recv(&t->c[i], 0x02, nmd0, nmd1, t->buf, &dw0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(dw0 & 0x00ffffff, ==, 0);
    if (dw0 >> 24) {
        qtest_memread(t->qts, t->buf, d, (dw0 >> 24) * 16);
    }
    return dw0 >> 24;
}

/* Report All, PCI functions, up to 255 entries, from controller 0 */
#define MI_ALL      (1u << 31 | 1u << 24 | 0xfe << 16)
#define MI_CCF      (1u << 31)

/*
 * mi-caps: with nvme_mi=on, Identify NVMSR is 01h with VWCI and MEC 0,
 * OACS bit 6 is set, log 05h lists 1Dh and 1Eh, and log 13h lists MI
 * opcodes 00h to 05h (03h with CSP bit 1). With nvme_mi off, all of them
 * are clear and 1Dh and 1Eh are Invalid Opcode.
 */
void femu_test_mi_caps(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    uint8_t d[4096];
    uint32_t dw0;

    mi_start(&t);
    for (int i = 0; i < 2; i++) {
        bool on = i == 0;

        g_assert_cmphex(femu_identify(&t.c[i], 0, 1, 0, t.buf), ==, 0);
        qtest_memread(t.qts, t.buf, d, 4096);
        g_assert_cmphex(d[253], ==, on);
        g_assert_cmphex(d[254], ==, 0);
        g_assert_cmphex(d[255], ==, 0);
        g_assert_cmphex(lduw_le_p(&d[256]) & (1 << 6), ==, on << 6);

        g_assert_cmphex(femu_get_log(&t.c[i], 0x05, t.buf, 4096, 0), ==, 0);
        qtest_memread(t.qts, t.buf, d, 4096);
        g_assert_cmphex(ldl_le_p(&d[0x1d * 4]), ==, on);
        g_assert_cmphex(ldl_le_p(&d[0x1e * 4]), ==, on);

        g_assert_cmphex(femu_get_log(&t.c[i], 0x13, t.buf, 4096, 0), ==, 0);
        qtest_memread(t.qts, t.buf, d, 4096);
        for (int opc = 0; opc < 1024; opc++) {
            uint32_t want = 0;

            if (on && opc <= 5) {
                want = opc == 3 ? 1 | 1u << 21 : 1;
            }
            g_assert_cmphex(ldl_le_p(&d[opc * 4]), ==, want);
        }
    }
    g_assert_cmphex(mi_recv(&t.c[1], 0x01, 0, 0, t.buf, &dw0), ==,
                    NVME_INVALID_OPCODE);
    g_assert_cmphex(mi_send(&t.c[1], 0x03, 2, 0, &dw0), ==,
                    NVME_INVALID_OPCODE);
    mi_stop(&t);
}

/*
 * mi-header: the first MI command is a Receive with no Send before it.
 * CSI and reserved bits are ignored. Each header fault gets MI 04h with
 * its PEL, in byte and bit order; Admin over MI (NMIMT 2h) is one of
 * them. An unknown opcode or one sent the wrong way gets MI 03h. An NVMe
 * error (PSDT, FUSE, a failed DMA) leaves DW0 0.
 */
void femu_test_mi_header(void *obj, void *data, QGuestAllocator *alloc)
{
    static const struct {
        uint32_t nmh;
        uint32_t dw0;
    } bad[] = {
        { 0x0805, 0x00000004 },                 /* MT 5h */
        { 0x0884, 0x00000704 },                 /* IC */
        { 0x1004, 0x00010304 },                 /* NMIMT 2h: admin */
        { 0x0004, 0x00010304 },                 /* NMIMT 0h */
        { 0x2004, 0x00010304 },                 /* NMIMT 4h: PCIe */
        { 0x8804, 0x00010704 },                 /* ROR */
        { 0x10804, 0x00020004 },                /* MEB */
        { 0x20804, 0x00020104 },                /* CIAP */
        { 0x30805, 0x00000004 },                /* MT before MEB, CIAP */
        { 0x31004, 0x00010304 },                /* NMIMT before MEB */
    };
    MiRig t = { 0 };
    FemuCtrlState *c;
    uint8_t d[8];
    uint32_t dw0;

    mi_start(&t);
    c = &t.c[0];
    mi_nshds(&t, 0, false, d);
    /* RNR, DF and P0LA; no warning; CCS bits 13:0 only */
    g_assert_cmphex(d[0], ==, 0x38);
    g_assert_cmphex(d[1], ==, 0xff);
    g_assert_cmphex(lduw_le_p(&d[4]) & 0xc008, ==, 0);

    /* CSI 1 and reserved bits of CDW10, CDW11 and NMD1 */
    g_assert_cmphex(mi_cmd_ex(c, 0x1e, 0, MI_NMH | 1 << 8 | 3 << 9 |
                              0xfffc0000, 0x00abcd01, 0, 0x7fffffff,
                              t.buf, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0);

    for (int i = 0; i < ARRAY_SIZE(bad); i++) {
        g_test_message("nmh %x", bad[i].nmh);
        g_assert_cmphex(mi_cmd_ex(c, 0x1e, 0, bad[i].nmh, 0x06, 0, 0, t.buf,
                                  &dw0), ==, NVME_SUCCESS);
        g_assert_cmphex(dw0, ==, bad[i].dw0);
    }

    /* opcodes: unknown, not taken yet, and the wrong direction */
    g_assert_cmphex(mi_recv(c, 0x0f, 0, 0, t.buf, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0x03);
    g_assert_cmphex(mi_recv(c, 0x06, 0, 0, t.buf, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0x03);
    g_assert_cmphex(mi_send(c, 0x00, 0, 0, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0x03);
    g_assert_cmphex(mi_send(c, 0x01, 0, 0, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0x03);
    g_assert_cmphex(mi_recv(c, 0x03, 2, 0, t.buf, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0x03);
    g_assert_cmphex(mi_send(c, 0x05, 0, 4, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0x03);

    /* NVMe errors: DW0 stays 0 */
    g_assert_cmphex(mi_cmd_ex(c, 0x1e, 1 << 6, MI_NMH, 0x01, 0, 0, t.buf,
                              &dw0), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(dw0, ==, 0);
    g_assert_cmphex(mi_cmd_ex(c, 0x1e, 1, MI_NMH, 0x01, 0, 0, t.buf, &dw0),
                    ==, NVME_INVALID_FIELD);
    g_assert_cmphex(dw0, ==, 0);
    g_assert_cmphex(mi_recv(c, 0x01, 0, 0, MI_NOWHERE, &dw0), ==,
                    NVME_DATA_TRAS_ERROR);
    g_assert_cmphex(dw0, ==, 0);
    mi_stop(&t);
}

/* the PCIe link fields as the host reads them from config space */
typedef struct MiLinkWant {
    uint8_t mps, slsv, cls, mlw, nlw, pn;
} MiLinkWant;

static MiLinkWant mi_link_want(QPCIDevice *pdev)
{
    uint8_t cap = qpci_find_capability(pdev, 0x10, 0);
    MiLinkWant w = { .slsv = 1, .mlw = 1 };
    uint32_t lnkcap;
    uint16_t lnksta;

    if (!cap) {
        return w;
    }
    lnkcap = qpci_config_readl(pdev, cap + 0x0c);
    lnksta = qpci_config_readw(pdev, cap + 0x12);
    w.mps = (qpci_config_readw(pdev, cap + 0x08) >> 5) & 7;
    w.slsv = (qpci_config_readl(pdev, cap + 0x2c) >> 1) & 0x3f;
    if (!w.slsv) {
        w.slsv = (1 << (lnkcap & 0xf)) - 1;
    }
    w.mlw = (lnkcap >> 4) & 0x3f;
    w.pn = lnkcap >> 24;
    w.nlw = (lnksta >> 4) & 0x3f;
    w.cls = w.nlw ? lnksta & 0xf : 0;
    g_assert_cmpint(w.mlw, >=, 1);
    return w;
}

/* the IPMI checksum: the bytes and the checksum add up to 0 */
static void mi_sum0(const uint8_t *p, size_t len)
{
    uint8_t s = 0;

    for (size_t i = 0; i < len; i++) {
        s += p[i];
    }
    g_assert_cmphex(s, ==, 0);
}

/* the ASCII Identify field @f of @len bytes, trailing spaces cut */
static size_t mi_trim(const uint8_t *f, size_t len)
{
    while (len && (f[len - 1] == ' ' || f[len - 1] == 0)) {
        len--;
    }
    return len;
}

/* the next Product Info type/length field must be ASCII text @s */
static size_t mi_field(const uint8_t *p, const uint8_t *end,
                       const void *s, size_t len)
{
    g_assert_cmpint(end - p, >=, len == 1 ? 3 : 1 + len);
    /* one character is two bytes with a NUL: C1h is End of Record */
    if (len == 1) {
        g_assert_cmphex(p[0], ==, 0xc2);
        g_assert_cmphex(p[1], ==, *(const uint8_t *)s);
        g_assert_cmphex(p[2], ==, 0);
        return 3;
    }
    g_assert_cmphex(p[0], ==, 0xc0 | len);
    g_assert_cmpmem(&p[1], len, s, len);
    return len + 1;
}

/*
 * Check the FRU image (NVMe-MI 2.1, 8.2) with the Identify data in @id:
 * checksums, the Product Info fields and the Topology MultiRecord with
 * its three elements.
 */
static void mi_fru_check(const uint8_t *fru, const uint8_t *id,
                         const MiLinkWant *w)
{
    const uint8_t *p, *end, *m;
    const uint8_t *e;
    size_t i = 3;
    size_t mn = mi_trim(&id[24], 40);
    size_t sn = mi_trim(&id[4], 20);

    mi_sum0(fru, 8);
    g_assert_cmphex(fru[0], ==, 0x01);
    g_assert_cmphex(fru[4], ==, 1);
    g_assert_cmpint(fru[5], >, fru[4]);
    /* The record needs a 5-byte header and 3 + 17 + 19 + 6 bytes. */
    g_assert_cmpint(fru[5] * 8 + 5 + 45, <=, 256);
    p = fru + fru[4] * 8;
    m = fru + fru[5] * 8;
    end = m - 1; /* product checksum */

    g_assert_cmphex(p[0], ==, 0x01);
    g_assert_cmpint(p[1] * 8, ==, m - p);
    g_assert_cmphex(p[2], ==, 0x19);
    mi_sum0(p, m - p);
    i += mi_field(&p[i], end, "FEMU", 4);
    i += mi_field(&p[i], end, &id[24], mi_trim(&id[24], 24));
    i += mi_field(&p[i], end, &id[24], mn);
    i += mi_field(&p[i], end, "01", 2);
    i += mi_field(&p[i], end, &id[4], sn);
    g_assert_cmpint(end - &p[i], >=, 3);
    g_assert_cmphex(p[i++], ==, 0xc0);
    g_assert_cmphex(p[i++], ==, 0xc0);
    g_assert_cmphex(p[i], ==, 0xc1);

    g_assert_cmphex(m[0], ==, 0x0d);
    g_assert_cmphex(m[1], ==, 0x82);
    g_assert_cmpint(m[2], ==, 45);
    mi_sum0(m, 5);
    {
        uint8_t s = m[3];

        for (int k = 0; k < m[2]; k++) {
            s += m[5 + k];
        }
        g_assert_cmphex(s, ==, 0);
    }
    g_assert_cmphex(m[5], ==, 0);
    g_assert_cmphex(m[7], ==, 3);
    e = &m[8];
    /* index 0: Upstream Connector with one PCIe port to index 1 */
    g_assert_cmphex(e[0], ==, 0x02);
    g_assert_cmpint(e[2], ==, 17);
    g_assert_cmphex(e[10], ==, 1);
    g_assert_cmphex(e[11], ==, 0x01);
    g_assert_cmphex(e[13], ==, 0);
    g_assert_cmphex(e[14], ==, w->mlw - 1);
    g_assert_cmphex(e[15], ==, 1);
    e += e[2];
    /* index 1: NVM Subsystem, one port, PORTID 0, the link of Figure 115 */
    g_assert_cmphex(e[0], ==, 0x07);
    g_assert_cmpint(e[2], ==, 19);
    g_assert_cmphex(e[1], ==, 0x01);
    g_assert_cmphex(e[5], ==, 1);
    g_assert_cmphex(e[8], ==, w->slsv);
    g_assert_cmphex(e[9], ==, w->mlw);
    g_assert_cmphex(e[11], ==, 0);
    e += e[2];
    /* index 2: FRU Information Device, 256 bytes */
    g_assert_cmphex(e[0], ==, 0x08);
    g_assert_cmpint(e[2], ==, 6);
    g_assert_cmphex(e[1], ==, 0x01);
    g_assert_cmphex(e[5], ==, 8);
    e += e[2];
    g_assert_cmpint(e - &m[5], ==, m[2]);
    g_assert_cmpint(e - fru, <=, 256);
}

/*
 * mi-vpd: VPD Read with DLEN 0 is a success with no DMA. A 5 byte read
 * pads to a dword with zeros and writes no more. DOFST past the 256 byte
 * FRU names DOFST; DOFST + DLEN past it names DLEN. The whole image
 * passes an IPMI FRU parser here, and both controllers of a subsystem
 * read the same image.
 */
void femu_test_mi_vpd(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    FemuCtrlState *c;
    uint8_t fru[2][256];
    uint8_t id[4096];
    MiLinkWant w;
    uint8_t d[16];
    uint32_t dw0;

    mi_start(&t);
    c = &t.c[0];
    g_assert_cmphex(mi_recv(c, 0x05, 0, 0, MI_NOWHERE, &dw0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0);

    memset(d, 0xaa, sizeof(d));
    qtest_memwrite(t.qts, t.buf, d, sizeof(d));
    g_assert_cmphex(mi_recv(c, 0x05, 0, 5, t.buf, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0);
    qtest_memread(t.qts, t.buf, d, sizeof(d));
    g_assert_cmphex(d[0], ==, 0x01);
    g_assert_cmphex(d[4], ==, 0x01);
    for (int i = 5; i < 8; i++) {
        g_assert_cmphex(d[i], ==, 0);
    }
    for (int i = 8; i < 16; i++) {
        g_assert_cmphex(d[i], ==, 0xaa);
    }

    g_assert_cmphex(mi_recv(c, 0x05, 256, 4, t.buf, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));
    g_assert_cmphex(mi_recv(c, 0x05, 0xffff, 0xffff, t.buf, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));
    g_assert_cmphex(mi_recv(c, 0x05, 254, 4, t.buf, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(12, 0));
    g_assert_cmphex(mi_recv(c, 0x05, 255, 1, t.buf, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, 0);
    /* DOFST is checked first, also with DLEN 0 */
    g_assert_cmphex(mi_recv(c, 0x05, 256, 0, MI_NOWHERE, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));

    g_assert_cmphex(femu_identify(c, 0, 1, 0, t.buf), ==, 0);
    qtest_memread(t.qts, t.buf, id, sizeof(id));
    g_assert_cmphex(mi_recv(c, 0x05, 0, 256, t.buf, &dw0), ==, 0);
    qtest_memread(t.qts, t.buf, fru[0], 256);
    w = mi_link_want(t.pdev[0]);
    mi_fru_check(fru[0], id, &w);
    /* a read at an offset is the same bytes */
    g_assert_cmphex(mi_recv(c, 0x05, 100, 12, t.buf, &dw0), ==, 0);
    qtest_memread(t.qts, t.buf, d, 12);
    g_assert_cmpmem(d, 12, &fru[0][100], 12);

    for (int i = 0; i < 2; i++) {
        g_assert_cmphex(mi_recv(&t.c[2 + i], 0x05, 0, 256, t.buf, &dw0), ==,
                        0);
        qtest_memread(t.qts, t.buf, fru[i], 256);
    }
    g_assert_cmpmem(fru[0], 256, fru[1], 256);
    g_assert_cmphex(femu_identify(&t.c[2], 0, 1, 0, t.buf), ==, 0);
    qtest_memread(t.qts, t.buf, id, sizeof(id));
    w = mi_link_want(t.pdev[2]);
    mi_fru_check(fru[0], id, &w);
    mi_stop(&t);
}

/* Configuration Set, Health Status Change: clear the CCSF bits in @nmd1 */
static void mi_ccsf_clear(MiRig *t, int i, uint32_t nmd1)
{
    uint32_t dw0;

    g_assert_cmphex(mi_send(&t->c[i], 0x03, 0x02, nmd1, &dw0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(dw0, ==, 0);
}

/*
 * mi-health: a temperature threshold below the temperature sets the
 * SMART warning: NSHDS SW bit 1 clears and CCSF CWARN (bit 12) latches.
 * The warning also starts controller-initiated telemetry, so TCIDA (CCSF
 * bit 13) latches too.
 * Configuration Set NMD1 bit 11 clears CCSF bit 12; NMD1 bit 12 is TCIDA
 * (CCSF bit 13) and leaves it. Clear Status returns the flags, then
 * clears them, but not after a failed DMA. A warning that comes and goes
 * between two polls still leaves its flag. Controller Health Status Poll:
 * SCTLID past the last controller, MAXRENT FFh, INCF 0, the selection
 * bits, and Clear Changed Flags, also with a failed DMA.
 */
void femu_test_mi_health(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    FemuCtrlState *c;
    uint8_t d[255 * 16];
    uint8_t warn;
    uint32_t thresh;
    uint32_t dw0;
    uint16_t k;

    mi_start(&t);
    c = &t.c[0];
    /*
     * The enable set RDY, CECO and CSTS. Configuration Set clears them
     * one at a time: NMD1 bits 0, 4 and 7 are CCSF bits 0, 5 and 8.
     * Configuration Get takes CID 02h; another CID names byte 8.
     */
    g_assert_cmphex(mi_ccs(&t, 0), ==, 1 << 0 | 1 << 5 | 1 << 8);
    g_assert_cmphex(mi_recv(c, 0x04, 0x02, 0, t.buf, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, 0);
    g_assert_cmphex(mi_recv(c, 0x04, 0x01, 0, t.buf, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));
    g_assert_cmphex(mi_send(&t.c[0], 0x03, 0x05, ~0u, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));
    g_assert_cmphex(mi_ccs(&t, 0), ==, 1 << 0 | 1 << 5 | 1 << 8);
    mi_ccsf_clear(&t, 0, 1u << 0);
    g_assert_cmphex(mi_ccs(&t, 0), ==, 1 << 5 | 1 << 8);
    mi_ccsf_clear(&t, 0, 1u << 4);
    g_assert_cmphex(mi_ccs(&t, 0), ==, 1 << 8);
    mi_ccsf_clear(&t, 0, 1u << 7);
    g_assert_cmphex(mi_ccs(&t, 0), ==, 0);
    mi_nshds(&t, 0, true, d);
    g_assert_cmphex(lduw_le_p(&d[4]), ==, 0);

    k = femu_smart_temp(c, t.buf, &warn);
    g_assert_cmphex(warn, ==, 0);
    g_assert_cmphex(femu_get_feature(c, 0x04, 0, 0, 0, &thresh), ==, 0);
    g_assert_cmphex(femu_set_feature(c, 0x04, false, 0, k - 1, NULL), ==, 0);
    mi_nshds(&t, 0, false, d);
    g_assert_cmphex(d[1], ==, 0xfd);
    g_assert_cmphex(d[2], ==, k - 273);
    g_assert_cmphex(lduw_le_p(&d[4]) & 0x3000, ==, 0x3000);

    /* NMD1 has no hole at CCSF bit 3: bit 12 is TCIDA, bit 11 CWARN */
    mi_ccsf_clear(&t, 0, 1u << 12 | 0xffffe000);
    g_assert_cmphex(mi_ccs(&t, 0) & 0x3000, ==, 0x1000);
    mi_ccsf_clear(&t, 0, 1u << 11);
    g_assert_cmphex(mi_ccs(&t, 0) & 0x3000, ==, 0);
    mi_nshds(&t, 0, true, d);
    g_assert_cmphex(mi_ccs(&t, 0), ==, 0);

    /*
     * The warning ends: CHSCF CWARN goes 0 to 1 again after Clear Changed
     * Flags, and so CCSF CWARN too. A failed DMA does not clear it.
     */
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, MI_CCF, d), ==, 1);
    g_assert_cmphex(femu_set_feature(c, 0x04, false, 0, thresh & 0xffff,
                                     NULL), ==, 0);
    g_assert_cmphex(mi_recv(c, 0x01, 0, 1u << 31, MI_NOWHERE, &dw0), ==,
                    NVME_DATA_TRAS_ERROR);
    g_assert_cmphex(dw0, ==, 0);
    mi_nshds(&t, 0, true, d);
    g_assert_cmphex(d[1], ==, 0xff);
    g_assert_cmphex(lduw_le_p(&d[4]), ==, 1 << 12);
    g_assert_cmphex(mi_ccs(&t, 0), ==, 0);

    /* on and off between two polls */
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, MI_CCF, d), ==, 1);
    g_assert_cmphex(femu_set_feature(c, 0x04, false, 0, k - 1, NULL), ==, 0);
    g_assert_cmphex(femu_set_feature(c, 0x04, false, 0, thresh & 0xffff,
                                     NULL), ==, 0);
    g_assert_cmphex(mi_ccs(&t, 0), ==, 1 << 12);

    /* Controller Health Status Poll: the parameters */
    g_assert_cmphex(mi_recv(c, 0x02, MI_ALL | 1, 0, t.buf, &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));
    g_assert_cmphex(mi_recv(c, 0x02, MI_ALL | 0xff << 16, 0, t.buf, &dw0),
                    ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(10, 0));
    g_assert_cmphex(mi_recv(c, 0x02, 1u << 31 | 0xfe << 16, 0, MI_NOWHERE,
                            &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, 0);

    /* one controller, ID 0: enabled and ready, CHSC has CWARN */
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, 0, d), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 0);
    g_assert_cmphex(lduw_le_p(&d[2]) & 0xff, ==, 1 << 0 | 1 << 5);
    g_assert_cmphex(lduw_le_p(&d[4]), ==, k);
    g_assert_cmphex(d[8], ==, 0);
    g_assert_cmphex(lduw_le_p(&d[9]) & (1 << 12), ==, 1 << 12);
    /* the selection bits: SPARE alone does not match, CWARN does */
    g_assert_cmpint(mi_chsp(&t, 0, 1u << 24 | 0xfe << 16, 1 << 3, d), ==, 0);
    g_assert_cmpint(mi_chsp(&t, 0, 1u << 24 | 0xfe << 16, 1 << 4, d), ==, 1);

    /* CCF with a failed DMA leaves CHSC; then CCF returns and clears it */
    g_assert_cmphex(mi_recv(c, 0x02, MI_ALL, MI_CCF, MI_NOWHERE, &dw0), ==,
                    NVME_DATA_TRAS_ERROR);
    g_assert_cmphex(dw0, ==, 0);
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, MI_CCF, d), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[9]) & (1 << 12), ==, 1 << 12);
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, 0, d), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[9]), ==, 0);

    mi_stop(&t);
}

/* CRC-32 (IEEE 802.3) and an 8 KiB FEMU firmware image, revision @fr */
static uint32_t mi_crc(uint32_t crc, const uint8_t *p, size_t len)
{
    crc = ~crc;
    while (len--) {
        crc ^= *p++;
        for (int k = 0; k < 8; k++) {
            crc = crc & 1 ? (crc >> 1) ^ 0xedb88320u : crc >> 1;
        }
    }
    return ~crc;
}

static void mi_fw_load(MiRig *t, FemuCtrlState *c, const char *fr)
{
    g_autofree uint8_t *img = g_malloc0(8192);
    uint32_t plen = 8192 - 32;
    uint32_t crc;
    NvmeCmd cmd;

    memcpy(img, "FEMUFW01", 8);
    memset(img + 8, ' ', 8);
    memcpy(img + 8, fr, strlen(fr));
    stl_le_p(img + 16, 2);
    stl_le_p(img + 20, plen);
    for (uint32_t i = 0; i < plen; i++) {
        img[32 + i] = i * 7;
    }
    crc = mi_crc(0, img, 24);
    crc = mi_crc(crc, img + 32, plen);
    stl_le_p(img + 24, crc);
    qtest_memwrite(t->qts, t->buf, img, 8192);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = 0x11;
    cmd.dptr.prp1 = cpu_to_le64(t->buf);
    cmd.dptr.prp2 = cpu_to_le64(t->buf + 4096);
    cmd.cdw10 = cpu_to_le32(4096 / 4 - 1);
    for (int i = 0; i < 2; i++) {
        cmd.dptr.prp1 = cpu_to_le64(t->buf + i * 4096);
        cmd.cdw11 = cpu_to_le32(i * 1024);
        g_assert_cmphex(FEMU_SC(femu_admin(c, &cmd)), ==, NVME_SUCCESS);
    }
    /* slot 2, CA 1: replace and activate at the next reset */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = 0x10;
    cmd.cdw10 = cpu_to_le32(2 | 1 << 3);
    g_assert_cmphex(FEMU_SC(femu_admin(c, &cmd)), ==, NVME_SUCCESS);
}

/* CC.EN 1 to 0, then enable again */
static void mi_reset(MiRig *t, int i)
{
    femu_disable(&t->c[i]);
    femu_enable(&t->c[i], t->pdev[i], &t->al);
}

/*
 * mi-reset: controller-initiated telemetry sets TCIDA, a Format NVM sets
 * NAC. A Controller Level Reset clears NAC, keeps TCIDA in CHDS, CHSCF
 * and CCSF, and a reset that activates a new firmware image leaves FA
 * set in all three. After Clear Changed Flags, a plain reset leaves
 * TCIDA and FA clear.
 */
void femu_test_mi_reset(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    uint8_t d[255 * 16];
    uint16_t csts;

    mi_start(&t);
    mi_nshds(&t, 0, true, d);
    qtest_qmp_assert_success(t.qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/mi0',"
                             "'property':'x-telemetry-trigger',"
                             "'value':true}}");
    g_assert_cmphex(femu_format(&t.c[0], 1, 0, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, 0, d), ==, 1);
    csts = lduw_le_p(&d[2]);
    g_assert_cmphex(csts & (1 << 8 | 1 << 6), ==, 1 << 8 | 1 << 6);
    g_assert_cmphex(lduw_le_p(&d[9]) & (1 << 13 | 1 << 6 | 1 << 8), ==,
                    1 << 13 | 1 << 6 | 1 << 8);
    g_assert_cmphex(mi_ccs(&t, 0) & (1 << 13 | 1 << 6), ==, 1 << 13 | 1 << 6);

    /*
     * A plain reset ends NAC. TCIDA stays, and the CSTS change bit with
     * it, so a poll that selects CSTS (NMD1 bit 0) still finds it.
     */
    mi_reset(&t, 0);
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, 0, d), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[2]) & (1 << 8 | 1 << 6), ==, 1 << 8);
    g_assert_cmphex(lduw_le_p(&d[9]) & (1 << 13 | 1 << 8 | 1 << 6), ==,
                    1 << 13 | 1 << 8);
    g_assert_cmpint(mi_chsp(&t, 0, 1u << 24 | 0xfe << 16, 1, d), ==, 1);
    g_assert_cmphex(mi_ccs(&t, 0) & (1 << 13 | 1 << 8 | 1 << 6), ==,
                    1 << 13 | 1 << 8);

    mi_fw_load(&t, &t.c[0], "MI-2");
    mi_reset(&t, 0);
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, 0, d), ==, 1);
    csts = lduw_le_p(&d[2]);
    g_assert_cmphex(csts & (1 << 8 | 1 << 7 | 1 << 6), ==, 1 << 8 | 1 << 7);
    g_assert_cmphex(lduw_le_p(&d[9]) & (1 << 13 | 1 << 7 | 1 << 6), ==,
                    1 << 13 | 1 << 7);
    g_assert_cmphex(mi_ccs(&t, 0) & (1 << 13 | 1 << 7 | 1 << 6), ==,
                    1 << 13 | 1 << 7);

    /* Clear Changed Flags ends TCIDA and FA; a plain reset sets no FA */
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, MI_CCF, d), ==, 1);
    mi_reset(&t, 0);
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, 0, d), ==, 1);
    csts = lduw_le_p(&d[2]);
    g_assert_cmphex(csts & (1 << 8 | 1 << 7), ==, 0);
    g_assert_cmphex(lduw_le_p(&d[9]) & (1 << 13 | 1 << 7), ==, 0);
    mi_stop(&t);
}

/*
 * mi-subsys: two controllers of one femu-subsys. A poll lists both in
 * ID order; MAXRENT 0 returns one, SCTLID 1 the second, SCTLID 2 is past
 * the end. Clear Changed Flags clears only what it returned, and only
 * for the controller that took the command. Clear Status on one leaves
 * the CCSF of the other. TCIDA of a peer survives a responder reset and
 * a CSTS-only poll finds it. A controller with a different nvme_mi, and
 * nvme_mi in OC-SSD mode, are refused.
 */
void femu_test_mi_subsys(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    uint8_t d[255 * 16];
    uint32_t dw0;
    QDict *rsp;

    mi_start(&t);
    g_assert_cmpint(mi_chsp(&t, 2, MI_ALL, 0, d), ==, 2);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 0);
    g_assert_cmphex(lduw_le_p(&d[16]), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[9]), !=, 0);
    g_assert_cmphex(lduw_le_p(&d[16 + 9]), !=, 0);

    g_assert_cmpint(mi_chsp(&t, 2, MI_ALL & ~(0xff << 16), MI_CCF, d), ==,
                    1);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 0);
    g_assert_cmpint(mi_chsp(&t, 2, MI_ALL, 0, d), ==, 2);
    g_assert_cmphex(lduw_le_p(&d[9]), ==, 0);
    g_assert_cmphex(lduw_le_p(&d[16 + 9]), !=, 0);
    g_assert_cmpint(mi_chsp(&t, 2, MI_ALL | 1, 0, d), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 1);
    g_assert_cmphex(mi_recv(&t.c[2], 0x02, MI_ALL | 2, 0, t.buf, &dw0), ==,
                    0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));

    /* the other responder kept its own flags */
    g_assert_cmpint(mi_chsp(&t, 3, MI_ALL, 0, d), ==, 2);
    g_assert_cmphex(lduw_le_p(&d[9]), !=, 0);
    g_assert_cmphex(mi_ccs(&t, 3), !=, 0);
    mi_nshds(&t, 2, true, d);
    g_assert_cmphex(mi_ccs(&t, 2), ==, 0);
    g_assert_cmphex(mi_ccs(&t, 3), !=, 0);

    /* a reset of ms1 shows in the view of ms0, once its flags are clear */
    g_assert_cmpint(mi_chsp(&t, 2, MI_ALL, MI_CCF, d), ==, 2);
    mi_nshds(&t, 2, true, d);
    mi_reset(&t, 3);
    g_assert_cmphex(mi_ccs(&t, 2) & (1 << 0 | 1 << 5 | 1 << 8), ==,
                    1 << 0 | 1 << 5 | 1 << 8);

    /*
     * TCIDA of ms1 outlives a reset of ms0, the responder, and so does
     * its CSTS change bit: a poll that selects only CSTS still finds ms1.
     */
    g_assert_cmpint(mi_chsp(&t, 2, MI_ALL, MI_CCF, d), ==, 2);
    qtest_qmp_assert_success(t.qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/ms1',"
                             "'property':'x-telemetry-trigger',"
                             "'value':true}}");
    mi_reset(&t, 2);
    g_assert_cmpint(mi_chsp(&t, 2, 1u << 24 | 1, 1, d), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[9]) & (1 << 13 | 1 << 8), ==,
                    1 << 13 | 1 << 8);

    rsp = qtest_qmp(t.qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'mi-x','addr':'08.0',"
                    "'femu_mode':1,'devsz_mb':16,'subsys':'msub'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"),
                            "nvme_mi must be the same"));
    qobject_unref(rsp);
    rsp = qtest_qmp(t.qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'mi-y','addr':'08.0',"
                    "'femu_mode':0,'devsz_mb':16,'nvme_mi':true}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"),
                            "nvme_mi needs a mode other than OC-SSD"));
    qobject_unref(rsp);

    /* Observe shutdown and a failed start on ms1 through ms0. */
    FemuCtrlState *peer = &t.c[3];
    uint32_t cc = qpci_io_readl(peer->pdev, peer->bar, 0x14);
    uint16_t flags;

    qpci_io_writel(peer->pdev, peer->bar, 0x14, cc | (1u << 14));
    g_assert_cmphex(mi_ccs(&t, 2) & 6, ==, 4);
    qpci_io_writel(peer->pdev, peer->bar, 0x14, 0);
    /* An admin CQ of one entry is invalid. */
    qpci_io_writel(peer->pdev, peer->bar, 0x24, 15);
    qpci_io_writel(peer->pdev, peer->bar, 0x14, cc);
    flags = mi_ccs(&t, 2);
    g_assert_cmphex(flags & 6, ==, 6);
    mi_ccsf_clear(&t, 2, 1u << 1);
    g_assert_cmphex(mi_ccs(&t, 2), ==, flags & ~2u);
    mi_ccsf_clear(&t, 2, 1u << 2);
    g_assert_cmphex(mi_ccs(&t, 2), ==, flags & ~6u);
    mi_stop(&t);
}

/* Read NVMe-MI Data Structure with DTYP @dtyp; returns RDL */
static uint32_t mi_ds(MiRig *t, int i, uint8_t dtyp, uint8_t portid,
                      uint16_t ctrlid, uint8_t *d, uint32_t len)
{
    uint32_t dw0;

    memset(d, 0xaa, len);
    qtest_memwrite(t->qts, t->buf, d, len);
    g_assert_cmphex(mi_recv(&t->c[i], 0x00,
                            (uint32_t)dtyp << 24 | portid << 16 | ctrlid,
                            0, t->buf, &dw0), ==, NVME_SUCCESS);
    g_assert_cmphex(dw0 & 0xff0000ff, ==, 0);
    qtest_memread(t->qts, t->buf, d, len);
    return dw0 >> 8;
}

static void mi_zero(const uint8_t *d, uint32_t from, uint32_t to)
{
    for (uint32_t i = from; i < to; i++) {
        g_assert_cmphex(d[i], ==, 0);
    }
}

/*
 * mi-read-ds: Read NVMe-MI Data Structure (00h), NVMe-MI 2.1 5.7. NVM
 * Subsystem Information is version 2.1 with SRE and one port. Port
 * Information of port 0 is PCIe with the link the host reads from config
 * space; port 1 names PORTID. The Controller List starts at CTRLID. The
 * Controller Information of a subsystem peer gives its routing ID and PCI
 * IDs; a missing CTRLID names CTRLID. The optional commands are 00h, 03h
 * and 04h. DTYP 05h (no Management Endpoint Buffer) and 06h name DTYP.
 * PORTID and CTRLID are ignored where they do not apply.
 */
void femu_test_mi_read_ds(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    uint8_t d[64];
    uint32_t dw0;
    MiLinkWant w;

    mi_start(&t);
    /* NVM Subsystem Information; PORTID and CTRLID ignored */
    g_assert_cmphex(mi_ds(&t, 0, 0x00, 7, 9, d, 36), ==, 32);
    g_assert_cmphex(d[0], ==, 0);
    g_assert_cmphex(d[1], ==, 2);
    g_assert_cmphex(d[2], ==, 1);
    g_assert_cmphex(d[3], ==, 1);
    mi_zero(d, 4, 32);
    g_assert_cmphex(d[32], ==, 0xaa);

    /* Port Information */
    w = mi_link_want(t.pdev[0]);
    g_assert_cmphex(mi_ds(&t, 0, 0x01, 0, 9, d, 32), ==, 32);
    g_assert_cmphex(d[0], ==, 1);
    mi_zero(d, 1, 8);
    g_assert_cmphex(d[8], ==, w.mps);
    g_assert_cmphex(d[9], ==, w.slsv);
    g_assert_cmphex(d[10], ==, w.cls);
    g_assert_cmphex(d[11], ==, w.mlw);
    g_assert_cmphex(d[12], ==, w.nlw);
    g_assert_cmphex(d[13], ==, w.pn);
    mi_zero(d, 14, 32);
    g_assert_cmphex(mi_recv(&t.c[0], 0x00, 1u << 24 | 1 << 16, 0, t.buf,
                            &dw0), ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(10, 0));

    /* Both responders describe the same active x1 link at 2.5 GT/s. */
    for (int i = 2; i < 4; i++) {
        uint8_t cap = qpci_find_capability(t.pdev[i], 0x10, 0);

        g_assert_cmphex(cap, !=, 0);
        g_assert_cmphex(qpci_config_readw(t.pdev[i], cap + 2) & 15, ==, 2);
        g_assert_cmphex(mi_ds(&t, i, 1, 0, 0, d + 32 * (i - 2), 32), ==, 32);
    }
    g_assert_cmpmem(d, 32, d + 32, 32);
    w = mi_link_want(t.pdev[2]);
    mi_zero(d, 1, 8);
    g_assert_cmphex(d[8], ==, w.mps);
    g_assert_cmphex(d[13], ==, w.pn);
    g_assert_cmphex(d[9], ==, 1);
    g_assert_cmphex(d[10], ==, 1);
    g_assert_cmphex(d[11], ==, 1);
    g_assert_cmphex(d[12], ==, 1);

    /* Controller List: a lone controller, then the subsystem */
    g_assert_cmphex(mi_ds(&t, 0, 0x02, 3, 0, d, 8), ==, 4);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[2]), ==, 0);
    g_assert_cmphex(d[4], ==, 0xaa);
    g_assert_cmphex(mi_ds(&t, 3, 0x02, 0, 0, d, 8), ==, 6);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 2);
    g_assert_cmphex(lduw_le_p(&d[2]), ==, 0);
    g_assert_cmphex(lduw_le_p(&d[4]), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[6]), ==, 0);   /* the dword pad */
    g_assert_cmphex(mi_ds(&t, 2, 0x02, 0, 1, d, 8), ==, 4);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[2]), ==, 1);
    g_assert_cmphex(mi_ds(&t, 2, 0x02, 0, 2, d, 8), ==, 2);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 0);
    g_assert_cmphex(lduw_le_p(&d[2]), ==, 0);
    g_assert_cmphex(d[4], ==, 0xaa);
    g_assert_cmphex(mi_ds(&t, 2, 0x02, 0, 0xffff, d, 8), ==, 2);

    /* Controller Information of the peer at slot 7 */
    g_assert_cmphex(mi_ds(&t, 2, 0x03, 5, 1, d, 32), ==, 32);
    g_assert_cmphex(d[0], ==, 0);
    mi_zero(d, 1, 5);
    g_assert_cmphex(d[5], ==, 1);
    g_assert_cmphex(lduw_le_p(&d[6]), ==, QPCI_DEVFN(7, 0));
    g_assert_cmphex(lduw_le_p(&d[8]), ==,
                    qpci_config_readw(t.pdev[3], 0x00));
    g_assert_cmphex(lduw_le_p(&d[10]), ==,
                    qpci_config_readw(t.pdev[3], 0x02));
    g_assert_cmphex(lduw_le_p(&d[12]), ==,
                    qpci_config_readw(t.pdev[3], 0x2c));
    g_assert_cmphex(lduw_le_p(&d[14]), ==,
                    qpci_config_readw(t.pdev[3], 0x2e));
    mi_zero(d, 16, 32);
    g_assert_cmphex(mi_recv(&t.c[2], 0x00, 3u << 24 | 2, 0, t.buf, &dw0),
                    ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));
    g_assert_cmphex(mi_recv(&t.c[0], 0x00, 3u << 24 | 1, 0, t.buf, &dw0),
                    ==, 0);
    g_assert_cmphex(dw0, ==, mi_pel(8, 0));

    /* Optionally Supported Command List ignores all three selectors. */
    g_assert_cmphex(mi_ds(&t, 0, 0x04, 0, 0x1234, d, 12), ==, 8);
    g_assert_cmphex(lduw_le_p(&d[0]), ==, 3);
    g_assert_cmphex(lduw_be_p(&d[2]), ==, 0x0800);
    g_assert_cmphex(lduw_be_p(&d[4]), ==, 0x0803);
    g_assert_cmphex(lduw_be_p(&d[6]), ==, 0x0804);
    g_assert_cmphex(d[8], ==, 0xaa);
    qtest_memset(t.qts, t.buf, 0xaa, 12);
    g_assert_cmphex(mi_recv(&t.c[0], 0x00, 0x04071234, 1, t.buf, &dw0),
                    ==, 0);
    g_assert_cmphex(dw0, ==, 8 << 8);
    qtest_memread(t.qts, t.buf, d + 12, 12);
    g_assert_cmpmem(d, 12, d + 12, 12);

    for (int i = 0; i < 3; i++) {
        static const uint32_t dtyp[] = { 0x05, 0x06, 0xff };

        g_assert_cmphex(mi_recv(&t.c[0], 0x00, dtyp[i] << 24, 0, t.buf,
                                &dw0), ==, 0);
        g_assert_cmphex(dw0, ==, mi_pel(11, 0));
    }
    g_assert_cmphex(mi_recv(&t.c[0], 0x00, 0, 0, MI_NOWHERE, &dw0), ==,
                    NVME_DATA_TRAS_ERROR);
    g_assert_cmphex(dw0, ==, 0);
    mi_stop(&t);
}

/* clear the change flags and CCSF of responder @i */
static void mi_clear(MiRig *t, int i, int nctrl)
{
    uint8_t d[255 * 16];

    g_assert_cmpint(mi_chsp(t, i, MI_ALL, MI_CCF, d), ==, nctrl);
    mi_nshds(t, i, true, d);
    g_assert_cmphex(mi_ccs(t, i), ==, 0);
}

/* NAC in CHDS, CHSCF and CCSF of each controller, seen from @i */
static void mi_nac_set(MiRig *t, int i, int nctrl)
{
    uint8_t d[255 * 16];

    g_assert_cmpint(mi_chsp(t, i, MI_ALL, 0, d), ==, nctrl);
    for (int k = 0; k < nctrl; k++) {
        g_assert_cmphex(lduw_le_p(&d[16 * k + 2]) & (1 << 6), ==, 1 << 6);
        g_assert_cmphex(lduw_le_p(&d[16 * k + 9]) & (1 << 6), ==, 1 << 6);
    }
    g_assert_cmphex(mi_ccs(t, i) & (1 << 6), ==, 1 << 6);
}

/* Check Identify FR and the NAC and FA bits in all three MI views. */
static void mi_flr_check(MiRig *t, const char *fr, uint16_t want)
{
    uint8_t d[255 * 16];
    const uint16_t mask = 1u << 6 | 1u << 7;

    g_assert_cmphex(femu_identify(&t->c[0], 0, 1, 0, t->buf), ==, 0);
    qtest_memread(t->qts, t->buf + 64, d, 8);
    g_assert_cmpmem(d, 8, fr, 8);
    g_assert_cmpint(mi_chsp(t, 0, MI_ALL, 0, d), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[2]) & mask, ==, want);
    g_assert_cmphex(lduw_le_p(&d[9]) & mask, ==, want);
    g_assert_cmphex(mi_ccs(t, 0) & mask, ==, want);
    mi_nac_set(t, 2, 2);
}

/*
 * End shutdown on both members of a subsystem. Whichever responder
 * resets first sees the other member's SHST change after its own reset.
 * Neither responder should report a new SHST change for itself.
 */
void femu_test_mi_peer_shutdown(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    uint8_t d[255 * 16];
    int peer_changes = 0;

    mi_start(&t);
    for (int i = 2; i < 4; i++) {
        FemuCtrlState *c = &t.c[i];

        qpci_io_writel(c->pdev, c->bar, 0x14, FEMU_CC_SHN_NORMAL);
        g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(c->pdev, c->bar, 0x1c)),
                        ==, 2);
    }
    qtest_system_reset(t.qts);
    for (int i = 0; i < 4; i++) {
        FemuCtrlState *c = &t.c[i];

        /* System reset also clears PCI memory decoding and mappings. */
        qpci_iounmap(c->pdev, c->bar);
        qpci_device_enable(c->pdev);
        c->bar = qpci_iomap(c->pdev, 0, NULL);
        if (i >= 2) {
            g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(c->pdev, c->bar,
                                                         0x1c)), ==, 0);
            mi_reset(&t, i);
        }
    }
    for (int i = 2; i < 4; i++) {
        int self = i - 2;
        int peer = 1 - self;
        uint16_t shst;

        g_assert_cmpint(mi_chsp(&t, i, MI_ALL, 0, d), ==, 2);
        g_assert_cmphex(lduw_le_p(&d[16 * self + 9]) & 4, ==, 0);
        shst = lduw_le_p(&d[16 * peer + 9]) & 4;
        g_assert_cmphex(mi_ccs(&t, i) & 4, ==, shst);
        peer_changes += shst != 0;
    }
    g_assert_cmpint(peer_changes, ==, 1);
    mi_stop(&t);
}

/*
 * A failed write-back during a shutdown that also clears CC.EN leaves
 * CFS set. FLR clears CFS before the responder records its reset state.
 * On the next enable, only RDY and CC.EN change in Controller Status.
 */
void femu_test_mi_flr_cfs(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    FemuCtrlState *c = &t.c[0];
    g_autofree char *dir = g_dir_make_tmp("femu-mi-XXXXXX", NULL);
    g_autofree char *path = NULL;
    g_autofree char *opts = NULL;
    uint8_t d[255 * 16];
    const uint16_t mask = 0x127; /* CSTS, CECO, SHST, CFS and RDY flags */

    g_assert_nonnull(dir);
    path = g_build_filename(dir, "events", NULL);
    opts = g_strdup_printf(
        ",ocp=on,buffer_size=16,vwc=1,power_loss=on,events_file=%s", path);
    g_assert_true(g_file_set_contents(path, "@write,lba=8-15#1 wb-fail\n",
                                      -1, NULL));
    mi_start_opts(&t, opts);
    unlink(path);
    rmdir(dir);
    femu_create_io_queues(c);
    qtest_memset(t.qts, t.buf, 0xa5, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_rw(c, NVME_CMD_WRITE, 8, t.buf), ==, NVME_SUCCESS);
    qpci_io_writel(c->pdev, c->bar, 0x14, FEMU_CC_SHN_NORMAL);
    g_assert_cmphex(qpci_io_readl(c->pdev, c->bar, 0x1c), ==, NVME_CSTS_FAILED);
    femu_queue_free(c, &c->io);
    memset(&c->io, 0, sizeof(c->io));
    femu_flr_reenable(c, false);
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, 0, d), ==, 1);
    g_assert_cmphex(lduw_le_p(&d[2]) & 0x2f, ==, 0x21);
    g_assert_cmphex(lduw_le_p(&d[9]) & mask, ==, 0x121);
    g_assert_cmphex(mi_ccs(&t, 0) & mask, ==, 0x121);
    mi_stop(&t);
}

/*
 * An FLR that activates firmware must preserve FA from the CC.EN reset.
 * An FLR without activation clears FA, even when CC.EN is already zero.
 * The other subsystem retains NAC throughout.
 */
void femu_test_mi_flr(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    FemuCtrlState *c = &t.c[0];

    mi_start_opts(&t, ",ocp=on");
    mi_clear(&t, 0, 1);
    mi_clear(&t, 2, 2);
    g_assert_cmphex(femu_format(c, 1, 0, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_format(&t.c[2], 1, 0, 0), ==, NVME_SUCCESS);
    mi_nac_set(&t, 0, 1);
    mi_nac_set(&t, 2, 2);

    mi_fw_load(&t, c, "MI-FLR-2");
    femu_flr_reenable(c, true);
    mi_flr_check(&t, "MI-FLR-2", 1u << 7);
    femu_flr_reenable(c, true);
    mi_flr_check(&t, "MI-FLR-2", 0);

    /* Activate on CC.EN 1 to 0, then issue FLR before enabling again. */
    mi_fw_load(&t, c, "MI-FLR-3");
    qpci_io_writel(c->pdev, c->bar, 0x14, 0);
    femu_flr_reenable(c, false);
    mi_flr_check(&t, "MI-FLR-3", 0);
    mi_stop(&t);
}

static void mi_nac_clear_check(MiRig *t, int r)
{
    uint8_t d[255 * 16];

    g_assert_cmpint(mi_chsp(t, r, MI_ALL, 0, d), ==, 2);
    for (int i = 0; i < 2; i++) {
        g_assert_cmphex(lduw_le_p(&d[16 * i + 2]) & (1 << 6), ==, 0);
        g_assert_cmphex(lduw_le_p(&d[16 * i + 9]) & (1 << 6), ==, 0);
    }
    g_assert_cmphex(mi_ccs(t, r) & (1 << 6), ==, 0);
}

/*
 * mi-nac: a change of the allocated namespace list sets NAC for every
 * controller of the subsystem (NVMe-MI 2.1 Figure 97, Base 2.3 Figure
 * 154), with no namespace attached: a create, then a delete of the new
 * namespace from the other controller. A Format of a namespace that one
 * controller has sets NAC for the other too.
 */
void femu_test_mi_nac(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t = { 0 };
    uint32_t nsid;

    t.qts = qtest_init(
        "-machine pc -m 256M -nodefaults "
        "-device femu-subsys,id=nsub,nqn=nsub,ns_mgmt=on "
        "-device femu,addr=04.0,femu_mode=2,devsz_mb=16,subsys=nsub,"
        "nvme_mi=on "
        "-device femu,addr=05.0,femu_mode=2,devsz_mb=16,subsys=nsub,"
        "nvme_mi=on");
    pc_alloc_init(&t.al, t.qts, ALLOC_NO_FLAGS);
    t.bus = qpci_new_pc(t.qts, &t.al);
    for (int i = 0; i < 2; i++) {
        t.pdev[i] = qpci_device_find(t.bus, QPCI_DEVFN(4 + i, 0));
        g_assert_nonnull(t.pdev[i]);
        femu_enable(&t.c[i], t.pdev[i], &t.al);
    }
    t.buf = QEMU_ALIGN_UP(guest_alloc(&t.al, 3 * 4096), 4096);

    g_assert_cmphex(femu_ns_delete(&t.c[0], 1), ==, NVME_SUCCESS);
    for (int i = 0; i < 2; i++) {
        mi_clear(&t, i, 2);
    }
    g_assert_cmphex(femu_ns_create(&t.c[0], t.buf, 16, 0, &nsid), ==,
                    NVME_SUCCESS);
    for (int i = 0; i < 2; i++) {
        mi_nac_set(&t, i, 2);
        mi_clear(&t, i, 2);
    }
    g_assert_cmphex(femu_ns_delete(&t.c[1], nsid), ==, NVME_SUCCESS);
    for (int i = 0; i < 2; i++) {
        mi_nac_set(&t, i, 2);
    }

    /* a Format of a namespace attached to controller 0 alone */
    g_assert_cmphex(femu_ns_create(&t.c[0], t.buf, 16, 0, &nsid), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ns_attach(&t.c[0], t.buf, nsid, 0, true), ==,
                    NVME_SUCCESS);
    for (int i = 0; i < 2; i++) {
        mi_clear(&t, i, 2);
    }
    g_assert_cmphex(FEMU_SC(femu_format(&t.c[0], nsid, 0, 0)), ==,
                    NVME_SUCCESS);
    for (int i = 0; i < 2; i++) {
        mi_nac_set(&t, i, 2);
    }

    /* Only the first broadcast changes the allocated list. */
    for (int i = 0; i < 2; i++) {
        mi_clear(&t, i, 2);
    }
    g_assert_cmphex(femu_ns_delete(&t.c[0], UINT32_MAX), ==, NVME_SUCCESS);
    mi_nac_set(&t, 0, 2);
    mi_nac_set(&t, 1, 2);
    mi_clear(&t, 0, 2);
    g_assert_cmphex(femu_ns_delete(&t.c[1], UINT32_MAX), ==, NVME_SUCCESS);

    /* Responder 1 keeps the first change until its own clear. */
    mi_nac_set(&t, 1, 2);
    mi_nac_clear_check(&t, 0);
    mi_clear(&t, 1, 2);
    g_assert_cmphex(femu_ns_delete(&t.c[1], UINT32_MAX), ==, NVME_SUCCESS);
    mi_nac_clear_check(&t, 0);
    mi_nac_clear_check(&t, 1);

    for (int i = 0; i < 2; i++) {
        femu_disable(&t.c[i]);
        g_free(t.pdev[i]);
    }
    qpci_free_pc(t.bus);
    alloc_destroy(&t.al);
    qtest_quit(t.qts);
}

/*
 * Zone Reset erases two of 64 blocks without a health event. Before
 * the periodic sample, Configuration Set must sample wear and then
 * clear CCSF.PDLU. The controller change flag still records the wear.
 */
void femu_test_mi_wear(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    MiRig t = { .qts = femu->dev.bus->qts };
    FemuCtrlState *c = &t.c[0];
    uint8_t d[255 * 16];

    femu_enable(c, &femu->dev, alloc);
    femu_create_io_queues(c);
    t.buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    mi_clear(&t, 0, 1);
    qtest_memset(t.qts, t.buf, 0x5a, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE, 0, t.buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_zone_action(c, 0, 0x04), ==, NVME_SUCCESS);
    mi_ccsf_clear(&t, 0, 1u << 9);
    g_assert_cmphex(mi_ccs(&t, 0) & (1u << 10), ==, 0);
    g_assert_cmpint(mi_chsp(&t, 0, MI_ALL, 0, d), ==, 1);
    g_assert_cmpuint(d[6], ==, 2 * 100 / 64);
    g_assert_cmphex(lduw_le_p(&d[9]) & (1u << 10), !=, 0);
    guest_free(alloc, t.buf);
    femu_queue_free(c, &c->io);
    femu_disable(c);
}
