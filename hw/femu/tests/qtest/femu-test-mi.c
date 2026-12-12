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
static void mi_start(MiRig *t)
{
    t->qts = qtest_init(
        "-machine pc -m 256M "
        "-device femu,id=mi0,addr=04.0,femu_mode=1,devsz_mb=16,nvme_mi=on,"
        "fw_slots=3 "
        "-device femu,id=mioff,addr=05.0,femu_mode=1,devsz_mb=16 "
        "-device femu-subsys,id=msub,nqn=msub "
        "-device femu,id=ms0,addr=06.0,femu_mode=1,devsz_mb=16,subsys=msub,"
        "nvme_mi=on "
        "-device femu,id=ms1,addr=07.0,femu_mode=1,devsz_mb=16,subsys=msub,"
        "nvme_mi=on");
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
 * opcodes 01h to 05h (03h with CSP bit 1). With nvme_mi off, all of them
 * are clear and 1Dh and 1Eh are Invalid Opcode.
 */
void femu_test_mi_caps(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t;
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

            if (on && opc >= 1 && opc <= 5) {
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
    MiRig t;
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
    g_assert_cmphex(mi_recv(c, 0x00, 0, 0, t.buf, &dw0), ==, NVME_SUCCESS);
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
static size_t mi_field(const uint8_t *p, const void *s, size_t len)
{
    g_assert_cmphex(p[0], ==, 0xc0 | len);
    g_assert_cmpmem(&p[1], len, s, len);
    return len + 1;
}

/*
 * Check the FRU image (NVMe-MI 2.1, 8.2) with the Identify data in @id:
 * checksums, the Product Info fields and the Topology MultiRecord with
 * its three elements.
 */
static void mi_fru_check(const uint8_t *fru, const uint8_t *id)
{
    const uint8_t *p = fru + fru[4] * 8;
    const uint8_t *m = fru + fru[5] * 8;
    const uint8_t *e;
    size_t i = 3;
    size_t mn = mi_trim(&id[24], 40);
    size_t sn = mi_trim(&id[4], 20);

    mi_sum0(fru, 8);
    g_assert_cmphex(fru[0], ==, 0x01);
    g_assert_cmphex(fru[4], ==, 1);

    g_assert_cmphex(p[0], ==, 0x01);
    g_assert_cmphex(p[2], ==, 0x19);
    mi_sum0(p, p[1] * 8);
    i += mi_field(&p[i], "FEMU", 4);
    i += mi_field(&p[i], &id[24], MIN(mn, 24));
    i += mi_field(&p[i], &id[24], mn);
    i += mi_field(&p[i], "01", 2);
    i += mi_field(&p[i], &id[4], sn);
    g_assert_cmphex(p[i++], ==, 0xc0);
    g_assert_cmphex(p[i++], ==, 0xc0);
    g_assert_cmphex(p[i], ==, 0xc1);
    g_assert_cmpint(fru[5] * 8, ==, 8 + p[1] * 8);

    g_assert_cmphex(m[0], ==, 0x0d);
    g_assert_cmphex(m[1], ==, 0x82);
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
    g_assert_cmphex(e[10], ==, 1);
    g_assert_cmphex(e[11], ==, 0x01);
    g_assert_cmphex(e[15], ==, 1);
    e += e[2];
    /* index 1: NVM Subsystem, one port, PORTID 0, x4 */
    g_assert_cmphex(e[0], ==, 0x07);
    g_assert_cmphex(e[1], ==, 0x01);
    g_assert_cmphex(e[5], ==, 1);
    g_assert_cmphex(e[9], ==, 4);
    g_assert_cmphex(e[11], ==, 0);
    e += e[2];
    /* index 2: FRU Information Device, 256 bytes */
    g_assert_cmphex(e[0], ==, 0x08);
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
    MiRig t;
    FemuCtrlState *c;
    uint8_t fru[2][256];
    uint8_t id[4096];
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

    g_assert_cmphex(femu_identify(c, 0, 1, 0, t.buf), ==, 0);
    qtest_memread(t.qts, t.buf, id, sizeof(id));
    g_assert_cmphex(mi_recv(c, 0x05, 0, 256, t.buf, &dw0), ==, 0);
    qtest_memread(t.qts, t.buf, fru[0], 256);
    mi_fru_check(fru[0], id);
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
    mi_fru_check(fru[0], id);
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
    MiRig t;
    FemuCtrlState *c;
    uint8_t d[255 * 16];
    uint8_t warn;
    uint32_t thresh;
    uint32_t dw0;
    uint16_t k;

    mi_start(&t);
    c = &t.c[0];
    /* the enable set RDY, CECO and CSTS; Clear Status returns them */
    mi_nshds(&t, 0, true, d);
    g_assert_cmphex(lduw_le_p(&d[4]), ==, 1 << 0 | 1 << 5 | 1 << 8);
    g_assert_cmphex(mi_ccs(&t, 0), ==, 0);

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
    MiRig t;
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
    mi_stop(&t);
}

/*
 * mi-subsys: two controllers of one femu-subsys. A poll lists both in
 * ID order; MAXRENT 0 returns one, SCTLID 1 the second, SCTLID 2 is past
 * the end. Clear Changed Flags clears only what it returned, and only
 * for the controller that took the command. Clear Status on one leaves
 * the CCSF of the other. A controller with a different nvme_mi, and
 * nvme_mi in OC-SSD mode, are refused.
 */
void femu_test_mi_subsys(void *obj, void *data, QGuestAllocator *alloc)
{
    MiRig t;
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
    mi_stop(&t);
}
