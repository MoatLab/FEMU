/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

/* Set Features 0Ch with the 32 entries @t (host numbers) */
static uint16_t femu_pl_apst_set(FemuCtrlState *c, uint64_t buf, bool on,
                                 const uint64_t *t)
{
    NvmeCmd cmd = { 0 };

    for (int i = 0; i < 32; i++) {
        qtest_writeq(c->pdev->bus->qts, buf + 8 * i, t[i]);
    }
    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(0x0c);
    cmd.cdw11 = cpu_to_le32(on);
    return FEMU_SC(femu_admin(c, &cmd));
}

/* Get Features 0Ch: APSTE, and the table must equal @want */
static void femu_pl_apst_check(FemuCtrlState *c, uint64_t buf, bool on,
                               const uint64_t *want)
{
    QTestState *qts = c->pdev->bus->qts;
    NvmeCmd cmd = { 0 };
    uint32_t res = 0;

    cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(0x0c);
    qtest_memset(qts, buf, 0xff, 256);
    g_assert_cmphex(FEMU_SC(femu_admin_result(c, &cmd, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res & 1, ==, on);
    for (int i = 0; i < 32; i++) {
        g_assert_cmphex(qtest_readq(qts, buf + 8 * i), ==, want[i]);
    }
}

#define FEMU_APST(ms, ps)       ((uint64_t)(ms) << 8 | (uint64_t)(ps) << 3)

/*
 * The APST table under a limit (8.1.18.6): rows of prohibited states go,
 * the rest are renumbered, and an ITPS that names a prohibited state names
 * the new PS0. The table from before the first limit comes back when the
 * limit rises (cut again) or goes; APSTE is the host's.
 */
void femu_test_power_limit_apst(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    /* A: rows 0 to 2 go to PS3 after 100, 200, 300 ms; row 3 names PS1 */
    const uint64_t a[32] = { FEMU_APST(100, 3), FEMU_APST(200, 3),
                             FEMU_APST(300, 3), FEMU_APST(0, 1) };
    const uint64_t a2[32] = { FEMU_APST(300, 1), 0 };
    const uint64_t b[32] = { FEMU_APST(400, 1) };
    const uint64_t a1[32] = { FEMU_APST(200, 2), FEMU_APST(300, 2), 0 };
    const uint64_t cc[32] = { FEMU_APST(500, 2) };
    const uint64_t due[32] = { FEMU_APST(50, 3) };
    const uint64_t empty[32] = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_pl_apst_set(&c, buf, true, a), ==, NVME_SUCCESS);
    femu_pl_apst_check(&c, buf, true, a);

    /* 6 W: old rows 2 and 3 as rows 0 and 1; row 3's ITPS 1 becomes 0 */
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(6), false), ==, NVME_SUCCESS);
    femu_pl_apst_check(&c, buf, true, a2);
    /* past NPSS 1, or a timed row to an operational state: refused */
    g_assert_cmphex(femu_pl_apst_set(&c, buf, true, a1), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_pl_apst_set(&c, buf, true, b), ==, NVME_SUCCESS);
    femu_pl_apst_check(&c, buf, true, b);

    /* 10 W: A cut for one state, not B */
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), false), ==, NVME_SUCCESS);
    femu_pl_apst_check(&c, buf, true, a1);

    /* C with APSTE off, then no limit: A, and APSTE stays off */
    g_assert_cmphex(femu_pl_apst_set(&c, buf, false, cc), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl(&c, 2u << 16, false), ==, NVME_SUCCESS);
    femu_pl_apst_check(&c, buf, false, a);

    /*
     * PS0 to PS3 after 50 ms is due when a 10 W limit comes: the move to
     * PS3 happens first, so the limit leaves the controller asleep.
     */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl_apst_set(&c, buf, true, due), ==, NVME_SUCCESS);
    g_usleep(150 * 1000);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), false), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ps_now(&c), ==, 2);

    /* a reset with a saved limit drops the table kept from before it */
    g_assert_cmphex(femu_pl(&c, 2u << 16, false), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl_apst_set(&c, buf, true, a), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), true), ==, NVME_SUCCESS);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_pl(&c, 2u << 16, true), ==, NVME_SUCCESS);
    femu_pl_apst_check(&c, buf, false, empty);

    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * A system reset of an enabled controller with power_limit: feature 23h
 * takes its saved value (10 W, NPSS 2), not the current one (6 W).
 */
void femu_test_power_limit_sysreset(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=pls,addr=5,devsz_mb=16,"
        "femu_mode=1,power_states=on,power_limit=on,ps_max_watts=15");
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    femu_enable(&c, pdev, &qs->alloc);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), true), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(6), false), ==, NVME_SUCCESS);
    femu_pl_check_id(&c, buf, 1, 525);
    qtest_qmp_assert_success(qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(qts, "RESET");
    qpci_iounmap(pdev, c.bar);
    memset(&c, 0, sizeof(c));
    femu_enable(&c, pdev, &qs->alloc);
    g_assert_cmphex(femu_pl_read(&c, 0), ==, FEMU_PL_W(10));
    femu_pl_check_id(&c, buf, 2, 900);
    g_assert_cmpuint(femu_ps_now(&c), ==, 0);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}
#define FEMU_SC_NS_WP           0x020
#define FEMU_SC_INTERRUPTED     0x021

/* an I/O or admin command of @opcode on @nsid, with CDW10 to 12 and PRP1 */
static uint16_t femu_wp_cmd(FemuCtrlState *c, bool admin, uint8_t opcode,
                            uint32_t nsid, uint32_t dw10, uint32_t dw11,
                            uint32_t dw12, uint64_t prp1)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = opcode;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(prp1);
    cmd.cdw10 = cpu_to_le32(dw10);
    cmd.cdw11 = cpu_to_le32(dw11);
    cmd.cdw12 = cpu_to_le32(dw12);
    return FEMU_SC(admin ? femu_admin(c, &cmd) : femu_io(c, &cmd));
}

static uint32_t femu_wp_get(FemuCtrlState *c, uint32_t nsid, uint8_t sel)
{
    uint32_t res = 0xff;

    g_assert_cmphex(FEMU_SC(femu_get_feature(c, FEMU_FID_NS_WP, sel, nsid,
                                             0, &res)), ==, NVME_SUCCESS);
    return res;
}

/* NSATTR bit 0 (CWP) in CNS 00h byte 99 and CNS 08h byte 8 */
static void femu_wp_check_cwp(FemuCtrlState *c, uint64_t buf, uint32_t nsid,
                              bool cwp)
{
    QTestState *qts = c->pdev->bus->qts;

    g_assert_cmphex(femu_identify(c, nsid, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 99) & 1, ==, cwp);
    g_assert_cmphex(femu_identify(c, nsid, 0x08, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 8) & 1, ==, cwp);
}

/*
 * Namespace Write Protection on two namespaces (oncs=0x19f). Each command
 * runs on namespace 1 unprotected first; protected, the ones that change
 * it fail with 20h and change nothing, and the others work. Namespace 2
 * stays writable, and a Format of all namespaces fails before it changes
 * namespace 2. A reset keeps the state.
 */
void femu_test_ns_wp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    const struct {
        const char *name;
        bool admin;
        uint8_t opcode;
        uint32_t dw10, dw11, dw12;
        bool allowed;
    } cmds[] = {
        { "write", false, NVME_CMD_WRITE, 8, 0, 7, false },
        { "write zeroes", false, NVME_CMD_WRITE_ZEROES, 8, 0, 7, false },
        { "write zeroes deac", false, NVME_CMD_WRITE_ZEROES, 8, 0,
          7 | 1u << 25, false },
        { "write uncorrectable", false, NVME_CMD_WRITE_UNCOR, 16, 0, 7,
          false },
        { "dsm deallocate", false, NVME_CMD_DSM, 0, 1 << 2, 0, false },
        { "copy", false, NVME_CMD_COPY, 24, 0, 0, false },
        { "dsm hint", false, NVME_CMD_DSM, 0, 1 << 0, 0, true },
        { "read", false, NVME_CMD_READ, 0, 0, 7, true },
        { "compare", false, NVME_CMD_COMPARE, 0, 0, 7, true },
        { "verify", false, NVME_CMD_VERIFY, 0, 0, 7, true },
        { "flush", false, NVME_CMD_FLUSH, 0, 0, 0, true },
    };
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    /* NWPC, log 12h (FSUPP, NCC, NIC, namespace scope), log 05h */
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 531), ==, 1);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x12, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * FEMU_FID_NS_WP), ==,
                    0x0010000d);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x05, buf, 4096, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * 0x09) & 0xc, ==, 0xc);

    /* selects, saving, the states FEMU does not offer, NSIDs */
    g_assert_cmphex(femu_wp_get(&c, 1, 0), ==, 0);
    g_assert_cmphex(femu_wp_get(&c, 1, 3), ==, 0x6);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FID_NS_WP, 0,
                                             NVME_NSID_BROADCAST, 0, NULL)),
                    ==, NVME_INVALID_NSID);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_NS_WP, true, 1, 1,
                                             NULL)), ==,
                    NVME_FID_NOT_SAVEABLE);
    g_assert_cmphex(femu_wp_set(&c, 1, 2), ==, NVME_FEAT_NOT_CHANGEABLE);
    g_assert_cmphex(femu_wp_set(&c, 1, 3), ==, NVME_FEAT_NOT_CHANGEABLE);
    g_assert_cmphex(femu_wp_set(&c, 1, 4), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_wp_get(&c, 1, 0), ==, 0);
    femu_wp_check_cwp(&c, buf, 1, false);

    /* the DSM range and the Copy descriptor: blocks 0 to 7 */
    qtest_memset(qts, list, 0, 64);
    qtest_writel(qts, list + 4, 8);
    qtest_writeq(qts, list + 8, 0);
    qtest_writew(qts, list + 32 + 16, 7);
    qtest_writeq(qts, list + 32 + 8, 0);

    /* unprotected: every command works */
    for (i = 0; i < ARRAY_SIZE(cmds); i++) {
        uint64_t prp = cmds[i].opcode == NVME_CMD_DSM ? list :
                       cmds[i].opcode == NVME_CMD_COPY ? list + 32 : buf;

        femu_power_write(&c, buf, 1, 0, 8, 0x5c, false);
        g_test_message("unprotected %s", cmds[i].name);
        g_assert_cmphex(femu_wp_cmd(&c, cmds[i].admin, cmds[i].opcode, 1,
                                    cmds[i].dw10, cmds[i].dw11, cmds[i].dw12,
                                    prp), ==, NVME_SUCCESS);
    }

    g_assert_cmphex(femu_get_lba_status(&c, buf, 0, 255, 0x10, 0), ==,
                    NVME_SUCCESS);

    /* protected: data 0xa1 in blocks 0 to 31, nothing may change it */
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    femu_power_write(&c, buf, 1, 8, 8, 0xa1, false);
    femu_power_write(&c, buf, 1, 16, 8, 0xa1, false);
    femu_power_write(&c, buf, 1, 24, 8, 0xa1, false);
    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_wp_get(&c, 1, 0), ==, 1);
    g_assert_cmphex(femu_wp_get(&c, 1, 1), ==, 1);
    g_assert_cmphex(femu_wp_get(&c, 1, 2), ==, 1);
    g_assert_cmphex(femu_wp_get(&c, 2, 0), ==, 0);
    femu_wp_check_cwp(&c, buf, 1, true);
    femu_wp_check_cwp(&c, buf, 2, false);
    for (i = 0; i < ARRAY_SIZE(cmds); i++) {
        uint64_t prp = cmds[i].opcode == NVME_CMD_DSM ? list :
                       cmds[i].opcode == NVME_CMD_COPY ? list + 32 : buf;

        if (cmds[i].opcode == NVME_CMD_WRITE ||
            cmds[i].opcode == NVME_CMD_COMPARE) {
            qtest_memset(qts, buf, cmds[i].opcode == NVME_CMD_WRITE ?
                         0xee : 0xa1, 4096);
        }
        g_test_message("protected %s", cmds[i].name);
        g_assert_cmphex(femu_wp_cmd(&c, cmds[i].admin, cmds[i].opcode, 1,
                                    cmds[i].dw10, cmds[i].dw11, cmds[i].dw12,
                                    prp), ==,
                        cmds[i].allowed ? NVME_SUCCESS : FEMU_SC_NS_WP);
    }
    for (i = 0; i < 32; i++) {
        femu_power_read(&c, buf, 1, i, 0xa1);
    }
    /* not in Figure 671 */
    g_assert_cmphex(femu_get_lba_status(&c, buf, 0, 255, 0x10, 0), ==,
                    FEMU_SC_NS_WP);

    /* namespace 2 takes writes; a Format of namespace 1 fails */
    femu_power_write(&c, buf, 2, 0, 8, 0xb2, false);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, FEMU_SC_NS_WP);

    /*
     * Namespace 2 protected, namespace 1 not: a Format of all fails
     * before it changes namespace 1, which comes first.
     */
    g_assert_cmphex(femu_wp_set(&c, 1, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_wp_set(&c, 2, 1), ==, NVME_SUCCESS);
    femu_power_write(&c, buf, 1, 0, 8, 0xc5, false);
    g_assert_cmphex(FEMU_SC(femu_format(&c, NVME_NSID_BROADCAST, 0, 0)), ==,
                    FEMU_SC_NS_WP);
    for (i = 0; i < 8; i++) {
        femu_power_read(&c, buf, 1, i, 0xc5);
        femu_power_read(&c, buf, 2, i, 0xb2);
    }
    g_assert_cmphex(femu_wp_set(&c, 2, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, NVME_SUCCESS);

    /* a reset keeps the state */
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_wp_get(&c, 1, 0), ==, 1);
    femu_wp_check_cwp(&c, buf, 1, true);
    qtest_memset(qts, buf, 0xee, 4096);
    g_assert_cmphex(femu_wp_cmd(&c, false, NVME_CMD_WRITE, 1, 0, 0, 7, buf),
                    ==, FEMU_SC_NS_WP);

    /* all namespaces at once, both ways */
    g_assert_cmphex(femu_wp_set(&c, NVME_NSID_BROADCAST, 1), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_wp_get(&c, 2, 0), ==, 1);
    g_assert_cmphex(femu_wp_cmd(&c, false, NVME_CMD_WRITE, 2, 0, 0, 7, buf),
                    ==, FEMU_SC_NS_WP);
    g_assert_cmphex(femu_wp_set(&c, NVME_NSID_BROADCAST, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_wp_get(&c, 1, 0), ==, 0);
    femu_wp_check_cwp(&c, buf, 1, false);
    femu_power_write(&c, buf, 1, 0, 8, 0xc3, false);
    femu_power_read(&c, buf, 1, 0, 0xc3);

    /*
     * Copy format 2 from protected namespace 2 into namespace 1 works;
     * into protected namespace 1 it fails and copies nothing.
     */
    qtest_memset(qts, buf, 0, 512);
    qtest_writew(qts, buf + 4, 0x4);
    g_assert_cmphex(femu_hbs(&c, true, buf), ==, NVME_SUCCESS);
    femu_power_write(&c, buf, 2, 16, 8, 0x9d, false);
    g_assert_cmphex(femu_wp_set(&c, 2, 1), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_copy_fmt2(&c, list, 64, 2, 16, 8)), ==,
                    NVME_SUCCESS);
    for (i = 64; i < 72; i++) {
        femu_power_read(&c, buf, 1, i, 0x9d);
    }
    femu_power_write(&c, buf, 1, 80, 8, 0x3e, false);
    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_copy_fmt2(&c, list, 80, 2, 16, 8)), ==,
                    FEMU_SC_NS_WP);
    for (i = 80; i < 88; i++) {
        femu_power_read(&c, buf, 1, i, 0x3e);
    }

    /* a block erase covers the protected namespaces; exiting does not */
    g_assert_cmphex(femu_sanitize(&c, 2), ==, FEMU_SC_NS_WP);
    g_assert_cmphex(femu_sanitize(&c, 1), ==, NVME_SUCCESS);
    femu_power_read(&c, buf, 1, 80, 0x3e);
    g_assert_cmphex(femu_wp_set(&c, NVME_NSID_BROADCAST, 0), ==,
                    NVME_SUCCESS);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * Protection releases the Streams resources of the namespace, and a
 * protected namespace takes no new ones (Figure 671 note 3).
 */
void femu_test_ns_wp_streams(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t result = 0;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_directive(&c, false, 0xffffffff, 1, 0x101, 0, 0,
                                   NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_directive(&c, true, 1, 0x103, 3, 0, 0, &result),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(result, ==, 3);
    g_assert_cmphex(femu_directive(&c, true, 1, 0x101, 0, buf, 32, NULL),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf + 22), ==, 3);

    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_directive(&c, true, 1, 0x101, 0, buf, 32, NULL),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf + 22), ==, 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 2), ==, 4);
    g_assert_cmphex(femu_directive(&c, true, 1, 0x103, 3, 0, 0, &result),
                    ==, FEMU_SC_NS_WP);

    g_assert_cmphex(femu_wp_set(&c, 1, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_directive(&c, true, 1, 0x103, 2, 0, 0, &result),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(result, ==, 2);

    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * The write buffer is destaged when protection comes: A durable (FUA), B
 * buffered over it, protect, cut. B reads back, and the protection
 * survives the cut. Without protection the same cut brings back C.
 */
void femu_test_ns_wp_buffer(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, true);
    femu_power_write(&c, buf, 1, 0, 8, 0xb2, false);
    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, NVME_SUCCESS);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xb2);
    g_assert_cmphex(femu_wp_get(&c, 1, 0), ==, 1);
    femu_wp_check_cwp(&c, buf, 1, true);
    qtest_memset(c.pdev->bus->qts, buf, 0xee, 4096);
    g_assert_cmphex(femu_wp_cmd(&c, false, NVME_CMD_WRITE, 1, 0, 0, 7, buf),
                    ==, FEMU_SC_NS_WP);

    /* the control: unprotected, the buffered page is lost */
    g_assert_cmphex(femu_wp_set(&c, 1, 0), ==, NVME_SUCCESS);
    femu_power_write(&c, buf, 1, 0, 8, 0xc3, true);
    femu_power_write(&c, buf, 1, 0, 8, 0xd4, false);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xc3);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* hold the FTL thread of device "wpd" off its rings, or let it go */
static void femu_wp_hold(QTestState *qts, bool hold)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/wpd',"
                           "'property':'x-ftl-hold','value':%d}}", hold);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/*
 * A write that changed the backend and waits on the FTL ring holds the
 * protection off: Set Features 84h fails with Command Interrupted and the
 * state stays. Once the write completes, the protection takes.
 */
void femu_test_ns_wp_drain(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeRwCmd rw = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x7e, 4096);
    femu_wp_hold(qts, true);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(7);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_usleep(100 * 1000);
    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, FEMU_SC_INTERRUPTED);
    g_assert_cmphex(femu_wp_get(&c, 1, 0), ==, 0);
    femu_wp_hold(qts, false);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, NVME_SUCCESS);
    femu_power_read(&c, buf, 1, 0, 0x7e);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * FUSES is 0, so a command that names a fused operation fails with Invalid
 * Field and does not run. A Compare that would miscompare, then its Write:
 * both fail, and the blocks keep their data. Admin commands too; FUSE 11b
 * is reserved. A normal command after them runs.
 */
void femu_test_fused_refused(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd cmd;
    int fuse;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);

    /* Compare against B (a miscompare), then Write C: neither runs */
    qtest_memset(qts, buf, 0xb2, 4096);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_CMD_COMPARE;
    cmd.flags = 1;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw12 = cpu_to_le32(7);
    g_assert_cmphex(FEMU_SC(femu_io(&c, &cmd)), ==, NVME_INVALID_FIELD);
    qtest_memset(qts, buf, 0xc3, 4096);
    cmd.opcode = NVME_CMD_WRITE;
    cmd.flags = 2;
    g_assert_cmphex(FEMU_SC(femu_io(&c, &cmd)), ==, NVME_INVALID_FIELD);
    for (int i = 0; i < 8; i++) {
        femu_power_read(&c, buf, 1, i, 0xa1);
    }

    /* each FUSE value on a Write and on an admin Identify */
    for (fuse = 1; fuse <= 3; fuse++) {
        qtest_memset(qts, buf, 0xd4, 4096);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_CMD_WRITE;
        cmd.flags = fuse;
        cmd.nsid = cpu_to_le32(1);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw12 = cpu_to_le32(7);
        g_assert_cmphex(FEMU_SC(femu_io(&c, &cmd)), ==, NVME_INVALID_FIELD);
        for (int i = 0; i < 8; i++) {
            femu_power_read(&c, buf, 1, i, 0xa1);
        }

        /* a refused Identify moves no data */
        qtest_memset(qts, buf, 0x6c, 4096);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_IDENTIFY;
        cmd.flags = fuse;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_CTRL);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
        g_assert_cmphex(qtest_readq(qts, buf), ==, 0x6c6c6c6c6c6c6c6cULL);
        g_assert_cmphex(qtest_readq(qts, buf + 4088), ==,
                        0x6c6c6c6c6c6c6c6cULL);
    }

    /* FUSES reads 0, and normal commands still run */
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 522), ==, 0);
    femu_power_write(&c, buf, 1, 0, 8, 0xe5, false);
    femu_power_read(&c, buf, 1, 0, 0xe5);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}
#define FEMU_SC_SANNS_BUSY      0x02c
#define FEMU_SC_SANNS_LIMIT     0x112

/* log 81h for @nsid into @buf; returns SSTAT */
static uint16_t femu_sanns_sstat(FemuCtrlState *c, uint32_t nsid,
                                 uint64_t buf)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(0x81 | (512 / 4 - 1) << 16);
    g_assert_cmphex(FEMU_SC(femu_admin(c, &cmd)), ==, NVME_SUCCESS);
    return qtest_readw(c->pdev->bus->qts, buf + 2);
}

/* Dword 1 of the completion that femu_complete() took last from @q */
static uint32_t femu_sanns_dw1(FemuCtrlState *c, FemuQueue *q)
{
    uint64_t slot = q->cq_addr +
                    ((q->cq_head + FEMU_QSIZE - 1) % FEMU_QSIZE) *
                    sizeof(NvmeCqe);
    NvmeCqe cqe;

    qtest_memread(c->pdev->bus->qts, slot, &cqe, sizeof(cqe));
    return le32_to_cpu(cqe.dw1);
}

/* log 7Fh with NLT @nlt into @buf: the number of NSIDs; GENCTR too */
static uint64_t femu_sanns_list(FemuCtrlState *c, uint64_t buf, bool nlt,
                                uint64_t *gen)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(0x7f | (uint32_t)nlt << 8 | (64 / 4 - 1) << 16);
    qtest_memset(c->pdev->bus->qts, buf, 0xff, 64);
    g_assert_cmphex(FEMU_SC(femu_admin(c, &cmd)), ==, NVME_SUCCESS);
    if (gen) {
        *gen = qtest_readq(c->pdev->bus->qts, buf);
    }
    return qtest_readq(c->pdev->bus->qts, buf + 8);
}

/*
 * Set test hook @prop of device "sanns": x-fetch-hold is a bool,
 * x-ftl-hold a number.
 */
static void femu_sanns_hold(QTestState *qts, const char *prop, bool on)
{
    QDict *rsp = g_str_equal(prop, "x-ftl-hold") ?
        qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                  "'path':'/machine/peripheral/sanns',"
                  "'property':%s,'value':%d}}", prop, on) :
        qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                  "'path':'/machine/peripheral/sanns',"
                  "'property':%s,'value':%i}}", prop, on);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/* submit an 8-block Write of @pattern to @nsid at @lba; do not wait */
static void femu_sanns_write(FemuCtrlState *c, uint64_t buf, uint32_t nsid,
                             uint64_t lba, uint8_t pattern)
{
    NvmeRwCmd rw = { 0 };

    qtest_memset(c->pdev->bus->qts, buf, pattern, 4096);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(nsid);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(lba);
    rw.nlb = cpu_to_le16(7);
    femu_submit(c, &c->io, (NvmeCmd *)&rw);
}

/*
 * Sanitize Namespace (8Ch) with sanitize_ms 200 on two namespaces. NDE is
 * set for a new namespace and cleared by a write. A crypto erase of
 * namespace 1 refuses its I/O (Flush aside), a second one and a Sanitize
 * while it runs; namespace 2 keeps working. At the end namespace 1 reads
 * zero, its log shows SOS 001b and NDE, and an event names log 81h.
 */
void femu_test_sanitize_ns(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t res = 0;
    uint64_t gen = 0, gen2 = 0;
    uint16_t cid, want;
    NvmeCmd fmt = { 0 };
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    /* log 05h: 8Ch changes logical blocks; the subsystem log: MNSOIP 1 */
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x05, buf, 4096, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * FEMU_ADM_SANITIZE_NS), ==,
                    0x3);
    femu_sanns_sstat(&c, 0, buf);
    g_assert_cmphex(qtest_readl(qts, buf + 40), ==, 1);
    g_assert_cmphex(qtest_readl(qts, buf + 44), ==, 0);

    /* a new namespace: NDE, GDE, SOS 000b; STNSID, no MNSOIP */
    g_assert_cmphex(femu_sanns_sstat(&c, 1, buf), ==, 0x500);
    g_assert_cmphex(qtest_readl(qts, buf + 40), ==, 0xffffffff);
    g_assert_cmphex(qtest_readl(qts, buf + 44), ==, 1);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    femu_power_write(&c, buf, 2, 0, 8, 0xb2, false);
    g_assert_cmphex(femu_sanns_sstat(&c, 1, buf), ==, 0);

    /* refused, and nothing changes */
    g_assert_cmphex(femu_sanns(&c, 0, 0x4), ==, NVME_INVALID_NSID);
    g_assert_cmphex(femu_sanns(&c, NVME_NSID_BROADCAST, 0x4), ==,
                    NVME_INVALID_NSID);
    g_assert_cmphex(femu_sanns(&c, 3, 0x4), ==, NVME_INVALID_NSID);
    g_assert_cmphex(femu_sanns(&c, 1, 0x5), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_sanns(&c, 1, 0x2), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_sanns(&c, 1, 0x4 | 1 << 10), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_sanns(&c, 1, 0x1), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_sanns_sstat(&c, 1, buf), ==, 0);
    femu_power_read(&c, buf, 1, 0, 0xa1);

    /* namespace 1 in progress */
    g_assert_cmphex(femu_sanns(&c, 1, 0x4), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_sanns_sstat(&c, 1, buf) & 0x7, ==, 0x2);
    g_assert_cmpuint(qtest_readw(qts, buf), <, 0xffff);
    g_assert_cmphex(femu_wp_cmd(&c, false, NVME_CMD_READ, 1, 0, 0, 7, buf),
                    ==, FEMU_SC_SANNS_BUSY);
    g_assert_cmphex(femu_wp_cmd(&c, false, NVME_CMD_FLUSH, 1, 0, 0, 0, 0),
                    ==, NVME_SUCCESS);
    femu_power_read(&c, buf, 2, 0, 0xb2);
    g_assert_cmphex(femu_sanns(&c, 1, 0x4), ==, FEMU_SC_SANNS_BUSY);
    g_assert_cmphex(femu_sanns(&c, 2, 0x4), ==, FEMU_SC_SANNS_LIMIT);
    g_assert_cmphex(femu_sanitize(&c, 0x2), ==, FEMU_SC_SANNS_BUSY);
    fmt.opcode = 0x80;
    fmt.nsid = cpu_to_le32(1);
    g_assert_cmphex(FEMU_SC(femu_admin(&c, &fmt)), ==, FEMU_SC_SANNS_BUSY);
    g_assert_cmphex(femu_get_lba_status(&c, buf, 0, 255, 0x10, 0), ==,
                    FEMU_SC_SANNS_BUSY);

    /* Figures 144 and 145: what names namespace 1 or all, or changes it */
    g_assert_cmphex(femu_wp_cmd(&c, true, NVME_ADM_CMD_GET_LOG_PAGE, 1,
                                0x02 | (512 / 4 - 1) << 16, 0, 0, buf), ==,
                    FEMU_SC_SANNS_BUSY);
    g_assert_cmphex(femu_wp_cmd(&c, true, NVME_ADM_CMD_GET_LOG_PAGE, 2,
                                0x02 | (512 / 4 - 1) << 16, 0, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x05, 0, 1, 0, NULL)), ==,
                    FEMU_SC_SANNS_BUSY);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x05, 0, 2, 0, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x05, false,
                                             NVME_NSID_BROADCAST, 0, NULL)),
                    ==, FEMU_SC_SANNS_BUSY);
    g_assert_cmphex(femu_wp_cmd(&c, true, 0x14, 1, 1, 0, 0, 0), ==,
                    FEMU_SC_SANNS_BUSY);
    g_assert_cmphex(femu_wp_cmd(&c, true, 0x11, 0, 0, 0, 0, buf), ==,
                    FEMU_SC_SANNS_BUSY);
    /* log 7Fh: namespace 1 in progress; none erased and idle */
    g_assert_cmphex(femu_sanns_list(&c, buf, false, &gen), ==, 1);
    g_assert_cmphex(qtest_readl(qts, buf + 16), ==, 1);
    g_assert_cmphex(femu_sanns_list(&c, buf, true, NULL), ==, 0);

    /* it ends: an event for log 81h, NDE, SOS 001b, the data gone */
    want = femu_aer(&c);
    qtest_clock_step(qts, 250 * 1000 * 1000LL);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x810106);
    g_assert_cmphex(femu_sanns_dw1(&c, &c.admin), ==, 1);
    /* an inactive NSID has no log 81h */
    g_assert_cmphex(femu_wp_cmd(&c, true, NVME_ADM_CMD_GET_LOG_PAGE, 3,
                                0x81 | (512 / 4 - 1) << 16, 0, 0, buf), ==,
                    NVME_INVALID_NSID);
    g_assert_cmphex(femu_sanns_sstat(&c, 1, buf), ==, 0x401);
    g_assert_cmphex(qtest_readw(qts, buf), ==, 0xffff);
    g_assert_cmphex(qtest_readl(qts, buf + 4), ==, 0x4);
    for (i = 0; i < 8; i++) {
        femu_power_read(&c, buf, 1, i, 0);
        femu_power_read(&c, buf, 2, i, 0xb2);
    }
    g_assert_cmphex(femu_sanns_sstat(&c, 2, buf), ==, 0);
    g_assert_cmphex(femu_sanns_list(&c, buf, false, &gen2), ==, 0);
    g_assert_cmpuint(gen2, >, gen);
    g_assert_cmphex(femu_sanns_list(&c, buf, true, NULL), ==, 1);
    g_assert_cmphex(qtest_readl(qts, buf + 16), ==, 1);

    /* a write clears NDE; SOS stays; it leaves the erased list */
    femu_power_write(&c, buf, 1, 8, 8, 0xc3, false);
    g_assert_cmphex(femu_sanns_sstat(&c, 1, buf), ==, 0x1);
    g_assert_cmphex(femu_sanns_list(&c, buf, true, &gen), ==, 0);
    g_assert_cmpuint(gen, >, gen2);

    /* now namespace 2: namespace 1 keeps what was written since */
    g_assert_cmphex(femu_sanns(&c, 2, 0x4), ==, NVME_SUCCESS);
    qtest_clock_step(qts, 250 * 1000 * 1000LL);
    /*
     * No AER was outstanding. A read with RAE keeps the event, so the
     * next AER returns it with NSID 2 in Dword 1.
     */
    g_assert_cmphex(femu_wp_cmd(&c, true, NVME_ADM_CMD_GET_LOG_PAGE, 2,
                                0x81 | 1 << 15 | (512 / 4 - 1) << 16, 0, 0,
                                buf), ==, NVME_SUCCESS);
    want = femu_aer(&c);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x810106);
    g_assert_cmphex(femu_sanns_dw1(&c, &c.admin), ==, 2);
    g_assert_cmphex(femu_sanns_sstat(&c, 2, buf), ==, 0x401);
    for (i = 0; i < 8; i++) {
        femu_power_read(&c, buf, 2, i, 0);
        femu_power_read(&c, buf, 1, 8 + i, 0xc3);
    }

    /*
     * A Write queued and not fetched when the sanitize starts never runs,
     * also after it ends: it completes with 2Ch.
     */
    femu_sanns_hold(qts, "x-fetch-hold", true);
    femu_sanns_write(&c, buf, 1, 16, 0xee);
    g_assert_cmphex(femu_sanns(&c, 1, 0x4), ==, NVME_SUCCESS);
    qtest_clock_step(qts, 250 * 1000 * 1000LL);
    femu_sanns_hold(qts, "x-fetch-hold", false);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    FEMU_SC_SANNS_BUSY);
    for (i = 16; i < 24; i++) {
        femu_power_read(&c, buf, 1, i, 0);
    }

    /* a fetched Write the FTL has not finished: also 2Ch */
    femu_sanns_hold(qts, "x-ftl-hold", true);
    femu_sanns_write(&c, buf, 1, 24, 0xee);
    g_usleep(300 * 1000);
    g_assert_cmphex(femu_sanns(&c, 1, 0x4), ==, NVME_SUCCESS);
    qtest_clock_step(qts, 250 * 1000 * 1000LL);
    femu_sanns_hold(qts, "x-ftl-hold", false);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    FEMU_SC_SANNS_BUSY);
    femu_power_read(&c, buf, 1, 24, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}
#define FEMU_SC_CANCEL_CID      0x184

/*
 * Deferred abort: with the FTL held, three Writes wait in to_ftl, two to
 * namespace 1 and one to namespace 2. A Cancel of all of namespace 1
 * reports CEDA 2. After the release the two complete with Command Abort
 * Requested, the third with success; the FTL step still ran, so the data
 * reads back. The request slots then serve new commands as usual.
 */
void femu_test_cancel_deferred(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t wbuf[3];
    uint16_t cid[3];
    uint16_t sc[3];
    uint32_t res = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* each Write keeps its own buffer until it completes */
    for (int i = 0; i < 3; i++) {
        wbuf[i] = guest_alloc(alloc, 4096);
    }
    femu_cancel_hook(qts, "cancel", "x-ftl-hold", 1);
    cid[0] = femu_cancel_rw(&c, wbuf[0], 1, 0, true, 0xa1);
    cid[1] = femu_cancel_rw(&c, wbuf[1], 2, 0, true, 0xa2);
    cid[2] = femu_cancel_rw(&c, wbuf[2], 1, 8, true, 0xa1);
    g_usleep(300 * 1000);
    g_assert_cmphex(femu_cancel(&c, 1, 0xffff, c.io.qid, 1, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 2 << 16);
    femu_cancel_hook(qts, "cancel", "x-ftl-hold", 0);
    femu_cancel_reap(&c, 3, cid, sc, NULL);
    g_assert_cmphex(sc[0], ==, NVME_CMD_ABORT_REQ);
    g_assert_cmphex(sc[1], ==, NVME_SUCCESS);
    g_assert_cmphex(sc[2], ==, NVME_CMD_ABORT_REQ);
    for (int i = 0; i < 16; i++) {
        femu_power_read(&c, buf, 1, i, 0xa1);
        femu_power_read(&c, buf, 2, i % 8, 0xa2);
    }
    /* nothing left: a second Cancel finds no command */
    g_assert_cmphex(femu_cancel(&c, NVME_NSID_BROADCAST, 0xffff, c.io.qid,
                                1, &res), ==, NVME_SUCCESS);
    g_assert_cmphex(res, ==, 0);
    for (int i = 0; i < FEMU_QSIZE; i++) {
        femu_power_write(&c, buf, 1, 16, 8, 0xb3, false);
    }
    femu_power_read(&c, buf, 1, 16, 0xb3);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    for (int i = 0; i < 3; i++) {
        guest_free(alloc, wbuf[i]);
    }
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * Immediate abort: a Read held past its FTL step, first in pq (x-cpl-hold
 * 2), then in the return ring (1). A single Cancel by CID reports CMDA 1,
 * and the Read completes with Command Abort Requested. The two CQEs may
 * post in either order (5.2.1.1).
 */
void femu_test_cancel_immediate(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    const uint32_t nsid[2] = { NVME_NSID_BROADCAST, 1 };
    uint16_t cid[2];
    uint16_t sc[2];
    uint32_t res[2];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* a mapped page, so the Read reaches the media */
    femu_power_write(&c, buf, 1, 0, 8, 0xc4, false);
    for (int hold = 2; hold >= 1; hold--) {
        femu_cancel_hook(qts, "cancel", "x-cpl-hold", hold);
        cid[0] = femu_cancel_rw(&c, buf, 1, 0, false, 0);
        femu_cancel_wait_cpl(qts, "cancel", 1);
        cid[1] = femu_cancel_submit(&c, nsid[hold - 1], cid[0], c.io.qid, 0);
        femu_cancel_reap(&c, 2, cid, sc, res);
        g_assert_cmphex(sc[0], ==, NVME_CMD_ABORT_REQ);
        g_assert_cmphex(sc[1], ==, NVME_SUCCESS);
        g_assert_cmphex(res[1], ==, 1);
        femu_cancel_wait_cpl(qts, "cancel", 0);
    }
    femu_cancel_hook(qts, "cancel", "x-cpl-hold", 0);
    femu_power_read(&c, buf, 1, 0, 0xc4);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * An immediate abort completes a Read before its 100 ms model time, from
 * pq (x-cpl-hold 2) and from the return ring (1). Its stage times end at
 * the abort, so they add up to its total, in the controller's stages and
 * in the read class of namespace 1.
 */
void femu_test_cancel_stages(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint16_t cid[2];
    uint16_t sc[2];
    uint32_t res[2];
    QDict *rsp;
    QDict *ret;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xc7, false);
    for (int hold = 2; hold >= 1; hold--) {
        femu_cancel_wait_cpl(qts, "cancel", 0);
        rsp = qtest_qmp(qts, "{'execute':'query-femu-stages',"
                        "'arguments':{'reset':true}}");
        qobject_unref(rsp);
        rsp = qtest_qmp(qts, "{'execute':'query-femu-stages',"
                        "'arguments':{'nsid':1,'reset':true}}");
        qobject_unref(rsp);
        femu_cancel_hook(qts, "cancel", "x-cpl-hold", hold);
        cid[0] = femu_cancel_rw(&c, buf, 1, 0, false, 0);
        femu_cancel_wait_cpl(qts, "cancel", 1);
        cid[1] = femu_cancel_submit(&c, 1, cid[0], c.io.qid, 0);
        femu_cancel_reap(&c, 2, cid, sc, res);
        g_assert_cmphex(sc[0], ==, NVME_CMD_ABORT_REQ);
        g_assert_cmphex(res[1], ==, 1);
        femu_cancel_hook(qts, "cancel", "x-cpl-hold", 0);
        /* a pause: the pollers have recorded what they posted */
        femu_cancel_wait_cpl(qts, "cancel", 0);
        rsp = qtest_qmp(qts, "{'execute':'query-femu-stages',"
                        "'arguments':{'nsid':1}}");
        ret = qdict_get_qdict(rsp, "return");
        /* the Read and the Cancel; the Read alone in the read class */
        g_assert_cmpint(qdict_get_int(femu_stage(ret, "total"), "count"),
                        ==, 2);
        femu_stages_check_sum(ret);
        g_assert_cmpint(qdict_get_int(femu_stage(qdict_get_qdict(ret, "read"),
                                                 "total"), "count"), ==, 1);
        femu_stages_check_sum(qdict_get_qdict(ret, "read"));
        qobject_unref(rsp);
    }

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * The field checks (Figures 590 and 591), a CID that is not found, a
 * single Cancel whose CID names another namespace (the target is left as
 * it was), and the effects log entry.
 */
void femu_test_cancel_checks(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint16_t sq;
    uint16_t cid;
    uint32_t res = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    sq = c.io.qid;
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x05, buf, 4096, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 1024 + 4 * FEMU_IO_CANCEL), ==,
                    0x1);

    g_assert_cmphex(femu_cancel(&c, 1, c.cid, sq, 0, NULL), ==,
                    FEMU_SC_CANCEL_CID);
    g_assert_cmphex(femu_cancel(&c, 1, 0x10, sq + 1, 0, NULL), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_cancel(&c, 1, 0x10, sq, 1, NULL), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_cancel(&c, 1, 0xffff, sq, 2, NULL), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_cancel(&c, 0, 0xffff, sq, 1, NULL), ==,
                    NVME_INVALID_NSID);
    res = 0xdead;
    g_assert_cmphex(femu_cancel(&c, 1, 0xfff0, sq, 0, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 0);

    femu_cancel_hook(qts, "cancel", "x-ftl-hold", 1);
    cid = femu_cancel_rw(&c, buf, 2, 0, true, 0xd5);
    g_usleep(300 * 1000);
    g_assert_cmphex(femu_cancel(&c, 1, cid, sq, 0, NULL), ==,
                    NVME_INVALID_FIELD);
    femu_cancel_hook(qts, "cancel", "x-ftl-hold", 0);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    NVME_SUCCESS);
    femu_power_read(&c, buf, 2, 0, 0xd5);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* cancel off: 18h is not supported; and the refusals at realize */
void femu_test_cancel_refused(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'femu_mode':5,'cancel':true", "a mode other than bbssd or NoSSD" },
        { "'femu_mode':1,'cancel':true,'buffer_size':16", "buffer_size" },
        { "'femu_mode':1,'cancel':true,'mapping':'dftl'",
          "a mapping other than page" },
        { "'femu_mode':1,'cancel':true,'ocp':true", "ocp" },
    };
    QDict *rsp;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x05, buf, 4096, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 1024 + 4 * FEMU_IO_CANCEL), ==,
                    0);
    g_assert_cmphex(femu_cancel(&c, 1, 0xffff, c.io.qid, 1, NULL), ==,
                    NVME_INVALID_OPCODE);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    for (i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'cancelr','addr':'5','devsz_mb':16,%s}}",
            cases[i].opts);
        const char *desc;

        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i].opts, desc);
        g_assert_nonnull(strstr(desc, cases[i].msg));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/* mapped, lost and orphan pages of the FTL of device "shftl" */
static void femu_shftl_check(QTestState *qts, uint64_t *mapped,
                             uint64_t *lost, uint64_t *orphans)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/shftl',"
                           "'property':'x-ftl-check'}}");

    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           mapped, lost, orphans), ==, 3);
    qobject_unref(rsp);
}

/* the first block of each NAND page of @nsid in [0, @pages) reads @pat */
static void femu_shftl_read(FemuCtrlState *c, uint64_t buf, uint32_t nsid,
                            uint32_t pages, uint8_t pat)
{
    for (uint32_t p = 0; p < pages; p++) {
        femu_power_read(c, buf, nsid, p * 8, pat);
    }
}

#define FEMU_SHFTL_PAGES    128     /* NAND pages in each namespace */

/*
 * The pages of each namespace: namespace 1 wrote its 128 pages 4 times,
 * namespace 2 once, and GC moved pages of namespace 2, which namespace 1
 * never overwrote. The namespace counters add up to the device counters.
 */
static void femu_shftl_counters(QTestState *qts)
{
    const char *key[3] = { "host-write-pages", "nand-write-pages",
                           "gc-write-pages" };
    uint64_t sum[3] = { 0 };
    uint64_t dev[3];

    for (uint32_t nsid = 1; nsid <= 2; nsid++) {
        g_autofree char *args = g_strdup_printf("'nsid':%u", nsid);
        QDict *rsp;
        QDict *ns = femu_query_ns(qts, args, &rsp);
        QDict *nc = qdict_get_qdict(ns, "namespace-counters");
        QDict *ctr = qdict_get_qdict(ns, "counters");

        g_assert_nonnull(nc);
        g_assert_cmpuint(qdict_get_int(nc, "host-write-pages"), ==,
                         (nsid == 1 ? 4 : 1) * FEMU_SHFTL_PAGES);
        /* no buffer: each host page is one program of its own namespace */
        g_assert_cmpuint(qdict_get_int(nc, "nand-write-pages"), ==,
                         qdict_get_int(nc, "host-write-pages"));
        if (nsid == 2) {
            g_assert_cmpuint(qdict_get_int(nc, "gc-write-pages"), >, 0);
        }
        g_assert_cmpfloat_with_epsilon(qdict_get_double(nc, "waf"),
            ((double)qdict_get_int(nc, "nand-write-pages") +
             (double)qdict_get_int(nc, "gc-write-pages")) /
            (double)qdict_get_int(nc, "host-write-pages"), 0.000000001);
        for (int k = 0; k < 3; k++) {
            sum[k] += qdict_get_int(nc, key[k]);
            dev[k] = qdict_get_int(ctr, key[k]);
        }
        qobject_unref(rsp);
    }
    for (int k = 0; k < 3; k++) {
        g_assert_cmpuint(sum[k], ==, dev[k]);
    }
}

/* Divide four channels and four LUNs over two pairs of namespaces. */
void femu_test_ns_channels(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (unsigned i = 1; i <= 4; i++) {
        g_autofree char *args = g_strdup_printf("'nsid':%u", i);
        QDict *rsp;
        QDict *ns = femu_query_ns(qts, args, &rsp);
        QDict *geo = qdict_get_qdict(ns, "geometry");

        g_assert_cmpuint(qdict_get_int(geo, "channels"), ==, 2);
        g_assert_cmpuint(qdict_get_int(geo, "luns-per-channel"), ==, 2);
        g_assert_false(qdict_haskey(ns, "shared-ftl-nsid"));
        qobject_unref(rsp);
        /* 24 MiB raw with 50% OP leaves 4 MiB per namespace. */
        femu_power_write(&c, buf, i, 8184, 8, 0x10 + i, false);
    }
    for (unsigned i = 1; i <= 4; i++) {
        femu_power_read(&c, buf, i, 8184, 0x10 + i);
    }
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * shared_ftl: two namespaces of 512 KiB place into one FTL. Their first
 * writes alternate, so each line holds pages of both. Overwrites of
 * namespace 1 then make GC move live pages of namespace 2. The FTL keeps
 * every mapping, and both namespaces read back.
 */
void femu_test_shared_ftl(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;
    QDict *rsp;
    QDict *ns;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (uint32_t p = 0; p < FEMU_SHFTL_PAGES; p++) {
        femu_power_write(&c, buf, 1, p * 8, 8, 0x10, false);
        femu_power_write(&c, buf, 2, p * 8, 8, 0x5b, false);
    }
    for (int round = 1; round <= 3; round++) {
        for (uint32_t p = 0; p < FEMU_SHFTL_PAGES; p++) {
            femu_power_write(&c, buf, 1, p * 8, 8, 0x10 + round, false);
        }
    }
    ns = femu_query_ns(qts, "'nsid':2", &rsp);
    g_assert_cmpuint(qdict_get_int(ns, "shared-ftl-nsid"), ==, 1);
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(ns, "counters"),
                                   "gc-write-pages"), >, 0);
    qobject_unref(rsp);
    femu_shftl_counters(qts);
    femu_shftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 2 * FEMU_SHFTL_PAGES);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_shftl_read(&c, buf, 2, FEMU_SHFTL_PAGES, 0x5b);
    femu_shftl_read(&c, buf, 1, FEMU_SHFTL_PAGES, 0x13);
    /* a page that finds no place is not a host page of namespace 2 */
    femu_place_fail_id(qts, "shftl", 1);
    {
        NvmeRwCmd rw = { 0 };

        qtest_memset(qts, buf, 0x5c, 4096);
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(2);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.nlb = cpu_to_le16(7);
        g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                        NVME_CAP_EXCEEDED);
    }
    femu_shftl_counters(qts);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * Format of one namespace of a shared FTL unmaps only its slice: the
 * other keeps its mappings and its data.
 */
void femu_test_shared_ftl_format(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (uint32_t p = 0; p < FEMU_SHFTL_PAGES; p++) {
        femu_power_write(&c, buf, 1, p * 8, 8, 0x21, false);
        femu_power_write(&c, buf, 2, p * 8, 8, 0x22, false);
    }
    femu_shftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 2 * FEMU_SHFTL_PAGES);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    femu_shftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, FEMU_SHFTL_PAGES);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_shftl_read(&c, buf, 2, FEMU_SHFTL_PAGES, 0x22);
    femu_shftl_read(&c, buf, 1, 4, 0);
    /* namespace 1 works again; then namespace 2 goes */
    femu_power_write(&c, buf, 1, 0, 8, 0x23, false);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 2, 0, 0)), ==, NVME_SUCCESS);
    femu_shftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 1);
    femu_power_read(&c, buf, 1, 0, 0x23);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * With a write buffer, pages of namespace 2 may wait in it when namespace
 * 1 is formatted. The Format drops only the entries of namespace 1, so a
 * Flush of namespace 2 still maps its pages.
 */
void femu_test_shared_ftl_buffer(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x30, false);
    for (uint32_t p = 0; p < 8; p++) {
        femu_power_write(&c, buf, 2, p * 8, 8, 0x31, false);
    }
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    femu_power_flush(&c, 2);
    femu_shftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 8);
    g_assert_cmpuint(lost, ==, 0);
    femu_shftl_read(&c, buf, 2, 8, 0x31);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* the refusals of shared_ftl at realize */
void femu_test_shared_ftl_refused(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QTestState *qts = ((QFemu *)obj)->dev.bus->qts;
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'devsz_mb':16,'mapping':'dftl'", "a mapping other than page" },
        { "'devsz_mb':16,'ns_wp':true", "ns_wp" },
        { "'devsz_mb':16,'telemetry_da4':true", "telemetry_da4" },
        { "'devsz_mb':16,'namespace_sizes':'514K,510K'",
          "whole NAND pages" },
        /* each fits alone; together they leave GC no room */
        { "'devsz_mb':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':8,"
          "'blks_per_pl':8,'pls_per_lun':1,'luns_per_ch':2,'nchs':2",
          "share one FTL" },
    };
    QDict *rsp;

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'shftlr','addr':'5','femu_mode':1,"
            "'namespaces':2,'shared_ftl':true,%s}}", cases[i].opts);
        const char *desc;

        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i].opts, desc);
        g_assert_nonnull(strstr(desc, cases[i].msg));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/*
 * stage_ns: 8 Reads of mapped pages of namespace 1 (3 ms each) and 4
 * Writes of namespace 2 land in their own classes, with the durations,
 * bands and sums the controller's stages have. A reset of namespace 1
 * leaves namespace 2 and the controller's stages as they were.
 */
void femu_test_io_stages_ns(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    QDict *rsp;
    QDict *ret;
    QDict *rd;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (i = 0; i < 8; i++) {
        femu_power_write(&c, buf, 1, i * 8, 8, 0x41, false);
    }
    for (uint32_t nsid = 0; nsid <= 2; nsid++) {
        femu_stages_ns(qts, nsid, true, &rsp);
        qobject_unref(rsp);
    }
    for (i = 0; i < 8; i++) {
        femu_power_read(&c, buf, 1, i * 8, 0x41);
    }
    for (i = 0; i < 4; i++) {
        femu_power_write(&c, buf, 2, i * 8, 8, 0x42, false);
    }
    /* a pause: the pollers have recorded every CQE they posted */
    femu_cancel_wait_cpl(qts, "stns", 0);

    ret = femu_stages_ns(qts, 1, false, &rsp);
    g_assert_cmpuint(qdict_get_int(ret, "nsid"), ==, 1);
    rd = qdict_get_qdict(ret, "read");
    g_assert_cmpint(femu_stage_count(rd), ==, 8);
    g_assert_cmpint(femu_stage_count(qdict_get_qdict(ret, "write")), ==, 0);
    g_assert_cmpuint(qdict_get_int(femu_stage(rd, "total"), "max-ns"), >=,
                     3000000);
    g_assert_cmpuint(qdict_get_int(femu_stage(rd, "total"), "sum-ns"), >=,
                     8 * 3000000);
    femu_stage_check_buckets(femu_stage(rd, "total"));
    femu_stages_check_sum(rd);
    femu_stages_check_bands(rd);
    g_assert_cmpint(femu_stage_count(ret), ==, 12);
    qobject_unref(rsp);

    ret = femu_stages_ns(qts, 2, false, &rsp);
    g_assert_cmpint(femu_stage_count(qdict_get_qdict(ret, "read")), ==, 0);
    rd = qdict_get_qdict(ret, "write");
    g_assert_cmpint(femu_stage_count(rd), ==, 4);
    g_assert_cmpuint(qdict_get_int(femu_stage(rd, "total"), "sum-ns"), >, 0);
    femu_stages_check_sum(rd);
    femu_stages_check_bands(rd);
    qobject_unref(rsp);

    /* bad selectors fail before a reset clears anything */
    for (i = 0; i < 2; i++) {
        rsp = qtest_qmp(qts, "{'execute':'query-femu-stages','arguments':"
                        "{'nsid':%d,'reset':true}}", i ? 9 : 0);
        g_assert_true(qdict_haskey(rsp, "error"));
        qobject_unref(rsp);
    }
    ret = femu_stages_ns(qts, 1, false, &rsp);
    g_assert_cmpint(femu_stage_count(qdict_get_qdict(ret, "read")), ==, 8);
    g_assert_cmpint(femu_stage_count(ret), ==, 12);
    qobject_unref(rsp);

    /* reset namespace 1 only */
    ret = femu_stages_ns(qts, 1, true, &rsp);
    g_assert_cmpint(femu_stage_count(qdict_get_qdict(ret, "read")), ==, 8);
    qobject_unref(rsp);
    ret = femu_stages_ns(qts, 1, false, &rsp);
    rd = qdict_get_qdict(ret, "read");
    g_assert_cmpint(femu_stage_count(rd), ==, 0);
    g_assert_cmpint(qdict_get_int(femu_stage(rd, "total"), "sum-ns"), ==, 0);
    g_assert_cmpint(qdict_get_int(femu_stage(rd, "total"), "max-ns"), ==, 0);
    g_assert_cmpint(qlist_size(qdict_get_qlist(rd, "bands")), ==, 0);
    g_assert_cmpint(femu_stage_count(ret), ==, 12);
    qobject_unref(rsp);
    ret = femu_stages_ns(qts, 2, false, &rsp);
    g_assert_cmpint(femu_stage_count(qdict_get_qdict(ret, "write")), ==, 4);
    qobject_unref(rsp);
    /* a reset of the controller's stages keeps the namespace classes */
    femu_stages_ns(qts, 0, true, &rsp);
    qobject_unref(rsp);
    ret = femu_stages_ns(qts, 2, false, &rsp);
    g_assert_cmpint(femu_stage_count(ret), ==, 0);
    g_assert_cmpint(femu_stage_count(qdict_get_qdict(ret, "write")), ==, 4);
    qobject_unref(rsp);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* nsid without stage_ns, and stage_ns without io_stages or with ns_mgmt */
void femu_test_io_stages_ns_refused(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QTestState *qts = ((QFemu *)obj)->dev.bus->qts;
    const char *cases[][2] = {
        { "'stage_ns':true", "stage_ns needs io_stages=on" },
        { "'stage_ns':true,'io_stages':true,'ns_mgmt':true",
          "stage_ns is not supported with ns_mgmt" },
    };
    QDict *rsp;

    rsp = qtest_qmp(qts, "{'execute':'query-femu-stages','arguments':"
                    "{'nsid':1}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "stage_ns"));
    qobject_unref(rsp);
    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'stnsr','addr':'5','femu_mode':1,"
            "'devsz_mb':16,%s}}", cases[i][0]);
        const char *desc;

        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i][0], desc);
        g_assert_nonnull(strstr(desc, cases[i][1]));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/* x-durable-check of device "power": LPNs, generations, ended ones */
static void femu_durable_counts(QTestState *qts, uint64_t *lpns,
                                uint64_t *gens, uint64_t *ended)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/power',"
                           "'property':'x-durable-check'}}");

    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           lpns, gens, ended), ==, 3);
    qobject_unref(rsp);
}

void femu_test_fdp_ns_durable(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(2) };
    uint64_t lpns, gens, ended;
    int64_t t0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x31, false);
    femu_power_write(&c, buf, 2, 0, 8, 0x42, false);
    femu_submit(&c, &c.io, &flush);
    t0 = g_get_monotonic_time();
    do {
        g_usleep(1000);
        femu_durable_counts(qts, &lpns, &gens, &ended);
    } while (gens == ended && g_get_monotonic_time() - t0 < G_USEC_PER_SEC);
    /* Only NS2 entered the journal. NS1 still lives in the buffer. */
    g_assert_cmpuint(gens - ended, ==, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);
    femu_power_read(&c, buf, 2, 0, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * durable_at_done with 2 s programs:
 * - A is flushed: its program has ended;
 * - B is written; one Flush books its program, and a second Flush, with
 *   the buffer already empty, must still wait for that program to end;
 * - C is written and a Flush books its program; a cut 0.2 s later, inside
 *   that program, gives back B;
 * - C written and flushed again survives a cut.
 */
void femu_test_durable_at_done(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
    uint64_t lpns;
    uint64_t gens;
    uint64_t ended;
    int64_t t0;
    uint16_t f2;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    femu_power_flush(&c, 1);
    /* the idle pass may retire ended generations: none is pending */
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 0);

    femu_power_write(&c, buf, 1, 0, 8, 0xb2, false);
    t0 = g_get_monotonic_time();
    femu_submit(&c, &c.io, &flush);
    g_usleep(100 * 1000);
    femu_submit(&c, &c.io, &flush);
    f2 = le16_to_cpu(flush.cid);
    for (int i = 0; i < 2; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &cid, NULL)), ==,
                        NVME_SUCCESS);
        /*
         * The second Flush found an empty buffer, yet waits for B's
         * program, booked by the first one 2 s from about t0.
         */
        if (cid == f2) {
            g_assert_cmpint(g_get_monotonic_time() - t0, >=, 1500000);
        }
    }
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 0);

    femu_power_write(&c, buf, 1, 0, 8, 0xc3, false);
    femu_submit(&c, &c.io, &flush);
    g_usleep(200 * 1000);
    /* C's program is pending: the cut lands inside it */
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(lpns, ==, 1);
    g_assert_cmpuint(gens - ended, ==, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xb2);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens, ==, 0);

    femu_power_write(&c, buf, 1, 0, 8, 0xc3, false);
    femu_power_flush(&c, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xc3);

    /* A pending FUA must roll back both it and its dirty neighbour. */
    femu_power_write(&c, buf, 1, 1, 1, 0xd4, false);
    {
        NvmeRwCmd rw = { 0 };

        qtest_memset(qts, buf, 0xe5, 512);
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.control = cpu_to_le16(NVME_RW_FUA);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }
    t0 = g_get_monotonic_time();
    do {
        g_usleep(1000);
        femu_durable_counts(qts, &lpns, &gens, &ended);
    } while (gens == ended && g_get_monotonic_time() - t0 < G_USEC_PER_SEC);
    g_assert_cmpuint(gens - ended, ==, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xc3);
    femu_power_read(&c, buf, 1, 1, 0xc3);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* queue @a then @b on the admin queue and ring its doorbell once */
static void femu_admin_submit2(FemuCtrlState *c, NvmeCmd *a, NvmeCmd *b)
{
    FemuQueue *q = &c->admin;
    NvmeCmd *cmds[2] = { a, b };

    for (int i = 0; i < 2; i++) {
        cmds[i]->cid = cpu_to_le16(c->cid++);
        qtest_memwrite(c->pdev->bus->qts,
                       q->sq_addr + q->sq_tail * sizeof(NvmeCmd), cmds[i],
                       sizeof(NvmeCmd));
        q->sq_tail = (q->sq_tail + 1) % FEMU_QSIZE;
    }
    qpci_io_writel(c->pdev, c->bar, femu_sq_doorbell(c, q->qid), q->sq_tail);
}

/* Set Features 06h with WCE @wce on the admin queue; do not wait */
static uint16_t femu_vwc_submit(FemuCtrlState *c, bool wce)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.cdw10 = cpu_to_le32(0x06);
    cmd.cdw11 = cpu_to_le32(wce);
    femu_submit(c, &c->admin, &cmd);
    return le16_to_cpu(cmd.cid);
}

/*
 * durable_at_done, 2 s programs: a cache disable writes B back and
 * completes when B's program ends, no earlier.
 * - wait for its CQE: at least 1.5 s; a cut after it keeps B;
 * - a cut 0.2 s after the submit, inside B's program, gives back A, and
 *   the held command never completes.
 */
void femu_test_durable_vwc_off(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd set = { 0 };
    NvmeCmd get = { 0 };
    uint64_t lpns;
    uint64_t gens;
    uint64_t ended;
    uint32_t res = 0;
    uint16_t cid;
    uint16_t want;
    int64_t t0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    femu_power_flush(&c, 1);
    femu_power_write(&c, buf, 1, 0, 8, 0xb2, false);
    t0 = g_get_monotonic_time();
    /*
     * A Get Features 06h behind it, under the same doorbell, runs only
     * after it completes.
     */
    set.opcode = NVME_ADM_CMD_SET_FEATURES;
    set.cdw10 = cpu_to_le32(0x06);
    get.opcode = NVME_ADM_CMD_GET_FEATURES;
    get.cdw10 = cpu_to_le32(0x06);
    femu_admin_submit2(&c, &set, &get);
    want = le16_to_cpu(set.cid);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, 1500000);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, le16_to_cpu(get.cid));
    g_assert_cmpuint(res & 1, ==, 0);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xb2);

    /* turn the cache on again; C waits in it */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 1, NULL)),
                    ==, NVME_SUCCESS);
    femu_power_write(&c, buf, 1, 0, 8, 0xc3, false);
    femu_vwc_submit(&c, false);
    g_usleep(200 * 1000);
    /* C's program is pending: the cut lands inside it */
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xb2);

    /*
     * A controller reset while a cache disable waits: the held command
     * goes with the reset, no completion of it shows up later, and the
     * admin queue answers at once. The pending program still ends, so D
     * stays.
     */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 1, NULL)),
                    ==, NVME_SUCCESS);
    femu_power_write(&c, buf, 1, 0, 8, 0xd4, false);
    femu_vwc_submit(&c, false);
    g_usleep(200 * 1000);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    t0 = g_get_monotonic_time();
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    memset(&get, 0, sizeof(get));
    get.opcode = NVME_ADM_CMD_GET_FEATURES;
    get.cdw10 = cpu_to_le32(0x06);
    femu_submit(&c, &c.admin, &get);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, le16_to_cpu(get.cid));
    g_assert_cmpint(g_get_monotonic_time() - t0, <, 1000000);
    femu_power_read(&c, buf, 1, 0, 0xd4);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* one I/O command on @lba..@lba + @nlb - 1 of namespace 1; its status */
static uint16_t femu_durable_cmd(FemuCtrlState *c, uint8_t opc, uint64_t buf,
                                 uint64_t lba, uint32_t nlb, uint32_t cdw12)
{
    NvmeCmd cmd = { 0 };
    uint8_t range[16] = { 0 };

    cmd.opcode = opc;
    cmd.nsid = cpu_to_le32(1);
    if (opc == NVME_CMD_DSM) {
        stl_le_p(range + 4, nlb);
        stq_le_p(range + 8, lba);
        qtest_memwrite(c->pdev->bus->qts, buf, range, sizeof(range));
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw11 = cpu_to_le32(1 << 2);    /* Attribute Deallocate */
    } else {
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32((uint32_t)lba);
        cmd.cdw11 = cpu_to_le32((uint32_t)(lba >> 32));
        cmd.cdw12 = cpu_to_le32((nlb - 1) | cdw12);
    }
    return femu_io(c, &cmd);
}

/* A deallocation inside a pending page must patch its metadata too. */
void femu_test_durable_metadata(void *obj, void *arg, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t meta = guest_alloc(alloc, 4096);
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
    uint64_t lpns, gens, ended;
    int64_t deadline;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_format_dw10(&c, FEMU_MD_NLBAF | (1 << 5)), ==,
                    NVME_SUCCESS);
    for (int pass = 0; pass < 2; pass++) {
        qtest_memset(qts, buf, 0xa0 + pass, 4096);
        qtest_memset(qts, meta, 0xb0 + pass, 128);
        g_assert_cmphex(femu_pi_io(&c, NVME_CMD_WRITE, 1, 0, 8, buf, meta,
                                   8, 0, 0x300 + pass, 0xffff), ==,
                        NVME_SUCCESS);
        if (!pass) {
            femu_power_flush(&c, 1);
        }
    }
    femu_submit(&c, &c.io, &flush);
    deadline = g_get_monotonic_time() + G_USEC_PER_SEC;
    do {
        g_usleep(1000);
        femu_durable_counts(qts, &lpns, &gens, &ended);
    } while (gens == ended && g_get_monotonic_time() < deadline);
    g_assert_cmpuint(gens - ended, ==, 1);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_DSM, buf, 1, 1, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_WRITE_ZEROES, buf, 2, 1,
                                     1u << 25), ==, NVME_SUCCESS);
    femu_power_cut(&c);
    for (int i = 0; i < 8; i++) {
        bool trimmed = i == 1 || i == 2;

        g_assert_cmphex(femu_pi_io(&c, NVME_CMD_READ, 1, i, 1, buf, meta,
                                   7, i, 0x300, 0xffff), ==, NVME_SUCCESS);
        femu_g1_all(qts, buf, 512, trimmed ? 0 : 0xa0);
        femu_g1_all(qts, meta, 8, trimmed ? 0 : 0xb0);
    }
    guest_free(alloc, meta);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * durable_at_done, 2 s programs: a change of LBAs with no program is
 * durable at once. A (pages 0 and 1) is durable; B over both pages is
 * programming. Then DSM of LBA 1, Write Zeroes with DEAC of LBA 2 and
 * Write Uncorrectable of LBA 9. A cut inside B's programs rolls the pages
 * back to A, and keeps the three changes. Then Format: B pending, the
 * Format drops the history, and a cut leaves the namespace zero.
 */
void femu_test_durable_partial(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
    uint64_t lpns;
    uint64_t gens;
    uint64_t ended;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    femu_power_write(&c, buf, 1, 8, 8, 0xa1, false);
    femu_power_flush(&c, 1);
    femu_power_write(&c, buf, 1, 0, 8, 0xb2, false);
    femu_power_write(&c, buf, 1, 8, 8, 0xb2, false);
    femu_submit(&c, &c.io, &flush);
    g_usleep(200 * 1000);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(lpns, ==, 2);
    g_assert_cmpuint(gens - ended, ==, 2);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_DSM, buf, 1, 1, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_WRITE_ZEROES, buf, 2, 1,
                                     1u << 25), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_WRITE_UNCOR, buf, 9, 1, 0),
                    ==, NVME_SUCCESS);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xa1);
    femu_power_read(&c, buf, 1, 1, 0);
    femu_power_read(&c, buf, 1, 2, 0);
    femu_power_read(&c, buf, 1, 3, 0xa1);
    femu_power_read(&c, buf, 1, 8, 0xa1);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_READ, buf, 9, 1, 0), ==,
                    NVME_UNRECOVERED_READ);

    /* Format drops the history of the namespace */
    femu_power_write(&c, buf, 1, 0, 8, 0xc3, false);
    femu_submit(&c, &c.io, &flush);
    g_usleep(200 * 1000);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 1);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens, ==, 0);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * durable_at_done, 2 s programs, the cases durable-partial leaves out:
 * - two pending generations of one page (B, then C over it): a DSM patches
 *   both, so the cut gives A with the LBA zero;
 * - a Write Zeroes with DEAC over an LBA that was uncorrectable before the
 *   pending write: the cut keeps it readable and zero;
 * - Sanitize with history pending: none is left, and the cut reads zero.
 */
void femu_test_durable_partial2(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
    uint64_t lpns;
    uint64_t gens;
    uint64_t ended;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* page 0: A durable; page 1: A durable, then LBA 8 uncorrectable */
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    femu_power_write(&c, buf, 1, 8, 8, 0xa1, false);
    femu_power_flush(&c, 1);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_WRITE_UNCOR, buf, 8, 1, 0),
                    ==, NVME_SUCCESS);
    /* B over both pages, then C over page 0: three pending generations */
    femu_power_write(&c, buf, 1, 0, 8, 0xb2, false);
    femu_power_write(&c, buf, 1, 8, 8, 0xb2, false);
    femu_submit(&c, &c.io, &flush);
    femu_power_write(&c, buf, 1, 0, 8, 0xc3, false);
    femu_submit(&c, &c.io, &flush);
    g_usleep(200 * 1000);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 3);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_DSM, buf, 1, 1, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_WRITE_ZEROES, buf, 8, 1,
                                     1u << 25), ==, NVME_SUCCESS);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xa1);
    femu_power_read(&c, buf, 1, 1, 0);
    femu_power_read(&c, buf, 1, 8, 0);
    femu_power_read(&c, buf, 1, 9, 0xa1);

    /* Sanitize (block erase) drops the history */
    femu_power_write(&c, buf, 1, 0, 8, 0xd4, false);
    femu_submit(&c, &c.io, &flush);
    g_usleep(200 * 1000);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 1);
    g_assert_cmphex(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens, ==, 0);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * Submit @n one-page writes of @pattern to pages 0 .. @n - 1 at once and
 * collect them; returns the time from the first submit to the last
 * completion, in ms.
 */
static int64_t femu_durable_burst(FemuCtrlState *c, uint64_t buf, int n,
                                  uint8_t pattern, bool fua, bool collect)
{
    int64_t t0 = g_get_monotonic_time();
    uint16_t cid;

    qtest_memset(c->pdev->bus->qts, buf, pattern, 4096);
    for (int i = 0; i < n; i++) {
        NvmeRwCmd rw = { 0 };

        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.slba = cpu_to_le64(i * 8);
        rw.nlb = cpu_to_le16(7);
        rw.control = cpu_to_le16(fua ? NVME_RW_FUA : 0);
        femu_submit(c, &c->io, (NvmeCmd *)&rw);
    }
    for (int i = 0; collect && i < n; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, &cid, NULL)), ==,
                        NVME_SUCCESS);
    }
    return (g_get_monotonic_time() - t0) / 1000;
}

/*
 * durable_at_done, 500 ms programs, 16 dies, 3 journal slots
 * (buffer_size 3): 12 programs run in 4 waves of 3, so the last ends at
 * about 2000 ms. With no slots they would all end at 500 ms; with the
 * latest slot each time, much later.
 *
 *   slots:  p0 p1 p2 | p3 p4 p5 | p6 p7 p8 | p9 p10 p11
 *   ends:     500    |   1000   |   1500   |   2000 ms
 *
 * S1 failed these writes at the bound. A cut at 750 ms keeps the first
 * wave and gives back the rest.
 */
void femu_test_durable_stall(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
    uint64_t lpns;
    uint64_t gens;
    uint64_t ended;
    int64_t t0;
    int64_t ms;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    /* FUA: each write completes when its program ends */
    ms = femu_durable_burst(&c, buf, 12, 0xd4, true, true);
    g_assert_cmpint(ms, >=, 1800);
    g_assert_cmpint(ms, <=, 3000);
    for (int i = 0; i < 12; i++) {
        femu_power_read(&c, buf, 1, i * 8, 0xd4);
    }

    /* the same burst over new pages' history, cut inside the second wave */
    g_usleep(2100 * 1000);
    femu_durable_burst(&c, buf, 12, 0xe5, true, false);
    g_usleep(750 * 1000);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 9);
    femu_power_cut(&c);
    for (int i = 0; i < 12; i++) {
        femu_power_read(&c, buf, 1, i * 8, i < 3 ? 0xe5 : 0xd4);
    }

    /* buffered: the Flush ends when the last of the 12 programs ends */
    g_usleep(2100 * 1000);
    t0 = g_get_monotonic_time();
    femu_durable_burst(&c, buf, 12, 0xf6, false, true);
    femu_submit(&c, &c.io, &flush);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &cid, NULL)), ==,
                    NVME_SUCCESS);
    ms = (g_get_monotonic_time() - t0) / 1000;
    g_assert_cmpint(ms, >=, 1800);
    g_assert_cmpint(ms, <=, 3000);
    femu_power_cut(&c);
    for (int i = 0; i < 12; i++) {
        femu_power_read(&c, buf, 1, i * 8, 0xf6);
    }

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * durable_at_done, 2 s programs, buffer on: Write Zeroes without DEAC
 * and Copy stage their bytes as a write's payload, so the FTL takes the
 * before-image of each destination page.
 *
 *   page 0: A (0xa1), page 2: C (0xc3), both durable
 *   Write Zeroes page 0, cut before its program: A
 *   Write Zeroes page 0, Flush, cut: zeros
 *   Copy page 2 to page 0, cut before its program: zeros
 *   Copy page 2 to page 0, Flush, cut: C
 *   write cache off: Write Zeroes, then Copy of page 4, each cut 0.2 s
 *   into its program: C; a page that finds no place goes back at once
 */
void femu_test_durable_wz_copy(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    QTestState *qts = femu->dev.bus->qts;
    const uint64_t src[1] = { 16 };
    const uint16_t nlb[1] = { 8 };
    NvmeCmd cmd;
    uint64_t lpns;
    uint64_t gens;
    uint64_t ended;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    femu_power_write(&c, buf, 1, 16, 8, 0xc3, false);
    femu_power_flush(&c, 1);

    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_WRITE_ZEROES, buf, 0, 8, 0),
                    ==, NVME_SUCCESS);
    femu_power_read(&c, buf, 1, 0, 0x00);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xa1);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_WRITE_ZEROES, buf, 0, 8, 0),
                    ==, NVME_SUCCESS);
    femu_power_flush(&c, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0x00);

    g_assert_cmphex(FEMU_SC(femu_copy(&c, list, 0, src, nlb, 1, 1, 0)), ==,
                    NVME_SUCCESS);
    femu_power_read(&c, buf, 1, 0, 0xc3);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0x00);
    g_assert_cmphex(FEMU_SC(femu_copy(&c, list, 0, src, nlb, 1, 1, 0)), ==,
                    NVME_SUCCESS);
    femu_power_flush(&c, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xc3);
    femu_power_read(&c, buf, 1, 16, 0xc3);

    /* write cache off: each command programs at once; cut inside it */
    femu_power_write(&c, buf, 1, 32, 8, 0xd4, false);
    femu_power_flush(&c, 1);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    /* a direct program completes the command at its end: do not wait */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_CMD_WRITE_ZEROES;
    cmd.nsid = cpu_to_le32(1);
    cmd.cdw12 = cpu_to_le32(7);
    femu_submit(&c, &c.io, &cmd);
    g_usleep(200 * 1000);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xc3);

    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    qtest_memset(qts, list, 0, 4096);
    qtest_writeq(qts, list + 8, 32);
    qtest_writew(qts, list + 16, 7);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_CMD_COPY;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(list);
    femu_submit(&c, &c.io, &cmd);
    g_usleep(200 * 1000);
    femu_durable_counts(qts, &lpns, &gens, &ended);
    g_assert_cmpuint(gens - ended, ==, 1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xc3);

    /*
     * A page that finds no place goes back at once, and the command stops:
     * page 1 fails, page 2 (C) is never reached.
     */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    femu_place_fail_id(qts, "power", 1);
    g_assert_cmphex(FEMU_SC(femu_durable_cmd(&c, NVME_CMD_WRITE_ZEROES, buf,
                                             8, 16, 0)), ==,
                    NVME_CAP_EXCEEDED);
    femu_power_read(&c, buf, 1, 16, 0xc3);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* durable_at_done: the commands it does not support yet, and realize */
void femu_test_durable_refused(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const char *cases[][2] = {
        { "'buffer_size':16,'vwc':1,'durable_at_done':true",
          "durable_at_done needs power_loss=on" },
        { "'buffer_size':16,'vwc':1,'power_loss':true,"
          "'durable_at_done':true,'ns_wp':true",
          "durable_at_done is not supported with ns_wp" },
    };
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* nothing is programming: a cache disable completes at once */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *add = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'durr','addr':'5','femu_mode':1,"
            "'devsz_mb':8,%s}}", cases[i][0]);
        const char *desc;

        rsp = qtest_qmp(qts, "%p", qobject_from_json(add, NULL));
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i][0], desc);
        g_assert_nonnull(strstr(desc, cases[i][1]));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/* qom-set plp-health on the device with id "power" */
static void femu_plp_health(QTestState *qts, uint32_t pct)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/power',"
                           "'property':'plp-health','value':%u}}", pct);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/* SMART Critical Warning */
static uint8_t femu_plp_cw(FemuCtrlState *c, uint64_t buf)
{
    g_assert_cmphex(FEMU_SC(femu_get_log(c, FEMU_LOG_SMART, buf, 512, 0)), ==,
                    NVME_SUCCESS);
    return qtest_readb(c->pdev->bus->qts, buf);
}

/* Check protected and failed FUA placement without an OCP profile. */
void femu_test_plp_fdp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    bool rom = !strcmp(data, "rom");
    bool healthy = !strcmp(data, "keep");

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==,
                     healthy ? 0 : (rom ? 0x18 : 0x10));
    qtest_memset(qts, buf, 0xa1, 4096);
    g_assert_cmphex(femu_fdp_wb_write(&c, 0, 1, buf, list, 1, true), ==,
                    rom ? FEMU_SC(NVME_WRITE_TO_RO) : NVME_SUCCESS);
    g_assert_cmpuint(femu_fdp_handle_vpc(qts, 1), ==, !healthy && !rom);
    if (!rom) {
        qtest_memset(qts, buf, 0xb2, 4096);
        g_assert_cmphex(femu_fdp_wb_write(&c, 1, 1, buf, list, 2, false), ==,
                        NVME_SUCCESS);
        femu_power_flush(&c, 1);
        g_assert_cmpuint(femu_fdp_handle_vpc(qts, 2), ==, !healthy);
        qtest_memset(qts, buf, 0xc3, 4096);
        g_assert_cmphex(femu_fdp_wb_write(&c, 1, 1, buf, list, 3, false), ==,
                        NVME_SUCCESS);
    }
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, rom ? 0 : 0xa1);
    femu_power_read(&c, buf, 1, 8, rom ? 0 : (healthy ? 0xc3 : 0xb2));
    g_assert_cmpuint(femu_fdp_handle_vpc(qts, 1), ==, !rom);
    g_assert_cmpuint(femu_fdp_handle_vpc(qts, 2), ==, !healthy && !rom);
    g_assert_cmpuint(femu_fdp_handle_vpc(qts, 3), ==, healthy);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* the microseconds a write takes */
static int64_t femu_plp_write_us(FemuCtrlState *c, uint64_t buf,
                                 uint8_t pattern, bool fua)
{
    int64_t t0 = g_get_monotonic_time();

    femu_power_write(c, buf, 1, 0, 8, pattern, fua);
    return g_get_monotonic_time() - t0;
}

/*
 * plp=on, vwc=0, 2 s programs: the buffer stays on, a write and a FUA
 * write both complete from it, and a cut keeps both. C0h counts the
 * two cuts and reports Capacitor Health 120.
 */
void femu_test_plp_keep(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    const char *cases[][2] = {
        { "'buffer_size':16,'plp':true", "plp needs power_loss=on" },
        { "'buffer_size':16,'vwc':1,'power_loss':true,'plp':true,"
          "'plp_health':65535", "plp_health must be 0 to 65534" },
        { "'buffer_size':16,'vwc':1,'power_loss':true,"
          "'plp_fail_mode':'rom'", "plp_fail_mode needs plp=on" },
        { "'buffer_size':16,'vwc':1,'power_loss':true,'plp':true,"
          "'plp_fail_mode':'off'", "must be rom, wtm or normal" },
        { "'buffer_size':16,'vwc':1,'power_loss':true,'plp':true,"
          "'durable_at_done':true", "plp is not supported with durable" },
        { "'ocp':true,'ocp_profile':'BAABAAAAAABAB'",
          "DP-CFG-6 A needs plp=on" },
        { "'buffer_size':16,'power_loss':true,'plp':true,"
          "'ocp':true,'plp_fail_mode':'wtm'",
          "DP-CFG-6 B needs plp_fail_mode rom" },
        { "'buffer_size':16,'vwc':1,'power_loss':true,'plp':true,"
          "'ocp':true", "plp with ocp=on needs vwc=0" },
    };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpint(femu_plp_write_us(&c, buf, 0xa1, false), <, 1000000);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xa1);
    g_assert_cmpint(femu_plp_write_us(&c, buf, 0xb2, true), <, 1000000);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xb2);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==, 0);
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 128) & 0xffff, ==, 120);
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 160), ==, 2);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *add = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'plpr','addr':'5','femu_mode':1,"
            "'devsz_mb':8,%s}}", cases[i][0]);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(add, NULL));
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i][0], desc);
        g_assert_nonnull(strstr(desc, cases[i][1]));
        qobject_unref(rsp);
    }
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * ocp=on with DP-CFG-6 A, so C2h exists. Its factory value is ROM (01b,
 * ROWTM-1); 00b is refused. With C6h at 1 minute and the energy at 0,
 * the next check fails the protection: a SMART reliability event, CW
 * 18h (backup failed, read only), and writes fail 82h. The buffered
 * page was written back first, so a cut keeps it.
 */
void femu_test_plp_fail_rom(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeRwCmd rw = { 0 };
    uint32_t r;
    uint32_t res = 0;
    uint16_t cid;
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc2, 0, 1, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 1);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc2, 1, 1, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 1);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc2, 3, 1, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r & 0x7, ==, 0x5);          /* saveable, changeable */
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc2, 0, 1, 0, NULL), ==,
                    NVME_INVALID_FIELD);
    /* WTM saved, then ROM current: a reset brings WTM back */
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc2, 1, 1, 2u << 30, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc2, 0, 1, 1u << 30, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc2, 2, 1, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 2);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc2, 0, 1, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 1);
    /* PLP-7: the check runs every 15 minutes from the factory */
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc6, 1, 1, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 15);
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc6, 0, 1, 1u << 16, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, NVME_ASYNCHRONOUS_EVENT_CONF,
                                             false, 0,
                                             NVME_SMART_FAILED_VOLATILE_MEDIA,
                                             NULL)), ==, NVME_SUCCESS);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    want = femu_aer(&c);

    femu_plp_health(qts, 0);
    /* not checked yet: nothing changed */
    qtest_clock_step(qts, 30 * NANOSECONDS_PER_SECOND);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==, 0);
    qtest_clock_step(qts, 31 * NANOSECONDS_PER_SECOND);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x020001);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==, 0x18);
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 128) & 0xffff, ==, 0);

    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(7);
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                    FEMU_SC(NVME_WRITE_TO_RO));
    femu_power_read(&c, buf, 1, 0, 0xa1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xa1);
    /* every cut starts the protection, failed or not (SMART-24) */
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 160), ==, 1);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==, 0x18);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * plp_fail_mode=wtm, no ocp, 2 s programs: C6h is not there, and the check
 * runs every 15 minutes. Before it fails, a Flush has nothing to wait for
 * (NVMe-IO-3). After it fails, CW is 10h, a write waits for its program,
 * and a cut keeps both it and the page buffered before.
 */
void femu_test_plp_fail_wtm(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, false);
    femu_power_write(&c, buf, 1, 8, 8, 0xb2, false);
    {
        int64_t t0 = g_get_monotonic_time();

        femu_power_flush(&c, 1);
        g_assert_cmpint(g_get_monotonic_time() - t0, <, 1000000);
    }
    femu_plp_health(qts, 0);
    qtest_clock_step(qts, 14 * 60 * NANOSECONDS_PER_SECOND);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==, 0);
    qtest_clock_step(qts, 61 * NANOSECONDS_PER_SECOND);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==, 0x10);
    g_assert_cmpint(femu_plp_write_us(&c, buf, 0xc3, false), >=, 1500000);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xc3);
    femu_power_read(&c, buf, 1, 8, 0xb2);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * plp_fail_mode=normal with the energy at 0 from realize: the check at
 * the first enable fails the protection (PLP-3). CW is 10h, writes go on
 * from the buffer, and a cut loses them as without plp. The failure stays
 * when the energy comes back.
 */
void femu_test_plp_fail_normal(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==, 0x10);
    /* no working protection: FUA programs the page */
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, true);
    femu_power_write(&c, buf, 1, 0, 8, 0xb2, false);
    femu_plp_health(qts, 120);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xa1);
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 160), ==, 1);
    g_assert_cmpuint(femu_plp_cw(&c, buf), ==, 0x10);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * Power-fail atomicity. Pages hold 8 blocks; A writes blocks 7 and 8,
 * one in each of pages 0 and 1, and B is a FUA write of block 0. B
 * programs page 0 with A's block 7 in it. @data "off": without
 * awupf_lbas both pages of A wait in the buffer, so a cut keeps block 7
 * and loses block 8, the tear this test must see. "on": awupf_lbas=8
 * makes A one transaction, so both blocks stay; AWUN and AWUPF are 7,
 * and a write whose second page finds no room changes nothing. Nor does
 * a short FUA write inside one page that finds no room.
 */
void femu_test_awupf(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool on = !strcmp(data, "on");
    NvmeRwCmd rw = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, true);
    femu_power_write(&c, buf, 1, 8, 8, 0xa1, true);
    femu_power_write(&c, buf, 1, 7, 2, 0xb2, false);
    femu_power_write(&c, buf, 1, 0, 1, 0xc3, true);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xc3);
    femu_power_read(&c, buf, 1, 7, 0xb2);
    femu_power_read(&c, buf, 1, 8, on ? 0xb2 : 0xa1);
    if (!on) {
        goto out;
    }

    g_assert_cmphex(FEMU_SC(femu_identify(&c, 0, 1, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf + 526), ==, 7);    /* AWUN */
    g_assert_cmpuint(qtest_readw(qts, buf + 528), ==, 7);    /* AWUPF */

    /* page 0 finds room, page 1 does not: the write fails whole */
    {
        QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                               "'path':'/machine/peripheral/power',"
                               "'property':'x-place-skip','value':1}}");

        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
    }
    femu_place_fail_id(qts, "power", 1);
    qtest_memset(qts, buf, 0xd4, 1024);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(7);
    rw.nlb = cpu_to_le16(1);
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                    FEMU_SC(NVME_CAP_EXCEEDED));
    femu_power_read(&c, buf, 1, 7, 0xb2);
    femu_power_read(&c, buf, 1, 8, 0xb2);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 7, 0xb2);
    femu_power_read(&c, buf, 1, 8, 0xb2);

    /* a FUA write inside one page whose page finds no room changes nothing */
    femu_place_fail_id(qts, "power", 1);
    qtest_memset(qts, buf, 0xe5, 1024);
    rw.slba = cpu_to_le64(2);
    rw.control = cpu_to_le16(NVME_RW_FUA);
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                    FEMU_SC(NVME_CAP_EXCEEDED));
    femu_power_read(&c, buf, 1, 2, 0xa1);
    femu_power_read(&c, buf, 1, 3, 0xa1);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 2, 0xa1);
    {
        const char *cases[][2] = {
            { "'awupf_lbas':8", "awupf_lbas: it needs power_loss=on" },
            { "'buffer_size':16,'vwc':1,'power_loss':true,'awupf_lbas':3",
              "a power of two from 2 to 65536" },
            { "'buffer_size':16,'vwc':1,'power_loss':true,'awupf_lbas':8,"
              "'durable_at_done':true", "not supported with durable_at" },
            { "'buffer_size':16,'vwc':1,'power_loss':true,'awupf_lbas':8,"
              "'err_write_fail_ppm':10", "not supported with err_write" },
        };

        for (int i = 0; i < ARRAY_SIZE(cases); i++) {
            g_autofree char *add = g_strdup_printf(
                "{'execute':'device_add','arguments':{"
                "'driver':'femu','id':'awr','addr':'5','femu_mode':1,"
                "'devsz_mb':8,%s}}", cases[i][0]);
            QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(add, NULL));
            const char *desc;

            g_assert_true(qdict_haskey(rsp, "error"));
            desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
            g_test_message("%s: %s", cases[i][0], desc);
            g_assert_nonnull(strstr(desc, cases[i][1]));
            qobject_unref(rsp);
        }
    }
out:
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* qom-set x-sdc on device "power": one fault on the next install of lba */
static void femu_sdc_one(QTestState *qts, const char *spec)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/power',"
                           "'property':'x-sdc','value':%s}}", spec);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/* Interrupt a repair and a newly corrupted program in the same Flush. */
void femu_test_durable_sdc(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
    uint64_t lpns, gens, ended;
    int64_t t0;
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/power',"
                    "'property':'x-sdc','value':'1:misdirect:1'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);

    femu_sdc_one(qts, "1:lost:0");
    femu_power_write(&c, buf, 1, 0, 8, 0x11, true);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_READ, buf, 0, 1, 0), ==,
                    NVME_UNRECOVERED_READ);
    femu_power_write(&c, buf, 1, 0, 8, 0x22, false);
    femu_power_read(&c, buf, 1, 0, 0x22);
    femu_sdc_one(qts, "1:flip:8");
    femu_power_write(&c, buf, 1, 8, 8, 0x33, false);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_READ, buf, 8, 1, 0), ==,
                    NVME_UNRECOVERED_READ);
    femu_submit(&c, &c.io, &flush);
    t0 = g_get_monotonic_time();
    do {
        g_usleep(1000);
        femu_durable_counts(qts, &lpns, &gens, &ended);
    } while (gens - ended < 2 && g_get_monotonic_time() - t0 < G_USEC_PER_SEC);
    g_assert_cmpuint(gens - ended, ==, 2);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_DSM, buf, 1, 1, 0), ==,
                    NVME_SUCCESS);
    femu_power_cut(&c);
    g_assert_cmphex(femu_durable_cmd(&c, NVME_CMD_READ, buf, 0, 1, 0), ==,
                    NVME_UNRECOVERED_READ);
    femu_power_read(&c, buf, 1, 1, 0);
    femu_power_read(&c, buf, 1, 8, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* Check both the status and the exact data returned for a spoiled LBA. */
static void fdp_sdc_read(FemuCtrlState *c, uint64_t buf, uint64_t lba,
                         bool check, uint8_t pattern, bool flip)
{
    NvmeRwCmd rw = {
        .opcode = NVME_CMD_READ,
        .nsid = cpu_to_le32(2),
        .dptr.prp1 = cpu_to_le64(buf),
        .slba = cpu_to_le64(lba),
    };
    uint8_t bytes[512];
    uint16_t status = FEMU_SC(femu_io(c, (NvmeCmd *)&rw));

    if (check) {
        g_assert_cmphex(status, ==, NVME_UNRECOVERED_READ);
        return;
    }
    g_assert_cmphex(status, ==, NVME_SUCCESS);
    qtest_memread(c->pdev->bus->qts, buf, bytes, sizeof(bytes));
    for (int i = 0; i < sizeof(bytes); i++) {
        g_assert_cmphex(bytes[i], ==, pattern ^ (flip && !i));
    }
}

void femu_test_fdp_sdc(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool check = strcmp(data, "silent") != 0;
    bool plp = !strcmp(data, "plp");

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 2, 8, 8, 0x22, true);
    femu_power_write(&c, buf, 2, 1016, 8, 0x33, true);
    femu_power_flush(&c, 2);

    /* The same LBA in NS1 must not consume NS2's one-shot fault. */
    femu_sdc_one(qts, "2:flip:11");
    femu_power_write(&c, buf, 1, 8, 8, 0x44, true);
    femu_power_write(&c, buf, 2, 8, 8, 0x55, false);
    femu_power_read(&c, buf, 1, 11, 0x44);
    fdp_sdc_read(&c, buf, 11, check, 0x55, true);
    femu_power_flush(&c, 2);
    femu_power_cut(&c);
    fdp_sdc_read(&c, buf, 11, check, 0x55, true);

    /* A volatile repair rolls back to the spoiled version on a cut. */
    femu_power_write(&c, buf, 2, 11, 1, 0x66, false);
    femu_power_read(&c, buf, 2, 11, 0x66);
    femu_power_cut(&c);
    if (plp) {
        femu_power_read(&c, buf, 2, 11, 0x66);
    } else {
        fdp_sdc_read(&c, buf, 11, check, 0x55, true);
    }

    /* Direct lost write and misdirection from the last page to page 0. */
    femu_sdc_one(qts, "2:lost:10");
    femu_power_write(&c, buf, 2, 10, 1, 0x77, true);
    fdp_sdc_read(&c, buf, 10, check, 0x55, false);
    femu_sdc_one(qts, "2:misdirect:1016");
    femu_power_write(&c, buf, 2, 1016, 1, 0x88, false);
    fdp_sdc_read(&c, buf, 1016, check, 0x33, false);
    fdp_sdc_read(&c, buf, 0, check, 0x88, false);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);
    fdp_sdc_read(&c, buf, 0, check, 0x88, false);
    fdp_sdc_read(&c, buf, 10, check, 0x55, false);
    if (plp) {
        fdp_sdc_read(&c, buf, 1016, check, 0x33, false);
    } else {
        femu_power_read(&c, buf, 2, 1016, 0x33);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * sdc=on with power_loss: one flip, one lost and one misdirected write,
 * each through x-sdc, into buffered pages. @data "on": e2e_check (the
 * default) fails each read of a spoiled block with 81h and counts it in
 * C0h Detected Errors. "off": the reads succeed with the wrong data. A
 * new write clears a mark; a cut restores the buffered pages with their
 * marks, while the misdirected page outside the buffer stays spoiled.
 */
void femu_test_sdc(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool on = !strcmp(data, "on");
    uint16_t bad = on ? FEMU_SC(NVME_UNRECOVERED_READ) : NVME_SUCCESS;
    uint8_t b0;
    uint8_t b1;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (int p = 0; p < 3; p++) {
        femu_power_write(&c, buf, 1, p * 8, 8, 0xa1, true);
    }

    /* flip: block 3 holds one changed bit */
    femu_sdc_one(qts, "1:flip:3");
    femu_power_write(&c, buf, 1, 0, 8, 0xb2, false);
    g_assert_cmphex(femu_sdc_read(&c, buf, 3, &b0, &b1), ==, bad);
    if (!on) {
        g_assert_cmphex(b0, ==, 0xb3);
        g_assert_cmphex(b1, ==, 0xb2);
    }
    g_assert_cmphex(femu_sdc_read(&c, buf, 4, &b0, &b1), ==, NVME_SUCCESS);
    g_assert_cmphex(b0, ==, 0xb2);
    /* Detected Errors in bytes 75:72; Corrected (79:76) stays 0 */
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 72), ==, on ? 1 : 0);
    /* a new write of the block clears its mark */
    femu_power_write(&c, buf, 1, 3, 1, 0xc3, false);
    femu_power_read(&c, buf, 1, 3, 0xc3);

    /* lost: blocks 8 to 15 keep the old data */
    femu_sdc_one(qts, "1:lost:8");
    femu_power_write(&c, buf, 1, 8, 8, 0xd4, false);
    g_assert_cmphex(femu_sdc_read(&c, buf, 8, &b0, &b1), ==, bad);
    if (!on) {
        g_assert_cmphex(b0, ==, 0xa1);
    }

    /* misdirect: page 2 keeps the old data, page 3 gets the new */
    femu_sdc_one(qts, "1:misdirect:16");
    femu_power_write(&c, buf, 1, 16, 8, 0xe5, false);
    g_assert_cmphex(femu_sdc_read(&c, buf, 16, &b0, &b1), ==, bad);
    g_assert_cmphex(femu_sdc_read(&c, buf, 24, &b0, &b1), ==, bad);
    if (!on) {
        g_assert_cmphex(femu_sdc_read(&c, buf, 16, &b0, &b1), ==, 0);
        g_assert_cmphex(b0, ==, 0xa1);
        g_assert_cmphex(femu_sdc_read(&c, buf, 24, &b0, &b1), ==, 0);
        g_assert_cmphex(b0, ==, 0xe5);
    }

    /* the cut restores pages 0 to 2 clean; page 3 was never buffered */
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 3, 0xa1);
    femu_power_read(&c, buf, 1, 8, 0xa1);
    femu_power_read(&c, buf, 1, 16, 0xa1);
    g_assert_cmphex(femu_sdc_read(&c, buf, 24, &b0, &b1), ==, bad);
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 72), ==, on ? 5 : 0);

    if (on) {
        const char *cases[][2] = {
            { "'sdc':true", "sdc needs power_loss=on" },
            { "'buffer_size':16,'vwc':1,'power_loss':true,'sdc':true,"
              "'durable_at_done':true", "sdc with durable_at_done" },
            { "'sdc_ppm':10", "sdc_ppm and sdc_kind need sdc=on" },
            { "'buffer_size':16,'vwc':1,'power_loss':true,'sdc':true,"
              "'sdc_kind':'bad'", "sdc_kind flip, lost, misdirect or mix" },
            { "'buffer_size':16,'vwc':1,'power_loss':true,'sdc':true,"
              "'awupf_lbas':8", "sdc is not supported with awupf_lbas" },
        };
        const char *bad_sdc[] = { "1:flip:99999999", "1:flip:3x", "2:flip:3",
                                  "1:bend:3" };
        QDict *qr;

        /* x-sdc takes only a block of a namespace, and one at a time */
        for (int i = 0; i < ARRAY_SIZE(bad_sdc); i++) {
            qr = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/power',"
                           "'property':'x-sdc','value':%s}}", bad_sdc[i]);
            g_assert_true(qdict_haskey(qr, "error"));
            qobject_unref(qr);
        }
        femu_sdc_one(qts, "1:flip:40");
        qr = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                       "'path':'/machine/peripheral/power',"
                       "'property':'x-sdc','value':'1:lost:41'}}");
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(qr, "error"),
                                              "desc"), "already waiting"));
        qobject_unref(qr);

        for (int i = 0; i < ARRAY_SIZE(cases); i++) {
            g_autofree char *add = g_strdup_printf(
                "{'execute':'device_add','arguments':{"
                "'driver':'femu','id':'sdcr','addr':'5','femu_mode':1,"
                "'devsz_mb':8,%s}}", cases[i][0]);
            QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(add, NULL));
            const char *desc;

            g_assert_true(qdict_haskey(rsp, "error"));
            desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
            g_test_message("%s: %s", cases[i][0], desc);
            g_assert_nonnull(strstr(desc, cases[i][1]));
            qobject_unref(rsp);
        }
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* power_states without power_limit: no PLS, no MUP, no feature 23h */
void femu_test_power_limit_off(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 96) & (1u << 20), ==, 0);
    g_assert_cmpuint(qtest_readb(qts, buf + 385), ==, 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 390), ==, 0);
    g_assert_cmpuint(qtest_readb(qts, buf + 263), ==, 3);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), false), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FID_POWER_LIMIT, 0, 0,
                                             0, NULL)), ==,
                    NVME_INVALID_FIELD);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_power_limit_refused(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'power_limit':true", "power_limit needs power_states" },
        { "'power_limit':true,'power_states':true,"
          "'persist_file':'plimit.img'",
          "power_limit is not supported with persist_file" },
        { "'power_limit':true,'power_states':true,'ocp':true",
          "power_states does not work with ocp" },
    };
    QDict *rsp;
    int i;

    for (i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'plimit','addr':'5','devsz_mb':1,"
            "'femu_mode':1,%s}}", cases[i].opts);
        const char *desc;

        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i].opts, desc);
        g_assert_nonnull(strstr(desc, cases[i].msg));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/*
 * l2p_dram_ns: each mapping lookup costs controller DRAM time, and a read
 * starts its NAND read after it. With 2 ms of lookup (@data set) a read's
 * modelled time is 2 ms longer than without it.
 */
void femu_test_l2p_dram(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *id = data ? "l2p-on" : "l2p-off";
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t before, d;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x2a, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    before = femu_model_ns(qts, id);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    d = femu_model_ns(qts, id) - before;
    g_test_message("%s: read modelled %" PRIu64 " ns", id, d);
    if (data) {
        g_assert_cmpuint(d, >=, 2000000 + 40000);
    } else {
        g_assert_cmpuint(d, <, 2000000);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* the throttle properties are refused out of range or without the throttle */
void femu_test_throttle_refused(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        const char *opts;
        const char *msg;
    } bad[] = {
        { "'hot_k':360", "hot_k needs throttle=on" },
        { "'throttle':true", "throttle needs thermal_tau_ms" },
        { "'throttle':true,'thermal_tau_ms':100,'thermal_r':1,"
          "'throttle_light_pct':90", "throttle_light_pct" },
        { "'throttle':true,'thermal_tau_ms':100,'thermal_r':1,"
          "'throttle_light_pct':200,'throttle_heavy_pct':150",
          "throttle_light_pct" },
        { "'throttle':true,'thermal_tau_ms':100,'thermal_r':1,"
          "'throttle_heavy_pct':2000", "throttle_light_pct" },
    };

    for (int i = 0; i < ARRAY_SIZE(bad); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{'driver':'femu',"
            "'id':'thr-bad','addr':'5','devsz_mb':64,'femu_mode':1,%s}}",
            bad[i].opts);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

        g_assert_true(qdict_haskey(rsp, "error"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"), bad[i].msg));
        qobject_unref(rsp);
    }
}

/* fw_slots: at most 7; ocp needs 3; no subsystem */
void femu_test_fw_refused(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        const char *opts;
        const char *msg;
    } bad[] = {
        { "'fw_slots':8", "0 (auto) to 7" },
        { "'ocp':true,'fw_slots':2", "fw_slots of 3" },
        { "'ocp':true,'fw_slots':1", "fw_slots of 3" },
        { "'fw_slots':2,'subsys':'ocpsub'", "femu-subsys" },
    };

    for (int i = 0; i < ARRAY_SIZE(bad); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{'driver':'femu',"
            "'id':'fwr','addr':'5','devsz_mb':64,'femu_mode':1,%s}}",
            bad[i].opts);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

        g_assert_true(qdict_haskey(rsp, "error"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"), bad[i].msg));
        qobject_unref(rsp);
    }
}

/* Without a subsystem there is no endurance group, so CNS 19h is refused. */
void femu_test_endgrp_list_absent(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);
    g_assert_cmphex(FEMU_SC(femu_identify(&c, 0, FEMU_CNS_ENDGRP_LIST, 0, buf)),
                    ==, NVME_INVALID_FIELD);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * x-gc-frontier of the device "trace": data line, valid, GC line, valid,
 * and an LPN the GC line holds
 */
static void femu_gcf_state(QTestState *qts, int *v)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/trace',"
                           "'property':'x-gc-frontier'}}");
    g_auto(GStrv) f = NULL;

    g_assert_true(qdict_haskey(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    g_assert_cmpuint(g_strv_length(f), ==, 5);
    for (int i = 0; i < 5; i++) {
        v[i] = atoi(f[i]);
    }
    qobject_unref(rsp);
}

/*
 * gc_frontier: the pages collection copies go to the collection line, not
 * to the line host writes fill. The fill writes every LPN once, so each
 * line holds 8 even and 8 odd pages; then only even LPNs are rewritten, in
 * order. Collection runs only when free lines run short (both thresholds at
 * 95%), so most victims hold their 8 cold odd pages and few even ones.
 * For each write that changes no line, the host line gains exactly the one
 * page written, and the collection line gains the pages copied. Without the
 * property, the copies would land in the host line.
 */
void femu_test_gc_frontier_placement(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int checked = 0;
    int a[5];
    int b[5];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 1024; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    for (int round = 0; round < 6; round++) {
        for (int lpn = 0; lpn < 1024; lpn += 2) {
            uint64_t gc0 = femu_ftl_trace_field(qts, 4);
            uint64_t gc1;

            femu_gcf_state(qts, a);
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8,
                                            buf)), ==, NVME_SUCCESS);
            femu_gcf_state(qts, b);
            gc1 = femu_ftl_trace_field(qts, 4);
            if (gc1 == gc0 || a[0] != b[0] || a[2] != b[2] || b[2] < 0) {
                continue;
            }
            /*
             * A write that ran collection, with no line change. The write
             * may invalidate one page an earlier collection copied, so the
             * collection line gains the copies or one fewer.
             */
            g_assert_cmpint(b[1] - a[1], ==, 1);
            g_assert_cmpint(b[3] - a[3], <=, (int)(gc1 - gc0));
            g_assert_cmpint(b[3] - a[3], >=, (int)(gc1 - gc0) - 1);
            checked++;
        }
    }
    g_test_message("gc frontier: %d collecting writes checked", checked);
    g_assert_cmpint(checked, >, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Read reclaim of the open collection line. The fill and even overwrites
 * of the placement test run until the collection line holds pages. Then
 * four reads of an LPN on that line, and one write, which runs the
 * reclaim. @data is "rr" (read_reclaim_limit=4 only) or "open"
 * (pd_open_read_limit=4). Either way the line is sealed and its pages
 * move. With read_reclaim_limit alone, the data frontier would drop the
 * request; the collection line is sealed for any reason, so its cold
 * pages cannot hide in a line that never closes.
 */
void femu_test_gc_frontier_reclaim(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t gc0;
    int v[5] = { -1, -1, -1, -1, -1 };
    int lpn = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (lpn = 0; lpn < 1024; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    for (int i = 0; i < 6 * 512 && (v[3] < 2 || v[4] < 0); i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)(i % 512) * 2 * 8, buf)),
                        ==, NVME_SUCCESS);
        femu_gcf_state(qts, v);
    }
    g_assert_cmpint(v[4], >=, 0);
    g_test_message("gc line %d holds %d pages, LPN %d", v[2], v[3], v[4]);
    gc0 = femu_c0h_field(&c, log, 16);
    for (int i = 0; i < 4; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ,
                                        (uint64_t)v[4] * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    /* a write to an odd LPN, which no collection line holds yet */
    {
        int gcl = v[2];

        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 1 * 8, buf)),
                        ==, NVME_SUCCESS);
        femu_gcf_state(qts, v);
        g_test_message("%s: gc line %d -> %d, pages moved %" PRIu64,
                       (const char *)data, gcl, v[2],
                       femu_c0h_field(&c, log, 16) - gc0);
        g_assert_cmpint(v[2], !=, gcl);
        g_assert_cmpuint(femu_c0h_field(&c, log, 16) - gc0, >, 0);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, buf);
}

/* gc_frontier is refused where its pointer would be ignored or miscounted */
void femu_test_gc_frontier_refused(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'blks_per_pl':80,'gc_pace':true", "gc_pace" },
        { "'blks_per_pl':80,'streams':true", "Streams" },
        { "'blks_per_pl':80,'retention_limit_sec':10",
          "retention_limit_sec without" },
        { "'blks_per_pl':80,'subsys':'fdpsub'", "FDP" },
        { "'blks_per_pl':160,'tier_mode':'static','tier_static_mb':1,"
          "'nand_cell_type':3", "tier_mode=static" },
    };

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{'driver':'femu',"
            "'id':'gcfr','addr':'5','devsz_mb':4,'femu_mode':1,"
            "'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,"
            "'pls_per_lun':1,'luns_per_ch':1,'nchs':1,'gc_frontier':true,"
            "%s}}", cases[i].opts);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i].opts, desc);
        g_assert_nonnull(strstr(desc, cases[i].msg));
        g_assert_nonnull(strstr(desc, "gc_frontier"));
        qobject_unref(rsp);
    }
    /*
     * The controls: the plain line with gc_frontier is accepted, and so is
     * the tier line with gc_frontier off, so each refusal above comes from
     * gc_frontier and not from the rest of its line.
     */
    {
        static const char *const ok[] = {
            "'blks_per_pl':80,'gc_frontier':true",
            "'blks_per_pl':160,'tier_mode':'static','tier_static_mb':1,"
            "'nand_cell_type':3,'gc_frontier':false",
        };

        for (int i = 0; i < ARRAY_SIZE(ok); i++) {
            g_autofree char *cmd = g_strdup_printf(
                "{'execute':'device_add','arguments':{'driver':'femu',"
                "'id':'gcfr','addr':'5','devsz_mb':4,'femu_mode':1,"
                "'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,"
                "'pls_per_lun':1,'luns_per_ch':1,'nchs':1,%s}}", ok[i]);
            QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

            g_assert_true(qdict_haskey(rsp, "return"));
            qobject_unref(rsp);
            qpci_unplug_acpi_device_test(qts, "gcfr", 5);
        }
    }
}

/*
 * One channel, one LUN, 16 pages a line. LPNs 0 to 15 fill line 0, with
 * idle steps held so only the kicks below run one.
 *   refresh: retention 1 s at age_scale 4, nothing read; after 0.4 s
 *            (1.6 s of age) one idle step
 *            rewrites line 0 (16 copies, 1 erase) with no host write
 *   reclaim: read limit 4; four reads of LPN 0 queue line 0, and one
 *            idle step rewrites it with no host write
 *   off:     the same as refresh without maint_idle: nothing moves
 */
void femu_test_maint_idle(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    const char *mode = data;
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    g_autofree char *what = NULL;
    uint64_t v[6];

    /* held before the first enable, so no step moves the scan cursor */
    femu_gci_hold(qts, true);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 16; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    if (!strcmp(mode, "reclaim")) {
        for (int i = 0; i < 4; i++) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                            NVME_SUCCESS);
        }
        g_usleep(50 * 1000);
    } else {
        /*
         * retention_limit_sec 1 and age_scale 4: 0.4 s of real time is
         * 1.6 s of age, past the limit only with the scale applied
         */
        g_usleep(400 * 1000);
    }
    femu_maint_state(qts, v);
    g_assert_cmpuint(v[4], ==, 0);
    g_assert_cmpuint(v[5], ==, 0);
    what = femu_gci_kick(qts);
    g_test_message("maint-idle %s: kick %s", mode, what);
    femu_maint_state(qts, v);
    if (!strcmp(mode, "off")) {
        g_assert_cmpstr(what, ==, "at-target");
        for (int i = 0; i < 6; i++) {
            g_assert_cmpuint(v[i], ==, 0);
        }
    } else {
        bool reclaim = !strcmp(mode, "reclaim");

        g_assert_cmpuint(v[0], ==, reclaim ? 1 : 0);
        g_assert_cmpuint(v[1], ==, reclaim ? 0 : 1);
        g_assert_cmpuint(v[2], ==, reclaim ? 1 : 0);
        g_assert_cmpuint(v[3], ==, reclaim ? 0 : 1);
        g_assert_cmpuint(v[4], ==, 16);
        g_assert_cmpuint(v[5], ==, 1);
        {
            QDict *rsp;
            QDict *ctr = qdict_get_qdict(femu_query_ns(qts,
                "'path':'/machine/peripheral/gc-test'", &rsp), "counters");

            g_assert_cmpint(qdict_get_int(ctr, "idle-reclaims"), ==,
                            reclaim ? 1 : 0);
            g_assert_cmpint(qdict_get_int(ctr, "idle-refreshes"), ==,
                            reclaim ? 0 : 1);
            qobject_unref(rsp);
        }
    }
    /* the data is still there */
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 15 * 8, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf), ==, 0x3c);
    femu_gci_hold(qts, false);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* poison @buf, read @lpn into it, and check the whole page holds @pat */
static void femu_maint_read_check(FemuCtrlState *c, QTestState *qts,
                                  uint64_t buf, int lpn, uint8_t pat)
{
    g_autofree uint8_t *page = g_malloc(FEMU_DATA_SIZE);

    qtest_memset(qts, buf, 0xff, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_READ, (uint64_t)lpn * 8, buf)),
                    ==, NVME_SUCCESS);
    qtest_memread(qts, buf, page, FEMU_DATA_SIZE);
    for (int i = 0; i < FEMU_DATA_SIZE; i++) {
        g_assert_cmpint(page[i], ==, pat);
    }
}

/*
 * Space recovery on a nearly full device. 56 lines of 16 pages, 48 of them
 * for the 768 LPNs; gc_thres_pcent_high=90 forces collection at 5 free
 * lines. One overwrite of LPN 16k for each k leaves every victim with one
 * invalid page, below the two that unforced collection asks for, and the
 * write path ends at 5 free lines. Four reads of LPN 0 queue its line for
 * a read reclaim, which must wait for space:
 *   step 1: one forced victim (15 copies, 1 erase), no reclaim
 *   step 2: the reclaim (16 copies, 1 erase)
 */
void femu_test_maint_idle_space(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t v0[6];
    uint64_t v[6];
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;
    char *what;
    int g0[4];
    int g[4];

    femu_gci_hold(qts, true);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 768; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    for (int k = 0; k < 48; k++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, k * 16 * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    for (int i = 0; i < 4; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_gci_state(qts, g0);
    femu_maint_state(qts, v0);
    g_test_message("maint-idle-space before: free %d target %d", g0[2],
                   g0[3]);
    g_assert_cmpint(g0[3], ==, 5);
    g_assert_cmpint(g0[2], ==, 5);
    g_assert_cmpuint(v0[0], ==, 0);
    g_assert_cmpuint(v0[2], ==, 0);
    /* the write path collected 16 victims forced for the last 16 writes */
    g_assert_cmpuint(v0[4], ==, 16 * 15);
    g_assert_cmpuint(v0[5], ==, 16);

    what = femu_maint_kick_work(qts);
    femu_gci_state(qts, g);
    femu_maint_state(qts, v);
    g_test_message("maint-idle-space step 1: %s, free %d", what, g[2]);
    g_assert_cmpstr(what, ==, "gain");
    g_free(what);
    g_assert_cmpint(g[0], ==, g0[0] + 1);
    g_assert_cmpint(g[1], ==, g0[1] + 1);
    g_assert_cmpuint(v[0], ==, 0);
    g_assert_cmpuint(v[4] - v0[4], ==, 15);
    g_assert_cmpuint(v[5] - v0[5], ==, 1);

    what = femu_maint_kick_work(qts);
    femu_maint_state(qts, v);
    g_test_message("maint-idle-space step 2: %s", what);
    g_assert_cmpstr(what, ==, "reclaimed");
    g_free(what);
    g_assert_cmpuint(v[0], ==, 1);
    g_assert_cmpuint(v[2], ==, 1);
    g_assert_cmpuint(v[4] - v0[4], ==, 15 + 16);
    g_assert_cmpuint(v[5] - v0[5], ==, 2);

    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 768);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_maint_read_check(&c, qts, buf, 0, 0x5a);
    femu_maint_read_check(&c, qts, buf, 767, 0x5a);
    femu_gci_hold(qts, false);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Scan fairness. LPNs 0 to 15 fill line 0, which nothing reads and which
 * ages past the 1 s retention limit. LPNs 16 to 31 then fill line 1. Before
 * each idle step, four reads of LPN 16 queue its line for a read reclaim;
 * that line is always younger than the limit, so the read path never asks
 * for an age refresh. Only the scan can find line 0:
 *   step 0: queued reclaim      step 1: scan, refresh of line 0
 *   steps 2 to 5: no aged line, so the queued reclaim
 * A step that always took the queued line would never refresh line 0.
 */
void femu_test_maint_idle_burst(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;
    uint64_t v[6];

    femu_gci_hold(qts, true);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x2d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 16; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    g_usleep(1100 * 1000);
    qtest_memset(qts, buf, 0x4e, FEMU_DATA_SIZE);
    for (int lpn = 16; lpn < 32; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    for (int step = 0; step < 6; step++) {
        g_autofree char *what = NULL;

        for (int i = 0; i < 4; i++) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 16 * 8, buf)),
                            ==, NVME_SUCCESS);
        }
        what = femu_maint_kick_work(qts);
        femu_maint_state(qts, v);
        g_test_message("maint-idle-burst step %d: %s", step, what);
        g_assert_cmpstr(what, ==, "reclaimed");
        g_assert_cmpuint(v[0], ==, step ? step : 1);
        g_assert_cmpuint(v[1], ==, step ? 1 : 0);
        g_assert_cmpuint(v[4], ==, 16 * (step + 1));
        g_assert_cmpuint(v[5], ==, step + 1);
    }
    /* the refresh came from the scan: the read path asked for none */
    g_assert_cmpuint(v[3], ==, 1);
    g_assert_cmpuint(v[2], ==, 5);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 32);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_maint_read_check(&c, qts, buf, 0, 0x2d);
    femu_maint_read_check(&c, qts, buf, 15, 0x2d);
    femu_maint_read_check(&c, qts, buf, 16, 0x4e);
    femu_maint_read_check(&c, qts, buf, 31, 0x4e);
    femu_gci_hold(qts, false);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The fill writes the 768 pages of the namespace once, and two passes of
 * overwrites in a fixed random order leave invalid pages in most lines.
 * The write path collects only below 8 free lines (gc_thres_pcent=90).
 */
static void femu_gci_workload(FemuCtrlState *c, QTestState *qts, uint64_t buf)
{
    uint32_t lcg = 4242;

    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 768; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    for (int i = 0; i < 2 * 768; i++) {
        lcg = lcg * 1103515245u + 12345u;
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE,
                                        (uint64_t)((lcg >> 8) % 768) * 8,
                                        buf)), ==, NVME_SUCCESS);
    }
}

/*
 * gc_idle_ms=5, gc_idle_pcent=75: idle time collects until 20 of the 80
 * lines are free, which the write path never does. The hold keeps idle
 * steps out of the workload. After it ends, a bounded wait sees the free
 * lines reach the target with no host I/O, and every mapping still holds.
 */
void femu_test_gc_idle_recover(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;
    g_autofree char *last = NULL;
    int v[4];
    uint64_t delay;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_gci_hold(qts, true);
    femu_gci_workload(&c, qts, buf);
    delay = femu_gci_state(qts, v);
    if (data) {
        g_test_message("adaptive idle wait %" PRIu64 " ns", delay);
        g_assert_cmpuint(delay, >=, 12500000);
        g_assert_cmpuint(delay, <, 100000000);
    }
    g_test_message("before: steps %d victims %d free %d target %d",
                   v[0], v[1], v[2], v[3]);
    g_assert_cmpint(v[0], ==, 0);
    g_assert_cmpint(v[3], ==, 20);
    g_assert_cmpint(v[2], <, v[3]);
    femu_gci_hold(qts, false);
    for (int i = 0; v[2] < v[3] && i < 500; i++) {
        g_usleep(10000);
        femu_gci_state(qts, v);
    }
    g_test_message("after: steps %d victims %d free %d", v[0], v[1], v[2]);
    g_assert_cmpint(v[2], >=, v[3]);
    g_assert_cmpint(v[1], >, 0);
    g_assert_cmpint(v[0], >=, v[1]);
    femu_gci_hold(qts, true);
    /* the last step's media work may not have ended yet: wait out its fence */
    last = femu_gci_kick(qts);
    for (int i = 0; !strcmp(last, "not-due") && i < 500; i++) {
        g_free(last);
        g_usleep(10000);
        last = femu_gci_kick(qts);
    }
    g_assert_cmpstr(last, ==, "at-target");
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 768);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The retry fence: a step that finds no victim moves it gc_idle_ms (3 s)
 * ahead. The
 * fill leaves no invalid page, so no line is a victim, and gc_idle_pcent=50
 * keeps the 31 free lines below the target of 40. The first kick after the
 * quiet time finds nothing; a kick at once must wait for the fence.
 */
void femu_test_gc_idle_fence(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int v[4];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_gci_hold(qts, true);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 768; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    {
        g_autofree char *k0 = femu_gci_kick(qts);

        g_assert_cmpstr(k0, ==, "not-due");
    }
    g_usleep(3300000);
    for (int i = 0; i < 2; i++) {
        g_autofree char *k1 = femu_gci_kick(qts);
        g_autofree char *k2 = femu_gci_kick(qts);

        g_test_message("kick %d: %s, then %s", i, k1, k2);
        g_assert_cmpstr(k1, ==, "none");
        g_assert_cmpstr(k2, ==, "not-due");
        g_usleep(3300000);
    }
    femu_gci_state(qts, v);
    g_assert_cmpint(v[0], ==, 2);
    g_assert_cmpint(v[1], ==, 0);
    g_assert_cmpint(v[3], ==, 40);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The media fence: with a 2 s block erase, a step that erases one victim
 * keeps the next step out until the erase ends. The quiet time is 1 ms,
 * and a gain sets no retry fence, so only the erase can hold the kick.
 */
void femu_test_gc_idle_media(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_gci_hold(qts, true);
    femu_gci_dead_lines(&c, qts, buf);
    g_usleep(50000);
    for (int i = 0; i < 2; i++) {
        g_autofree char *k1 = femu_gci_kick(qts);
        g_autofree char *k2 = femu_gci_kick(qts);

        g_test_message("kick %d: %s, then %s", i, k1, k2);
        g_assert_cmpstr(k1, ==, "gain");
        g_assert_cmpstr(k2, ==, "not-due");
        g_usleep(2500000);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The sweep flag: each idle step sleeps 300 ms inside the sweep. A pause
 * must wait for the step, so x-gc-idle-order never sees one running.
 * Without the flag, the pause returns while a step sleeps.
 */
void femu_test_gc_idle_sweep(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t mapped;
    uint64_t lost;
    uint64_t orphans;
    unsigned steps = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_gci_hold(qts, true);
    femu_gci_dead_lines(&c, qts, buf);
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/gc-test',"
                             "'property':'x-gc-idle-latch','value':300}}");
    femu_gci_hold(qts, false);
    for (int i = 0; i < 60; i++) {
        QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                               "'path':'/machine/peripheral/gc-test',"
                               "'property':'x-gc-idle-order'}}");
        int running;

        g_assert_true(qdict_haskey(rsp, "return"));
        g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"), "%d %u",
                               &running, &steps), ==, 2);
        qobject_unref(rsp);
        g_assert_cmpint(running, ==, 0);
        g_usleep(20000);
    }
    g_test_message("idle steps seen: %u", steps);
    g_assert_cmpuint(steps, >, 0);
    femu_gci_hold(qts, true);
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/gc-test',"
                             "'property':'x-gc-idle-latch','value':0}}");
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 768);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * gc_idle_ms omitted: the same workload, then the same wait, and the pages
 * collection copied do not change. The idle hooks are absent.
 */
void femu_test_gc_idle_off(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t gc0;
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_gci_workload(&c, qts, buf);
    gc0 = femu_c0h_field(&c, log, 16);
    g_usleep(300000);
    g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, gc0);
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-test',"
                    "'property':'x-gc-idle'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, buf);
}

/* gc_bg_invalid_pcent is a percent: 101 is refused, 100 is accepted */
void femu_test_gc_bg_invalid_refused(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const int values[] = { 101, 255, 100 };

    for (size_t i = 0; i < ARRAY_SIZE(values); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{'driver':'femu',"
            "'id':'gbir','addr':'5','devsz_mb':3,'secsz':512,"
            "'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':60,"
            "'pls_per_lun':1,'luns_per_ch':1,'nchs':1,'femu_mode':1,"
            "'gc_bg_invalid_pcent':%d}}", values[i]);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

        if (values[i] > 100) {
            const char *desc;

            g_assert_true(qdict_haskey(rsp, "error"));
            desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
            g_test_message("gc_bg_invalid_pcent=%d: %s", values[i], desc);
            g_assert_nonnull(strstr(desc, "gc_bg_invalid_pcent must be 0 "
                                    "to 100"));
            qobject_unref(rsp);
            continue;
        }
        /* the control: the line itself is accepted at the largest value */
        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
        qpci_unplug_acpi_device_test(qts, "gbir", 5);
    }
}

/*
 * The host-link order of a write. With a 1 MB/s link, a 64 KiB write takes
 * 65.5 ms on the link and a 512 B read 0.5 ms; a program takes 0.2 ms on
 * the one LUN. Both go in under one doorbell, the write first. The write's data
 * crosses the link before its program, so the read's media waits behind
 * that program and the write completes first. With pcie_write_first=off
 * (@data "old"), the old order charges the link after the program, and
 * the read completes first. The queue posts in model time order, so host
 * speed does not change which completes first.
 */
void femu_test_link_write_order(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool old = data && !strcmp(data, "old");
    FemuCtrlState c = { 0 };
    uint64_t wbuf = guest_alloc(alloc, 16 * FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t rbuf = guest_alloc(alloc, FEMU_DATA_SIZE);
    NvmeRwCmd w = { 0 };
    NvmeRwCmd r = { 0 };
    uint16_t wcid;
    uint16_t first;
    uint16_t second;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, wbuf, 0x5a, 16 * FEMU_DATA_SIZE);
    for (int i = 1; i < 16; i++) {
        uint64_t prp = cpu_to_le64(wbuf + (uint64_t)i * FEMU_DATA_SIZE);

        qtest_memwrite(qts, list + (i - 1) * 8, &prp, sizeof(prp));
    }
    /* the page the read targets holds data, so the read uses the LUN */
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 1024, wbuf)), ==,
                    NVME_SUCCESS);
    g_usleep(50000);

    w.opcode = NVME_CMD_WRITE;
    w.nsid = cpu_to_le32(1);
    w.dptr.prp1 = cpu_to_le64(wbuf);
    w.dptr.prp2 = cpu_to_le64(list);
    w.slba = cpu_to_le64(0);
    w.nlb = cpu_to_le16(16 * FEMU_DATA_SIZE / c.lba_size - 1);
    w.cid = cpu_to_le16(c.cid++);
    wcid = le16_to_cpu(w.cid);
    r.opcode = NVME_CMD_READ;
    r.nsid = cpu_to_le32(1);
    r.dptr.prp1 = cpu_to_le64(rbuf);
    r.slba = cpu_to_le64(1024);
    r.nlb = cpu_to_le16(0);
    r.cid = cpu_to_le16(c.cid++);
    qtest_memwrite(qts, c.io.sq_addr + c.io.sq_tail * sizeof(NvmeCmd), &w,
                   sizeof(NvmeCmd));
    c.io.sq_tail = (c.io.sq_tail + 1) % FEMU_QSIZE;
    qtest_memwrite(qts, c.io.sq_addr + c.io.sq_tail * sizeof(NvmeCmd), &r,
                   sizeof(NvmeCmd));
    c.io.sq_tail = (c.io.sq_tail + 1) % FEMU_QSIZE;
    qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, c.io.qid),
                   c.io.sq_tail);

    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, &first, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, &second, NULL)), ==,
                    NVME_SUCCESS);
    g_test_message("%s order: %s completes first", old ? "old" : "new",
                   first == wcid ? "the write" : "the read");
    g_assert_cmpuint(first == wcid, ==, !old);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, rbuf);
    guest_free(alloc, list);
    guest_free(alloc, wbuf);
}

/*
 * Scripted decode outcomes on one LUN with a 100 ms page read. A draw of 1
 * fails every attempt; 0 passes, as the mean is tiny (rber_ppb=1). The 4
 * KiB page has 4 codewords of 1 KiB, read in order. @data names the case:
 *   retry: codeword 2 fails twice           1 event, 2 passes, 3 reads
 *   soft:  codeword 0 fails 3 hard, soft ok soft 1, limit 0, 6 reads
 *   limit: codeword 0 fails soft as well    soft 1, limit 1, 6 reads;
 *          nothing corrected it, so the read fails (81h)
 *   limit-timing: the same with rber_timing_only=on: the read passes
 *   clean: every codeword passes at once    no counter, 1 read
 * The C0h counters at 296 to 320 must match, and the block read count at
 * offset 32 must grow by every page read, retries and soft passes too.
 */
void femu_test_rber_scripted(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    static const struct {
        const char *name;
        const char *u;
        uint64_t used;
        uint64_t ctr[4];
        int reads;
        uint64_t extra_ns;
        uint16_t status;
    } cases[] = {
        /* Six hard attempts, two retry setups and one soft codeword. */
        /* One remaining codeword at depths 1 and 2 adds 600 ns. */
        { "depth", "1 1 1 0 0 0 0", 7, { 1, 2, 1, 0 }, 6, 510002300,
          NVME_SUCCESS },
        { "variable", "1 1 1 0 0 0 0", 7, { 1, 2, 1, 0 }, 6, 510001700,
          NVME_SUCCESS },
        { "retry", "0 0 1 1 0 0", 6, { 1, 2, 0, 0 }, 3, 200000000,
          NVME_SUCCESS },
        { "soft", "1 1 1 0 0 0 0", 7, { 1, 2, 1, 0 }, 6, 510000000,
          NVME_SUCCESS },
        { "limit", "1 1 1 1 0 0 0", 7, { 1, 2, 1, 1 }, 6, 510000000,
          NVME_UNRECOVERED_READ },
        { "limit-timing", "1 1 1 1 0 0 0", 7, { 1, 2, 1, 1 }, 6, 510000000,
          NVME_SUCCESS },
        { "clean", "0 0 0 0", 4, { 0, 0, 0, 0 }, 1, 0, NVME_SUCCESS },
    };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t log = guest_alloc(alloc, 512);
    int k = -1;
    uint64_t v0[9];
    uint64_t v[9];
    uint64_t c0[4];
    uint64_t r0;
    uint64_t p0;
    uint8_t out[FEMU_DATA_SIZE];
    int64_t us;

    for (size_t i = 0; i < G_N_ELEMENTS(cases); i++) {
        if (!strcmp(cases[i].name, data)) {
            k = i;
        }
    }
    g_assert_cmpint(k, >=, 0);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    /* tests with the same device line share one QEMU: count from here */
    r0 = femu_c0h_field(&c, log, 32);
    p0 = femu_c0h_field(&c, log, 160);
    femu_rber_state(qts, v0);
    for (int i = 0; i < 4; i++) {
        c0[i] = femu_c0h_field(&c, log, 296 + 8 * i);
    }
    femu_rber_script(qts, cases[k].u);
    qtest_memset(qts, buf, 0, FEMU_DATA_SIZE);
    us = femu_rber_read_st(&c, buf, 0, cases[k].status);
    femu_rber_state(qts, v);
    /* a read that passes returns the data the write left */
    if (cases[k].status == NVME_SUCCESS) {
        qtest_memread(qts, buf, out, sizeof(out));
        for (size_t i = 0; i < sizeof(out); i++) {
            g_assert_cmphex(out[i], ==, 0x3c);
        }
    }
    g_test_message("%s: %" PRId64 " us, used %" PRIu64 ", counters %" PRIu64
                   " %" PRIu64 " %" PRIu64 " %" PRIu64, cases[k].name, us,
                   v[0], v[3], v[4], v[5], v[6]);
    g_assert_cmpuint(v[0], ==, cases[k].used);
    g_assert_cmpuint(v[2], ==, 0);
    for (int i = 0; i < 4; i++) {
        g_assert_cmpuint(v[3 + i] - v0[3 + i], ==, cases[k].ctr[i]);
        g_assert_cmpuint(femu_c0h_field(&c, log, 296 + 8 * i) - c0[i], ==,
                         cases[k].ctr[i]);
    }
    g_assert_cmpuint(femu_c0h_field(&c, log, 32) - r0, ==, cases[k].reads);
    g_assert_cmpuint(femu_c0h_field(&c, log, 160) - p0, ==, cases[k].reads);
    /*
     * The one LUN is idle, so each extra page read takes pg_rd_lat (100 ms)
     * and soft decode adds rr_soft_ns (10 ms) once.
     */
    if (cases[k].extra_ns) {
        g_assert_cmpuint(v[8], ==, cases[k].extra_ns);
    }
    g_assert_cmpint(us, >=, cases[k].reads * 100000 - 1000);
    femu_rber_script(qts, "off");
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, buf);
}

/*
 * err_read_unc_ppm and err_write_fail_ppm at 250000: one command in four
 * fails, at a fixed period. Writes 4 and 8 get Write Fault, read 4 gets
 * Unrecovered Read Error, the others pass.
 */
void femu_test_err_inject(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t me0, el0, me, el;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_err_smart(&c, log, &me0, &el0);
    qtest_memset(femu->dev.bus->qts, buf, 0x6e, FEMU_DATA_SIZE);
    for (int i = 1; i <= 8; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        i % 4 ? NVME_SUCCESS : NVME_WRITE_FAULT);
    }
    /* each failure counts as a media error and adds an error log entry */
    femu_err_smart(&c, log, &me, &el);
    g_assert_cmpuint(me - me0, ==, 2);
    g_assert_cmpuint(el - el0, ==, 2);
    for (int i = 1; i <= 4; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 8, buf)), ==,
                        i % 4 ? NVME_SUCCESS : NVME_UNRECOVERED_READ);
    }
    femu_err_smart(&c, log, &me, &el);
    g_assert_cmpuint(me - me0, ==, 3);
    g_assert_cmpuint(el - el0, ==, 3);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, buf);
}

/*
 * Fill 256 slots with pages 0 through 255. Touch 1 then 0 again before
 * inserting 2. CLOCK still starts at 0, LRU now picks 1 and the two-queue
 * policy protects both reread pages and picks 2. The fixed random seed
 * picks 16. Probe all three survivors before missing on the victim.
 */
void femu_test_cache_evict(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    unsigned victim = GPOINTER_TO_UINT(data);
    const unsigned candidates[] = { 0, 1, 2, 16 };
    const unsigned warm[] = { 0, 1, 1, 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t before;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x53, 4096);
    for (int i = 0; i < 256; i += 32) {
        g_assert_cmphex(femu_write_pages(&c, i, 32, buf, list), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 256 * 8, buf), ==,
                    NVME_SUCCESS);
    before = femu_ftl_trace_field(qts, 6);
    for (int i = 0; i < ARRAY_SIZE(warm); i++) {
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, warm[i] * 8, buf), ==,
                        NVME_SUCCESS);
    }
    for (int i = 2; i <= 256; i++) {
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, i * 8, buf), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmpuint(femu_ftl_trace_field(qts, 6) - before, ==, 257);
    for (int i = 0; i < ARRAY_SIZE(candidates); i++) {
        if (candidates[i] != victim) {
            g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, candidates[i] * 8,
                                    buf), ==, NVME_SUCCESS);
        }
    }
    g_assert_cmpuint(femu_ftl_trace_field(qts, 6) - before, ==, 257);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, victim * 8, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_ftl_trace_field(qts, 6) - before, ==, 258);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}
