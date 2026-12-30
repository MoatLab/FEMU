/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-nossd.h"

/* Fixed T10-DIF vectors, including metadata before a final PI tuple. */
void femu_test_pi_verify(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    unsigned int ms = GPOINTER_TO_UINT(data);
    uint8_t d[1024];
    uint8_t m[32];
    unsigned int type;
    unsigned int first;
    unsigned int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (i = 0; i < sizeof(d); i++) {
        d[i] = i;
    }
    qtest_memwrite(qts, dbuf, d, sizeof(d));
    for (type = 1; type <= 3; type++) {
        for (first = 0; first <= 1; first++) {
            unsigned int off = first ? 0 : ms - 8;
            uint16_t guard = off ? 0xe876 : 0x4f10;
            uint32_t ref = type == 1 ? 16 : 0xffffffff;

            if (first) {
                /* NVM 1.1 Figure 114: no PI in the first metadata bytes */
                g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF |
                               (type << 5) | (first << 8)), ==,
                               NVME_INVALID_FORMAT);
                continue;
            }
            g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF |
                           (type << 5) | (first << 8)), ==, NVME_SUCCESS);
            memset(m, 0xa5, sizeof(m));
            femu_pi_tuple(m + off, guard, 0x1234, ref);
            femu_pi_tuple(m + ms + off, guard, 0x1234,
                          type == 3 ? ref : ref + 1);
            qtest_memwrite(qts, mbuf, m, 2 * ms);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 2,
                           dbuf, mbuf, 0, ref, 0x1234, 0xffff), ==,
                           NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 16, 2,
                           1, 1, 7, ref, 0x1234, 0xffff), ==, NVME_SUCCESS);
            for (i = 0; i < 3; i++) {
                unsigned int byte = off + 2 * i;
                uint16_t expected = 0x282 + i;

                m[byte] ^= 1;
                qtest_memwrite(qts, mbuf, m, 2 * ms);
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 2,
                               dbuf, mbuf, 0, ref, 0, 0), ==, NVME_SUCCESS);
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 16, 2,
                               1, 1, 7, ref, 0x1234, 0xffff), ==,
                               type == 3 && i == 2 ? NVME_SUCCESS : expected);
                m[byte] ^= 1;
            }
            qtest_memwrite(qts, mbuf, m, 2 * ms);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 2,
                           dbuf, mbuf, 0, ref, 0, 0), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 16, 2,
                           1, 1, 7, ref, 0x12ab, 0xff00), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 16, 2,
                           1, 1, 7, ref, 0xabcd, 0), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 16, 2,
                           1, 1, 8, ref, 0, 0), ==, NVME_INVALID_FIELD);
            if (type == 1) {
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 16, 2,
                               1, 1, 1, 17, 0, 0), ==,
                               NVME_INVALID_PROT_INFO);
            }
            /* Escape tuples disable checks even with an invalid guard. */
            femu_pi_tuple(m + off, 1, 0xffff, 0xffffffff);
            femu_pi_tuple(m + ms + off, 1, 0xffff, 0xffffffff);
            qtest_memwrite(qts, mbuf, m, 2 * ms);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 2,
                           dbuf, mbuf, 0, ref, 0, 0), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 16, 2,
                           1, 1, 7, ref, 0, 0xffff), ==, NVME_SUCCESS);
            if (type == 3) {
                m[off + 7] = 0;
                qtest_memwrite(qts, mbuf, m, 2 * ms);
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 2,
                               dbuf, mbuf, 0, ref, 0, 0), ==, NVME_SUCCESS);
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 16, 2,
                               1, 1, 4, ref, 0, 0), ==, 0x282);
            }
            /* Unwritten blocks use escape tags. */
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_VERIFY, 1, 32, 2,
                           1, 1, 7, type == 1 ? 32 : ref, 0, 0xffff), ==,
                           NVME_SUCCESS);
        }
    }
    femu_disable(&c);
    guest_free(alloc, mbuf);
    guest_free(alloc, dbuf);
}

/*
 * PCI power management (pci_pm=on): the capability with PM 1.2 and
 * No_Soft_Reset; D3hot and back to D0 keep the controller ready, and an
 * admin command runs after it.
 */
void femu_test_pci_pm(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIDevice *pdev = &femu->dev;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t pm;

    femu_enable(&c, pdev, alloc);
    pm = qpci_find_capability(pdev, PCI_CAP_ID_PM, 0);
    g_assert_cmpuint(pm, !=, 0);
    g_assert_cmphex(qpci_config_readw(pdev, pm + PCI_PM_PMC) & 0x7, ==, 3);
    g_assert_cmphex(qpci_config_readw(pdev, pm + PCI_PM_CTRL) &
                    PCI_PM_CTRL_NO_SOFT_RESET, ==, PCI_PM_CTRL_NO_SOFT_RESET);
    qpci_config_writew(pdev, pm + PCI_PM_CTRL, 3);
    g_assert_cmphex(qpci_config_readw(pdev, pm + PCI_PM_CTRL) & 3, ==, 3);
    qpci_config_writew(pdev, pm + PCI_PM_CTRL, 0);
    g_assert_cmphex(qpci_config_readw(pdev, pm + PCI_PM_CTRL) & 3, ==, 0);
    g_assert_cmphex(qpci_io_readl(pdev, c.bar, 0x1c) & 1, ==, 1);  /* RDY */
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * QEMU trace points (hw/femu/trace-events): QMP lists the femu_*
 * events, one turns on, and commands still run with it on.
 */
void femu_test_trace_events(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    QDict *rsp;
    QList *list;
    bool io = false;
    bool stages = false;
    bool cdq = false;
    bool zms = false;
    QListEntry *e;

    rsp = qtest_qmp(qts, "{'execute':'trace-event-get-state','arguments':"
                    "{'name':'femu_*'}}");
    list = qdict_get_qlist(rsp, "return");
    g_assert_cmpuint(qlist_size(list), ==, 15);
    QLIST_FOREACH_ENTRY(list, e) {
        QDict *ev = qobject_to(QDict, qlist_entry_obj(e));

        io |= !strcmp(qdict_get_str(ev, "name"), "femu_io_cmd");
        stages |= !strcmp(qdict_get_str(ev, "name"), "femu_io_stages");
        cdq |= !strcmp(qdict_get_str(ev, "name"), "femu_cdq_batch");
        zms |= !strcmp(qdict_get_str(ev, "name"), "femu_zms_cqe");
    }
    g_assert_true(io);
    g_assert_true(stages);
    g_assert_true(zms);
    g_assert_true(cdq);
    qobject_unref(rsp);
    qtest_qmp_assert_success(qts, "{'execute':'trace-event-set-state',"
                             "'arguments':{'name':'femu_admin_cmd',"
                             "'enable':true}}");
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    femu_disable(&c);
    qtest_qmp_assert_success(qts, "{'execute':'trace-event-set-state',"
                             "'arguments':{'name':'femu_admin_cmd',"
                             "'enable':false}}");
    guest_free(alloc, buf);
}

/* a PI read or write with a 48-bit reference tag: CDW3 bits 15:0, CDW14 */
static uint16_t femu_pi64_io(FemuCtrlState *c, uint8_t opcode, uint64_t slba,
                             uint64_t dbuf, uint64_t mbuf, uint8_t prinfo,
                             uint64_t ref, uint16_t app)
{
    NvmeRwCmd rw = { 0 };

    rw.opcode = opcode;
    rw.nsid = cpu_to_le32(1);
    rw.slba = cpu_to_le64(slba);
    rw.nlb = cpu_to_le16(1);
    rw.dptr.prp1 = cpu_to_le64(dbuf);
    rw.mptr = cpu_to_le64(mbuf);
    rw.control = cpu_to_le16(prinfo << 10);
    rw.cdw3 = cpu_to_le32(ref >> 32);
    rw.reftag = cpu_to_le32(ref);
    rw.apptag = cpu_to_le16(app);
    rw.appmask = cpu_to_le16(0xffff);
    return FEMU_SC(femu_io(c, (NvmeCmd *)&rw));
}

/*
 * 64-bit guard protection information (pif=2, NVM 1.2 PIF 10b): CTRATT.ELBAS
 * and the CNS 05h extended formats; a PRACT write makes 16-byte tuples
 * (CRC64 guard, application tag, 48-bit reference tag from CDW3 and CDW14);
 * a checked read passes, and a wrong reference tag or guard fails.
 */
void femu_test_pi64(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    const uint64_t ref = 0x000700000010ULL;
    uint8_t d[1024];
    uint8_t m[32];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, mbuf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, mbuf + 96) & (1u << 15), ==, 1u << 15);
    /* Type 2: the reference tag is the host's, all 48 bits */
    g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF | 2 << 5), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, 0x05, 0, mbuf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, mbuf + 12 + 4 * FEMU_MD_NLBAF), ==,
                    0x100);
    g_assert_cmphex(qtest_readl(qts, mbuf + 12), ==, 0);
    g_assert_cmphex(qtest_readb(qts, mbuf + 8), ==, 0x05);         /* PIC */

    for (int i = 0; i < sizeof(d); i++) {
        d[i] = i * 7;
    }
    qtest_memwrite(qts, dbuf, d, sizeof(d));
    g_assert_cmpint(femu_pi64_io(&c, NVME_CMD_WRITE, 16, dbuf, mbuf, 0x8,
                                 ref, 0x1234), ==, NVME_SUCCESS);
    qtest_memset(qts, dbuf, 0, 4096);
    qtest_memset(qts, mbuf, 0, 4096);
    g_assert_cmpint(femu_pi64_io(&c, NVME_CMD_READ, 16, dbuf, mbuf, 0x7,
                                 ref, 0x1234), ==, NVME_SUCCESS);
    qtest_memread(qts, dbuf, d + 512, 512);
    g_assert_cmpmem(d + 512, 512, d, 512);
    qtest_memread(qts, mbuf, m, sizeof(m));
    /* each tuple: guard (8), app tag (2), 48-bit ref tag (6), big endian */
    /* CRC-64/NVME of the block, computed apart from FEMU */
    g_assert_cmphex(ldq_be_p(m), ==, 0xd9b1d30702feaed0ULL);
    g_assert_cmphex(lduw_be_p(m + 8), ==, 0x1234);
    g_assert_cmphex(lduw_be_p(m + 10), ==, 0x0007);
    g_assert_cmphex(ldl_be_p(m + 12), ==, 0x10);
    g_assert_cmphex(ldl_be_p(m + 16 + 12), ==, 0x11);
    g_assert_cmphex(ldq_be_p(m + 16), ==, 0xd9b1d30702feaed0ULL);
    /* the upper 16 bits of the tag are checked too */
    g_assert_cmpint(femu_pi64_io(&c, NVME_CMD_READ, 16, dbuf, mbuf, 0x1,
                                 ref & 0xffffffff, 0x1234), ==, 0x284);
    /* a host tuple with a 16-bit style guard fails the 64-bit check */
    stw_be_p(m, 0xbeef);
    qtest_memwrite(qts, mbuf, m, sizeof(m));
    g_assert_cmpint(femu_pi64_io(&c, NVME_CMD_WRITE, 16, dbuf, mbuf, 0x4,
                                 ref, 0x1234), ==, 0x282);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, mbuf);
    guest_free(alloc, dbuf);
}

/*
 * 32-bit CRC-32C guard protection information (pif=1, NVM 1.2 PIF 01b):
 * CTRATT.ELBAS, CNS 05h ELBAF PIF=1 and PIC=0x03, PRACT write generates
 * 16-byte tuples (CRC-32C guard, app tag, 48-bit ref tag), checked read
 * passes, and corrupted guard or ref tag fails.
 */
void femu_test_pi32(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    const uint64_t ref = 0x000700000010ULL;
    uint8_t d[1024];
    uint8_t m[32];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, mbuf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, mbuf + 96) & (1u << 15), ==, 1u << 15);
    g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF | 2 << 5), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, 0x05, 0, mbuf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, mbuf + 12 + 4 * FEMU_MD_NLBAF), ==,
                    0x80);
    g_assert_cmphex(qtest_readb(qts, mbuf + 8), ==, 0x03);

    for (int i = 0; i < sizeof(d); i++) {
        d[i] = i * 7;
    }
    qtest_memwrite(qts, dbuf, d, sizeof(d));
    g_assert_cmpint(femu_pi64_io(&c, NVME_CMD_WRITE, 16, dbuf, mbuf, 0x8,
                                 ref, 0x1234), ==, NVME_SUCCESS);
    qtest_memset(qts, dbuf, 0, 4096);
    qtest_memset(qts, mbuf, 0, 4096);
    g_assert_cmpint(femu_pi64_io(&c, NVME_CMD_READ, 16, dbuf, mbuf, 0x7,
                                 ref, 0x1234), ==, NVME_SUCCESS);
    qtest_memread(qts, dbuf, d + 512, 512);
    g_assert_cmpmem(d + 512, 512, d, 512);
    qtest_memread(qts, mbuf, m, sizeof(m));
    g_assert_cmphex((uint32_t)ldl_be_p(m), ==, (uint32_t)ldl_be_p(m + 16));
    g_assert_cmphex((uint32_t)ldl_be_p(m), !=, 0);
    g_assert_cmphex(lduw_be_p(m + 4), ==, 0x1234);
    g_assert_cmphex(lduw_be_p(m + 10), ==, 0x0007);
    g_assert_cmphex(ldl_be_p(m + 12), ==, 0x10);
    g_assert_cmphex(ldl_be_p(m + 16 + 12), ==, 0x11);
    g_assert_cmpint(femu_pi64_io(&c, NVME_CMD_READ, 16, dbuf, mbuf, 0x1,
                                 ref & 0xffffffff, 0x1234), ==, 0x284);
    m[0] ^= 0xff;
    qtest_memwrite(qts, mbuf, m, sizeof(m));
    g_assert_cmpint(femu_pi64_io(&c, NVME_CMD_WRITE, 16, dbuf, mbuf, 0x4,
                                 ref, 0x1234), ==, 0x282);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, mbuf);
    guest_free(alloc, dbuf);
    qos_invalidate_command_line();
}

/* OCP 2.7 log pages C2h, C5h, C7h, and C9h under ocp=on. */
void femu_test_ocp_logs_v27(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    static const struct {
        uint8_t lid;
        uint32_t len;
    } logs[] = {
        { 0xc2, 4096 },
        { 0xc5, 4096 },
        { 0xc7, 512 },
        { 0xc9, 4096 },
    };

    femu_enable(&c, &femu->dev, alloc);
    /* Supported Log Pages (LID 00h) must advertise all four pages. */
    g_assert_cmphex(femu_get_log(&c, 0x00, buf, 1024, 0), ==,
                    NVME_SUCCESS);
    for (int i = 0; i < ARRAY_SIZE(logs); i++) {
        g_assert_cmphex(qtest_readl(qts, buf + 4 * logs[i].lid) & 1u, ==, 1u);
    }
    for (int i = 0; i < ARRAY_SIZE(logs); i++) {
        qtest_memset(qts, buf, 0, 4096);
        g_assert_cmphex(femu_get_log(&c, logs[i].lid, buf, logs[i].len, 0),
                        ==, NVME_SUCCESS);
    }
    /* C2h log identifier byte 0 == 0xc2, version == 1 at 4078. */
    g_assert_cmphex(femu_get_log(&c, 0xc2, buf, 4096, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf), ==, 0xc2);
    g_assert_cmpuint(qtest_readw(qts, buf + 4078), ==, 1);
    /* C7h TCG Configuration version == 1 at 494. */
    g_assert_cmphex(femu_get_log(&c, 0xc7, buf, 512, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf + 494), ==, 1);

    femu_disable(&c);
    guest_free(alloc, buf);
}

/* Opt-in NVMe Base 2.4 version profile (nvme_spec_profile=2.4). */
void femu_test_nvme_spec_24(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(qpci_io_readl(&femu->dev, c.bar, 0x08), ==, 0x00020400);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 80), ==, 0x00020400);

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'spbad','addr':'5','devsz_mb':4,"
                    "'nvme_spec_profile':'9.9'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);

    femu_disable(&c);
    guest_free(alloc, buf);
}

static int femu_count_lines(const char *path)
{
    g_autofree char *text = NULL;
    int n = 0;

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    for (const char *p = text; *p; p++) {
        if (*p == '\n') {
            n++;
        }
    }
    return n;
}

/* Live QMP io-trace-active pause/flush/resume without unplugging. */
void femu_test_io_trace_live(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    g_autofree char *dir = g_dir_make_tmp("femu-iotl-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "trace.csv", NULL);
    g_autofree char *cmd = NULL;
    QPCIDevice *dev;
    QDict *rsp;

    g_assert_nonnull(dir);
    cmd = g_strdup_printf("{'execute':'device_add','arguments':{"
                          "'driver':'femu','id':'iotl','addr':'5',"
                          "'devsz_mb':4,'femu_mode':2,'io_trace':'%s'}}",
                          path);
    rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);

    dev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    g_assert_nonnull(dev);
    femu_enable(&c, dev, alloc);
    femu_create_io_queues(&c);

    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 8, buf), ==, NVME_SUCCESS);
    /* Pausing flushes buffered lines immediately to disk. */
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/iotl',"
                    "'property':'io-trace-active','value':false}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    g_assert_cmpint(femu_count_lines(path), ==, 3);

    /* Commands while paused are not recorded. */
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 16, buf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_count_lines(path), ==, 3);

    /* Resuming captures again, and pausing flushes the new line. */
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/iotl',"
                    "'property':'io-trace-active','value':true}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/iotl',"
                    "'property':'io-trace-active','value':false}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    g_assert_cmpint(femu_count_lines(path), ==, 4);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(dev);
    qpci_unplug_acpi_device_test(qts, "iotl", 5);
    guest_free(alloc, buf);
    unlink(path);
    rmdir(dir);
}

void femu_test_ns_create_pi_validation(void *obj, void *data,
                                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool enabled = GPOINTER_TO_UINT(data);
    unsigned int type;
    unsigned int first;
    unsigned int extended;
    unsigned int lbaf;
    uint32_t nsid;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 128, 0, &nsid), ==, NVME_SUCCESS);
    for (type = 0; type <= 7; type++) {
        for (first = 0; first <= 1; first++) {
            for (extended = 0; extended <= 1; extended++) {
                for (lbaf = 0; lbaf <= FEMU_MD_NLBAF; lbaf += FEMU_MD_NLBAF) {
                    uint16_t status;

                    status = femu_format_dw10(&c, lbaf | (extended << 4) |
                                             (type << 5) | (first << 8));
                    /* Preserve the PI-off Create refusal of nonzero DPS. */
                    if (!enabled && first && !type) {
                        status = NVME_INVALID_FORMAT;
                    }
                    g_assert_cmpint(femu_ns_create_pi(&c, buf,
                                   lbaf | (extended << 4), type | (first << 3),
                                   &nsid), ==, status);
                    if (status == NVME_SUCCESS) {
                        g_assert_cmpint(femu_identify(&c, nsid, 0x11, 0, buf),
                                       ==, NVME_SUCCESS);
                        g_assert_cmphex(qtest_readb(qts, buf + 28), ==,
                                       GPOINTER_TO_UINT(data) == 1 ? 0x17 : 0);
                        /* PIL is never stored */
                        g_assert_cmphex(qtest_readb(qts, buf + 29), ==, type);
                        g_assert_cmpint(femu_ns_delete(&c, nsid), ==,
                                       NVME_SUCCESS);
                    }
                }
            }
        }
    }
    /* NVM 1.1 Figure 114: no PI in the first metadata bytes */
    g_assert_cmpint(femu_ns_create_pi(&c, buf, FEMU_MD_NLBAF, 1 | (1 << 3),
                                      &nsid), ==, NVME_INVALID_FORMAT);
    g_assert_cmpint(femu_ns_create_pi(&c, buf, 15, 1, &nsid), ==,
                   NVME_INVALID_FORMAT);
    g_assert_cmpint(femu_ns_create_pi(&c, buf, FEMU_MD_NLBAF, 0x11, &nsid),
                   ==, NVME_INVALID_FORMAT);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_pi_compare(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    uint8_t d[1024] = { 0 };
    uint8_t m[32] = { 0 };
    unsigned int first;
    unsigned int extended;
    unsigned int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (first = 0; first <= 1; first++) {
        for (extended = 0; extended <= 1; extended++) {
            unsigned int off = first ? 0 : 8;
            unsigned int other = first ? 8 : 0;

            if (first) {
                /* NVM 1.1 Figure 114: no PI in the first metadata bytes */
                g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF |
                               (1 << 5) | (first << 8) | (extended << 4)), ==,
                               NVME_INVALID_FORMAT);
                continue;
            }
            g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF | (1 << 5) |
                           (first << 8) | (extended << 4)), ==, NVME_SUCCESS);
            memset(m, 0, sizeof(m));
            femu_pi_tuple(m + off, 0, 0x1234, 16);
            femu_pi_tuple(m + 16 + off, 0, 0x1234, 17);
            femu_pi_host(qts, dbuf, mbuf, d, m, 16, extended);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 2,
                           dbuf, mbuf, 7, 16, 0x1234, 0xffff), ==,
                           NVME_SUCCESS);
            /* PI is checked as requested, and excluded from comparison. */
            m[off + 2] ^= 1;
            femu_pi_host(qts, dbuf, mbuf, d, m, 16, extended);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_COMPARE, 1, 16, 2,
                           dbuf, mbuf, 0, 16, 0, 0), ==, NVME_SUCCESS);
            m[off + 2] ^= 1;
            for (i = 0; i < 3; i++) {
                m[off + 2 * i] ^= 1;
                femu_pi_host(qts, dbuf, mbuf, d, m, 16, extended);
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_COMPARE, 1, 16, 2,
                               dbuf, mbuf, 7, 16, 0x1234, 0xffff), ==,
                               0x282 + i);
                /* The same checks apply to PI read from the device. */
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 2,
                               dbuf, mbuf, 0, 16, 0, 0), ==, NVME_SUCCESS);
                m[off + 2 * i] ^= 1;
                femu_pi_host(qts, dbuf, mbuf, d, m, 16, extended);
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_COMPARE, 1, 16, 2,
                               dbuf, mbuf, 7, 16, 0x1234, 0xffff), ==,
                               0x282 + i);
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 2,
                               dbuf, mbuf, 7, 16, 0x1234, 0xffff), ==,
                               NVME_SUCCESS);
            }
            m[other] ^= 1;
            femu_pi_host(qts, dbuf, mbuf, d, m, 16, extended);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_COMPARE, 1, 16, 2,
                           dbuf, mbuf, 0, 16, 0, 0), ==, NVME_CMP_FAILURE);
            g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);
            m[other] ^= 1;
            d[0] ^= 1;
            femu_pi_host(qts, dbuf, mbuf, d, m, 16, extended);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_COMPARE, 1, 16, 2,
                           dbuf, mbuf, 0, 16, 0, 0), ==, NVME_CMP_FAILURE);
            g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);
            d[0] ^= 1;
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_COMPARE, 1, 16, 2,
                           dbuf, mbuf, 8, 16, 0, 0), ==,
                           NVME_INVALID_PROT_INFO);
        }
    }
    femu_disable(&c);
    guest_free(alloc, mbuf);
    guest_free(alloc, dbuf);
}

void femu_test_pi_zeroes(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    uint8_t d[1024] = { 0 };
    uint8_t m[32];
    unsigned int type;
    unsigned int first;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (type = 1; type <= 3; type++) {
        for (first = 0; first <= 1; first++) {
            unsigned int off = first ? 0 : 8;
            uint32_t ref = type == 1 ? 16 : UINT32_MAX;
            NvmeRwCmd rw = { 0 };

            if (first) {
                /* NVM 1.1 Figure 114: no PI in the first metadata bytes */
                g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF |
                               (type << 5) | (first << 8)), ==,
                               NVME_INVALID_FORMAT);
                continue;
            }
            g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF |
                           (type << 5) | (first << 8)), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE_ZEROES, 1, 16, 2,
                           1, 1, 8, ref, 0x1234, 0), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 16, 2,
                           dbuf, mbuf, 7, ref, 0x1234, 0xffff), ==,
                           NVME_SUCCESS);
            memset(m, 0, sizeof(m));
            femu_pi_tuple(m + off, 0, 0x1234, ref);
            femu_pi_tuple(m + 16 + off, 0, 0x1234,
                          type == 3 ? ref : ref + 1);
            femu_pi_result(qts, dbuf, mbuf, d, m, 16, false);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE_ZEROES, 1, 16, 2,
                           1, 1, 15, 0, 0x1234, 0xffff), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 16, 2,
                           dbuf, mbuf, 6, 0, 0x1234, 0xffff), ==,
                           NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE_ZEROES, 1, 16, 2,
                           1, 1, 7, ref, 0, 0), ==, NVME_INVALID_PROT_INFO);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE_ZEROES, 1, 16, 2,
                           1, 1, 0, ref, 0x1234, 0), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 16, 2,
                           dbuf, mbuf, 0, ref, 0, 0), ==, NVME_SUCCESS);
            memset(m, 0, sizeof(m));
            femu_pi_result(qts, dbuf, mbuf, d, m, 16, false);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 16, 2,
                           dbuf, mbuf, 2, ref, 0x1234, 0xffff), ==, 0x283);
            rw.opcode = NVME_CMD_WRITE_ZEROES;
            rw.nsid = cpu_to_le32(1);
            rw.slba = cpu_to_le64(16);
            rw.nlb = cpu_to_le16(1);
            rw.control = cpu_to_le16((8 << 10) | (1 << 9));
            g_assert_cmpint(femu_io(&c, (NvmeCmd *)&rw), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 16, 2,
                           dbuf, mbuf, 7, ref, 0x1234, 0xffff), ==,
                           NVME_SUCCESS);
            memset(m + off, 0xff, 8);
            memset(m + 16 + off, 0xff, 8);
            femu_pi_result(qts, dbuf, mbuf, d, m, 16, false);
        }
    }
    femu_disable(&c);
    guest_free(alloc, mbuf);
    guest_free(alloc, dbuf);
}

void femu_test_pi_generate_ref(void *obj, void *data,
                                       QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    unsigned int ms = GPOINTER_TO_UINT(data) & 0xff;
    unsigned int opcode = GPOINTER_TO_UINT(data) >> 8;
    uint8_t d[1024] = { 0 };
    uint8_t m[32];
    unsigned int first;
    unsigned int variant;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, list, 0, 512);
    qtest_writeb(qts, list + 4, 1 << 2);
    g_assert_cmpint(femu_hbs(&c, true, list), ==, NVME_SUCCESS);
    for (first = 0; first <= 1; first++) {
        for (variant = 0; variant <= 1; variant++) {
            bool copy = opcode == FEMU_CMD_COPY;
            bool extended = !copy && variant;
            unsigned int fmt = copy && variant ? 2 : 0;
            uint32_t snsid = fmt == 2 ? 2 : 1;
            uint32_t format = FEMU_MD_NLBAF | (1 << 5) | (first << 8) |
                              (extended << 4);
            unsigned int off = first ? 0 : ms - 8;
            unsigned int nlb = copy ? 4 : 2;
            unsigned int i;

            if (first) {
                /* NVM 1.1 Figure 114: no PI in the first metadata bytes */
                g_assert_cmpint(femu_pi_format_ns(&c, 1, format), ==,
                               NVME_INVALID_FORMAT);
                continue;
            }
            g_assert_cmpint(femu_pi_format_ns(&c, 1, format), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pi_format_ns(&c, 2, format), ==, NVME_SUCCESS);
            memset(m, 0, sizeof(m));
            femu_pi_host(qts, dbuf, mbuf, d, m, ms == 8 ? 0 : ms, extended);
            if (copy) {
                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, snsid, 16, 2,
                               dbuf, mbuf, 8, 16, 0x1234, 0), ==, NVME_SUCCESS);
                femu_pi_range(qts, list, snsid, 16, 16);
                femu_pi_range(qts, list + 32, snsid, 16, 16);
                g_assert_cmpint(femu_pi_copy(&c, list, 64, fmt, 2, 8, 8,
                               UINT32_MAX, 0xabcd), ==, NVME_SUCCESS);
            } else {
                g_assert_cmpint(femu_pi_io(&c, opcode, 1, 64, 2, dbuf, mbuf,
                               8, UINT32_MAX, 0xabcd, 0), ==, NVME_SUCCESS);
            }
            for (i = 0; i < nlb; i += 2) {
                uint32_t ref = UINT32_MAX + i;
                uint8_t stored[4];
                uint64_t addr = extended ? dbuf + 512 : mbuf;

                g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 64 + i, 2,
                               dbuf, mbuf, 0, 0, 0, 0), ==, NVME_SUCCESS);
                qtest_memread(qts, addr + off + 4, stored, sizeof(stored));
                g_assert_cmphex((uint32_t)ldl_be_p(stored), ==, ref);
                femu_pi_tuple(m + off, 0, 0xabcd, ref);
                femu_pi_tuple(m + ms + off, 0, 0xabcd, ref + 1);
                femu_pi_result(qts, dbuf, mbuf, d, m, ms, extended);
            }
        }
    }
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, mbuf);
    guest_free(alloc, dbuf);
}

void femu_test_pi_copy_no_pi(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint8_t d[512];
    uint8_t m[8];
    uint8_t rd[512];
    uint8_t rm[8];
    unsigned int fmt;
    unsigned int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* A previous test can leave PI enabled on the same QOS machine. */
    for (i = 1; i <= 2; i++) {
        g_assert_cmpint(femu_pi_format_ns(&c, i, FEMU_MD_NLBAF), ==,
                        NVME_SUCCESS);
    }
    qtest_memset(qts, list, 0, 512);
    qtest_writeb(qts, list + 4, 1 << 2);
    g_assert_cmpint(femu_hbs(&c, true, list), ==, NVME_SUCCESS);
    for (fmt = 0; fmt <= 2; fmt += 2) {
        uint32_t snsid = fmt == 2 ? 2 : 1;

        for (i = 0; i < 128; i++) {
            memset(d, i, sizeof(d));
            memset(m, i ^ 0xa5, sizeof(m));
            qtest_memwrite(qts, dbuf, d, sizeof(d));
            qtest_memwrite(qts, mbuf, m, sizeof(m));
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, snsid, 16 + i, 1,
                           dbuf, mbuf, 15, 0, 0, 0xffff), ==, NVME_SUCCESS);
            femu_pi_range(qts, list + i * 32, snsid, 16 + 127 - i, 0);
            qtest_writew(qts, list + i * 32 + 16, 0);
        }
        g_assert_cmpint(femu_pi_copy(&c, list, 512, fmt, 128, 15, 15, 0, 0), ==,
                       NVME_SUCCESS);
        for (i = 0; i < 128; i++) {
            g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 512 + i, 1,
                           dbuf, mbuf, 15, 0, 0, 0xffff), ==, NVME_SUCCESS);
            memset(d, 127 - i, sizeof(d));
            memset(m, (127 - i) ^ 0xa5, sizeof(m));
            qtest_memread(qts, dbuf, rd, sizeof(rd));
            qtest_memread(qts, mbuf, rm, sizeof(rm));
            g_assert_cmpmem(rd, sizeof(rd), d, sizeof(d));
            g_assert_cmpmem(rm, sizeof(rm), m, sizeof(m));
        }
    }
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, mbuf);
    guest_free(alloc, dbuf);
}

void femu_test_pi_copy_convert(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint8_t d[1024];
    uint8_t out[1024];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, list, 0, 512);
    qtest_writeb(qts, list + 4, 1 << 2);
    g_assert_cmpint(femu_hbs(&c, true, list), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pi_format_ns(&c, 1, FEMU_MD_NLBAF | (1 << 5)), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_pi_format_ns(&c, 2, 0), ==, NVME_SUCCESS);
    memset(d, 0x5a, sizeof(d));
    qtest_memwrite(qts, dbuf, d, sizeof(d));
    g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 2, 16, 2,
                   dbuf, 1, 0, 0, 0, 0), ==, NVME_SUCCESS);
    femu_pi_range(qts, list, 2, 16, 16);
    g_assert_cmpint(femu_pi_copy(&c, list, 64, 2, 1, 0, 15, 64, 0xabcd), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 64, 2,
                   dbuf, mbuf, 7, 64, 0xabcd, 0xffff), ==, NVME_SUCCESS);
    qtest_memread(qts, dbuf, out, sizeof(out));
    g_assert_cmpmem(out, sizeof(out), d, sizeof(d));
    g_assert_cmpint(femu_pi_copy(&c, list, 64, 2, 1, 0, 0, 64, 0), ==,
                   FEMU_NS_INCOMPATIBLE);
    /* A later source cannot change from inserting PI to replacing it. */
    femu_pi_range(qts, list + 32, 1, 64, 64);
    g_assert_cmpint(femu_pi_copy(&c, list, 128, 2, 2, 15, 15, 128, 0xabcd), ==,
                   FEMU_NS_INCOMPATIBLE);
    g_assert_cmpint(femu_pi_copy(&c, list, 128, 2, 2, 0, 15, 128, 0xabcd), ==,
                   FEMU_NS_INCOMPATIBLE);
    g_assert_cmpint(femu_pi_format_ns(&c, 1, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pi_format_ns(&c, 2, FEMU_MD_NLBAF | (2 << 5)), ==,
                   NVME_SUCCESS);
    qtest_memwrite(qts, dbuf, d, sizeof(d));
    g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 2, 16, 2,
                   dbuf, 1, 15, 0xffffffff, 0x1234, 0xffff), ==, NVME_SUCCESS);
    femu_pi_range(qts, list, 2, 16, 0xffffffff);
    g_assert_cmpint(femu_pi_copy(&c, list, 64, 2, 1, 15, 0, 0, 0), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 64, 2,
                   dbuf, 1, 0, 0, 0, 0), ==, NVME_SUCCESS);
    qtest_memread(qts, dbuf, out, sizeof(out));
    g_assert_cmpmem(out, sizeof(out), d, sizeof(d));
    g_assert_cmpint(femu_pi_copy(&c, list, 64, 2, 1, 7, 0, 0, 0), ==,
                   FEMU_NS_INCOMPATIBLE);
    g_assert_cmpint(femu_pi_format_ns(&c, 1, FEMU_MD_NLBAF | (1 << 5)), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_pi_copy(&c, list, 64, 2, 1, 15, 15, 64, 0), ==,
                   FEMU_NS_INCOMPATIBLE);
    /* PI in the first bytes of metadata is not offered (DPC 17h) */
    g_assert_cmpint(femu_pi_format_ns(&c, 2, FEMU_MD_NLBAF | (1 << 5) |
                   (1 << 8)), ==, NVME_INVALID_FORMAT);
    g_assert_cmpint(femu_pi_copy(&c, list, 64, 2, 1, 15, 15, 64, 0), ==,
                   FEMU_NS_INCOMPATIBLE);
    g_assert_cmpint(femu_pi_format_ns(&c, 2, FEMU_MD_NLBAF), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pi_copy(&c, list, 64, 2, 1, 0, 15, 64, 0), ==,
                   FEMU_NS_INCOMPATIBLE);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, mbuf);
    guest_free(alloc, dbuf);
}

void femu_test_pi_dpc_no_metadata(void *obj, void *data,
                                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    unsigned int dpc = GPOINTER_TO_UINT(data);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                   NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 28), ==, dpc);
    g_assert_cmphex(qtest_readb(qts, buf + 29), ==, 0);
    g_assert_cmpint(femu_format_dw10(&c, 1 << 5), ==, NVME_INVALID_FORMAT);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_pi_format(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool enabled = GPOINTER_TO_INT(data);
    unsigned int type;
    unsigned int first;
    unsigned int lbaf;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                   NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 28), ==, enabled ? 0x17 : 0);
    g_assert_cmphex(qtest_readb(qts, buf + 29), ==, 0);
    for (type = 1; type <= 3; type++) {
        for (first = 0; first <= 1; first++) {
            uint32_t dw10 = FEMU_MD_NLBAF | (type << 5) | (first << 8);

            /* no PI in the first bytes; a refused format keeps the last */
            g_assert_cmpint(femu_format_dw10(&c, dw10), ==,
                           enabled && !first ? NVME_SUCCESS :
                           NVME_INVALID_FORMAT);
            g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                           NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, buf + 29), ==,
                           enabled ? type : 0);
        }
    }
    g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF | (4 << 5)), ==,
                   NVME_INVALID_FORMAT);
    g_assert_cmpint(femu_format_dw10(&c, 1 << 5), ==, NVME_INVALID_FORMAT);
    if (enabled) {
        g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF | (1 << 12)), ==,
                       NVME_INVALID_FORMAT);
    }
    g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                   NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 29), ==, 0);
    for (lbaf = 0; lbaf <= FEMU_MD_NLBAF; lbaf += FEMU_MD_NLBAF) {
        g_assert_cmpint(femu_format_dw10(&c, lbaf | (1 << 8)), ==,
                       NVME_SUCCESS);
        g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                       NVME_SUCCESS);
        /* PIL with PI off is not stored: NVM 1.1 Figure 114 wants DPS 00h */
        g_assert_cmphex(qtest_readb(qts, buf + 29), ==, 0);
        g_assert_cmpint(femu_format_dw10(&c, lbaf), ==, NVME_SUCCESS);
        g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                       NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, buf + 29), ==, 0);
    }
    if (!enabled) {
        femu_create_io_queues(&c);
        qtest_memset(qts, buf, 0x5a, 512);
        qtest_memset(qts, buf + 2048, 0xa5, 8);
        g_assert_cmpint(femu_pi_io(&c, NVME_CMD_WRITE, 1, 16, 1, buf,
                       buf + 2048, 15, 0, 0, 0xffff), ==, NVME_SUCCESS);
        qtest_memset(qts, buf, 0, 4096);
        g_assert_cmpint(femu_pi_io(&c, NVME_CMD_READ, 1, 16, 1, buf,
                       buf + 2048, 15, 0, 0, 0xffff), ==, NVME_SUCCESS);
        g_assert_cmphex(qtest_readq(qts, buf), ==, 0x5a5a5a5a5a5a5a5aULL);
        g_assert_cmphex(qtest_readq(qts, buf + 504), ==, 0x5a5a5a5a5a5a5a5aULL);
        g_assert_cmphex(qtest_readq(qts, buf + 2048), ==,
                        0xa5a5a5a5a5a5a5a5ULL);
    }
    femu_disable(&c);
    guest_free(alloc, buf);
}

#define FEMU_MD_UNIT    (512 + FEMU_MD_MS)

/*
 * Extended LBAs (NVM 1.2, 2.1.4.1): each block's metadata follows its data in
 * the host buffer. The same commands carry it, the transfer (and so MDTS) is
 * data plus metadata, and Format moves between interleaved and separate.
 */
void femu_test_metadata_extended(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t raw = 0;
    uint64_t buf = femu_alloc_64k(alloc, &raw);
    uint64_t mbuf = buf + 0x8000;
    uint8_t d[2 * FEMU_MD_UNIT];
    uint8_t r[2 * FEMU_MD_UNIT];
    uint8_t rm[2 * FEMU_MD_MS];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 26), ==, 0x10 | FEMU_MD_NLBAF);
    g_assert_cmpint(qtest_readb(qts, buf + 27) & 0x3, ==, 0x3);   /* MC */

    /* interleaved in, interleaved out */
    for (i = 0; i < sizeof(d); i++) {
        d[i] = (uint8_t)(0x47 + i * 13);
    }
    qtest_memwrite(qts, buf, d, sizeof(d));
    g_assert_cmpint(femu_rw_md(&c, NVME_CMD_WRITE, 8, 2, buf, 0, 0), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, buf, 0, sizeof(d));
    g_assert_cmpint(femu_rw_md(&c, NVME_CMD_READ, 8, 2, buf, 0, 0), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, r, sizeof(r));
    g_assert_cmpint(memcmp(d, r, sizeof(r)), ==, 0);

    /* compare covers both parts of each block */
    qtest_memwrite(qts, buf, d, sizeof(d));
    g_assert_cmpint(femu_rw_md(&c, NVME_CMD_COMPARE, 8, 2, buf, 0, 0), ==,
                    NVME_SUCCESS);
    qtest_writeb(qts, buf + FEMU_MD_UNIT + 512 + 3, d[FEMU_MD_UNIT + 515] ^ 1);
    g_assert_cmpint(femu_rw_md(&c, NVME_CMD_COMPARE, 8, 2, buf, 0, 0), ==,
                    NVME_CMP_FAILURE);
    g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);

    /*
     * MDTS is two 4 KiB pages here: sixteen blocks are exactly that much
     * data, and more once their metadata rides along.
     */
    g_assert_cmpint(femu_rw_md(&c, NVME_CMD_WRITE, 8, 16, buf, 0, 0), ==,
                    NVME_INVALID_FIELD);

    /* the same blocks, formatted to separate metadata, then back */
    g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF), ==, NVME_SUCCESS);
    qtest_memset(qts, mbuf, 0xee, sizeof(rm));
    g_assert_cmpint(femu_rw_md(&c, NVME_CMD_READ, 8, 2, buf, mbuf, 0), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, mbuf, rm, sizeof(rm));
    for (i = 0; i < sizeof(rm); i++) {
        g_assert_cmpint(rm[i], ==, 0);
    }
    g_assert_cmpint(femu_format_dw10(&c, FEMU_MD_NLBAF | 1 << 4), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 26), ==, 0x10 | FEMU_MD_NLBAF);

    femu_disable(&c);
    guest_free(alloc, raw);
}

#define FEMU_FUZZ_ROUNDS    20000
#define FEMU_ADM_DEBUG      0xee

/*
 * Random admin commands from a fixed seed, so a failure replays. Admin
 * commands complete synchronously, which keeps the run deterministic. Each
 * field is usually valid and sometimes not: namespace IDs around the valid
 * ones, counts across the whole range, data pointers that are unaligned or
 * point at nothing. Async Event Requests are left out, since they are held
 * rather than completed, and so are queue deletions, which would take the
 * admin queue's partners away. Whatever the statuses, the controller has to
 * keep answering, and under the sanitizer build nothing may be touched out
 * of bounds. A run that only ever fails has tested only the first checks,
 * so enough distinct commands must also succeed.
 */
void femu_test_admin_fuzz(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    const uint32_t nsids[] = { 0, 1, 2, 3, 0xfffffffe, 0xffffffff };
    const uint8_t ops[] = {
        NVME_ADM_CMD_CREATE_SQ, NVME_ADM_CMD_GET_LOG_PAGE,
        NVME_ADM_CMD_CREATE_CQ, NVME_ADM_CMD_IDENTIFY, NVME_ADM_CMD_ABORT,
        NVME_ADM_CMD_SET_FEATURES, NVME_ADM_CMD_GET_FEATURES,
        NVME_ADM_CMD_FORMAT_NVM, FEMU_ADM_DBBUF_CONFIG,
        FEMU_ADM_SANITIZE, FEMU_ADM_DEV_SELF_TEST,
        NVME_ADM_CMD_ACTIVATE_FW, NVME_ADM_CMD_DOWNLOAD_FW,
        NVME_ADM_CMD_SECURITY_SEND, NVME_ADM_CMD_SECURITY_RECV,
        NVME_ADM_CMD_NS_ATTACHMENT, NVME_ADM_CMD_DIRECTIVE_SEND,
        NVME_ADM_CMD_DIRECTIVE_RECV, FEMU_ADM_DEBUG,
    };
    const uint32_t counts[] = { 0, 1, 0x3ff, 0x7fff, 0xffff };
    bool succeeded[256] = { false };
    uint64_t raw = 0;
    uint64_t buf = femu_alloc_64k(alloc, &raw);
    GRand *rng = g_rand_new_with_seed(femu_fuzz_seed(0x46454d55));
    NvmeCmd cmd;
    int distinct = 0;
    int i;

    femu_enable(&c, &femu->dev, alloc);

    for (i = 0; i < femu_fuzz_rounds(FEMU_FUZZ_ROUNDS); i++) {
        uint64_t ptrs[] = { buf + 0x800, buf + 1, 0, 0xffffffff00000000ULL };
        uint32_t numd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = femu_fuzz_sane(rng) ?
                     ops[g_rand_int_range(rng, 0, G_N_ELEMENTS(ops))] :
                     g_rand_int_range(rng, 0, 0x100);
        if (cmd.opcode == NVME_ADM_CMD_ASYNC_EV_REQ ||
            cmd.opcode == NVME_ADM_CMD_DELETE_SQ ||
            cmd.opcode == NVME_ADM_CMD_DELETE_CQ) {
            continue;
        }
        if (femu_fuzz_sane(rng)) {
            cmd.nsid = cpu_to_le32(nsids[g_rand_int_range(rng, 0, 3)]);
        } else if (g_rand_boolean(rng)) {
            cmd.nsid = cpu_to_le32(nsids[g_rand_int_range(rng, 3, 6)]);
        } else {
            cmd.nsid = cpu_to_le32(g_rand_int(rng));
        }
        cmd.dptr.prp1 = cpu_to_le64(g_rand_int_range(rng, 0, 4) ? buf :
                                    ptrs[g_rand_int_range(rng, 0, 4)]);
        cmd.dptr.prp2 = cpu_to_le64(g_rand_int_range(rng, 0, 4) ?
                                    buf + 4096 :
                                    ptrs[g_rand_int_range(rng, 0, 4)]);
        /*
         * The low byte selects a log ID, CNS or feature ID and the high half
         * is a count, so draw them apart.
         */
        numd = femu_fuzz_sane(rng) ? g_rand_int_range(rng, 0, 0x400) :
                                     counts[g_rand_int_range(rng, 0, 5)];
        cmd.cdw10 = cpu_to_le32(numd << 16 |
                                (femu_fuzz_sane(rng) ?
                                 g_rand_int_range(rng, 0, 0x20) :
                                 g_rand_int_range(rng, 0, 0x10000)));
        cmd.cdw11 = cpu_to_le32(femu_fuzz_sane(rng) ?
                                g_rand_int_range(rng, 0, 16) : g_rand_int(rng));
        cmd.cdw12 = cpu_to_le32(femu_fuzz_sane(rng) ? 0 : g_rand_int(rng));
        cmd.cdw13 = cpu_to_le32(femu_fuzz_sane(rng) ? 0 : g_rand_int(rng));
        cmd.cdw14 = cpu_to_le32(femu_fuzz_sane(rng) ? 0 : g_rand_int(rng));
        cmd.cdw15 = cpu_to_le32(femu_fuzz_sane(rng) ? 0 : g_rand_int(rng));
        if (femu_admin(&c, &cmd) == NVME_SUCCESS && !succeeded[cmd.opcode]) {
            succeeded[cmd.opcode] = true;
            distinct++;
        }
    }

    g_assert_cmpint(distinct, >=, 10);
    /* still answering */
    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    femu_disable(&c);
    g_rand_free(rng);
    guest_free(alloc, raw);
}

/* the planted bug of the fuzzer control is refused outside x-fuzz */
void femu_test_fuzz_control_refused(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':"
                           "{'driver':'femu','id':'fc-refused','addr':'5',"
                           "'devsz_mb':16,'x-fuzz-control':true}}");

    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"),
                            "x-fuzz-control needs x-fuzz"));
    qobject_unref(rsp);
    qos_invalidate_command_line();
}

/* Lockdown (24h): SCP in bits 3:0, PRHBT bit 4, IFC 6:5, OFI 15:8 */
static uint16_t femu_lockdown(FemuCtrlState *c, uint8_t scp, bool prhbt,
                              uint8_t ifc, uint8_t ofi)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = 0x24;
    cmd.cdw10 = cpu_to_le32(scp | (prhbt ? 1u << 4 : 0) | ifc << 5 |
                            ofi << 8);
    return FEMU_SC(femu_admin(c, &cmd));
}

/* Get Log 14h with LSP Contents @cnt and Scope @scp, 512 bytes */
static uint16_t femu_lockdown_log(FemuCtrlState *c, uint64_t buf,
                                  uint8_t cnt, uint8_t scp)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(0x14 | (scp | cnt << 4) << 8 | 127u << 16);
    return FEMU_SC(femu_admin(c, &cmd));
}

static bool femu_list_has(const uint8_t *log, uint8_t v)
{
    for (int i = 0; i < log[3]; i++) {
        if (log[4 + i] == v) {
            return true;
        }
    }
    return false;
}

/*
 * Command and Feature Lockdown (Base 2.3, 8.1.5): OACS bit 10; log 14h
 * lists what can be prohibited, in order, and what is prohibited now; a
 * prohibited opcode or Set Features FID fails with 23h, Get Features does
 * not; a reset keeps the state; allow undoes it. Commands FEMU keeps
 * open, a Management Endpoint and reserved scopes are refused.
 */
void femu_test_lockdown(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t log[512];
    uint32_t res = 0;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & (1 << 10), ==, 1 << 10);
    /* log 00h: entry 14h is exactly LSUPP */
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x00, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 0x14 * 4), ==, 1);

    /* what can be prohibited: Set Features, not Identify; in order */
    g_assert_cmphex(femu_lockdown_log(&c, buf, 0, 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, log, sizeof(log));
    g_assert_cmphex(log[0], ==, 0x00);
    g_assert_cmpuint(log[3], >, 0);
    g_assert_true(femu_list_has(log, 0x09));
    g_assert_false(femu_list_has(log, 0x06));
    g_assert_false(femu_list_has(log, 0x24));
    for (int i = 1; i < log[3]; i++) {
        g_assert_cmpuint(log[4 + i - 1], <, log[4 + i]);
    }
    g_assert_cmphex(femu_lockdown_log(&c, buf, 0, 2), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, log, sizeof(log));
    g_assert_cmphex(log[0], ==, 0x02);
    g_assert_true(femu_list_has(log, 0x0b));
    /* nothing is prohibited yet */
    g_assert_cmphex(femu_lockdown_log(&c, buf, 1, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 3), ==, 0);

    /* prohibit FID 0Bh: Set fails and changes nothing, Get works */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 8,
                                             NULL)), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_lockdown(&c, 2, true, 0, 0x0b), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 0, NULL)),
                    ==, 0x023);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x0b, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 1u << 8);
    /* a high FID (80h) and another opcode (Device Self-test, 14h) too */
    g_assert_cmphex(femu_lockdown(&c, 2, true, 0, 0x80), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x80, false, 0, 0, NULL)),
                    ==, 0x023);
    g_assert_cmphex(femu_lockdown(&c, 2, false, 0, 0x80), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_lockdown(&c, 0, true, 0, 0x14), ==, NVME_SUCCESS);
    {
        NvmeCmd dst = { 0 };

        dst.opcode = 0x14;
        dst.nsid = cpu_to_le32(0xffffffff);
        dst.cdw10 = cpu_to_le32(0xf);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &dst)), ==, 0x023);
    }
    g_assert_cmphex(femu_lockdown(&c, 0, false, 0, 0x14), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_lockdown_log(&c, buf, 1, 2), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, log, sizeof(log));
    g_assert_cmphex(log[0], ==, 0x12);
    g_assert_cmpuint(log[3], ==, 1);
    g_assert_cmphex(log[4], ==, 0x0b);

    /* prohibit Set Features as a whole; a reset keeps both */
    g_assert_cmphex(femu_lockdown(&c, 0, true, 0, 0x09), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0e, false, 0, 0, NULL)),
                    ==, 0x023);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0e, false, 0, 0, NULL)),
                    ==, 0x023);
    g_assert_cmphex(femu_lockdown_log(&c, buf, 1, 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, log, sizeof(log));
    g_assert_cmpuint(log[3], ==, 1);
    g_assert_cmphex(log[4], ==, 0x09);

    /* allow undoes each; allowing twice is not an error */
    g_assert_cmphex(femu_lockdown(&c, 0, false, 0, 0x09), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_lockdown(&c, 0, false, 0, 0x09), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 0, NULL)),
                    ==, 0x023);
    g_assert_cmphex(femu_lockdown(&c, 2, false, 0, 0x0b), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);

    /* refusals */
    g_assert_cmphex(femu_lockdown(&c, 0, true, 0, 0x06), ==, 0x128);
    g_assert_cmphex(femu_lockdown(&c, 0, true, 0, 0x24), ==, 0x128);
    g_assert_cmphex(femu_lockdown(&c, 2, true, 0, 0x00), ==, 0x128);
    g_assert_cmphex(femu_lockdown(&c, 3, true, 0, 0x01), ==, 0x128);
    g_assert_cmphex(femu_lockdown(&c, 0, true, 1, 0x09), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_lockdown(&c, 0, true, 2, 0x09), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_lockdown(&c, 1, true, 0, 0x09), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_lockdown(&c, 4, true, 0, 0x09), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_lockdown_log(&c, buf, 2, 0), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_lockdown_log(&c, buf, 0, 1), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_lockdown_log(&c, buf, 1, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 3), ==, 0);

    femu_disable(&c);
    guest_free(alloc, buf);
}

/* without the property there is no Lockdown command and no log 14h */
void femu_test_lockdown_off(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & (1 << 10), ==, 0);
    g_assert_cmphex(femu_lockdown(&c, 2, true, 0, 0x0b), ==,
                    NVME_INVALID_OPCODE);
    g_assert_cmphex(femu_lockdown_log(&c, buf, 0, 0), ==, 0x109);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * x-opal: OACS bit 0, both commands in log 00h, Level 0, the ComID state
 * machine around a Session Manager Properties call, and STACK_RESET. The
 * ComPacket is built here from Core 2.01 Tables 17, 18 and 20.
 */
void femu_test_opal(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    /* CALL SMUID Properties SL EL EOD SL 0 0 0 EL */
    static const uint8_t call[] = {
        0xF8,
        0xA8, 0, 0, 0, 0, 0, 0, 0, 0xFF,
        0xA8, 0, 0, 0, 0, 0, 0, 0xFF, 0x01,
        0xF0, 0xF1,
        0xF9, 0xF0, 0x00, 0x00, 0x00, 0xF1,
    };
    uint8_t pkt[2048] = { 0 };
    uint8_t r[2048];
    uint32_t need;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & 1, ==, 1);
    /* log 05h, Commands Supported and Effects: CSUPP for 81h and 82h */
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x05, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 0x81 * 4), ==, 1);
    g_assert_cmphex(qtest_readl(qts, buf + 0x82 * 4), ==, 1);

    /* Level 0: the header, TPer first, Opal V2 names ComID 1000h */
    qtest_memset(qts, buf, 0, 2048);
    g_assert_cmphex(femu_sec(&c, false, 1, 1, buf, 2048), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, r, sizeof(r));
    g_assert_cmpuint(femu_be32(r), ==, 196);
    g_assert_cmphex(r[48] << 8 | r[49], ==, 0x0001);
    g_assert_cmphex(r[52] & 1, ==, 1);
    g_assert_cmphex(r[128] << 8 | r[129], ==, 0x0203);
    g_assert_cmphex(r[132] << 8 | r[133], ==, 0x1000);

    /* the Properties call */
    pkt[4] = 0x10;
    pkt[19] = 24 + 12 + sizeof(call) + 1;
    pkt[43] = 12 + sizeof(call) + 1;
    pkt[55] = sizeof(call);
    memcpy(pkt + 56, call, sizeof(call));
    qtest_memwrite(qts, buf, pkt, sizeof(pkt));
    g_assert_cmphex(femu_sec(&c, true, 1, 0x1000, buf, 2048), ==,
                    NVME_SUCCESS);
    /* a second Send before the Receive */
    g_assert_cmphex(femu_sec(&c, true, 1, 0x1000, buf, 2048), ==,
                    0x00c | NVME_DNR);

    /* a short Receive: Length 0 and the size a full one needs */
    qtest_memset(qts, buf + 4096, 0, 2048);
    g_assert_cmphex(femu_sec(&c, false, 1, 0x1000, buf + 4096, 20), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf + 4096, r, 20);
    need = femu_be32(r + 8);
    g_assert_cmpuint(need, >, 56);
    g_assert_cmpuint(femu_be32(r + 12), ==, need);
    g_assert_cmpuint(femu_be32(r + 16), ==, 0);
    /* then the response */
    g_assert_cmphex(femu_sec(&c, false, 1, 0x1000, buf + 4096, 2048), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf + 4096, r, sizeof(r));
    g_assert_cmpuint(femu_be32(r + 8), ==, 0);
    g_assert_cmpuint(femu_be32(r + 16) + 20, ==, need);
    g_assert_cmphex(r[56], ==, 0xF8);
    g_assert_cmpmem(r + 57, 18, call + 1, 18);
    /* taken: the next Receive finds the ComID idle */
    g_assert_cmphex(femu_sec(&c, false, 1, 0x1000, buf + 4096, 2048), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf + 4096, r, 20);
    g_assert_cmpuint(femu_be32(r + 16), ==, 0);
    g_assert_cmpuint(femu_be32(r + 8), ==, 0);

    /* a host status of 1 aborts the method: the reply carries status 1 */
    pkt[56 + 23] = 0x01;
    qtest_memwrite(qts, buf, pkt, sizeof(pkt));
    g_assert_cmphex(femu_sec(&c, true, 1, 0x1000, buf, 2048), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_sec(&c, false, 1, 0x1000, buf + 4096, 2048), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf + 4096, r, 128);
    g_assert_cmpuint(femu_be32(r + 52), ==, sizeof(call));
    g_assert_cmphex(r[56 + 23], ==, 0x01);
    pkt[56 + 23] = 0x00;

    /* STACK_RESET drops a waiting response (Core 3.3.4.7.5) */
    qtest_memwrite(qts, buf, pkt, sizeof(pkt));
    g_assert_cmphex(femu_sec(&c, true, 1, 0x1000, buf, 2048), ==,
                    NVME_SUCCESS);
    memset(pkt, 0, 16);
    pkt[0] = 0x10;
    pkt[7] = 2;
    qtest_memwrite(qts, buf, pkt, 16);
    g_assert_cmphex(femu_sec(&c, true, 2, 0x1000, buf, 2048), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_sec(&c, false, 2, 0x1000, buf + 4096, 2048), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf + 4096, r, 16);
    g_assert_cmpuint(femu_be32(r + 4), ==, 2);
    g_assert_cmphex(r[10] << 8 | r[11], ==, 4);
    g_assert_cmpuint(femu_be32(r + 12), ==, 0);
    g_assert_cmphex(femu_sec(&c, false, 1, 0x1000, buf + 4096, 2048), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf + 4096, r, 20);
    g_assert_cmpuint(femu_be32(r + 8), ==, 0);
    g_assert_cmpuint(femu_be32(r + 16), ==, 0);

    /* interface errors carry DNR (SIIS 6.5) */
    g_assert_cmphex(femu_sec(&c, false, 5, 0, buf, 512), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(femu_sec(&c, true, 1, 0x1001, buf, 512), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    g_assert_cmphex(femu_sec(&c, true, 1, 0x1000, buf, 2049), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    /* TPER_RESET while ProgrammaticResetEnable is False */
    g_assert_cmphex(femu_sec(&c, true, 2, 0x0004, buf, 512), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    /* the protocol list: 00h 01h 02h */
    g_assert_cmphex(femu_sec(&c, false, 0, 0, buf, 512), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, r, 16);
    g_assert_cmphex(r[7], ==, 3);
    g_assert_cmphex(r[10], ==, 2);
    /* every byte the host names moves: AL 4096 pads with zeros */
    qtest_memset(qts, buf, 0xAA, 4096);
    g_assert_cmphex(femu_sec(&c, false, 0, 0, buf, 4096), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 2048), ==, 0);
    g_assert_cmphex(qtest_readb(qts, buf + 4095), ==, 0);
    /* a Level 0 Send of any length is read and discarded */
    g_assert_cmphex(femu_sec(&c, true, 1, 1, buf, 4096), ==, NVME_SUCCESS);
    /* above the 64 KiB transfer limit */
    g_assert_cmphex(femu_sec(&c, false, 1, 1, buf, 65537), ==,
                    NVME_INVALID_FIELD | NVME_DNR);

    femu_disable(&c);
    guest_free(alloc, buf);
}

/* StartSession to the Admin SP; returns the status, sets *tsn */
static uint8_t femu_opal_start(FemuCtrlState *c, QTestState *qts,
                               uint64_t buf, const uint8_t *pin,
                               uint32_t pinlen, uint32_t *tsn)
{
    FemuTb t = { .n = 0 };
    uint8_t r[2048];
    uint32_t n;

    femu_tb_call(&t, 0xFF, 0xFF02);
    t.b[t.n++] = 0x81;                  /* HostSessionID 42h */
    t.b[t.n++] = 0x42;
    femu_tb_uid(&t, 0x0000020500000001ull);
    t.b[t.n++] = 1;                     /* Write */
    if (pin) {
        t.b[t.n++] = 0xF2;
        t.b[t.n++] = 0;
        femu_tb_bytes(&t, pin, pinlen);
        t.b[t.n++] = 0xF3;
        t.b[t.n++] = 0xF2;
        t.b[t.n++] = 3;
        femu_tb_uid(&t, 0x0000000900000006ull);     /* SID */
        t.b[t.n++] = 0xF3;
    }
    femu_tb_end(&t);
    n = femu_opal_xfer(c, qts, buf, &t, 0, r);
    g_assert_cmpuint(n, >, 6);
    /* CALL SMUID SyncSession SL HSN TSN EL ...: both are short atoms */
    g_assert_cmphex(r[56 + 19], ==, 0xF0);
    g_assert_cmphex(r[56 + 20], ==, 0x81);
    g_assert_cmphex(r[56 + 21], ==, 0x42);
    if (!r[56 + n - 4]) {
        g_assert_cmphex(r[56 + 22], ==, 0x82);
        *tsn = r[56 + 23] << 8 | r[56 + 24];
    }
    return r[56 + n - 4];
}

/*
 * x-opal sessions over NVMe: read C_PIN_MSID as Anybody, open a SID
 * session with it, Activate the Locking SP, then Block SID shuts SID out.
 */
void femu_test_opal_session(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint8_t r[2048];
    uint8_t msid[32];
    uint32_t mlen;
    uint32_t tsn = 0;
    uint32_t n;
    FemuTb t = { .n = 0 };
    uint8_t blk[2] = { 0, 0 };

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpuint(femu_opal_start(&c, qts, buf, NULL, 0, &tsn), ==, 0);
    g_assert_cmpuint(tsn, >=, 0x1000);

    /* Get C_PIN_MSID columns 3 to 3: SL SL SN 3 PIN EN EL EL */
    femu_tb_call(&t, 0x0000000B00008402ull, 0x0000000600000016ull);
    memcpy(t.b + t.n, (uint8_t[]){ 0xF0, 0xF2, 3, 3, 0xF3,
                                   0xF2, 4, 3, 0xF3, 0xF1 }, 10);
    t.n += 10;
    femu_tb_end(&t);
    n = femu_opal_xfer(&c, qts, buf, &t, tsn, r);
    g_assert_cmpuint(n, >, 0);
    g_assert_cmpuint(femu_be32(r + 20), ==, tsn);
    /* a medium atom: the PIN is "FEMU-MSID-" and the serial */
    g_assert_cmphex(r[56 + 4] & 0xF8, ==, 0xD0);
    mlen = (r[56 + 4] & 7) << 8 | r[56 + 5];
    g_assert_cmpmem(r + 56 + 6, mlen, "FEMU-MSID-opal-session", 22);
    memcpy(msid, r + 56 + 6, mlen);
    g_assert_cmphex(r[56 + n - 4], ==, 0);

    /* End of Session */
    t.n = 0;
    t.b[t.n++] = 0xFA;
    g_assert_cmpuint(femu_opal_xfer(&c, qts, buf, &t, tsn, r), ==, 1);
    g_assert_cmphex(r[56], ==, 0xFA);

    /* SID with the MSID PIN: Activate the Locking SP */
    g_assert_cmpuint(femu_opal_start(&c, qts, buf, msid, mlen, &tsn), ==, 0);
    t.n = 0;
    femu_tb_call(&t, 0x0000020500000002ull, 0x0000000600000203ull);
    femu_tb_end(&t);
    n = femu_opal_xfer(&c, qts, buf, &t, tsn, r);
    g_assert_cmpuint(n, >, 6);
    g_assert_cmphex(r[56 + n - 4], ==, 0);
    /* the Locking SP LifeCycleState (column 6) is now Manufactured */
    t.n = 0;
    femu_tb_call(&t, 0x0000020500000002ull, 0x0000000600000016ull);
    memcpy(t.b + t.n, (uint8_t[]){ 0xF0, 0xF2, 3, 6, 0xF3,
                                   0xF2, 4, 6, 0xF3, 0xF1 }, 10);
    t.n += 10;
    femu_tb_end(&t);
    n = femu_opal_xfer(&c, qts, buf, &t, tsn, r);
    g_assert_cmpuint(n, >, 6);
    g_assert_cmphex(r[56 + 4], ==, 0x09);
    g_assert_cmphex(r[56 + n - 4], ==, 0);
    t.n = 0;
    t.b[t.n++] = 0xFA;
    femu_opal_xfer(&c, qts, buf, &t, tsn, r);

    /* Block SID (ComID 0005h): SID still has the MSID PIN, so it blocks */
    qtest_memwrite(qts, buf, blk, sizeof(blk));
    g_assert_cmphex(femu_sec(&c, true, 2, 0x0005, buf, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_sec(&c, true, 2, 0x0005, buf, 512), ==,
                    NVME_INVALID_FIELD | NVME_DNR);
    qtest_memset(qts, buf, 0, 2048);
    g_assert_cmphex(femu_sec(&c, false, 1, 1, buf, 2048), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, r, 256);
    g_assert_cmphex(r[148] << 8 | r[149], ==, 0x0402);
    g_assert_cmphex(r[152], ==, 0x02);
    g_assert_cmpuint(femu_opal_start(&c, qts, buf, msid, mlen, &tsn), ==, 1);

    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * x-opal locking over NVMe (SIIS 6.7): a locked range refuses Read and
 * Write, GenKey erases it, Format and Sanitize are refused, and an MBR
 * shadow serves Reads until Done. The 128 MiB MBR covers this whole
 * namespace, so the shadow comes last.
 */
void femu_test_opal_locking(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    static const char pin[] = "FEMU-MSID-opal-lock";
    static const int range[] = { 3, 4, 5, 6, 7, 8, -1 };
    static const uint64_t locked[] = { 64, 64, 1, 1, 1, 1 };
    static const int rw[] = { 7, 8, -1 };
    static const uint64_t open[] = { 0, 0 };
    static const uint64_t wlock[] = { 0, 1 };
    static const int en[] = { 1, -1 };
    static const int done[] = { 2, -1 };
    static const uint64_t one[] = { 1 };
    static const char mbr[] = "FEMU-MBR-SHADOW";
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint8_t got[FEMU_DATA_SIZE];
    uint8_t want[FEMU_DATA_SIZE];
    FemuTb t = { .n = 0 };
    NvmeCmd cmd = { 0 };
    uint32_t tsn = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    /* SID activates the Locking SP; Admin1 takes the MSID PIN */
    g_assert_cmpuint(femu_opal_open(&c, qts, buf, 0x0000020500000001ull,
                                    0x0000000900000006ull, pin, &tsn), ==, 0);
    femu_tb_call(&t, FEMU_OPAL_LOCKING_SP, 0x0000000600000203ull);
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    femu_opal_eos(&c, qts, buf, tsn);
    g_assert_cmpuint(femu_opal_open(&c, qts, buf, FEMU_OPAL_LOCKING_SP,
                                    0x0000000900010001ull, pin, &tsn), ==, 0);

    /* Range1 = LBAs 64..127, read and write locked */
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    range, locked), ==, 0);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 64, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 64, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 60, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 56, io), ==,
                    NVME_SUCCESS);

    /* unlocked: data goes in and comes back */
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    rw, open), ==, 0);
    memset(want, 0x5A, sizeof(want));
    qtest_memwrite(qts, io, want, sizeof(want));
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 64, io), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, io, 0, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 64, io), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, io, got, sizeof(got));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));

    /* GenKey on K_AES_256_Range1 erases the range */
    t.n = 0;
    femu_tb_call(&t, 0x0000080600030001ull, 0x0000000600000010ull);
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    qtest_memset(qts, io, 0xFF, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 64, io), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, io, got, sizeof(got));
    memset(want, 0, sizeof(want));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));

    /* Format: refused while an LBA is write locked; Sanitize: owned */
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    rw, wlock), ==, 0);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==,
                    NVME_INVALID_FORMAT);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    rw, open), ==, 0);
    cmd.opcode = FEMU_ADM_SANITIZE;
    cmd.cdw10 = cpu_to_le32(2);
    g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_ACCESS_DENIED);

    /* MBR shadow: Reads get the MBR bytes, Writes are refused */
    memset(want, 0xA5, sizeof(want));
    qtest_memwrite(qts, io, want, sizeof(want));
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 0, io), ==,
                    NVME_SUCCESS);
    t.n = 0;
    femu_tb_call(&t, 0x0000080400000000ull, 0x0000000600000017ull);
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 0;
    t.b[t.n++] = 0;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 1;
    femu_tb_bytes(&t, (const uint8_t *)mbr, strlen(mbr));
    t.b[t.n++] = 0xF3;
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_MBRCTL,
                                    en, one), ==, 0);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 0, io), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, io, got, sizeof(got));
    memset(want, 0, sizeof(want));
    memcpy(want, mbr, strlen(mbr));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 0, io), ==,
                    NVME_ACCESS_DENIED);
    /* Done: the media again */
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_MBRCTL,
                                    done, one), ==, 0);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 0, io), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, io, got, sizeof(got));
    memset(want, 0xA5, sizeof(want));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
    femu_opal_eos(&c, qts, buf, tsn);

    femu_disable(&c);
    guest_free(alloc, io);
    guest_free(alloc, buf);
}

/*
 * crypto_mbps models an inline encryption engine, so FNA has CRYES. FNA
 * leaves SENS clear: a cryptographic erase of one namespace keeps the
 * data of the other, and the broadcast NSID erases both.
 */
void femu_test_format_crypto_ns(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=cfn,addr=5,devsz_mb=64,"
        "femu_mode=2,namespaces=2,crypto_mbps=100,serial=cry-ns");
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf;
    uint64_t io;

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(&qs->alloc, 4096);
    io = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);

    g_assert_cmphex(FEMU_SC(femu_identify(&c, 0, 1, 0, buf)), ==, 0);
    g_assert_cmphex(qtest_readb(qts, buf + FEMU_ID_FNA), ==, FEMU_FNA_CRYES);
    femu_opal_fill(&c, qts, 1, 8, io, 0x11);
    femu_opal_fill(&c, qts, 2, 8, io, 0x22);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 2)), ==, NVME_SUCCESS);
    femu_opal_expect(&c, qts, 1, 8, io, 0);
    femu_opal_expect(&c, qts, 2, 8, io, 0x22);
    femu_opal_fill(&c, qts, 1, 8, io, 0x11);
    g_assert_cmphex(FEMU_SC(femu_format(&c, NVME_NSID_BROADCAST, 0, 2)), ==,
                    NVME_SUCCESS);
    femu_opal_expect(&c, qts, 1, 8, io, 0);
    femu_opal_expect(&c, qts, 2, 8, io, 0);

    g_free(pdev);
    qtest_pc_shutdown(qs);
}

void femu_test_opal_off(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & 1, ==, 0);
    /* log 05h, Commands Supported and Effects: CSUPP for 81h and 82h */
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x05, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 0x81 * 4), ==, 0);
    g_assert_cmphex(femu_sec(&c, false, 1, 1, buf, 2048), ==,
                    NVME_INVALID_OPCODE | NVME_DNR);
    g_assert_cmphex(femu_sec(&c, true, 1, 0x1000, buf, 2048), ==,
                    NVME_INVALID_OPCODE | NVME_DNR);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* without the property: ONCS bit 5 clear, no commands, no features */
void femu_test_resv_off(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 520) & (1 << 5), ==, 0);
    g_assert_cmphex(femu_resv(&c, 0x0d, 0, 0, buf, 0, 1), ==,
                    NVME_INVALID_OPCODE);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x83, 0, 1, 0, NULL)), ==,
                    NVME_INVALID_FIELD);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}
#define FEMU_LOG_LBA_STATUS      0x0e

/*
 * Get LBA Status (NVM 1.2, 4.2.1): the blocks a read would fail on, as runs
 * of LBAs, and the allocated ones; plus the LBA Status Information log that
 * says how many there are to look for.
 */
void femu_test_get_lba_status(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t dbuf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readw(qts, buf + 256) & (1 << 9), !=, 0); /* GLSS */

    femu_mark_uncor(&c, 10, 3);
    femu_mark_uncor(&c, 20, 1);

    /* both runs, coalesced, reported as written uncorrectable */
    g_assert_cmpint(femu_get_lba_status(&c, buf, 0, 1023, 0x11, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf), ==, 2);             /* NLSD */
    g_assert_cmpint(qtest_readb(qts, buf + 4), ==, 2);         /* COMPLETE */
    g_assert_cmpuint(qtest_readq(qts, buf + 8), ==, 10);
    g_assert_cmpint(qtest_readl(qts, buf + 16), ==, 2);        /* 0's based */
    g_assert_cmpint(qtest_readb(qts, buf + 21) & 0x7, ==, 3);
    g_assert_cmpuint(qtest_readq(qts, buf + 24), ==, 20);
    g_assert_cmpint(qtest_readl(qts, buf + 32), ==, 0);

    /* room for one: the rest is left for another command */
    g_assert_cmpint(femu_get_lba_status(&c, buf, 0, (8 + 16) / 4 - 1, 0x10,
                                        0), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpint(qtest_readb(qts, buf + 4), ==, 1);         /* INCOMPLETE */

    /* the first run starts at the starting LBA, and the range bounds it */
    g_assert_cmpint(femu_get_lba_status(&c, buf, 11, 1023, 0x11, 5), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpuint(qtest_readq(qts, buf + 8), ==, 11);
    g_assert_cmpint(qtest_readl(qts, buf + 16), ==, 1);

    /* LBA Status Information: one element with both runs */
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, 0x00, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf + 4 * FEMU_LOG_LBA_STATUS) & 1, ==, 1);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_LBA_STATUS, buf, 64,
                                         0)), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf), ==, 64);            /* LSLPLEN */
    g_assert_cmpint(qtest_readl(qts, buf + 4), ==, 1);         /* NLSLNE */
    g_assert_cmpint(qtest_readl(qts, buf + 8), ==, 4);         /* ESTULB */
    g_assert_cmpint(qtest_readw(qts, buf + 14), ==, 1);        /* LSGC */
    g_assert_cmpint(qtest_readl(qts, buf + 16), ==, 1);        /* NEID */
    g_assert_cmpint(qtest_readl(qts, buf + 20), ==, 2);        /* NLRD */
    g_assert_cmpint(qtest_readb(qts, buf + 24), ==, 0x11);     /* RATYPE */
    g_assert_cmpint(qtest_readq(qts, buf + 32), ==, 10);
    g_assert_cmpint(qtest_readl(qts, buf + 40), ==, 2);
    g_assert_cmpint(qtest_readq(qts, buf + 48), ==, 20);
    g_assert_cmpint(qtest_readl(qts, buf + 56), ==, 0);

    /* a rewritten block is readable again and is no longer reported */
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 20, dbuf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_get_lba_status(&c, buf, 0, 1023, 0x11, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf), ==, 1);

    /*
     * allocated blocks: the ones marked uncorrectable are not deallocated,
     * and the eight just written from LBA 20
     */
    g_assert_cmpint(femu_get_lba_status(&c, buf, 0, 1023, 0x02, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf), ==, 2);
    g_assert_cmpuint(qtest_readq(qts, buf + 8), ==, 10);
    g_assert_cmpint(qtest_readl(qts, buf + 16), ==, 2);
    g_assert_cmpuint(qtest_readq(qts, buf + 24), ==, 20);
    g_assert_cmpint(qtest_readl(qts, buf + 32), ==, 7);
    g_assert_cmpint(qtest_readb(qts, buf + 37) & 0x7, ==, 2);

    g_assert_cmpint(femu_get_lba_status(&c, buf, 0, 1023, 0x05, 0), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmpint(femu_get_lba_status(&c, buf, 1ULL << 40, 1023, 0x11, 0),
                    ==, NVME_LBA_RANGE);

    femu_disable(&c);
    guest_free(alloc, dbuf);
    guest_free(alloc, buf);
}

/*
 * LBA Status Information Attributes (NVM 1.2, 4.1.3.5): DW0 holds LSIPI
 * (fixed, 1 s) above LSIRI. An LSIRI below LSIPI is unsupported, so the
 * closest supported value, LSIPI, is used. The feature is not saveable
 * and a controller reset restores the default.
 */
void femu_test_lsi_feature(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 1024);
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x15, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 10 << 16 | 10);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x15, false, 0, 30, &res)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(res, ==, 10 << 16 | 30);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x15, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 10 << 16 | 30);
    /* the upper half of DW11 is reserved here: LSIPI is not settable */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x15, false, 0,
                                             0x50000 | 3, &res)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(res, ==, 10 << 16 | 10);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x15, false, 0, 0xffff,
                                             &res)), ==, NVME_SUCCESS);
    g_assert_cmphex(res, ==, 10 << 16 | 0xffff);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x15, true, 0, 40, &res)),
                    ==, NVME_FID_NOT_SAVEABLE);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x15, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 10 << 16 | 0xffff);
    /* default and saved give the default; capabilities: changeable only */
    for (uint8_t sel = 1; sel <= 3; sel++) {
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x15, sel, 0, 0, &res)),
                        ==, NVME_SUCCESS);
        g_assert_cmphex(res, ==, sel == 3 ? 0x4 : 10 << 16 | 10);
    }
    /* log 12h: supported, controller scope */
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x12, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * 0x15), ==, 0x00200001);

    femu_set_feature(&c, 0x15, false, 0, 30, &res);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x15, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 10 << 16 | 10);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * The LBA Status Information log (NVM 1.2, 4.1.4.5) and LSGC (Figure
 * 109): LSGC steps only when the log lists a block that the last host
 * read did not list. A RAE=1 read freezes the page until a RAE=0 read.
 */
void femu_test_lsi_log(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint8_t a[128], b[128];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    g_assert_cmpint(qtest_readl(qts, buf + 4), ==, 0);
    g_assert_cmpint(qtest_readl(qts, buf + 8), ==, 0);

    femu_mark_uncor(&c, 10, 3);
    femu_mark_uncor(&c, 20, 1);
    femu_mark_uncor(&c, 30, 2);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 80, false), ==, 1);
    g_assert_cmpint(qtest_readl(qts, buf + 8), ==, 6);
    g_assert_cmpint(qtest_readl(qts, buf + 20), ==, 3);
    g_assert_cmpint(qtest_readq(qts, buf + 64), ==, 30);
    g_assert_cmpint(qtest_readl(qts, buf + 72), ==, 1);
    /* unchanged, then a repeat of a listed block: no step */
    g_assert_cmpint(femu_lsi_gen(&c, buf, 80, false), ==, 1);
    femu_mark_uncor(&c, 20, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 80, false), ==, 1);
    /* a repair alone: no step; the same block again is new to that read */
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 20, dbuf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 64, false), ==, 1);
    femu_mark_uncor(&c, 20, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 80, false), ==, 2);

    /* RAE=1 freezes the page; a RAE=0 read still returns it */
    g_assert_cmpint(femu_lsi_gen(&c, buf, 80, true), ==, 2);
    qtest_memread(qts, buf, a, 80);
    femu_mark_uncor(&c, 40, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 80, true), ==, 2);
    qtest_memread(qts, buf, b, 80);
    g_assert_cmpmem(a, 80, b, 80);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 80, false), ==, 2);
    qtest_memread(qts, buf, b, 80);
    g_assert_cmpmem(a, 80, b, 80);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 96, false), ==, 3);

    /* a header-only read is a read: it takes the new block */
    femu_mark_uncor(&c, 50, 1);
    g_assert_cmphex(femu_lsi_read(&c, buf, 16, 0, false), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readw(qts, buf + 14), ==, 4);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 112, false), ==, 4);

    /*
     * An offset past the page fails, holds nothing and is not a read: the
     * block it would have taken stays new, together with a later one.
     */
    femu_mark_uncor(&c, 55, 1);
    g_assert_cmphex(femu_lsi_read(&c, buf, 16, 128, true), ==,
                    NVME_INVALID_FIELD);
    femu_mark_uncor(&c, 60, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 144, true), ==, 5);
    /* a reset keeps R: the same blocks do not step again */
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 144, false), ==, 5);
    /* and drops the held page: the next read shows a later block */
    g_assert_cmpint(femu_lsi_gen(&c, buf, 144, true), ==, 5);
    femu_mark_uncor(&c, 70, 1);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 160, false), ==, 6);

    guest_free(alloc, dbuf);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * 256 runs fit in one element (4128 bytes); 257 give FFFFFFFFh
 * descriptors. For such an element, only a later add is new; a page
 * that lists descriptors again is new to it.
 */
void femu_test_lsi_many(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t dbuf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (uint64_t lba = 0; lba < 512; lba += 2) {
        femu_mark_uncor(&c, lba, 1);
    }
    g_assert_cmphex(femu_lsi_read(&c, buf, 4128, 0, false), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf), ==, 4128);
    g_assert_cmpint(qtest_readl(qts, buf + 8), ==, 256);
    g_assert_cmpint(qtest_readw(qts, buf + 14), ==, 1);
    g_assert_cmpint(qtest_readl(qts, buf + 20), ==, 256);
    /* the last descriptor sits past the first page */
    g_assert_cmpint(qtest_readq(qts, buf + 32 + 255 * 16), ==, 510);
    g_assert_cmpint(qtest_readl(qts, buf + 40 + 255 * 16), ==, 0);

    femu_mark_uncor(&c, 512, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 2);
    g_assert_cmphex(qtest_readl(qts, buf + 20), ==, 0xffffffff);
    g_assert_cmpint(qtest_readl(qts, buf + 8), ==, 257);
    /* unchanged, and a repeat: no step; a new block: a step */
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 2);
    femu_mark_uncor(&c, 0, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 2);
    femu_mark_uncor(&c, 600, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 3);
    g_assert_cmpint(qtest_readl(qts, buf + 8), ==, 258);
    /*
     * A repair alone brings back descriptors, which that read did not
     * list. One 4 KiB write repairs blocks 0, 2, 4 and 6: 254 runs remain.
     */
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 0, dbuf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16 + 16 + 254 * 16, false), ==, 4);
    g_assert_cmpint(qtest_readl(qts, buf + 8), ==, 254);
    g_assert_cmpint(qtest_readl(qts, buf + 20), ==, 254);
    g_assert_cmpint(qtest_readq(qts, buf + 32), ==, 8);

    guest_free(alloc, dbuf);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * The alert (NVM 1.2, 5.2.1): no Notice 05h before LSIRI after the last
 * clear, one by LSIRI plus the 100 ms scan gap, none while one is
 * reported, and a new one after a RAE=0 read for blocks the frozen page
 * left out. The page it announces is captured when it is posted.
 */
void femu_test_lsi_alert(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    femu_mark_uncor(&c, 10, 1);
    /* no AER yet, so an early admission would stay QUEUED */
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC - 1));
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 0);
    want = femu_aer(&c);
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 2);
    g_assert_cmpint(femu_lsi_state(qts, "alert_gen"), ==, 1);

    /* reported: nothing more until the clear; the page stays frozen */
    want = femu_aer(&c);
    femu_mark_uncor(&c, 20, 1);
    g_assert_false(femu_lsi_after(&c, 2 * FEMU_LSI_SEC));
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, true), ==, 1);
    g_assert_false(femu_lsi_after(&c, 2 * FEMU_LSI_SEC));
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 1);
    /* block 20 was not in it: a second alert one LSIRI after the clear */
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC - 1));
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 64, false), ==, 2);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A host that reads the log before the alert still gets it (4.1.3.5:
 * LSGC moved since the last alert), one LSIRI after that read, and then
 * no repeat.
 */
void femu_test_lsi_poll(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    want = femu_aer(&c);
    femu_mark_uncor(&c, 10, 1);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC / 2));
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 1);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC - 1));
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 1);
    /* no AER: a repeat admission would stay QUEUED */
    g_assert_false(femu_lsi_after(&c, 3 * FEMU_LSI_SEC));
    g_assert_cmpint(femu_lsi_state(femu->dev.bus->qts, "alert"), ==, 0);
    femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC));

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A component failure alerts with no LSIRI wait, also with no blocks;
 * a second one while the first is reported goes out at the clear.
 */
void femu_test_lsi_component(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    want = femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, 1000));
    femu_lsi_cmd(qts, "component:1");
    g_assert_true(femu_lsi_after(&c, 1000));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_state(qts, "unacked"), ==, 1);

    want = femu_aer(&c);
    femu_lsi_cmd(qts, "component:1");
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 2);
    g_assert_false(femu_lsi_after(&c, 2 * FEMU_LSI_SEC));
    g_assert_cmphex(femu_lsi_read(&c, buf, 16, 0, false), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf + 4), ==, 0);
    g_assert_cmpint(qtest_readl(qts, buf + 8), ==, 0);
    g_assert_true(femu_lsi_after(&c, 1000));
    femu_lsi_alert(&c, want);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A full event queue refuses the alert. When an event leaves the queue,
 * the alert goes in with no new loss and no other command.
 */
void femu_test_lsi_qfull(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint32_t res;
    uint16_t cid;
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    femu_lsi_cmd(qts, "fill:16");
    femu_lsi_cmd(qts, "component:1");
    g_assert_false(femu_lsi_after(&c, 1000));
    g_assert_cmpint(femu_lsi_state(qts, "rejects"), ==, 1);
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 0);

    want = femu_aer(&c);
    g_assert_true(femu_lsi_after(&c, 1000));
    g_assert_cmphex(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(cid, ==, want);
    g_assert_cmphex(res & 7, ==, 7);
    want = femu_aer(&c);
    g_assert_true(femu_lsi_after(&c, 1000));
    femu_lsi_alert(&c, want);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * AEC bit 13 off drops a queued alert; on again, it is admitted again
 * with no new loss.
 */
void femu_test_lsi_disable(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    femu_mark_uncor(&c, 10, 1);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC * 12 / 10));
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 1);
    femu_lsi_aec(&c, false);
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 0);
    want = femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, 2 * FEMU_LSI_SEC));
    femu_lsi_aec(&c, true);
    g_assert_true(femu_lsi_after(&c, 1000));
    femu_lsi_alert(&c, want);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A controller reset (design 9.7). An alert the host did not read comes
 * back at the generation it announced, which the host read alone does not
 * give: here only G_pub holds generation 2 once block 20 is repaired.
 * LSIRI counts from the next enable. An acknowledged alert does not come
 * back.
 */
void femu_test_lsi_reset(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    want = femu_aer(&c);
    femu_mark_uncor(&c, 10, 1);
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC * 11 / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 1);
    want = femu_aer(&c);
    femu_mark_uncor(&c, 20, 1);
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC * 11 / 10));
    femu_lsi_alert(&c, want);
    /* repaired after the post: generation 2 was given out and stays */
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 20, dbuf), ==, NVME_SUCCESS);

    femu_disable(&c);
    qtest_clock_step(femu->dev.bus->qts, 2 * FEMU_LSI_SEC);
    femu_enable(&c, &femu->dev, alloc);
    femu_lsi_aec(&c, true);
    want = femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC - 1));
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 2);

    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_lsi_aec(&c, true);
    femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, 3 * FEMU_LSI_SEC));

    guest_free(alloc, dbuf);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* LSGC rolls over from FFFFh to 0, with an alert for the new block */
void femu_test_lsi_wrap(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_lsi_cmd(qts, "gen:65535");
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0xffff);
    want = femu_aer(&c);
    femu_mark_uncor(&c, 10, 1);
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC * 12 / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 0);
    g_assert_cmpint(femu_lsi_state(qts, "alert_gen"), ==, 65536);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

static void femu_lsi_wu_submit(FemuCtrlState *c, FemuQueue *q, uint64_t slba)
{
    NvmeRwCmd rw = { 0 };

    rw.opcode = NVME_CMD_WRITE_UNCOR;
    rw.nsid = cpu_to_le32(1);
    rw.slba = cpu_to_le64(slba);
    femu_submit(c, q, (NvmeCmd *)&rw);
}

/* wait (real time) until a WU holds at the stop point */
static void femu_lsi_held(QTestState *qts)
{
    for (int i = 0; i < 1000 && femu_lsi_state(qts, "stop") < 0x100; i++) {
        g_usleep(1000);
    }
    g_assert_cmpint(femu_lsi_state(qts, "stop"), >=, 0x100);
}

/*
 * A repeat Write Uncorrectable is no new block on any interleave. WU A
 * stops where the old code had its bits clear; WU B of the same block
 * runs on another poller meanwhile. add_ver must not move.
 */
void femu_test_lsi_wu_race(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q2;
    uint64_t add;
    uint32_t res;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_create_pair_irq(&c, &q2, 2, 0, false);
    femu_mark_uncor(&c, 10, 1);
    add = femu_lsi_state(qts, "add");
    g_assert_cmpint(add, ==, 1);
    femu_lsi_cmd(qts, "stop:1");
    femu_lsi_wu_submit(&c, &c.io, 10);
    femu_lsi_held(qts);
    femu_lsi_wu_submit(&c, &q2, 10);
    g_assert_cmphex(femu_complete(&c, &q2, &cid, &res), ==, NVME_SUCCESS);
    femu_lsi_cmd(qts, "stop:0");
    g_assert_cmphex(femu_complete(&c, &c.io, &cid, &res), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_lsi_state(qts, "add"), ==, add);
    /* control: a new block does move it */
    femu_mark_uncor(&c, 11, 1);
    g_assert_cmpint(femu_lsi_state(qts, "add"), ==, add + 1);

    femu_queue_free(&c, &q2);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * The counter order (design 12, 14) with a sentinel element, where only
 * add_ver tells a new block. WU of a new block stops after its add_ver
 * step, before media_ver; a forced check then runs. That check must not
 * take the old add_ver under a new key: once the WU ends, the alert goes
 * out with no other change. No AER is outstanding during the stop, so no
 * post pauses the stopped poller.
 */
void femu_test_lsi_publish(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint32_t res;
    uint16_t cid;
    uint16_t want;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_lsi_aec(&c, true);
    want = femu_aer(&c);
    for (int i = 0; i < 257; i++) {
        femu_mark_uncor(&c, 2 * i, 1);
    }
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC * 11 / 10));
    femu_lsi_alert(&c, want);
    /* sentinel element: NLRD FFFFFFFFh, no descriptors */
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 1);
    g_assert_cmphex(qtest_readl(qts, buf + 20), ==, 0xffffffff);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC * 12 / 10));
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 0);

    femu_lsi_cmd(qts, "stop:2");
    femu_lsi_wu_submit(&c, &c.io, 1000);
    femu_lsi_held(qts);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC / 5));
    femu_lsi_cmd(qts, "eval:1");
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 0);
    femu_lsi_cmd(qts, "stop:0");
    g_assert_cmphex(femu_complete(&c, &c.io, &cid, &res), ==, NVME_SUCCESS);
    want = femu_aer(&c);
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 5));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 2);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Format (design 9.6): it clears the blocks with no LSGC step. With the
 * same LBA size the host read still covers block 10, so a new WU of it
 * gives no step; with a new LBA size the old read covers nothing.
 */
void femu_test_lsi_format(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint8_t cur;
    uint8_t other;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    cur = qtest_readb(qts, buf + 26) & 0xf;
    other = cur ? 0 : 3;
    g_assert_cmpint(qtest_readb(qts, buf + 128 + 4 * cur + 2), !=,
                    qtest_readb(qts, buf + 128 + 4 * other + 2));

    femu_mark_uncor(&c, 10, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 1);
    /* same size, WU again before any read: the read still covers it */
    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, cur, 0)), ==, NVME_SUCCESS);
    femu_mark_uncor(&c, 10, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 1);
    /* a new size: the same LBA is a new block */
    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, other, 0)), ==, NVME_SUCCESS);
    femu_mark_uncor(&c, 10, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 2);
    /* the removal alone: no step */
    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, other, 0)), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 2);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Sanitize clears the blocks. A queued alert whose blocks are gone at
 * the post is dropped, and LSGC does not step.
 */
void femu_test_lsi_sanitize(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    femu_mark_uncor(&c, 10, 1);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC * 11 / 10));
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 1);
    g_assert_cmphex(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
    for (i = 0; i < 100 && (femu_sstat(&c, buf, NULL) & 7) != 1; i++) {
        qtest_clock_step(qts, FEMU_LSI_SEC / 10);
    }
    g_assert_cmphex(femu_sstat(&c, buf, NULL) & 7, ==, 1);
    femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, 2 * FEMU_LSI_SEC));
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 0);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

#define FEMU_LSI_CKPT_DEV   ",'femu_mode':1,'oncs':415"

/* add device lsi-test at slot 5 (persist_file @file if set) and enable it */
static QPCIDevice *femu_lsi_ckpt_dev(QTestState *qts, QPCIBus *bus,
                                     FemuCtrlState *c, QGuestAllocator *alloc,
                                     const char *file)
{
    g_autofree char *extra = file ?
        g_strdup_printf(FEMU_LSI_CKPT_DEV ",'persist_file':'%s'", file) :
        g_strdup(FEMU_LSI_CKPT_DEV);
    QPCIDevice *pdev;

    femu_ckpt_add(qts, "lsi-test", 5, extra);
    pdev = qpci_device_find(bus, QPCI_DEVFN(5, 0));
    memset(c, 0, sizeof(*c));
    femu_enable(c, pdev, alloc);
    femu_create_io_queues(c);
    return pdev;
}

static void femu_lsi_ckpt_del(QTestState *qts, FemuCtrlState *c,
                              QPCIDevice *pdev)
{
    femu_disable(c);
    femu_queue_free(c, &c->io);
    qpci_unplug_acpi_device_test(qts, "lsi-test", 5);
    g_free(pdev);
}

/* a device with persist_file @file fails realize with "malformed" */
static void femu_lsi_ckpt_bad(QTestState *qts, const char *file)
{
    g_autofree char *args = g_strdup_printf(
        "{'driver':'femu','id':'lsi-bad','addr':'6','devsz_mb':16"
        FEMU_LSI_CKPT_DEV ",'persist_file':'%s'}", file);
    QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':%p}",
                           qobject_from_json(args, &error_abort));

    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "malformed"));
    qobject_unref(rsp);
}

/*
 * persist_file state saved with the controller enabled, by femu-save-data
 * (design 15), so no reset runs before the save:
 *   ckpt1: blocks 10, 20; the host read gen 2 before its alert
 *          (alert_gen 1) --> the gen 2 alert one LSIRI after enable
 *   ckpt2: the gen 3 alert of block 30 posted, unread, then 30 repaired
 *          (G_R 2, G_pub 3, alert_gen 3) --> alert_gen falls to 2: alert
 *   ckpt3: a component alert posted, unread --> an alert at once
 * Then six changed copies of ckpt1 each fail to load.
 */
void femu_test_lsi_persist_live(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QPCIBus *bus = femu->dev.bus;
    g_autofree char *dir = g_dir_make_tmp("femu-lsi-XXXXXX", NULL);
    g_autofree char *f[3] = { NULL };
    g_autofree char *bad = g_build_filename(dir, "bad", NULL);
    g_autofree char *bytes = NULL;
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t dbuf = guest_alloc(alloc, 4096);
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;
    uint16_t want;
    gsize len;
    char *sec;
    static const struct {
        uint32_t off;
        uint8_t size;
        uint64_t val;
    } edit[] = {
        { 4, 8, 3 },                /* G_R past G_pub */
        { 12, 8, 1ULL << 63 },      /* G_pub at the limit */
        { 28, 1, 2 },               /* comp not 0 or 1 */
        { 44, 4, 3 },               /* more runs than bytes */
        { 48, 8, 1ULL << 40 },      /* R.add_ver ahead of add_ver */
        { 72, 8, 5 },               /* run 2 starts inside run 1 */
    };

    for (int i = 0; i < 3; i++) {
        f[i] = g_strdup_printf("%s/ckpt%d", dir, i + 1);
    }
    pdev = femu_lsi_ckpt_dev(qts, bus, &c, alloc, NULL);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    want = femu_aer(&c);
    femu_mark_uncor(&c, 10, 1);
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC * 11 / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 1);
    femu_mark_uncor(&c, 20, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 64, false), ==, 2);
    g_assert_cmpint(femu_lsi_state(qts, "alert_gen"), ==, 1);
    g_assert_null(femu_save_data(qts, "lsi-test", f[0]));
    g_assert_true(g_file_get_contents(f[0], &bytes, &len, NULL));

    want = femu_aer(&c);
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC * 11 / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 64, false), ==, 2);
    femu_mark_uncor(&c, 30, 1);
    want = femu_aer(&c);
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC * 11 / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 30, dbuf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_lsi_state(qts, "alert_gen"), ==, 3);
    g_assert_cmpint(femu_lsi_state(qts, "g_r"), ==, 2);
    g_assert_null(femu_save_data(qts, "lsi-test", f[1]));

    g_assert_cmpint(femu_lsi_gen(&c, buf, 80, false), ==, 3);
    want = femu_aer(&c);
    femu_lsi_cmd(qts, "component:1");
    g_assert_true(femu_lsi_after(&c, 1000));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_state(qts, "unacked"), ==, 1);
    g_assert_cmpint(femu_lsi_state(qts, "comp"), ==, 0);
    g_assert_null(femu_save_data(qts, "lsi-test", f[2]));
    femu_lsi_ckpt_del(qts, &c, pdev);

    /* ckpt1: history B */
    pdev = femu_lsi_ckpt_dev(qts, bus, &c, alloc, f[0]);
    femu_lsi_aec(&c, true);
    want = femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC - 1));
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 64, false), ==, 2);
    femu_lsi_ckpt_del(qts, &c, pdev);

    /* ckpt2: the unread gen 3 alert comes back at 3 */
    pdev = femu_lsi_ckpt_dev(qts, bus, &c, alloc, f[1]);
    femu_lsi_aec(&c, true);
    want = femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC - 1));
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 64, false), ==, 3);
    femu_lsi_ckpt_del(qts, &c, pdev);

    /* ckpt3: the unread component alert comes back at once */
    pdev = femu_lsi_ckpt_dev(qts, bus, &c, alloc, f[2]);
    want = femu_aer(&c);
    femu_lsi_aec(&c, true);
    g_assert_true(femu_lsi_after(&c, 1000));
    femu_lsi_alert(&c, want);
    femu_lsi_ckpt_del(qts, &c, pdev);

    /* changed copies of ckpt1: the section after "LSI1" */
    sec = memmem(bytes, len, "LSI1", 4);
    g_assert_nonnull(sec);
    g_assert_cmpuint(len - (sec - bytes), >=, 88);
    for (size_t i = 0; i < ARRAY_SIZE(edit); i++) {
        g_autofree char *copy = g_memdup2(bytes, len);
        char *e = copy + (sec - bytes) + edit[i].off;

        if (edit[i].size == 8) {
            stq_le_p(e, edit[i].val);
        } else if (edit[i].size == 4) {
            stl_le_p(e, edit[i].val);
        } else {
            *e = edit[i].val;
        }
        g_assert_true(g_file_set_contents(bad, copy, len, NULL));
        femu_lsi_ckpt_bad(qts, bad);
    }

    for (int i = 0; i < 3; i++) {
        g_autofree char *lock = g_strconcat(f[i], ".lock", NULL);

        unlink(lock);
        unlink(f[i]);
    }
    {
        g_autofree char *lock = g_strconcat(bad, ".lock", NULL);

        unlink(lock);
    }
    unlink(bad);
    rmdir(dir);
    guest_free(alloc, dbuf);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * Get LBA Status, when a write clears a run's first block between the
 * two bitmap searches: the scan goes on past it, with no 2^32-block run.
 */
void femu_test_lsi_gls_race(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_mark_uncor(&c, 10, 3);
    femu_mark_uncor(&c, 20, 1);
    femu_lsi_cmd(qts, "glsrace:1");
    g_assert_cmpint(femu_get_lba_status(&c, buf, 0, 1023, 0x11, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf), ==, 2);
    g_assert_cmpint(qtest_readq(qts, buf + 8), ==, 11);
    g_assert_cmpint(qtest_readl(qts, buf + 16), ==, 1);
    g_assert_cmpint(qtest_readq(qts, buf + 24), ==, 20);
    g_assert_cmpint(qtest_readl(qts, buf + 32), ==, 0);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* the QEMU process's current virtual size, in KiB */
static uint64_t femu_vm_size_kb(QTestState *qts)
{
    g_autofree char *path = g_strdup_printf("/proc/%d/status", qtest_pid(qts));
    g_autofree char *text = NULL;
    const char *line;

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    line = strstr(text, "VmSize:");
    g_assert_nonnull(line);
    return g_ascii_strtoull(line + strlen("VmSize:"), NULL, 10);
}

/*
 * The process's resident memory from smaps_rollup, in KiB, for the log:
 * VmSize is the check, as a leaked backend is address space even when its
 * pages were never touched or could not be locked.
 */
static uint64_t femu_rss_kb(QTestState *qts)
{
    g_autofree char *path = g_strdup_printf("/proc/%d/smaps_rollup",
                                            qtest_pid(qts));
    g_autofree char *text = NULL;
    const char *line;

    if (!g_file_get_contents(path, &text, NULL, NULL)) {
        return 0;
    }
    line = strstr(text, "\nRss:");
    return line ? g_ascii_strtoull(line + strlen("\nRss:"), NULL, 10) : 0;
}

#define FEMU_LIFECYCLE_CYCLES  4
#define FEMU_LIFECYCLE_MB      256
#define FEMU_LIFECYCLE_SLOT    9

/*
 * Hot-add a 256 MiB device of one mode, use it, unplug it, and repeat. The
 * backend alone is 256 MiB of address space, so a device whose teardown
 * leaves it mapped grows the process by that much each cycle. The first
 * cycle sets the base: QEMU and the allocator keep some memory once used.
 * @data is the extra device properties, starting with femu_mode; with
 * "io" in front, the cycle also writes and reads back one block.
 */
void femu_test_lifecycle(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *opts = data;
    bool io = g_str_has_prefix(opts, "io,");
    uint64_t base = 0;
    uint64_t now = 0;
    int i;

    if (io) {
        opts += strlen("io,");
    }
    for (i = 0; i < FEMU_LIFECYCLE_CYCLES; i++) {
        g_autofree char *json = g_strdup_printf(
            "{\"driver\":\"femu\",\"id\":\"life\",\"addr\":\"%d\","
            "\"devsz_mb\":%d,%s}", FEMU_LIFECYCLE_SLOT, FEMU_LIFECYCLE_MB,
            opts);
        QObject *args = qobject_from_json(json, &error_abort);
        QDict *rsp = qtest_qmp(qts,
                               "{'execute':'device_add','arguments':%p}", args);
        FemuCtrlState c = { 0 };
        QPCIDevice *pdev;

        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
        pdev = qpci_device_find(femu->dev.bus,
                                QPCI_DEVFN(FEMU_LIFECYCLE_SLOT, 0));
        g_assert_nonnull(pdev);
        femu_enable(&c, pdev, alloc);
        if (io) {
            femu_create_io_queues(&c);
            femu_round_trip(&c, (uint8_t)(i + 1));
            femu_queue_free(&c, &c.io);
        }
        femu_disable(&c);
        qpci_unplug_acpi_device_test(qts, "life", FEMU_LIFECYCLE_SLOT);
        g_free(pdev);

        now = femu_vm_size_kb(qts);
        if (i == 0) {
            base = now;
        }
        g_test_message("cycle %d: VmSize %" PRIu64 " KiB (%+" PRId64
                       "), Rss %" PRIu64 " KiB", i, now,
                       (int64_t)now - (int64_t)base, femu_rss_kb(qts));
        /* stop at the first cycle past the bound, before more leaks pile up */
        g_assert_cmpuint(now, <, base + 64 * 1024);
    }
}

/*
 * With MDTS 0 there is no transfer limit, so the host can ask for up to 4 GiB
 * of a report whose data is a few hundred bytes. The device allocated a
 * buffer of the whole request. Each report is sent in full, so without a PRP
 * list for 4 GiB these are refused, but only after the allocation would have
 * happened, which is why the size is checked first.
 */
void femu_test_mdts0_reports(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t mem, buf, peak;
    uint16_t st;

    femu_enable(&c, &femu->dev, alloc);
    mem = guest_alloc(alloc, 2 * 4096);
    buf = (mem + 4095) & ~4095ULL;

    /* a single dword, shorter than the 8-byte header */
    g_assert_cmpint(femu_get_lba_status(&c, buf, 0, 0, 0x10, 0), ==,
                    NVME_SUCCESS);

    peak = femu_vm_peak_kb(qts);
    st = femu_get_lba_status(&c, buf, 0, 0x3ffffffe, 0x10, 0);
    g_assert_cmpuint(femu_vm_peak_kb(qts) - peak, <, 1024 * 1024);
    g_assert_cmpint(st, !=, NVME_SUCCESS);

    st = femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, false, buf,
                            0xfffffe00, 0);
    g_assert_cmpuint(femu_vm_peak_kb(qts) - peak, <, 1024 * 1024);
    g_assert_cmpint(st, !=, NVME_SUCCESS);

    guest_free(alloc, mem);
    femu_disable(&c);
}

/*
 * Timestamp (Base 2.3, 5.2.26.1.7): advertised in ONCS; after a Set the
 * controller counts on from the host's value and reports origin 001b; a
 * Controller Level Reset clears it to the time since that reset, origin 000b.
 * The value is 48 bits and the two bytes above it are reserved.
 */
void femu_test_timestamp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint64_t host = 0x0123456789abULL;
    uint64_t mem, buf, ts;
    uint32_t cap;

    femu_enable(&c, &femu->dev, alloc);
    mem = guest_alloc(alloc, 2 * 4096);
    buf = (mem + 4095) & ~4095ULL;

    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readw(qts, buf + 520) & FEMU_ONCS_TIMESTAMP, !=, 0);

    qtest_memset(qts, buf, 0xff, 8);
    g_assert_cmpint(femu_timestamp(&c, false, 0, 0, buf), ==, NVME_SUCCESS);
    ts = qtest_readq(qts, buf);
    g_assert_cmpuint(ts >> 48, ==, 0);          /* origin 000b, sync 0 */
    g_assert_cmpuint(ts, <, 60 * 1000);

    /* the reserved bytes of the host's value are ignored */
    qtest_writeq(qts, buf, host | 0xabcdULL << 48);
    g_assert_cmpint(femu_timestamp(&c, true, 0, 0, buf), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0, 8);
    g_assert_cmpint(femu_timestamp(&c, false, 0, 0, buf), ==, NVME_SUCCESS);
    ts = qtest_readq(qts, buf);
    g_assert_cmpuint(ts & 0xffffffffffffULL, >=, host);
    g_assert_cmpuint(ts & 0xffffffffffffULL, <, host + 60 * 1000);
    g_assert_cmpuint((ts >> 48) & 0xff, ==, 1 << 1);    /* origin 001b */

    /* not saveable; changeable; the default is a reset's zero */
    g_assert_cmpint(femu_timestamp(&c, true, 0, 1, buf), ==,
                    NVME_FID_NOT_SAVEABLE);
    g_assert_cmpint(femu_get_feature(&c, FEMU_FID_TIMESTAMP, 3, 0, 0, &cap),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(cap, ==, NVME_FEAT_CAP_CHANGE);
    qtest_memset(qts, buf, 0xff, 8);
    g_assert_cmpint(femu_timestamp(&c, false, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 0);

    /* a Controller Level Reset starts it over */
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_timestamp(&c, false, 0, 0, buf), ==, NVME_SUCCESS);
    ts = qtest_readq(qts, buf);
    g_assert_cmpuint(ts >> 48, ==, 0);
    g_assert_cmpuint(ts, <, 60 * 1000);

    guest_free(alloc, mem);
    femu_disable(&c);
}

void femu_test_ns_mgmt_format_detached(void *obj, void *data,
                                       QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t nsid;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 16, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_format(&c, nsid, 1, 0)), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, nsid, 0x11, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 26), ==, 1);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 8);
    g_assert_cmpint(FEMU_SC(femu_format(&c, 0xffffffff, 0, 0)), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, nsid, 0x11, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 26), ==, 1);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 8);
    g_assert_cmpint(femu_identify(&c, 0, 2, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    g_assert_cmpint(FEMU_SC(femu_format(&c, 0, 0, 0)), ==, NVME_INVALID_NSID);
    g_assert_cmpint(FEMU_SC(femu_format(&c, 2, 0, 0)), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_format(&c, 256, 0, 0)), ==,
                   NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_format(&c, 257, 0, 0)), ==, NVME_INVALID_NSID);
    g_assert_cmpint(femu_ns_delete(&c, nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_format(&c, nsid, 0, 0)), ==,
                   NVME_INVALID_FIELD);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_unallocated(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t ids[] = { 1, 256, 0, 257, 0xfffffffe };
    uint16_t cntlid;
    uint16_t status;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    cntlid = qtest_readw(qts, buf + 78);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    for (i = 0; i < ARRAY_SIZE(ids); i++) {
        status = i < 2 ? NVME_INVALID_FIELD : NVME_INVALID_NSID;
        if (data) {
            g_assert_cmpint(femu_ns_attach(&c, buf, ids[i], cntlid, true),
                           ==, status);
            g_assert_cmpint(femu_ns_attach(&c, buf, ids[i], cntlid, false),
                           ==, status);
        } else {
            g_assert_cmpint(femu_ns_delete(&c, ids[i]), ==, status);
        }
    }
    g_assert_cmpint(femu_ns_attach(&c, buf, 0xffffffff, cntlid, true), ==,
                   NVME_INVALID_NSID);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_validation(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t nsid;
    NvmeCmd cmd = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, 0x115);
    g_assert_cmpint(femu_get_log(&c, 1, buf, 64, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 32), ==, 4096);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 0, 0, &nsid), ==,
                   NVME_INVALID_FIELD);
    g_assert_cmpint(femu_ns_create(&c, buf, UINT64_MAX, 0, &nsid), ==,
                   NVME_INVALID_FIELD);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 15, &nsid), ==, 0x10a);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
    cmd.opcode = 0x0d;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    qtest_writeq(qts, buf + 8, 4);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, 0x11b);
    qtest_writeq(qts, buf + 8, 0);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
    qtest_writeq(qts, buf + 8, 8);
    qtest_writeb(qts, buf + 29, 1);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, 0x10a);
    qtest_writeb(qts, buf + 29, 0);
    qtest_writeb(qts, buf + 30, 1);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
    qtest_writeb(qts, buf + 30, 0);
    qtest_writel(qts, buf + 92, 1);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, 0x124);
    qtest_writel(qts, buf + 92, 0);
    qtest_writew(qts, buf + 100, 1);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
    qtest_writew(qts, buf + 100, 0);
    qtest_writew(qts, buf + 102, 1);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
    qtest_writew(qts, buf + 102, 0);
    cmd.cdw11 = cpu_to_le32(2u << 24);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, 0x129);
    cmd.cdw11 = 0;
    cmd.cdw10 = cpu_to_le32(2);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, false), ==, 0x11a);
    g_assert_cmpint(femu_get_log(&c, 1, buf, 64, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 32), ==, 2);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 1, true), ==, 0x11c);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, 0x118);
    qtest_writew(qts, buf, 2);
    qtest_writew(qts, buf + 4, 0);
    cmd.opcode = 0x15;
    cmd.nsid = cpu_to_le32(1);
    cmd.cdw10 = cpu_to_le32(1);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, 0x11c);
    g_assert_cmpint(femu_get_log(&c, 1, buf, 64, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 32), ==, 4);
    g_assert_cmpint(femu_identify(&c, 0, 2, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    for (int i = 2; i <= 256; i++) {
        g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
        g_assert_cmpuint(nsid, ==, i);
    }
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, 0x116);
    g_assert_cmpint(femu_identify(&c, 255, 0x10, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 256);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, 0);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 1);
    femu_disable(&c);
    guest_free(alloc, buf);
}

static void femu_no_admin_completion(FemuCtrlState *c)
{
    uint16_t status;

    g_usleep(1000);
    status = qtest_readw(c->pdev->bus->qts,
        c->admin.cq_addr + c->admin.cq_head * sizeof(NvmeCqe) + 14);
    g_assert_cmpint(status & 1, !=, c->admin.phase);
}

void femu_test_ns_mgmt_notices(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint16_t aer;
    uint32_t nsid;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 92) & 0x100, ==, 0x100);
    g_assert_cmpint(femu_get_log(&c, 0, buf, 1024, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 16) & 1, ==, 1);
    aer = femu_aer(&c);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, false), ==, NVME_SUCCESS);
    femu_no_admin_completion(&c);
    g_assert_cmpint(femu_changed_ns_log(&c, buf, true), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpint(femu_set_feature(&c, NVME_ASYNCHRONOUS_EVENT_CONF,
                                     false, 0, 1 << 8, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, NVME_SUCCESS);
    femu_ns_notice_complete(&c, aer);
    g_assert_cmpint(femu_changed_ns_log(&c, buf, true), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpint(femu_changed_ns_log(&c, buf, true), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    aer = femu_aer(&c);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, false), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, NVME_SUCCESS);
    femu_no_admin_completion(&c);
    g_assert_cmpint(femu_changed_ns_log(&c, 0xffffffff00000000ULL, false), ==,
                   NVME_DATA_TRAS_ERROR);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, 4, buf, 4, 4096)), ==,
                   NVME_INVALID_FIELD);
    femu_no_admin_completion(&c);
    g_assert_cmpint(femu_changed_ns_log(&c, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, 0);
    g_assert_cmpint(femu_format(&c, 1, 1, 0), ==, NVME_SUCCESS);
    femu_ns_notice_complete(&c, aer);
    g_assert_cmpint(femu_changed_ns_log(&c, buf, false), ==, NVME_SUCCESS);
    aer = femu_aer(&c);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    femu_no_admin_completion(&c);
    g_assert_cmpint(femu_changed_ns_log(&c, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
    femu_no_admin_completion(&c);
    g_assert_cmpint(femu_ns_attach(&c, buf, nsid, 0, true), ==, NVME_SUCCESS);
    femu_ns_notice_complete(&c, aer);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_overflow(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t bytes[4096];

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_changed_ns_log(&c, buf, false), ==, NVME_SUCCESS);
    femu_ns_fixture(qts, "changed-list-full");
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, false), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_changed_ns_log(&c, buf, true), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, bytes, sizeof(bytes));
    g_assert_cmphex((uint32_t)ldl_le_p(bytes), ==, 0xffffffff);
    for (int i = 4; i < sizeof(bytes); i++) {
        g_assert_cmpuint(bytes[i], ==, 0);
    }
    g_assert_cmpint(femu_changed_ns_log(&c, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_shared_lifecycle(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QPCIDevice *pa;
    QPCIDevice *pb;
    FemuCtrlState a = { 0 };
    FemuCtrlState b = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t nsid;

    g_test_message("adding controllers");
    femu_shared_add(qts, "shared-a", 5, 2);
    femu_shared_add(qts, "shared-b", 6, 2);
    pa = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    pb = qpci_device_find(femu->dev.bus, QPCI_DEVFN(6, 0));
    g_test_message("enabling controllers");
    femu_enable(&a, pa, alloc);
    femu_enable(&b, pb, alloc);
    g_test_message("creating queues");
    femu_create_io_queues(&a);
    femu_create_io_queues(&b);
    g_assert_cmpint(femu_identify(&b, 0, 2, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    g_test_message("deleting namespaces");
    g_assert_cmpint(femu_ns_delete(&a, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&a, buf, 2048, 0, &nsid), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 1);
    g_assert_cmpint(femu_ns_create(&b, buf, 2048, 0, &nsid), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 2);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    femu_ns_page(&b, buf, 1, 0, 0x5a, true);
    femu_ns_page(&b, buf, 1, 0, 0x5a, false);
    g_test_message("deleting namespaces");
    g_assert_cmpint(femu_ns_delete(&a, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&b, 0, 0x10, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    g_assert_cmpint(femu_identify(&b, 0, 2, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    g_test_message("disabling controllers");
    femu_disable(&a);
    femu_disable(&b);
    femu_queue_free(&a, &a.io);
    femu_queue_free(&b, &b.io);
    g_test_message("removing controllers");
    qpci_unplug_acpi_device_test(qts, "shared-a", 5);
    qpci_unplug_acpi_device_test(qts, "shared-b", 6);
    g_free(pa);
    g_free(pb);
    guest_free(alloc, buf);
}

void femu_test_shared_discovery(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState a = { 0 };
    FemuCtrlState b = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t uuid[16];
    uint8_t other[16];
    uint16_t aer;

    femu_shared_start(femu, alloc, &a, &b, 2);
    femu_shared_ctrl_list(&b, buf, 0x12, 0, 1, 0);
    femu_shared_ctrl_list(&a, buf, 0x13, 0, 2, 0);
    femu_shared_ctrl_list(&a, buf, 0x13, 1, 1, 1);
    femu_shared_ctrl_list(&b, buf, 0x13, 2, 0, 0);
    g_assert_cmpint(femu_identify(&a, 1, 3, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 4, uuid, sizeof(uuid));
    g_assert_cmpint(femu_set_feature(&b, NVME_ASYNCHRONOUS_EVENT_CONF,
                                     false, 0, 1 << 8, NULL), ==, NVME_SUCCESS);
    aer = femu_aer(&b);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    femu_ns_notice_complete(&b, aer);
    g_assert_cmpint(femu_changed_ns_log(&b, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    femu_shared_ctrl_list(&a, buf, 0x12, 0, 2, 0);
    femu_shared_ctrl_list(&b, buf, 0x12, 1, 1, 1);
    g_assert_cmpint(femu_identify(&b, 1, 3, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 4, other, sizeof(other));
    g_assert_cmpmem(uuid, sizeof(uuid), other, sizeof(other));
    femu_ns_page(&a, buf, 1, 0, 0xa7, true);
    femu_ns_page(&b, buf, 1, 0, 0xa7, false);
    aer = femu_aer(&b);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, false), ==, NVME_SUCCESS);
    femu_ns_notice_complete(&b, aer);
    g_assert_cmpint(femu_changed_ns_log(&b, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    femu_shared_ctrl_list(&b, buf, 0x12, 1, 0, 0);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_changed_ns_log(&b, buf, false), ==, NVME_SUCCESS);
    aer = femu_aer(&b);
    g_assert_cmpint(femu_ns_delete(&a, 0xffffffff), ==, NVME_SUCCESS);
    femu_ns_notice_complete(&b, aer);
    g_assert_cmpint(femu_changed_ns_log(&b, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpint(femu_identify(&b, 1, 0x11, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 0);
    g_assert_cmpint(femu_identify(&b, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 296), ==, 4 * 1024 * 1024);
    femu_shared_stop(&a, &b);
    guest_free(alloc, buf);
}

static void femu_shared_full_cq(FemuCtrlState *c, FemuQueue *sq)
{
    NvmeCmd cmd = { 0 };

    femu_share_cq(c, sq);
    cmd.opcode = NVME_CMD_FLUSH;
    cmd.nsid = cpu_to_le32(1);
    for (int i = 0; i < FEMU_QSIZE - 1; i++) {
        femu_submit(c, &c->io, &cmd);
    }
    femu_wait_full_cq(c);
}

static void femu_shared_retired(FemuCtrlState *c)
{
    uint32_t seen = 0;
    uint32_t result;
    uint16_t cid;
    uint16_t status;

    for (int i = 0; i < FEMU_QSIZE - 1; i++) {
        g_assert_cmpint(femu_complete(c, &c->io, NULL, NULL), ==, NVME_SUCCESS);
    }
    for (int i = 0; i < 9; i++) {
        status = femu_complete(c, &c->io, &cid, &result);
        g_assert_cmpuint(cid, >=, 0x8000);
        g_assert_cmpuint(cid, <, 0x8009);
        g_assert_cmphex(seen & (1u << (cid - 0x8000)), ==, 0);
        seen |= 1u << (cid - 0x8000);
        g_assert_cmpint(status, ==, cid < 0x8003 ? NVME_INVALID_FIELD :
                       cid == 0x8003 ? NVME_LBA_RANGE : NVME_SUCCESS);
        g_assert_cmpuint(result, ==, cid < 0x8003 ? 0 : 0x100 + cid - 0x8000);
    }
    g_assert_cmphex(seen, ==, 0x1ff);
}

void femu_test_shared_retire(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c[2] = { 0 };
    FemuQueue sq[2];
    NvmeCqe full[2][FEMU_QSIZE];
    NvmeCqe after[FEMU_QSIZE];
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t nsid;
    int mode = GPOINTER_TO_INT(data);

    femu_shared_start(femu, alloc, &c[0], &c[1], mode);
    g_assert_cmpint(femu_ns_delete(&c[0], 0xffffffff), ==, NVME_SUCCESS);
    for (int ns = 1; ns <= 2; ns++) {
        g_assert_cmpint(femu_shared_create(&c[0], buf, 0, true, &nsid), ==,
                       NVME_SUCCESS);
        g_assert_cmpuint(nsid, ==, ns);
        for (int i = 0; i < 2; i++) {
            g_assert_cmpint(femu_ns_attach(&c[0], buf, ns, i, true), ==,
                           NVME_SUCCESS);
            femu_ns_page(&c[i], buf, ns, i, 0x71 + i, true);
        }
    }
    for (int i = 0; i < 2; i++) {
        femu_shared_full_cq(&c[i], &sq[i]);
        qtest_memread(qts, c[i].io.cq_addr, full[i], sizeof(full[i]));
        qtest_qmp_assert_success(qts,
            "{'execute':'qom-set','arguments':{'path':%s,"
            "'property':'x-ns-test','value':'retire'}}",
            i ? "/machine/peripheral/shared-b" :
                "/machine/peripheral/shared-a");
    }
    g_assert_cmpint(femu_ns_delete(&c[0], 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_shared_create(&c[0], buf, 1, true, &nsid), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 1);
    for (int i = 0; i < 2; i++) {
        g_assert_cmpint(femu_ns_attach(&c[0], buf, 1, i, true), ==,
                       NVME_SUCCESS);
        qtest_memread(qts, c[i].io.cq_addr, after, sizeof(after));
        g_assert_cmpmem(full[i], sizeof(full[i]), after, sizeof(after));
        femu_shared_retired(&c[i]);
        c[i].lba_size = 1024;
        g_assert_cmpint(femu_rw(&c[i], NVME_CMD_READ, 0, buf), ==,
                       NVME_SUCCESS);
        if (!i) {
            for (int j = 0; j < 4096; j++) {
                g_assert_cmphex(qtest_readb(qts, buf + j), ==, 0);
            }
        }
        femu_ns_page(&c[i], buf, 2, 0, 0x71, false);
        for (int j = 0; j < FEMU_QSIZE; j++) {
            femu_round_trip(&c[i], j);
        }
    }
    femu_queue_free(&c[0], &sq[0]);
    femu_queue_free(&c[1], &sq[1]);
    femu_shared_stop(&c[0], &c[1]);
    guest_free(alloc, buf);
}

void femu_test_shared_features(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState a = { 0 };
    FemuCtrlState b = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t result;

    femu_shared_start(femu, alloc, &a, &b, 2);
    g_assert_cmpint(femu_set_feature(&b, NVME_ERROR_RECOVERY, false,
                                     0xffffffff, 1 << 16, NULL), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_get_feature(&a, NVME_ERROR_RECOVERY, 0, 1, 0,
                                     &result), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0);
    femu_ns_page(&a, buf, 1, 0, 0, false);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_set_feature(&b, NVME_ERROR_RECOVERY, false,
                                     0xffffffff, 1 << 16, NULL), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_get_feature(&a, NVME_ERROR_RECOVERY, 0, 1, 0,
                                     &result), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 1 << 16);
    g_assert_cmphex(femu_rw_ns(&a, NVME_CMD_READ, 1, 0, buf), ==, 0x287);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, false), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_set_feature(&b, NVME_ERROR_RECOVERY, false,
                                     0xffffffff, 0, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_get_feature(&a, NVME_ERROR_RECOVERY, 0, 1, 0,
                                     &result), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 1 << 16);
    femu_shared_stop(&a, &b);
    guest_free(alloc, buf);
}
