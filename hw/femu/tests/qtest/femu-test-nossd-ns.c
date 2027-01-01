/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-nossd.h"

static void femu_check_sanitize(FemuCtrlState *c, uint64_t buf,
                                uint16_t status, uint32_t cdw10)
{
    QTestState *qts = c->pdev->bus->qts;

    g_assert_cmpint(femu_get_log(c, 0x81, buf, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf), ==, 0xffff);
    g_assert_cmphex(qtest_readw(qts, buf + 2), ==, status);
    g_assert_cmphex(qtest_readl(qts, buf + 4), ==, cdw10);
    for (int i = 8; i < 32; i += 4) {
        g_assert_cmphex(qtest_readl(qts, buf + i), ==, 0xffffffff);
    }
}

void femu_test_shared_sanitize(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState a = { 0 };
    FemuCtrlState b = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    QPCIDevice *pdev;

    femu_shared_start(femu, alloc, &a, &b, 2);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_sanitize(&a, 2), ==, NVME_SUCCESS);
    femu_check_sanitize(&a, buf, 0x101, 2);
    femu_check_sanitize(&b, buf, 0x101, 2);
    femu_ns_page(&b, buf, 1, 0, 0x5c, true);
    femu_ns_page(&a, buf, 1, 0, 0x5c, false);
    femu_check_sanitize(&a, buf, 1, 2);
    femu_check_sanitize(&b, buf, 1, 2);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, false), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_sanitize(&b, 0x202), ==, NVME_SUCCESS);
    femu_ns_page(&a, buf, 1, 0, 0, false);
    femu_check_sanitize(&a, buf, 0x104, 0x202);
    femu_check_sanitize(&b, buf, 0x104, 0x202);
    femu_shared_remove(&a, "shared-a", 5);
    femu_check_sanitize(&b, buf, 0x104, 0x202);
    femu_shared_remove(&b, "shared-b", 6);
    femu_shared_add(qts, "shared-a", 5, 2);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&a, pdev, alloc);
    femu_create_io_queues(&a);
    femu_check_sanitize(&a, buf, 0x104, 0x202);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 0, true), ==, NVME_SUCCESS);
    femu_ns_page(&a, buf, 1, 0, 0, false);
    femu_ns_page(&a, buf, 1, 0, 0x39, true);
    femu_check_sanitize(&a, buf, 4, 0x202);
    femu_shared_remove(&a, "shared-a", 5);
    guest_free(alloc, buf);
}

void femu_test_shared_remove(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState a = { 0 };
    FemuCtrlState b = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t result;
    uint32_t nsid;
    uint8_t uuid[16];
    uint8_t other[16];
    int mode = GPOINTER_TO_INT(data);
    QPCIDevice *pdev;

    femu_shared_start(femu, alloc, &a, &b, mode);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    femu_ns_page(&b, buf, 1, 0, 0x5c, true);
    g_assert_cmpint(femu_identify(&b, 1, 3, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 4, uuid, sizeof(uuid));
    g_assert_cmpint(femu_set_feature(&b, NVME_ERROR_RECOVERY, false, 1,
                                     1 << 16, NULL), ==, NVME_SUCCESS);
    femu_shared_remove(&a, "shared-a", 5);
    g_assert_cmpint(femu_get_feature(&b, NVME_ERROR_RECOVERY, 0, 1, 0,
                                     &result), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 1 << 16);
    femu_ns_page(&b, buf, 1, 0, 0x5c, false);
    g_assert_cmpint(femu_identify(&b, 1, 3, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 4, other, sizeof(other));
    g_assert_cmpmem(uuid, sizeof(uuid), other, sizeof(other));
    g_assert_cmpint(femu_ns_attach(&b, buf, 1, 1, false), ==, NVME_SUCCESS);
    femu_disable(&b);
    femu_queue_free(&b, &b.io);
    femu_enable(&b, b.pdev, alloc);
    femu_create_io_queues(&b);
    g_assert_cmpint(femu_identify(&b, 0, 2, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    g_assert_cmpint(femu_ns_attach(&b, buf, 1, 1, true), ==, NVME_SUCCESS);
    femu_ns_page(&b, buf, 1, 0, 0x5c, false);
    femu_shared_remove(&b, "shared-b", 6);

    /* Storage outlives all transports, including its first configuration. */
    femu_shared_add(qts, "shared-a", 5, mode);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&a, pdev, alloc);
    femu_create_io_queues(&a);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 0, true), ==, NVME_SUCCESS);
    femu_ns_page(&a, buf, 1, 0, 0x5c, false);
    g_assert_cmpint(femu_ns_delete(&a, 0xffffffff), ==, NVME_SUCCESS);
    femu_shared_remove(&a, "shared-a", 5);

    /* An empty bbssd pool must still start a worker for future Create. */
    femu_shared_add(qts, "shared-a", 5, mode);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&a, pdev, alloc);
    femu_create_io_queues(&a);
    g_assert_cmpint(femu_shared_create(&a, buf, 0, true, &nsid), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 1);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 0, true), ==, NVME_SUCCESS);
    femu_ns_page(&a, buf, 1, 0, 0, false);
    femu_ns_page(&a, buf, 1, 0, 0x93, true);
    if (mode == 1) {
        g_assert_cmpint(femu_get_log(&a, FEMU_LOG_FEMU_STATS, buf, 512, 0), ==,
                       NVME_SUCCESS);
        g_assert_cmpuint(qtest_readq(qts, buf + 24), >, 0);
    }
    femu_shared_remove(&a, "shared-a", 5);
    qtest_qmp_assert_success(qts,
        "{'execute':'qom-set','arguments':{'path':'/machine/peripheral/shared',"
        "'property':'realized','value':false}}");
    qos_invalidate_command_line();
    guest_free(alloc, buf);
}

void femu_test_shared_private(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState a = { 0 };
    FemuCtrlState b = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t nsid;

    femu_shared_start(femu, alloc, &a, &b, 2);
    g_assert_cmpint(femu_ns_delete(&a, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_shared_create(&a, buf, 0, false, &nsid), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&b, 1, 0x11, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 30), ==, 0);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&b, buf, 1, 0, true), ==, NVME_NS_PRIVATE);
    femu_shared_ctrl_list(&a, buf, 0x12, 0, 1, 1);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, false), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&b, buf, 1, 0, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_delete(&a, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_shared_create(&a, buf, 0, true, &nsid), ==,
                   NVME_SUCCESS);
    qtest_memset(qts, buf, 0, 4096);
    qtest_writew(qts, buf, 2);
    qtest_writew(qts, buf + 2, 0);
    qtest_writew(qts, buf + 4, 7);
    cmd.opcode = 0x15;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    g_assert_cmpint(FEMU_SC(femu_admin(&a, &cmd)), ==, 0x11c);
    femu_shared_ctrl_list(&b, buf, 0x12, 0, 0, 0);
    qtest_memset(qts, buf, 0, 4096);
    qtest_writew(qts, buf, 2);
    qtest_writew(qts, buf + 2, 0);
    qtest_writew(qts, buf + 4, 1);
    g_assert_cmpint(femu_admin(&b, &cmd), ==, NVME_SUCCESS);
    femu_shared_ctrl_list(&b, buf, 0x12, 0, 2, 0);
    femu_ns_page(&a, buf, 1, 0, 0x39, true);
    femu_ns_page(&b, buf, 1, 0, 0x39, false);
    femu_shared_stop(&a, &b);
    guest_free(alloc, buf);
}

void femu_test_shared_admin(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState a = { 0 };
    FemuCtrlState b = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t serial[20];
    uint8_t other[20];
    char nqn[256];
    uint16_t aer;

    femu_shared_start(femu, alloc, &a, &b, 1);
    g_assert_cmpint(femu_identify(&a, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 76) & 2, ==, 2);
    qtest_memread(qts, buf + 4, serial, sizeof(serial));
    qtest_memread(qts, buf + 768, nqn, sizeof(nqn));
    g_assert_cmpstr(nqn, ==, "nqn.2019-08.org.qemu:shared");
    g_assert_cmpint(femu_identify(&b, 0, 1, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 4, other, sizeof(other));
    g_assert_cmpmem(serial, sizeof(serial), other, sizeof(other));
    qtest_memread(qts, buf + 768, nqn, sizeof(nqn));
    g_assert_cmpstr(nqn, ==, "nqn.2019-08.org.qemu:shared");
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_changed_ns_log(&b, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_set_feature(&b, NVME_ASYNCHRONOUS_EVENT_CONF,
                                     false, 0, 1 << 8, NULL), ==, NVME_SUCCESS);
    femu_ns_page(&b, buf, 1, 0, 0x71, true);
    aer = femu_aer(&b);
    g_assert_cmpint(femu_format(&a, 1, 1, 0), ==, NVME_SUCCESS);
    femu_ns_notice_complete(&b, aer);
    g_assert_cmpint(femu_changed_ns_log(&b, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpint(femu_identify(&b, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 26), ==, 1);
    b.lba_size = 1024;
    femu_round_trip(&b, 0x19);
    g_assert_cmpint(femu_format(&a, 1, 0, 0), ==, NVME_SUCCESS);
    femu_ns_page(&b, buf, 1, 0, 0, false);
    femu_shared_stop(&a, &b);
    guest_free(alloc, buf);
}

void femu_test_shared_subsys_release(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState a = { 0 };
    FemuCtrlState b = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_shared_start(femu, alloc, &a, &b, 1);
    g_assert_cmpint(femu_ns_attach(&a, buf, 1, 1, true), ==, NVME_SUCCESS);
    femu_ns_page(&b, buf, 1, 0, 0x57, true);
    qtest_qmp_assert_success(qts,
        "{'execute':'qom-set','arguments':{'path':'/machine/peripheral/shared',"
        "'property':'realized','value':false}}");
    femu_ns_page(&b, buf, 1, 0, 0x57, false);
    femu_shared_remove(&a, "shared-a", 5);
    femu_ns_page(&b, buf, 1, 0, 0x57, false);
    femu_shared_remove(&b, "shared-b", 6);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_subsys(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *subsystems[] = { "nssub", "fdpsub" };
    QDict *rsp;
    int i;

    for (i = 0; i < ARRAY_SIZE(subsystems); i++) {
        rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                        "'driver':'femu','id':'rejected','addr':'5',"
                        "'devsz_mb':1,'femu_mode':2,'ns_mgmt':true,"
                        "'subsys':%s}}", subsystems[i]);
        g_assert_true(qdict_haskey(rsp, "error"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                             "desc"),
                               "ns_mgmt=on does not support subsys"));
        qobject_unref(rsp);
    }
}

/*
 * The broadcast Identify Namespace reports what every namespace can be
 * formatted or created with (NVM 1.2, Figure 114), protection included.
 */
void femu_test_ns_mgmt_common_dpc(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t dpc;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    dpc = qtest_readb(qts, buf + 28);
    g_assert_cmpint(dpc, ==, 0x17);
    g_assert_cmpint(femu_identify(&c, NVME_NSID_BROADCAST, 0, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 28), ==, dpc);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_identify_csi_common(void *obj, void *data,
                                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t common[4096];
    uint8_t zero[4096] = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    /* Common NVM capabilities must also be available without namespaces. */
    for (int i = 0; i < 3; i++) {
        qtest_memset(qts, buf, 0xa5, sizeof(common));
        g_assert_cmpint(femu_identify(&c, 0xffffffff, 5, 0, buf), ==,
                       NVME_SUCCESS);
        qtest_memread(qts, buf, common, sizeof(common));
        g_assert_cmpmem(common, sizeof(common), zero, sizeof(zero));
        g_assert_cmpint(femu_identify(&c, 0xffffffff, 5,
                                     FEMU_CSI_ZONED << 24, buf), ==,
                       NVME_INVALID_FIELD);
        if (i == 0) {
            g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, false), ==,
                           NVME_SUCCESS);
        } else if (i == 1) {
            g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
        }
    }
    g_assert_cmpint(femu_identify(&c, 0, 5, 0, buf), ==, NVME_INVALID_NSID);
    g_assert_cmpint(femu_identify(&c, 257, 5, 0, buf), ==, NVME_INVALID_NSID);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_identify(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t common[4096];
    uint16_t cntlid;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0xffffffff, 0, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, common, sizeof(common));
    g_assert_cmpuint(ldq_le_p(common), ==, 0);
    g_assert_cmpuint(ldq_le_p(common + 8), ==, 0);
    g_assert_cmpuint(common[25], ==, 4);
    g_assert_cmpuint(common[26], ==, 0);
    g_assert_cmpuint(common[130], ==, 9);
    g_assert_cmpuint(common[146], ==, 13);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    cntlid = qtest_readw(qts, buf + 78);
    g_assert_cmpuint(cntlid, ==, 0);
    g_assert_cmpint(femu_identify(&c, 1, 0x12, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf), ==, 1);
    g_assert_cmpuint(qtest_readw(qts, buf + 2), ==, cntlid);
    g_assert_cmpint(femu_identify(&c, 1, 0x12 | cntlid << 16, 0, buf), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf), ==, 1);
    g_assert_cmpint(femu_identify(&c, 1, 0x12 | (cntlid + 1) << 16, 0, buf), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf), ==, 0);
    g_assert_cmpint(femu_identify(&c, 0, 0x13, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf), ==, 1);
    g_assert_cmpuint(qtest_readw(qts, buf + 2), ==, 0);
    g_assert_cmpint(femu_identify(&c, 0, 0x13 | cntlid << 16, 0, buf), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf), ==, 1);
    g_assert_cmpuint(qtest_readw(qts, buf + 2), ==, cntlid);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, cntlid, false), ==,
                   NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, 0x12, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf), ==, 0);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, cntlid, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 0xffffffff, 0, 0, buf), ==, NVME_SUCCESS);
    for (int i = 0; i < sizeof(common); i++) {
        g_assert_cmpuint(qtest_readb(qts, buf + i), ==, common[i]);
    }
    g_assert_cmpint(femu_identify(&c, 1, 0x12, 0, buf), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(femu_identify(&c, 256, 0x11, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 0);
    g_assert_cmpint(femu_identify(&c, 257, 0x11, 0, buf), ==,
                   NVME_INVALID_NSID);
    g_assert_cmpint(femu_identify(&c, 0xffffffff, 0x11, 0, buf), ==,
                   NVME_INVALID_NSID);
    g_assert_cmpint(femu_identify(&c, 0xfffffffe, 0x10, 0, buf), ==,
                   NVME_INVALID_NSID);
    g_assert_cmpint(femu_identify(&c, 0xffffffff, 0x12, 0, buf), ==,
                   NVME_INVALID_FIELD);
    g_assert_cmpint(femu_get_log(&c, FEMU_LOG_CMD_EFFECTS, buf, 4096, 0), ==,
                   NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * 0x0d), ==, 0x0b);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * 0x15), ==, 0x09);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_default(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QDict *rsp = qtest_qmp(femu->dev.bus->qts,
        "{'execute':'qom-get','arguments':{"
        "'path':'/machine/peripheral/ns-test','property':'ns_mgmt'}}");
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_false(qdict_get_bool(rsp, "return"));
    qobject_unref(rsp);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(c.pdev->bus->qts, buf + 256) & 8, ==, 0);
    g_assert_cmpuint(qtest_readl(c.pdev->bus->qts, buf + 516), ==, 1);
    cmd.opcode = 0x0d;
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_OPCODE);
    cmd.opcode = 0x15;
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_OPCODE);
    g_assert_cmpint(femu_identify(&c, 0xffffffff, 0, 0, buf), ==,
                   NVME_INVALID_NSID);
    g_assert_cmpint(femu_identify(&c, 0xffffffff, 5, 0, buf), ==,
                   NVME_INVALID_NSID);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * namespace_sizes may take the whole of devsz_mb even when the namespace
 * count does not divide it, and each size is rounded down to whole logical
 * blocks: 6 KiB of 4 KiB blocks is one block, and the capacity the controller
 * reports is what the namespaces can address.
 */
void femu_test_namespace_sizes_rounding(void *obj, void *data,
                                        QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;
    QDict *rsp;
    uint64_t buf = guest_alloc(alloc, 4096);

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'sizes-whole','addr':'5',"
                    "'devsz_mb':64,'femu_mode':2,'namespaces':3,"
                    "'namespace_sizes':'32M,16M,16M'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'sizes-lba','addr':'6',"
                    "'devsz_mb':64,'femu_mode':2,'namespaces':2,"
                    "'lba_index':3,'namespace_sizes':'6K,8K'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(6, 0));
    g_assert_nonnull(pdev);
    femu_enable(&c, pdev, alloc);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 1);             /* NSZE */
    g_assert_cmpint(femu_identify(&c, 2, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 2);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 280), ==, 12 * 1024); /* TNVMCAP */
    femu_disable(&c);
    guest_free(alloc, buf);
    g_free(pdev);
    qos_invalidate_command_line();
}

/*
 * A namespace slice smaller than one block realizes as an empty namespace,
 * as it always has, rather than refusing the device.
 */
void femu_test_namespace_empty_slice(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;
    QDict *rsp;
    uint64_t buf = guest_alloc(alloc, 4096);

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'empty-slice','addr':'5',"
                    "'devsz_mb':64,'femu_mode':2,'namespace_sizes':'512',"
                    "'lba_index':3}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    g_assert_nonnull(pdev);
    femu_enable(&c, pdev, alloc);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 0);             /* NSZE */
    femu_disable(&c);
    guest_free(alloc, buf);
    g_free(pdev);
    qos_invalidate_command_line();
}

void femu_test_namespace_large(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;

    femu_ns_fixture(femu->dev.bus->qts, "check-large-namespace");
}

static void femu_ns_make_sparse(FemuCtrlState *c, uint64_t buf)
{
    uint32_t nsid;
    int i;

    g_assert_cmpint(femu_ns_delete(c, 0xffffffff), ==, NVME_SUCCESS);
    for (i = 1; i <= 256; i++) {
        g_assert_cmpint(femu_ns_create(c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
        g_assert_cmpuint(nsid, ==, i);
    }
    for (i = 2; i < 256; i++) {
        g_assert_cmpint(femu_ns_delete(c, i), ==, NVME_SUCCESS);
    }
    g_assert_cmpint(femu_ns_attach(c, buf, 256, 0, true), ==, NVME_SUCCESS);
}

void femu_test_namespace_copy_source(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    bool detached = data != NULL;
    uint32_t source = detached ? 1 : 256;
    uint32_t dest = detached ? 256 : 1;
    uint8_t bytes[4096];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_ns_make_sparse(&c, buf);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, NVME_SUCCESS);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0, 512);
    qtest_writew(qts, buf + 4, 4);
    g_assert_cmpint(femu_hbs(&c, true, buf), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0x5a, 4096);
    g_assert_cmpint(femu_rw_ns(&c, NVME_CMD_WRITE, source, 0, buf), ==,
                   NVME_SUCCESS);
    if (detached) {
        g_assert_cmpint(femu_ns_attach(&c, buf, source, 0, false), ==,
                       NVME_SUCCESS);
        g_assert_cmpint(femu_rw_ns(&c, NVME_CMD_READ, source, 0, buf), ==,
                       NVME_INVALID_FIELD);
    }
    qtest_memset(qts, list, 0, 4096);
    qtest_writel(qts, list, source);
    qtest_writew(qts, list + 16, 7);
    cmd.opcode = FEMU_CMD_COPY;
    cmd.nsid = cpu_to_le32(dest);
    cmd.dptr.prp1 = cpu_to_le64(list);
    cmd.cdw12 = cpu_to_le32(2 << 8);
    g_assert_cmpint(femu_io(&c, &cmd), ==,
                   detached ? NVME_INVALID_NSID : NVME_SUCCESS);
    g_assert_cmpint(femu_rw_ns(&c, NVME_CMD_READ, dest, 0, buf), ==,
                   NVME_SUCCESS);
    qtest_memread(qts, buf, bytes, sizeof(bytes));
    for (i = 0; i < sizeof(bytes); i++) {
        g_assert_cmpuint(bytes[i], ==, detached ? 0 : 0x5a);
    }
    femu_disable(&c);
    guest_free(alloc, buf);
    guest_free(alloc, list);
}

void femu_test_namespace_sanitize_free(void *obj, void *data,
                                       QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 4096);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_sanitize(&c, 2), ==, NVME_SUCCESS);
    femu_disable(&c);
    femu_ns_fixture(qts, "check-erased");
    guest_free(alloc, buf);
}

void femu_test_namespace_lifecycle(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t bytes[1024];
    uint32_t nsid;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 4096);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 3, 1, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, NVME_SUCCESS);
    cmd.opcode = NVME_CMD_READ;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, bytes, sizeof(bytes));
    for (i = 0; i < sizeof(bytes); i++) {
        g_assert_cmpuint(bytes[i], ==, 0);
    }
    femu_queue_free(&c, &c.io);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    femu_ns_fixture(qts, "fail-create");
    g_assert_cmpint(femu_ns_create(&c, buf, 3, 1, &nsid), ==,
                   NVME_INTERNAL_DEV_ERROR);
    g_assert_cmpint(femu_identify(&c, 0, 2, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 280), ==, 64 * 1024 * 1024);
    g_assert_cmpuint(qtest_readq(qts, buf + 296), ==, 64 * 1024 * 1024);
    g_assert_cmpint(femu_format(&c, 0xffffffff, 0, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_sanitize(&c, 2), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 3, 1, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 3);
    femu_disable(&c);
    guest_free(alloc, buf);
    qpci_unplug_acpi_device_test(qts, "ns-test", 4);
}

void femu_test_namespace_capacity(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    uint32_t nsid;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 3, 1, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 26), ==, 1);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 3);
    g_assert_cmpint(femu_format(&c, 1, 0, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 6);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_namespace_identity(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint8_t before[4096];
    uint8_t after[4096];
    uint8_t uuid[4096];
    uint8_t replaced[4096];
    uint8_t created[4096];
    uint16_t cntlid;
    uint32_t nsid;
    int i;
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, before, sizeof(before));
    cntlid = qtest_readw(qts, buf + 78);
    g_assert_cmpint(femu_identify(&c, 1, 3, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, uuid, sizeof(uuid));
    g_assert_cmpint(femu_identify(&c, 2, 3, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, replaced, sizeof(replaced));
    g_assert_cmpint(femu_ns_delete(&c, 2), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 2);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, after, sizeof(after));
    g_assert_cmpmem(before + 4, 20, after + 4, 20);
    g_assert_cmpmem(before + 24, 40, after + 24, 40);
    g_assert_cmpmem(before + 768, 256, after + 768, 256);
    g_assert_cmpint(femu_identify(&c, 1, 3, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, after, sizeof(after));
    g_assert_cmpmem(uuid, sizeof(uuid), after, sizeof(after));
    for (i = 0; i < 2; i++) {
        g_assert_cmpint(femu_ns_attach(&c, buf, nsid, cntlid, true), ==,
                       NVME_SUCCESS);
        g_assert_cmpint(femu_identify(&c, nsid, 3, 0, buf), ==, NVME_SUCCESS);
        qtest_memread(qts, buf, created, sizeof(created));
        g_assert_cmpint(memcmp(replaced + 4, created + 4, 16), !=, 0);
        g_assert_cmpint(femu_ns_attach(&c, buf, nsid, cntlid, false), ==,
                       NVME_SUCCESS);
        femu_disable(&c);
        femu_enable(&c, &femu->dev, alloc);
        g_assert_cmpint(femu_ns_attach(&c, buf, nsid, cntlid, true), ==,
                       NVME_SUCCESS);
        g_assert_cmpint(femu_identify(&c, nsid, 3, 0, buf), ==, NVME_SUCCESS);
        qtest_memread(qts, buf, after, sizeof(after));
        g_assert_cmpmem(created, sizeof(created), after, sizeof(after));
        femu_disable(&c);
        femu_enable(&c, &femu->dev, alloc);
        g_assert_cmpint(femu_identify(&c, nsid, 3, 0, buf), ==, NVME_SUCCESS);
        qtest_memread(qts, buf, after, sizeof(after));
        g_assert_cmpmem(created, sizeof(created), after, sizeof(after));
        memcpy(replaced, created, sizeof(replaced));
        g_assert_cmpint(femu_ns_delete(&c, nsid), ==, NVME_SUCCESS);
        g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
        g_assert_cmpuint(nsid, ==, 2);
    }
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_namespace_allocated(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_ns_make_sparse(&c, buf);
    g_assert_cmpint(femu_identify(&c, 0, 0x10, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, 256);
    g_assert_cmpuint(qtest_readl(qts, buf + 8), ==, 0);
    g_assert_cmpint(femu_identify(&c, 1, 0x11, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), >, 0);
    g_assert_cmpint(femu_identify(&c, 2, 0x11, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 0);
    g_assert_cmpint(femu_identify(&c, 0, 0x1a, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, 256);
    g_assert_cmpint(femu_identify(&c, 0, 7, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 256);
    g_assert_cmpint(FEMU_SC(femu_identify(&c, 1, 0x1b,
                                         FEMU_CSI_ZONED << 24,
                                         buf)), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(femu_identify(&c, 1, 5, FEMU_CSI_ZONED << 24, buf), ==,
                   NVME_SUCCESS);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_namespace_sparse(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint32_t result;
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_ns_make_sparse(&c, buf);
    femu_create_io_queues(&c);
    g_assert_cmpint(femu_identify(&c, 0, 2, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 256);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, 0);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 0);
    g_assert_cmpint(femu_identify(&c, 2, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 0);
    g_assert_cmpint(femu_identify(&c, 256, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), >, 0);
    cmd.opcode = NVME_CMD_READ;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.nsid = cpu_to_le32(1);
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                   NVME_INVALID_FIELD);
    cmd.nsid = cpu_to_le32(2);
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                   NVME_INVALID_FIELD);
    cmd.nsid = cpu_to_le32(256);
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_set_feature(&c, NVME_ERROR_RECOVERY, false,
                                     0xffffffff, 7, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_get_feature(&c, NVME_ERROR_RECOVERY, 0, 256, 0,
                                     &result), ==, NVME_SUCCESS);
    g_assert_cmpuint(result, ==, 7);
    g_assert_cmpint(femu_format(&c, 0xffffffff, 1, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_sanitize(&c, 2), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 2, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 256);
    femu_disable(&c);
    guest_free(alloc, buf);
    qpci_unplug_acpi_device_test(qts, "ns-test", 4);
}

/*
 * Persistent Event log (Base 2.3, 5.2.12.1.14): advertised in LPA, PELS and
 * the supported pages; each action's rules for the reporting context; the
 * context is a snapshot, newest event first; Reporting Context Information
 * says whether one existed before the command; a Controller Level Reset
 * releases the context and is itself an event.
 */
void femu_test_pel(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t mem, buf, ts;
    uint8_t sn[20], hdr_sn[20];
    uint32_t tnev;
    uint16_t gnum;

    femu_enable(&c, &femu->dev, alloc);
    mem = guest_alloc(alloc, 3 * 4096);
    buf = (mem + 4095) & ~4095ULL;
    ts = buf + 8192;

    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 261) & (1 << 4), !=, 0);
    g_assert_cmpuint(qtest_readl(qts, buf + 352), ==, 1);
    qtest_memread(qts, buf + 4, sn, sizeof(sn));
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, 0x00, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 4 * FEMU_LOG_PEL), ==,
                     1 | 1 << 16);

    g_assert_cmpint(femu_get_log(&c, 2, buf, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 112), ==, 0);

    /* no context yet: reading needs one */
    g_assert_cmpint(femu_pel(&c, 0, buf, 4096, 0), ==, FEMU_CMD_SEQ_ERROR);

    /* power on logged a reset event, then a SMART snapshot after it */
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 44), ==, 1);
    g_assert_cmpint(qtest_readb(qts, buf), ==, FEMU_LOG_PEL);
    tnev = qtest_readl(qts, buf + 4);
    g_assert_cmpuint(tnev, >=, 2);
    g_assert_cmpuint(qtest_readq(qts, buf + 8), >, 512);
    g_assert_cmpint(qtest_readb(qts, buf + 16), ==, 3);
    g_assert_cmpint(qtest_readw(qts, buf + 18), ==, 512 - 20);
    qtest_memread(qts, buf + 56, hdr_sn, sizeof(hdr_sn));
    g_assert_cmpint(memcmp(hdr_sn, sn, sizeof(sn)), ==, 0);
    gnum = qtest_readw(qts, buf + 372);
    g_assert_cmpuint(qtest_readl(qts, buf + 374), ==, 0);   /* new context */
    /* Change Namespace support follows the namespace management opt-in. */
    g_assert_cmpint(qtest_readb(qts, buf + 480), ==, data ? 0xfa : 0xba);
    g_assert_cmpint(qtest_readb(qts, buf + 481), ==, 0x1f);
    g_assert_cmpint(femu_pel_event(qts, buf, 0), ==, 0x01);
    g_assert_cmpint(femu_pel_event(qts, buf, 1), ==, 0x04);
    g_assert_cmpint(qtest_readb(qts, buf + 512 + 3) & 3, ==, 3);
    g_assert_cmpint(qtest_readw(qts, buf + 512 + 22), ==, 512);

    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, FEMU_CMD_SEQ_ERROR);

    /* an event logged now is kept but not in the context being read */
    qtest_writeq(qts, ts, 0x0123456789abULL);
    g_assert_cmpint(femu_timestamp(&c, true, 0, 0, ts), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pel(&c, 0, buf, 4096, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, tnev);
    g_assert_cmpuint(qtest_readl(qts, buf + 374), ==, 1 << 18 | 1 << 16);

    /* header only, with the length and offset ignored */
    qtest_memset(qts, buf, 0xff, 1024);
    g_assert_cmpint(femu_pel(&c, 3, buf, 4, 3), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, tnev);
    g_assert_cmpuint(qtest_readl(qts, buf + 374), ==, 1 << 18 | 1 << 16);
    g_assert_cmpint(qtest_readb(qts, buf + 512), ==, 0xff);

    /* but not the offset type bit, which a page without indexes refuses */
    {
        NvmeCmd cmd = { 0 };

        cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
        cmd.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(FEMU_LOG_PEL | 3 << 8 | 127 << 16);
        cmd.cdw14 = cpu_to_le32(1 << 23);
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
        cmd.cdw10 = cpu_to_le32(FEMU_LOG_PEL | 2 << 8);
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
    }

    /* release ignores them too, and releasing twice is not an error */
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 3), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 3), ==, NVME_SUCCESS);

    /* a new context reports the timestamp change, newest first */
    g_assert_cmpint(femu_pel(&c, 3, buf, 4096, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 374), ==, 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 372), ==, (uint16_t)(gnum + 1));
    g_assert_cmpint(femu_pel(&c, 0, buf, 4096, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, tnev + 1);
    g_assert_cmpint(femu_pel_event(qts, buf, 0), ==, 0x03);
    g_assert_cmpuint(qtest_readq(qts, buf + 512 + 24) & ((1ULL << 48) - 1),
                     <, 0x0123456789abULL);

    /* a reset drops the context and logs itself, then a snapshot */
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_pel(&c, 0, buf, 4096, 0), ==, FEMU_CMD_SEQ_ERROR);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, tnev + 3);
    g_assert_cmpint(femu_pel_event(qts, buf, 0), ==, 0x01);
    g_assert_cmpint(femu_pel_event(qts, buf, 1), ==, 0x04);
    g_assert_cmpint(femu_pel_event(qts, buf, 2), ==, 0x03);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);

    guest_free(alloc, mem);
    femu_disable(&c);
}

/* Successful settings, including repeats, are retained for host diagnosis. */
void femu_test_pel_set_feature(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t payload = guest_alloc(alloc, 4096);
    uint64_t e;
    uint32_t before;
    uint32_t timestamps;
    uint32_t result;
    uint8_t sent[512] = { 0 };
    uint8_t logged[512];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    before = femu_pel_count(qts, buf, 0x0b, 0);
    timestamps = femu_pel_count(qts, buf, 0x03, 0);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);
    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.cdw10 = cpu_to_le32(data ? FEMU_FEAT_HBS : 0x01);
    cmd.cdw11 = cpu_to_le32(data ? 0 : 0x12345607);
    cmd.cdw12 = cpu_to_le32(0x12345678);
    cmd.cdw13 = cpu_to_le32(0x23456789);
    cmd.cdw14 = cpu_to_le32(0x3456789a);
    cmd.cdw15 = cpu_to_le32(0x456789ab);
    if (data) {
        sent[0] = 1;
        sent[4] = 7; /* The log preserves even the ignored input bits. */
        qtest_memwrite(qts, payload, sent, sizeof(sent));
        cmd.dptr.prp1 = cpu_to_le64(payload);
    }
    for (i = 0; i < 2; i++) {
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
        g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
        g_assert_cmpint(femu_pel_count(qts, buf, 0x0b, 0), ==, before + i + 1);
        e = femu_pel_at(qts, buf, 0);
        g_assert_cmpint(qtest_readb(qts, e), ==, 0x0b);
        g_assert_cmpint(qtest_readb(qts, e + 1), ==, 1);
        g_assert_cmpuint(qtest_readw(qts, e + 22), ==, data ? 540 : 28);
        g_assert_cmphex(qtest_readl(qts, e + 24), ==,
                        6 | (data ? 512 << 16 : 0));
        qtest_memread(qts, e + 28, logged, 24);
        g_assert_cmpmem(logged, 24, &cmd.cdw10, 24);
        if (data) {
            qtest_memread(qts, e + 52, logged, sizeof(logged));
            g_assert_cmpmem(logged, sizeof(logged), sent, sizeof(sent));
        }
        g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);
    }
    /* Rejected commands and P/NR identifiers must not produce type 0Bh. */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, 0x01, true, 0, 1,
                                           &result)), !=, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 0,
                                           &result)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1,
                                           &result)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, 0x80, false, 0, 1,
                                           &result)), ==, NVME_SUCCESS);
    /* LBA Range Type is NR in the NVM Command Set */
    {
        NvmeCmd lrt = { 0 };

        qtest_memset(qts, payload, 0, 4096);
        lrt.opcode = NVME_ADM_CMD_SET_FEATURES;
        lrt.nsid = cpu_to_le32(1);
        lrt.cdw10 = cpu_to_le32(0x03);
        lrt.dptr.prp1 = cpu_to_le64(payload);
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &lrt)), ==, NVME_SUCCESS);
    }
    qtest_writeq(qts, payload, 123456);
    cmd.cdw10 = cpu_to_le32(0x0e);
    cmd.dptr.prp1 = cpu_to_le64(payload);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pel_count(qts, buf, 0x0b, 0), ==, before + 2);
    g_assert_cmpint(femu_pel_count(qts, buf, 0x03, 0), ==, timestamps + 1);
    guest_free(alloc, payload);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * The events other commands leave in the Persistent Event log: Format NVM
 * start and completion, Sanitize start and completion, a telemetry capture,
 * a media error in a completion (limited to about 10 a second of a status),
 * and a Critical Warning bit coming on, each time it comes on.
 */
static void femu_pel_file_wait(const char *path, uint32_t events,
                               uint16_t generation)
{
    int64_t until = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
    bool saved = false;

    do {
        g_autofree char *bytes = NULL;
        gsize len;

        if (g_file_get_contents(path, &bytes, &len, NULL) && len >= 64) {
            saved = ldl_le_p(bytes + 16) == events &&
                    lduw_le_p(bytes + 20) == generation;
        }
        if (saved) {
            break;
        }
        g_usleep(1000);
    } while (g_get_monotonic_time() < until);
    g_assert_true(saved);
}

void femu_test_pel_file(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    g_autofree char *dir = g_dir_make_tmp("femu-pel-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "events", NULL);
    uint64_t buf = guest_alloc(alloc, 4096);
    QPCIDevice *pdev;
    QDict *rsp;
    bool media = data != NULL;
    int run;

    for (run = 1; run <= 2; run++) {
        rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                       "'driver':'femu','id':'pel-disk','addr':'5',"
                       "'devsz_mb':64,'femu_mode':2,'oncs':134,"
                       "'multipoller_enabled':1,'pel_file':%s}}", path);
        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
        pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
        femu_enable(&c, pdev, alloc);
        g_assert_cmpint(FEMU_SC(femu_pel(&c, 0, buf, 4096, 0)), ==,
                       NVME_CMD_SEQ_ERROR);
        if (run == 1 && media) {
            FemuQueue second;
            NvmeCmd cmd = { 0 };

            femu_create_io_queues(&c);
            femu_zap_create_queue(&c, &second, 2);
            g_assert_cmpint(femu_lba_cmd(&c, NVME_CMD_WRITE_UNCOR, 0, 8),
                           ==, NVME_SUCCESS);
            cmd.opcode = NVME_CMD_READ;
            cmd.nsid = cpu_to_le32(1);
            cmd.dptr.prp1 = cpu_to_le64(buf);
            femu_submit(&c, &c.io, &cmd);
            femu_submit(&c, &second, &cmd);
            g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==,
                           FEMU_UNRECOVERED_READ | NVME_DNR);
            g_assert_cmpint(femu_complete(&c, &second, NULL, NULL), ==,
                           FEMU_UNRECOVERED_READ | NVME_DNR);
            femu_queue_free(&c, &c.io);
            femu_queue_free(&c, &second);
        } else if (run == 1) {
            g_assert_cmpint(femu_format(&c, 1, 0, 0), ==, NVME_SUCCESS);
        }
        g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readq(qts, buf + 44), ==, run);
        g_assert_cmpuint(qtest_readw(qts, buf + 372), ==, run == 1 ? 1 : 3);
        g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, run == 1 ? 4 : 8);
        g_assert_cmpint(femu_pel_count(qts, buf, media ? 0x05 : 0x07,
                                     media ? 0x0a : 0), ==, media ? 2 : 1);
        g_assert_cmpuint(qtest_readl(qts,
                         femu_pel_at(qts, buf, run == 1 ? 3 : 1) + 48),
                         ==, run);
        femu_pel_file_wait(path, run == 1 ? 4 : 8, run == 1 ? 1 : 3);
        g_assert_cmpint(femu_get_log(&c, 2, buf, 512, 0), ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readq(qts, buf + 112), ==, run);
        femu_disable(&c);
        if (run == 1) {
            femu_pel_file_wait(path, 6, 1);
            femu_enable(&c, pdev, alloc);
            g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
            g_assert_cmpuint(qtest_readq(qts, buf + 44), ==, 1);
            /* Remove with a context still established; it must not reload. */
            qpci_unplug_acpi_device_test(qts, "pel-disk", 5);
            femu_queue_free(&c, &c.admin);
        } else {
            qpci_unplug_acpi_device_test(qts, "pel-disk", 5);
        }
        g_free(pdev);
    }
    guest_free(alloc, buf);
    unlink(path);
    rmdir(dir);
}

/* Quit with the controller enabled and pollers still doing MMIO DMA. */
void femu_test_pel_file_quit(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-pel-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "events", NULL);
    uint8_t events[4096];
    uint8_t retained[4096];
    uint32_t count = 0;
    uint64_t len = 0;
    bool media = data != NULL;
    int run;

    for (run = 1; run <= 2; run++) {
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults -device femu,addr=5,devsz_mb=64,"
            "femu_mode=2,oncs=134,multipoller_enabled=1,pel_file=%s", path);
        QTestState *qts = qs->qts;
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        FemuCtrlState c = { 0 };
        uint64_t buf = guest_alloc(&qs->alloc, 4096);
        NvmeCmd cmds[FEMU_QSIZE - 1] = { 0 };
        int i;

        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        if (run == 1) {
            g_assert_cmpint(femu_lba_cmd(&c, NVME_CMD_WRITE_UNCOR, 0, 8),
                           ==, NVME_SUCCESS);
            for (i = 0; i < 2; i++) {
                g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 0, buf), ==,
                               FEMU_UNRECOVERED_READ | NVME_DNR);
            }
        }
        g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readq(qts, buf + 44), ==, run);
        g_assert_cmpint(femu_pel_count(qts, buf, 0x05, 0x0a), >=, 2);
        if (run == 1) {
            count = qtest_readl(qts, buf + 4);
            len = qtest_readq(qts, buf + 8) - 512;
            g_assert_cmpuint(len, <=, sizeof(events));
            qtest_memread(qts, buf + 512, events, len);
        } else {
            uint32_t added = qtest_readl(qts, buf + 4) - count;

            g_assert_cmpuint(added, >=, 2);
            if (!media) {
                g_assert_cmpuint(added, ==, 2);
            }
            qtest_memread(qts, femu_pel_at(qts, buf, added), retained, len);
            g_assert_cmpmem(retained, len, events, len);
        }

        /* Race quit with MMIO DMA or more media-error completions. */
        for (i = 0; i < ARRAY_SIZE(cmds); i++) {
            cmds[i].opcode = media ? NVME_CMD_READ : NVME_CMD_WRITE;
            cmds[i].cid = cpu_to_le16(c.cid++);
            cmds[i].nsid = cpu_to_le32(1);
            cmds[i].dptr.prp1 = cpu_to_le64(media ? buf : 0xfed00000);
            cmds[i].cdw10 = cpu_to_le32(media ? 0 : 8);
            cmds[i].cdw12 = cpu_to_le32(7);
            qtest_memwrite(qts, c.io.sq_addr +
                           c.io.sq_tail * sizeof(NvmeCmd),
                           &cmds[i], sizeof(cmds[i]));
            c.io.sq_tail = (c.io.sq_tail + 1) % FEMU_QSIZE;
        }
        qpci_io_writel(pdev, c.bar, femu_sq_doorbell(&c, c.io.qid),
                      c.io.sq_tail);
        qtest_qmp_send(qts, "{'execute':'quit'}");
        /* libqtest kills a hung child after 30 seconds and fails its status. */
        qtest_set_expected_status(qts, 0);
        qtest_wait_qemu(qts);
        femu_queue_free(&c, &c.io);
        femu_queue_free(&c, &c.admin);
        guest_free(&qs->alloc, buf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }
    unlink(path);
    rmdir(dir);
}

/*
 * io_trace on a NoSSD device: two writes and a read, then quit. The file
 * holds the header and one line per I/O command, in order, with the
 * opcode, the range and status 0; the admin commands are not in it. A
 * second device cannot take the file: the first one traces to it.
 */
static void check_io_trace(bool extended)
{
    g_autofree char *dir = g_dir_make_tmp("femu-iotrace-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "trace.csv", NULL);
    g_autofree char *text = NULL;
    g_auto(GStrv) lines = NULL;
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=pd,addr=5,devsz_mb=16,"
        "femu_mode=2,io_trace=%s%s", path,
        extended ? ",io_trace_extended=on,io_trace_fua=on,oncs=0x1f" : "");
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    QDict *rsp;

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 16, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 16, buf)), ==,
                    NVME_SUCCESS);
    if (extended) {
        NvmeRwCmd rw = {
            .opcode = NVME_CMD_WRITE_ZEROES,
            .nsid = cpu_to_le32(1),
            .slba = cpu_to_le64(24),
            .nlb = cpu_to_le16(7),
            .control = cpu_to_le16((1U << 9) | NVME_RW_FUA), /* DEAC + FUA */
        };

        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'pe','addr':'6','devsz_mb':16,"
                    "'io_trace':%s}}", path);
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "io_trace of a device"));
    qobject_unref(rsp);
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_qmp_send(qts, "{'execute':'quit'}");
    qtest_set_expected_status(qts, 0);
    qtest_wait_qemu(qts);
    qtest_pc_shutdown(qs);

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    lines = g_strsplit(text, "\n", 0);
    for (int i = 0; lines[i]; i++) {
        g_test_message("io_trace: %s", lines[i]);
    }
    g_assert_cmpuint(g_strv_length(lines), ==, extended ? 6 : 5);
    g_assert_cmpstr(lines[0], ==, extended ?
                    "t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,"
                    "slba,nlb,status,dspec,fua,deac" :
                    "t_submit_ns,t_cqe_ns,sqid,cid,nsid,opcode,slba,nlb,status");
    for (int i = 1; i <= (extended ? 4 : 3); i++) {
        g_auto(GStrv) f = g_strsplit(lines[i], ",", 0);
        static const char *const want[5][3] = {
            { NULL }, { "0x01", "0", "8" }, { "0x01", "16", "8" },
            { "0x02", "16", "8" }, { "0x08", "24", "8" },
        };

        g_assert_cmpuint(g_strv_length(f), ==, extended ? 12 : 9);
        if (extended) {
            g_assert_cmpstr(f[10], ==, i == 4 ? "1" : "0");
            g_assert_cmpstr(f[11], ==, i == 4 ? "1" : "0");
        }
        g_assert_cmpuint(g_ascii_strtoull(f[1], NULL, 10), >=,
                         g_ascii_strtoull(f[0], NULL, 10));
        g_assert_cmpstr(f[2], ==, "1");
        g_assert_cmpstr(f[4], ==, "1");
        g_assert_cmpstr(f[5], ==, want[i][0]);
        g_assert_cmpstr(f[6], ==, want[i][1]);
        g_assert_cmpstr(f[7], ==, want[i][2]);
        g_assert_cmpstr(f[8], ==, "0x0");
    }
    unlink(path);
    rmdir(dir);
}

void femu_test_io_trace(void *obj, void *data, QGuestAllocator *alloc)
{
    check_io_trace(false);
    check_io_trace(true);
}

/* Set Features 01h, Arbitration */
static void femu_set_arbitration(FemuCtrlState *c, uint32_t arb)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.cdw10 = cpu_to_le32(NVME_ARBITRATION);
    cmd.cdw11 = cpu_to_le32(arb);
    g_assert_cmpint(femu_admin(c, &cmd), ==, NVME_SUCCESS);
}

typedef struct FemuTraceRow {
    uint64_t t_submit;
    int row;        /* the completion order breaks a tie */
    int sqid;
} FemuTraceRow;

static int femu_trace_row_cmp(const void *a, const void *b)
{
    const FemuTraceRow *x = a;
    const FemuTraceRow *y = b;

    if (x->t_submit != y->t_submit) {
        return x->t_submit < y->t_submit ? -1 : 1;
    }
    return x->row - y->row;
}

#define FEMU_ARB_DEPTH  8

/*
 * The Arbitration Burst (AB) of feature 01h, on one poller and two
 * submission queues of 8 reads each. The fetch is held while both are
 * filled, then let go. io_trace stamps t_submit_ns at the fetch, so the
 * rows sorted by it give the fetch order. AB 0 takes one command of a
 * queue and moves on, AB 1 two; the reset value, AB 7, empties queue 1
 * first. 8 commands cannot tell AB 7 from a limit of 8 or more.
 */
void femu_test_arb_burst(void *obj, void *data, QGuestAllocator *alloc)
{
    static const struct {
        uint32_t arb;
        const char *order;
    } pass[] = {
        { 0, "1111111122222222" },          /* the reset value, not set */
        { FEMU_ARB_DEFAULT & ~7u, "1212121212121212" },
        { (FEMU_ARB_DEFAULT & ~7u) | 1, "1122112211221122" },
        { FEMU_ARB_DEFAULT, "1111111122222222" },
    };
    g_autofree char *dir = g_dir_make_tmp("femu-arb-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "trace.csv", NULL);
    g_autofree char *text = NULL;
    g_auto(GStrv) lines = NULL;
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=arb,addr=5,devsz_mb=16,"
        "femu_mode=2,io_trace=%s", path);
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    FemuQueue q[2];
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    int row = 1;

    femu_enable(&c, pdev, &qs->alloc);
    for (int i = 0; i < 2; i++) {
        femu_burst_queue(&c, &q[i], i + 1);
    }
    for (size_t p = 0; p < ARRAY_SIZE(pass); p++) {
        if (pass[p].arb) {
            femu_set_arbitration(&c, pass[p].arb);
        }
        femu_fetch_hold(qts, "arb", 1);
        for (int i = 0; i < 2; i++) {
            for (int k = 0; k < FEMU_ARB_DEPTH; k++) {
                NvmeRwCmd rw = { 0 };

                rw.opcode = NVME_CMD_READ;
                rw.cid = cpu_to_le16(c.cid++);
                rw.nsid = cpu_to_le32(1);
                rw.dptr.prp1 = cpu_to_le64(buf);
                rw.slba = cpu_to_le64(k);
                qtest_memwrite(qts, q[i].sq_addr +
                               q[i].sq_tail * sizeof(NvmeCmd), &rw,
                               sizeof(rw));
                q[i].sq_tail = (q[i].sq_tail + 1) % FEMU_QSIZE;
            }
            qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, q[i].qid),
                           q[i].sq_tail);
        }
        femu_fetch_hold(qts, "arb", 0);
        for (int i = 0; i < 2; i++) {
            for (int k = 0; k < FEMU_ARB_DEPTH; k++) {
                uint16_t cid;

                g_assert_cmpint(FEMU_SC(femu_complete(&c, &q[i], &cid,
                                                      NULL)),
                                ==, NVME_SUCCESS);
            }
        }
    }
    for (int i = 0; i < 2; i++) {
        femu_queue_free(&c, &q[i]);
    }
    femu_disable(&c);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_qmp_send(qts, "{'execute':'quit'}");
    qtest_set_expected_status(qts, 0);
    qtest_wait_qemu(qts);
    qtest_pc_shutdown(qs);

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    lines = g_strsplit(text, "\n", 0);
    for (size_t p = 0; p < ARRAY_SIZE(pass); p++) {
        FemuTraceRow r[2 * FEMU_ARB_DEPTH];
        char got[2 * FEMU_ARB_DEPTH + 1];

        for (int k = 0; k < 2 * FEMU_ARB_DEPTH; k++, row++) {
            g_auto(GStrv) f = NULL;

            g_assert_nonnull(lines[row]);
            f = g_strsplit(lines[row], ",", 0);
            g_assert_cmpuint(g_strv_length(f), ==, 9);
            r[k].t_submit = g_ascii_strtoull(f[0], NULL, 10);
            r[k].sqid = atoi(f[2]);
            r[k].row = row;
        }
        qsort(r, 2 * FEMU_ARB_DEPTH, sizeof(r[0]), femu_trace_row_cmp);
        for (int k = 0; k < 2 * FEMU_ARB_DEPTH; k++) {
            got[k] = '0' + r[k].sqid;
        }
        got[2 * FEMU_ARB_DEPTH] = 0;
        g_test_message("arb 0x%08x: fetch order %s", pass[p].arb, got);
        g_assert_cmpstr(got, ==, pass[p].order);
    }
    unlink(path);
    rmdir(dir);
}

/* an I/O queue pair @qid whose submission queue has priority @prio */
static void femu_prio_queue(FemuCtrlState *c, FemuQueue *q, uint16_t qid,
                            uint8_t prio)
{
    NvmeCmd cmd = { 0 };

    femu_queue_init(c, q, qid);
    cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
    cmd.dptr.prp1 = cpu_to_le64(q->cq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | qid);
    cmd.cdw11 = cpu_to_le32(NVME_CQ_PC);
    g_assert_cmpint(femu_admin(c, &cmd), ==, NVME_SUCCESS);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_SQ;
    cmd.dptr.prp1 = cpu_to_le64(q->sq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | qid);
    cmd.cdw11 = cpu_to_le32((qid << 16) | (prio << 1) | NVME_SQ_PC);
    g_assert_cmpint(femu_admin(c, &cmd), ==, NVME_SUCCESS);
}

/* Allow a full initial burst, even on hosts that start with less credit. */
static void femu_rate_run(void *obj, void *data, QGuestAllocator *alloc,
                          bool wrr)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    FemuQueue q[4];
    uint64_t buf[4];
    /* The mixed case shares both budgets across two readers and writers. */
    int queues = data ? 2 : 4;
    int64_t minimum = data ? GPOINTER_TO_INT(data) : 15 * 10000;
    int64_t start;

    if (wrr) {
        c.pdev = &femu->dev;
        c.alloc = alloc;
        femu_queue_init(&c, &c.admin, 0);
        femu_enable_cc(&c, c.pdev, alloc,
                       (6 << 16) | (4 << 20) | (1 << 11) | 1);
        femu_set_arbitration(&c, FEMU_ARB(3, 1, 0, 0));
    } else {
        femu_enable(&c, &femu->dev, alloc);
    }
    for (int i = 0; i < queues; i++) {
        NvmeCmd cmd = { 0 };

        if (wrr) {
            /* One SQ per class with gaps across bitmap words. */
            femu_prio_queue(&c, &q[i], 1 + 40 * i, i);
        } else {
            femu_zap_create_queue(&c, &q[i], i + 1);
        }
        buf[i] = guest_alloc(alloc, 4096);
        cmd.opcode = i % 2 ? NVME_CMD_WRITE : NVME_CMD_READ;
        cmd.nsid = cpu_to_le32(i % 2 + 1);
        cmd.dptr.prp1 = cpu_to_le64(buf[i]);
        cmd.cdw12 = cpu_to_le32(7);
        for (int j = 0; j < 8; j++) {
            femu_zap_queue(&c, &q[i], &cmd);
        }
    }
    start = g_get_monotonic_time();
    for (int i = 0; i < queues; i++) {
        femu_zap_ring(&c, &q[i]);
    }
    for (int i = 0; i < queues; i++) {
        for (int j = 0; j < 8; j++) {
            g_assert_cmpint(femu_zap_complete(&c, &q[i], NULL), ==,
                            NVME_SUCCESS);
        }
    }
    g_assert_cmpint(g_get_monotonic_time() - start, >=, minimum);
    for (int i = 0; i < queues; i++) {
        guest_free(alloc, buf[i]);
        femu_queue_free(&c, &q[i]);
    }
    femu_disable(&c);
}

void femu_test_rate_limit(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_rate_run(obj, data, alloc, false);
}

void femu_test_rate_wrr(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_rate_run(obj, NULL, alloc, true);
}

/* queue @nr reads in @q and ring its doorbell */
static void femu_queue_reads(FemuCtrlState *c, FemuQueue *q, int nr,
                             uint64_t buf)
{
    for (int k = 0; k < nr; k++) {
        NvmeRwCmd rw = { 0 };

        rw.opcode = NVME_CMD_READ;
        rw.cid = cpu_to_le16(c->cid++);
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.slba = cpu_to_le64(k);
        qtest_memwrite(c->pdev->bus->qts,
                       q->sq_addr + q->sq_tail * sizeof(NvmeCmd), &rw,
                       sizeof(rw));
        q->sq_tail = (q->sq_tail + 1) % FEMU_QSIZE;
    }
    qpci_io_writel(c->pdev, c->bar, femu_sq_doorbell(c, q->qid), q->sq_tail);
}

/* the sqid of each traced command of @path, in fetch order */
static char *femu_fetch_order(const char *path)
{
    g_autofree char *text = NULL;
    g_auto(GStrv) lines = NULL;
    g_autofree FemuTraceRow *r = NULL;
    char *got;
    guint nr;

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    lines = g_strsplit(text, "\n", 0);
    nr = g_strv_length(lines);
    g_assert_cmpuint(nr, >, 2);
    nr -= 2;                            /* the header and the last "" */
    r = g_new0(FemuTraceRow, nr);
    for (guint k = 0; k < nr; k++) {
        g_auto(GStrv) f = g_strsplit(lines[k + 1], ",", 0);

        g_assert_cmpuint(g_strv_length(f), ==, 9);
        r[k].t_submit = g_ascii_strtoull(f[0], NULL, 10);
        r[k].sqid = atoi(f[2]);
        r[k].row = k;
    }
    qsort(r, nr, sizeof(r[0]), femu_trace_row_cmp);
    got = g_malloc0(nr + 1);
    for (guint k = 0; k < nr; k++) {
        got[k] = '0' + r[k].sqid;
    }
    return got;
}

/*
 * One poller, NoSSD, io_trace. The fetch is held while every queue is
 * filled, then let go; the trace sorted by fetch time gives the order.
 */
void femu_test_wrr(void *obj, void *data, QGuestAllocator *alloc)
{
    const FemuWrrCase *t = data;
    g_autofree char *dir = g_dir_make_tmp("femu-wrr-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "trace.csv", NULL);
    g_autofree char *got = NULL;
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=arb,addr=5,devsz_mb=16,"
        "femu_mode=2,io_trace=%s%s", path, t->opts);
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    FemuQueue q[4];
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    c.pdev = pdev;
    c.alloc = &qs->alloc;
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_cc(&c, pdev, &qs->alloc,
                   (6 << 16) | (4 << 20) | (t->cc_ams << 11) | 1);
    femu_set_arbitration(&c, t->arb);
    for (int i = 0; i < t->nr; i++) {
        femu_prio_queue(&c, &q[i], i + 1, t->prio[i]);
    }
    femu_fetch_hold(qts, "arb", 1);
    for (int i = 0; i < t->nr; i++) {
        femu_queue_reads(&c, &q[i], t->depth[i], buf);
    }
    femu_fetch_hold(qts, "arb", 0);
    for (int i = 0; i < t->nr; i++) {
        for (int k = 0; k < t->depth[i]; k++) {
            uint16_t cid;

            g_assert_cmpint(FEMU_SC(femu_complete(&c, &q[i], &cid, NULL)),
                            ==, NVME_SUCCESS);
        }
        femu_queue_free(&c, &q[i]);
    }
    femu_disable(&c);
    g_free(pdev);
    qtest_qmp_send(qts, "{'execute':'quit'}");
    qtest_set_expected_status(qts, 0);
    qtest_wait_qemu(qts);
    qtest_pc_shutdown(qs);

    got = femu_fetch_order(path);
    g_test_message("wrr: fetch order %s", got);
    g_assert_cmpstr(got, ==, t->order);
    unlink(path);
    rmdir(dir);
}

/*
 * wrr off: CC.AMS 001b fails the start (CSTS.CFS). wrr on needs one
 * poller, so realize refuses it with a poller per queue.
 */
void femu_test_wrr_refused(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    QDict *rsp;

    c.pdev = &femu->dev;
    c.alloc = alloc;
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_start(&c, &femu->dev, alloc,
                      (6 << 16) | (4 << 20) | (1 << 11) | 1);
    g_assert_cmpint(qpci_io_readl(c.pdev, c.bar, 0x1c) &
                    (NVME_CSTS_READY | NVME_CSTS_FAILED), ==,
                    NVME_CSTS_FAILED);
    g_assert_cmpint((qpci_io_readq(c.pdev, c.bar, 0) >> 17) & 3, ==, 0);
    femu_disable(&c);
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'wr2','addr':'6','devsz_mb':16,"
                    "'femu_mode':2,'wrr':true,'multipoller_enabled':1}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "wrr needs one poller"));
    qobject_unref(rsp);
}

/*
 * A blocked urgent queue does not keep the grant. Urgent SQ 2 fills its
 * completion queue (15 entries, never read), then gets 4 more commands
 * while low SQ 1 gets 8. The low queue runs; once the host reads the
 * completion queue, the urgent commands run with no new doorbell.
 */
void femu_test_wrr_blocked(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-wrr-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "trace.csv", NULL);
    g_autofree char *got = NULL;
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=arb,addr=5,devsz_mb=16,"
        "femu_mode=2,wrr=on,io_trace=%s", path);
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    FemuQueue q[2];
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    int waited = 0;

    c.pdev = pdev;
    c.alloc = &qs->alloc;
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_cc(&c, pdev, &qs->alloc,
                   (6 << 16) | (4 << 20) | (1 << 11) | 1);
    femu_set_arbitration(&c, FEMU_ARB(31, 15, 7, 0));
    femu_prio_queue(&c, &q[0], 1, 3);
    femu_prio_queue(&c, &q[1], 2, 0);
    femu_queue_reads(&c, &q[1], FEMU_QSIZE - 1, buf);
    /* wait until the 15th completion is posted: the queue is full */
    while (!(qtest_readw(qts, q[1].cq_addr + (FEMU_QSIZE - 2) *
                         sizeof(NvmeCqe) + 14) & 1)) {
        g_assert_cmpint(waited++, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }
    femu_fetch_hold(qts, "arb", 1);
    femu_queue_reads(&c, &q[1], 4, buf);
    femu_queue_reads(&c, &q[0], 8, buf);
    femu_fetch_hold(qts, "arb", 0);
    for (int k = 0; k < 8; k++) {
        uint16_t cid;

        g_assert_cmpint(FEMU_SC(femu_complete(&c, &q[0], &cid, NULL)), ==,
                        NVME_SUCCESS);
    }
    for (int k = 0; k < FEMU_QSIZE - 1 + 4; k++) {
        uint16_t cid;

        g_assert_cmpint(FEMU_SC(femu_complete(&c, &q[1], &cid, NULL)), ==,
                        NVME_SUCCESS);
    }
    for (int i = 0; i < 2; i++) {
        femu_queue_free(&c, &q[i]);
    }
    femu_disable(&c);
    g_free(pdev);
    qtest_qmp_send(qts, "{'execute':'quit'}");
    qtest_set_expected_status(qts, 0);
    qtest_wait_qemu(qts);
    qtest_pc_shutdown(qs);

    got = femu_fetch_order(path);
    g_test_message("wrr-blocked: fetch order %s", got);
    g_assert_cmpstr(got, ==, "222222222222222" "11111111" "2222");
    unlink(path);
    rmdir(dir);
}

/* the time of event 0 of a device realized with events_file @path */
static int64_t femu_events_seed_time(const char *path)
{
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
        "femu_mode=1,ana=on,events_file=%s", path);
    QDict *rsp;
    QDict *r = femu_events_q(qs->qts, "ev", &rsp);
    QDict *e = qobject_to(QDict, qlist_peek(qdict_get_qlist(r, "events")));
    int64_t t = qdict_get_int(e, "time-ms");

    qobject_unref(rsp);
    qtest_pc_shutdown(qs);
    return t;
}

/*
 * A seeded window draws one time, the same for the same file and seed,
 * and the one splitmix64 gives.
 */
void femu_test_events_seed(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-events-XXXXXX", NULL);
    g_autofree char *path = femu_events_file(dir, "100+1000~42 ana=1:2\n");
    int64_t a = femu_events_seed_time(path);
    int64_t b = femu_events_seed_time(path);

    g_test_message("seeded time %" PRId64 " ms", a);
    /* splitmix64 seeded with 42 gives 13679457532755275413, 413 mod 1000 */
    g_assert_cmpint(a, ==, 513);
    g_assert_cmpint(a, ==, b);
    unlink(path);
    rmdir(dir);
}

/*
 * precon_fill_pct: device pre preconditions at realize, device ref takes
 * the same page writes from the host, through the timed path. The FTL
 * state hashes (x-ftl-state) must agree field by field, and so must the
 * counter changes of the same follow-up writes on both.
 */
#define FEMU_PRECON_GEOM \
    "devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16," \
    "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=2"
/* logical pages of FEMU_PRECON_GEOM, 4 KiB each */
#define FEMU_PRECON_PAGES   1024
#define FEMU_PRECON_FOLLOW  2048

static const char *const femu_precon_fields[] = {
    "map", "page", "block", "line", "pointer", "misc",
};

static gchar **femu_precon_state(QTestState *qts, const char *id)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':'x-ftl-state'}}", path);
    gchar **v;

    g_assert_true(qdict_haskey(rsp, "return"));
    v = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    g_assert_cmpuint(g_strv_length(v), ==, 6);
    qobject_unref(rsp);
    return v;
}

/* the fields where the states of ref and pre differ */
static int femu_precon_diff(QTestState *qts, const char *when)
{
    g_auto(GStrv) r = femu_precon_state(qts, "ref");
    g_auto(GStrv) p = femu_precon_state(qts, "pre");
    int diff = 0;

    for (int i = 0; i < 6; i++) {
        if (strcmp(r[i], p[i])) {
            g_test_message("precon %s: %s differs: ref %s pre %s", when,
                           femu_precon_fields[i], r[i], p[i]);
            diff++;
        }
    }
    return diff;
}

/* the page counters of the WAF, and block erases, of device @id */
#define FEMU_PRECON_CTRS 7
static const char *const femu_precon_ctr_names[FEMU_PRECON_CTRS] = {
    "host-write-pages", "nand-write-pages", "gc-write-pages",
    "map-write-pages", "pad-write-pages", "parity-write-pages",
    "block-erases",
};

static void femu_precon_ctrs(QTestState *qts, const char *id,
                             uint64_t v[FEMU_PRECON_CTRS], QDict **pc,
                             double *waf)
{
    g_autofree char *args = g_strdup_printf(
        "'path':'/machine/peripheral/%s'", id);
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, args, &rsp);
    QDict *ctr = qdict_get_qdict(ns, "counters");

    for (int i = 0; i < FEMU_PRECON_CTRS; i++) {
        /* map, pad and parity are absent where the device has none */
        v[i] = qdict_get_try_int(ctr, femu_precon_ctr_names[i], 0);
    }
    if (waf) {
        *waf = qdict_haskey(ctr, "waf") ? qdict_get_double(ctr, "waf") : 0;
    }
    if (pc) {
        *pc = qdict_haskey(ns, "precondition") ?
              qdict_get_qdict(ns, "precondition") : NULL;
        if (*pc) {
            qobject_ref(*pc);
        }
    }
    qobject_unref(rsp);
}

/* the same random page writes on the device of @c */
static void femu_precon_follow(FemuCtrlState *c, uint64_t buf)
{
    uint64_t s = 5;

    for (int i = 0; i < FEMU_PRECON_FOLLOW; i++) {
        uint64_t lpn = precon_scale(precon_rand_next(&s), FEMU_PRECON_PAGES);

        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
}

void femu_test_precon(void *obj, void *data, QGuestAllocator *alloc)
{
    const FemuPreconCase *k = data;
    const char *pat = k->hotcold ? "hotcold" : (k->seq ? "seq" : "rand");
    const char *fill_pat = k->permuted_fill ? "permuted" : "seq";
    g_autofree char *hc_opts = k->hotcold ?
        g_strdup_printf(",precon_hot_pct=%u,precon_hot_write_pct=%u",
                        k->hot_pct, k->hot_write_pct) : g_strdup("");
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-device femu,id=ref,addr=5," FEMU_PRECON_GEOM "%s "
        "-device femu,id=pre,addr=6," FEMU_PRECON_GEOM "%s,"
        "precon_fill_pct=%u,precon_fill_pattern=%s,precon_overwrite_pct=%u,"
        "precon_pattern=%s%s,precon_seed=%" PRIu64 "%s",
        k->opts, k->opts, k->fill, fill_pat, k->overwrite, pat, hc_opts,
        k->seed, k->brk ? ",x-precon-break=1" : "");
    QTestState *qts = qs->qts;
    QPCIDevice *rdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(6, 0));
    FemuCtrlState rc = { 0 };
    FemuCtrlState pc = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
    uint64_t r0[FEMU_PRECON_CTRS];
    uint64_t r1[FEMU_PRECON_CTRS];
    uint64_t p0[FEMU_PRECON_CTRS];
    uint64_t p1[FEMU_PRECON_CTRS];
    QDict *info;
    double waf;
    PreconPlan plan;
    uint64_t lpn;
    uint64_t skip;

    qtest_memset(qts, buf, 0, FEMU_DATA_SIZE);
    /* query-femu answers only for an enabled controller */
    femu_enable(&rc, rdev, &qs->alloc);
    femu_create_io_queues(&rc);
    femu_enable(&pc, pdev, &qs->alloc);
    femu_create_io_queues(&pc);
    precon_plan_init_ex(&plan, FEMU_PRECON_PAGES, k->fill, k->overwrite,
                        k->permuted_fill ? PRECON_FILL_PERMUTED :
                                           PRECON_FILL_SEQ,
                        k->hotcold ? PRECON_PAT_HOTCOLD :
                                     (k->seq ? PRECON_PAT_SEQ :
                                               PRECON_PAT_RAND),
                        k->hot_pct, k->hot_write_pct, k->seed);
    skip = k->short_ref ? 1 : 0;
    while (precon_plan_total(&plan) - plan.done > skip &&
           precon_plan_next(&plan, &lpn)) {
        g_assert_cmpint(FEMU_SC(femu_rw(&rc, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    if (k->flush) {
        g_assert_cmpint(FEMU_SC(femu_rw(&rc, NVME_CMD_FLUSH, 0, buf)), ==,
                        NVME_SUCCESS);
    }

    if (k->brk) {
        /* the control took out passes that would have run */
        QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                               "'path':'/machine/peripheral/pre',"
                               "'property':'x-precon-break'}}");

        g_test_message("precon control: %" PRId64 " passes taken out",
                       qdict_get_int(rsp, "return") - 1);
        g_assert_cmpint(qdict_get_int(rsp, "return"), >, 1);
        qobject_unref(rsp);
    }
    if (k->brk || k->short_ref) {
        /* the control: the check sees the wrong state */
        g_assert_cmpint(femu_precon_diff(qts, "control"), >, 0);
        goto out;
    }
    g_assert_cmpint(femu_precon_diff(qts, "after the fill"), ==, 0);

    /* pre counts no host traffic, keeps the wear, reports the run */
    femu_precon_ctrs(qts, "ref", r0, &info, &waf);
    g_assert_null(info);
    femu_precon_ctrs(qts, "pre", p0, &info, NULL);
    g_assert_nonnull(info);
    for (int i = 0; i < FEMU_PRECON_CTRS - 1; i++) {
        g_assert_cmpuint(p0[i], ==, 0);
    }
    g_assert_cmpuint(p0[6], ==, r0[6]);
    g_assert_cmpuint(r0[6], >, 0);
    g_assert_cmpuint(qdict_get_int(info, "fill-pages"), ==, plan.fill);
    g_assert_cmpuint(qdict_get_int(info, "overwrite-pages"), ==,
                     plan.overwrite);
    g_assert_cmpuint(plan.fill + plan.overwrite, ==, r0[0]);
    g_assert_cmpuint(qdict_get_int(info, "nand-write-pages"), ==, r0[1]);
    g_assert_cmpuint(qdict_get_int(info, "gc-write-pages"), ==, r0[2]);
    g_assert_cmpuint(qdict_get_int(info, "map-write-pages"), ==, r0[3]);
    g_assert_cmpuint(qdict_get_int(info, "pad-write-pages"), ==, r0[4]);
    g_assert_cmpuint(qdict_get_int(info, "parity-write-pages"), ==, r0[5]);
    g_assert_cmpuint(qdict_get_int(info, "block-erases"), ==, r0[6]);
    g_assert_cmpuint(r0[2], >, 0);
    g_assert_cmpfloat_with_epsilon(qdict_get_double(info, "waf"), waf,
                                   0.000001);
    {
        QDict *srsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                                "'path':'/machine/peripheral/pre',"
                                "'property':'x-ftl-state'}}");

        g_assert_true(qdict_haskey(info, "state-digest"));
        g_assert_cmpstr(qdict_get_str(info, "state-digest"), ==,
                        qdict_get_str(srsp, "return"));
        qobject_unref(srsp);
    }
    qobject_unref(info);

    /* the same workload after: the same counter changes and state */
    femu_precon_follow(&rc, buf);
    femu_precon_follow(&pc, buf);
    femu_precon_ctrs(qts, "ref", r1, NULL, NULL);
    femu_precon_ctrs(qts, "pre", p1, NULL, NULL);
    for (int i = 0; i < FEMU_PRECON_CTRS; i++) {
        g_test_message("precon follow-up %s: ref %" PRIu64 " pre %" PRIu64,
                       femu_precon_ctr_names[i], r1[i] - r0[i],
                       p1[i] - p0[i]);
        g_assert_cmpuint(r1[i] - r0[i], ==, p1[i] - p0[i]);
    }
    g_assert_cmpuint(p1[2], >, 0);
    g_assert_cmpint(femu_precon_diff(qts, "after the follow-up"), ==, 0);

out:
    femu_disable(&pc);
    femu_queue_free(&pc, &pc.io);
    femu_disable(&rc);
    femu_queue_free(&rc, &rc.io);
    guest_free(&qs->alloc, buf);
    g_free(rdev);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}

/*
 * persist_ftl: boot 1 preconditions and quits, which saves the FTL. Boot
 * 2 with the same file loads it: no precondition runs, and the map, the
 * pages and the blocks are the saved ones. A load rebuilds the lists and
 * the victim heap, so their order is not compared.
 */
void femu_test_precon_persist(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-precon-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "data", NULL);
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    g_autofree char *saved = NULL;

    for (int run = 1; run <= 2; run++) {
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults -device femu,id=pd,addr=5,"
            FEMU_PRECON_GEOM ",persist_ftl=on,persist_file=%s,"
            "precon_fill_pct=90,precon_overwrite_pct=200,precon_seed=3",
            path);
        QTestState *qts = qs->qts;
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        FemuCtrlState c = { 0 };
        QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                               "'path':'/machine/peripheral/pd',"
                               "'property':'x-ftl-state'}}");
        QDict *info;
        uint64_t v[FEMU_PRECON_CTRS];

        g_assert_true(qdict_haskey(rsp, "return"));
        femu_enable(&c, pdev, &qs->alloc);
        femu_precon_ctrs(qts, "pd", v, &info, NULL);
        if (run == 1) {
            /* the map, page and block hashes: 3 x 16 digits and 2 spaces */
            saved = g_strndup(qdict_get_str(rsp, "return"), 50);
            g_assert_nonnull(info);
            qobject_unref(info);
            femu_disable(&c);
            g_free(pdev);
            qtest_qmp_send(qts, "{'execute':'quit'}");
            qtest_set_expected_status(qts, 0);
            qtest_wait_qemu(qts);
        } else {
            g_assert_null(info);
            g_assert_cmpint(strncmp(qdict_get_str(rsp, "return"), saved, 50),
                            ==, 0);
            femu_disable(&c);
            g_free(pdev);
        }
        qobject_unref(rsp);
        qtest_pc_shutdown(qs);
    }
    unlink(lock);
    unlink(path);
    rmdir(dir);
}
/* the byte of rber_retry_reads */
#define FEMU_PA_RETRY_OFF   296

#define FEMU_PA_WEAR \
    "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4," \
    "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,blk_pe_limit=30," \
    "blk_pe_spread=60,blk_pe_seed=3,spare_lines=8,eol_read_only=off," \
    "wl_spread=8,read_reclaim_limit=6"
#define FEMU_PA_EOL \
    "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4," \
    "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,blk_pe_limit=8," \
    "spare_lines=8,mdts=2"
#define FEMU_PA_RBER \
    "devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16," \
    "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=2,rber_ppb=2000000," \
    "rber_pe_double=1,rber_read_double=20"

/* the media state that a restart must keep, as one text */
static char *femu_pa_state(FemuPa *p, int nblocks)
{
    g_autofree char *lines = femu_ftl_dump(p->qts, "lines", 40);
    g_autofree char *blocks = femu_ftl_dump(p->qts, "blocks", nblocks);
    GString *s = g_string_new(NULL);
    uint8_t page[512];
    QDict *rsp;
    QDict *ns = femu_query_ns(p->qts, "'path':'/machine/peripheral/pd'",
                              &rsp);

    /* the read-only bit of the FTL thread, apart from the admission one */
    if (qdict_haskey(ns, "end-of-life")) {
        g_autoptr(GString) eol = qobject_to_json(qdict_get(ns, "end-of-life"));

        g_string_append_printf(s, "eol %s\n", eol->str);
    }
    qobject_unref(rsp);

    g_assert_cmpint(FEMU_SC(femu_get_log(&p->c, FEMU_LOG_FEMU_STATS, p->log,
                                         512, 0)), ==, NVME_SUCCESS);
    qtest_memread(p->qts, p->log, page, 512);
    g_string_append_printf(s, "lines %s\nblocks %s\nstats ", lines, blocks);
    for (int i = 0; i < 512; i++) {
        g_string_append_printf(s, "%02x", page[i]);
    }
    g_assert_cmpint(FEMU_SC(femu_get_log(&p->c, NVME_LOG_SMART_INFO, p->log,
                                         512, 0)), ==, NVME_SUCCESS);
    qtest_memread(p->qts, p->log, page, 512);
    /* warning, spare, used and media errors: not the session counters */
    g_string_append_printf(s, "\nsmart %02x %u %u %" PRIu64 "\ntrace %s",
                           page[0], page[3], page[5], ldq_le_p(page + 160),
                           p->trace->str);
    return g_string_free(s, false);
}

static void femu_pa_read(FemuPa *p, int lpn)
{
    uint16_t sc = FEMU_SC(femu_rw(&p->c, NVME_CMD_READ, lpn * 8, p->buf));

    g_assert_true(sc == NVME_SUCCESS || sc == NVME_UNRECOVERED_READ);
    g_string_append_c(p->trace, sc == NVME_SUCCESS ? '.' : 'U');
}

static void femu_pa_segment(FemuPa *p, const char *kind, int seg)
{
    if (!strcmp(kind, "wear")) {
        femu_wear_workload(&p->c, p->buf, p->list);
        /* reads past read_reclaim_limit queue a rewrite for the next write */
        for (int i = 0; seg == 0 && i < 7; i++) {
            femu_pa_read(p, 3);
        }
    } else if (!strcmp(kind, "eol")) {
        int ok = 0;

        for (int i = 0; i < (seg ? 50000 : 256); i++) {
            uint16_t sc = FEMU_SC(femu_rw(&p->c, NVME_CMD_WRITE,
                                          (i % 256) * 8, p->buf));

            if (sc == NVME_WRITE_TO_RO) {
                break;
            }
            g_assert_cmphex(sc, ==, NVME_SUCCESS);
            ok++;
        }
        g_string_append_printf(p->trace, "w%d ", ok);
    } else {
        for (int r = 0; seg == 0 && r < 2; r++) {
            for (int lpn = 0; lpn < 1024; lpn++) {
                g_assert_cmpint(FEMU_SC(femu_rw(&p->c, NVME_CMD_WRITE,
                                                lpn * 8, p->buf)), ==,
                                NVME_SUCCESS);
            }
        }
        for (int r = 0; r < 2; r++) {
            for (int lpn = 0; lpn < 64; lpn++) {
                femu_pa_read(p, lpn);
            }
        }
    }
}

/*
 * persist-aging: the same two workload segments run once in one process
 * and once with a persist_ftl restart before the second segment and after
 * it. The two runs must end in the same media state: lines, blocks, the
 * FEMU statistics log, SMART spare, wear and media errors, and what each
 * read returned. @data names the aging models:
 *   "wear": erase limits with spread, spare lines, levelling, and a read
 *           reclaim queued at the restart;
 *   "eol":  the reserve held at the first restart, read-only media at the
 *           second; a write is then refused and a read succeeds;
 *   "rber": the RBER generator, its counters and the read counts; some
 *           reads need a retry.
 */
void femu_test_persist_aging(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    const char *kind = data;
    const char *opts = !strcmp(kind, "wear") ? FEMU_PA_WEAR :
                       !strcmp(kind, "eol") ? FEMU_PA_EOL : FEMU_PA_RBER;
    int nblocks = !strcmp(kind, "rber") ? 80 : 160;
    g_autofree char *dir = g_dir_make_tmp("femu-paging-XXXXXX", NULL);
    char *state[2];

    for (int split = 0; split < 2; split++) {
        g_autofree char *path = g_strdup_printf("%s/data%d", dir, split);
        g_autofree char *lock = g_strconcat(path, ".lock", NULL);
        FemuPa p = { .trace = g_string_new(NULL) };

        femu_pa_boot(&p, opts, path);
        for (int seg = 0; seg < 2; seg++) {
            if (split && seg) {
                femu_pa_end(&p, true);
                femu_pa_boot(&p, opts, path);
            }
            femu_pa_segment(&p, kind, seg);
        }
        if (split) {
            femu_pa_end(&p, true);
            femu_pa_boot(&p, opts, path);
        }
        state[split] = femu_pa_state(&p, nblocks);
        g_test_message("persist-aging %s %s: %s", kind,
                       split ? "split" : "straight", p.trace->str);
        if (!strcmp(kind, "eol")) {
            g_assert_cmphex(FEMU_SC(femu_rw(&p.c, NVME_CMD_WRITE, 0, p.buf)),
                            ==, NVME_WRITE_TO_RO);
            g_assert_cmphex(FEMU_SC(femu_rw(&p.c, NVME_CMD_READ, 0, p.buf)),
                            ==, NVME_SUCCESS);
            g_assert_nonnull(strstr(state[split], "\"retired\""));
        } else if (!strcmp(kind, "wear")) {
            g_assert_nonnull(strstr(state[split], "\"retired\""));
        } else {
            uint8_t page[512];

            /* some reads needed a retry: the generator decided them */
            g_assert_cmpint(FEMU_SC(femu_get_log(&p.c, FEMU_LOG_FEMU_STATS,
                                                 p.log, 512, 0)), ==,
                            NVME_SUCCESS);
            qtest_memread(p.qts, p.log, page, 512);
            g_assert_cmpuint(ldq_le_p(page + FEMU_PA_RETRY_OFF), >, 0);
        }
        femu_pa_end(&p, false);
        g_string_free(p.trace, true);
        unlink(lock);
        unlink(path);
    }
    g_assert_cmpstr(state[1], ==, state[0]);
    g_free(state[0]);
    g_free(state[1]);
    rmdir(dir);
}

/* device_add of the aging device "pa" at slot 6; its error text or NULL */
static char *femu_pa_add(QTestState *qts, const char *path, const char *more)
{
    g_autofree char *json = g_strdup_printf(
        "{'driver':'femu','id':'pa','addr':'6','devsz_mb':2,'femu_mode':1,"
        "'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':64,"
        "'pls_per_lun':1,'luns_per_ch':1,'nchs':2,'persist_ftl':true,"
        "'persist_file':'%s'%s}", path, more);
    QObject *args = qobject_from_json(json, &error_abort);
    QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':%p}",
                           args);
    char *err = NULL;

    if (qdict_haskey(rsp, "error")) {
        err = g_strdup(qdict_get_str(qdict_get_qdict(rsp, "error"), "desc"));
    }
    qobject_unref(rsp);
    return err;
}

/* write @n pages to "pd" with @opts and quit, which saves @path */
static void femu_pa_file(const char *opts, const char *path, int n,
                         bool schema1)
{
    QOSState *qs = qtest_pc_boot("-machine pc -nodefaults -device femu,"
                                 "id=pd,addr=5,%s,persist_file=%s", opts,
                                 path);
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    for (int i = 0; i < n; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    if (schema1) {
        QDict *rsp = qtest_qmp(qs->qts, "{'execute':'qom-set','arguments':{"
                               "'path':'/machine/peripheral/pd',"
                               "'property':'x-persist-schema','value':1}}");

        g_assert_false(qdict_haskey(rsp, "error"));
        qobject_unref(rsp);
    }
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    qtest_qmp_send(qs->qts, "{'execute':'quit'}");
    qtest_set_expected_status(qs->qts, 0);
    qtest_wait_qemu(qs->qts);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}

/* set aging value @idx of the one FTL section of @src to @v, in @dst */
static void femu_pa_patch(const char *src, const char *dst, int idx,
                          int64_t v, bool add)
{
    g_autofree char *b = NULL;
    gsize len;
    uint8_t *sec = NULL;
    uint8_t *val;

    g_assert_true(g_file_get_contents(src, &b, &len, NULL));
    for (gsize i = 0; i + 8 <= len; i++) {
        if (!memcmp(b + i, "FEMUFTL1", 8)) {
            sec = (uint8_t *)b + i;
        }
    }
    g_assert_nonnull(sec);
    /* 23 aging values of 8 bytes, then the CRC */
    val = (uint8_t *)b + len - 4 - (23 - idx) * 8;
    stq_le_p(val, add ? ldq_le_p(val) + v : (uint64_t)v);
    stl_le_p(b + len - 4, crc32c(0xffffffff, sec, (uint8_t *)b + len - 4 -
                                 sec));
    g_assert_true(g_file_set_contents(dst, b, len, NULL));
}

/*
 * Copy FTL file @src to @dst with one record changed, and the CRC made
 * good again. @kind 'l': the first line in state @idx (8: full or
 * victim); @off is the byte in its 40-byte record. 'b': block @idx;
 * @off is the byte in it. @v goes in @size bytes.
 */
static void femu_pa_patch_rec(const char *src, const char *dst, char kind,
                              int idx, int off, int size, uint64_t v)
{
    g_autofree char *b = NULL;
    gsize len;
    uint8_t *sec = NULL;
    uint8_t *rec;
    uint64_t pgs, blks, lines;
    uint32_t schema;
    gsize blk_sz, pls;

    g_assert_true(g_file_get_contents(src, &b, &len, NULL));
    for (gsize i = 0; i + 8 <= len; i++) {
        if (!memcmp(b + i, "FEMUFTL1", 8)) {
            sec = (uint8_t *)b + i;
        }
    }
    g_assert_nonnull(sec);
    schema = ldl_le_p(sec + 8);
    pgs = ldq_le_p(sec + 24);
    blks = ldq_le_p(sec + 32);
    lines = ldq_le_p(sec + 40);
    blk_sz = schema > 1 ? 32 : 24;
    /* each plane holds a block of every line */
    pls = schema > 1 ? blks / lines : 0;
    /* header, maptbl, rmap, page status */
    rec = sec + 56 + 8 * pgs + 8 * pgs + pgs;
    if (kind == 'b') {
        g_assert_cmpuint(idx, <, blks);
        rec += idx * blk_sz;
    } else {
        rec += blks * blk_sz + 4 * pls;
        int i;

        for (i = 0; i < lines; i++) {
            uint8_t st = rec[i * 40 + 33];

            if (st == idx || (idx == 8 && (st == 1 || st == 2))) {
                break;
            }
        }
        g_assert_cmpint(i, <, lines);
        rec += i * 40;
    }
    for (int k = 0; k < size; k++) {
        rec[off + k] = v >> (8 * k);
    }
    stl_le_p(b + len - 4, crc32c(0xffffffff, sec, (uint8_t *)b + len - 4 -
                                 sec));
    g_assert_true(g_file_set_contents(dst, b, len, NULL));
}

/* the device of persist-aging-files: room for the end-of-life reserve */
#define FEMU_PA_FILE \
    "devsz_mb=2,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16," \
    "blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,nchs=2"

/*
 * persist-aging-files: what an aging device takes from a file.
 *   - The aging properties and those that change what the state means
 *     are in the digest: each change below is refused.
 *   - A schema 1 file (x-persist-schema) loads into a device without an
 *     aging model, and is refused by one.
 *   - A file without FTL state is refused by an aging device.
 *   - Aging values with a good CRC are still checked.
 */
void femu_test_persist_aging_files(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-pafile-XXXXXX", NULL);
    g_autofree char *fa = g_build_filename(dir, "aging", NULL);
    g_autofree char *f1 = g_build_filename(dir, "schema1", NULL);
    g_autofree char *fd = g_build_filename(dir, "dataonly", NULL);
    g_autofree char *fc = g_build_filename(dir, "corrupt", NULL);
    g_autofree char *fc1 = g_build_filename(dir, "corrupt1", NULL);
    g_autofree char *fe = g_build_filename(dir, "early", NULL);
    static const char *const aging = ",'blk_pe_limit':100,'rber_ppb':1";
    static const char *const early = ",'blk_pe_limit':100,'rber_ppb':1,"
                                     "'blk_early_ppm':10,'blk_early_pe':3";
    static const char *const early_changes[] = {
        ",'blk_pe_limit':100,'rber_ppb':1,'blk_early_ppm':20,'blk_early_pe':3",
        ",'blk_pe_limit':100,'rber_ppb':1,'blk_early_ppm':10,'blk_early_pe':4",
    };
    static const char *const changes[] = {
        ",'eol_read_only':false", ",'mdts':3", ",'age_scale':2",
        ",'ecc_hard_bits':30", ",'rber_timing_only':true",
        ",'rber_seed':7", ",'blk_pe_spread':10", ",'nlbaf':6",
        ",'blk_early_ppm':10,'blk_early_pe':3",
    };
    static const struct {
        int idx;
        int64_t v;
        bool add;
        const char *msg;
    } bad[] = {
        { 19, 2, false, "end-of-life" },        /* media_ro */
        { 4, 1, false, "end-of-life" },         /* admitted pages */
        { 21, 64, false, "rewrite" },           /* reclaim line */
        { 22, 3, false, "rewrite" },            /* reclaim reason */
        { 3, 1, true, "wear total" },           /* wear_pe_total */
        { 18, 1, false, "wear total" },         /* retired lines */
        { 0, 1, true, "wear total" },           /* grown bad blocks */
        { 5, 1 << 20, false, "levelling" },     /* wl_credit */
        { 22, 1, false, "rewrite" },            /* age reason, none queued */
        { 22, 2, false, "rewrite" },            /* open-block reason */
    };
    QOSState *qs;
    char *err;

    femu_pa_file(FEMU_PA_FILE ",persist_ftl=on,blk_pe_limit=100,rber_ppb=1",
                 fa, 64, false);
    femu_pa_file(FEMU_PA_FILE ",persist_ftl=on", f1, 64, true);
    femu_pa_file(FEMU_PA_FILE ",persist_ftl=on,blk_pe_limit=100,rber_ppb=1,"
                 "blk_early_ppm=10,blk_early_pe=3", fe, 64, false);
    /* a free line in the reserve state, which schema 1 does not have */
    femu_pa_patch_rec(f1, fc1, 'l', 0, 33, 1, 5);
    femu_pa_file(FEMU_PA_FILE, fd, 64, false);

    qs = qtest_pc_boot("-machine pc -nodefaults");
    /* the control: the same properties load the file */
    err = femu_pa_add(qs->qts, fa, aging);
    g_assert_null(err);
    qpci_unplug_acpi_device_test(qs->qts, "pa", 6);
    for (size_t i = 0; i < ARRAY_SIZE(changes); i++) {
        g_autofree char *more = g_strconcat(aging, changes[i], NULL);

        err = femu_pa_add(qs->qts, fa, more);
        g_test_message("%s: %s", changes[i], err ? err : "loaded");
        g_assert_nonnull(err);
        g_assert_nonnull(strstr(err, "other FTL properties"));
        g_free(err);
    }
    /* each early-life property is in the digest on its own */
    err = femu_pa_add(qs->qts, fe, early);
    g_assert_null(err);
    qpci_unplug_acpi_device_test(qs->qts, "pa", 6);
    for (size_t i = 0; i < ARRAY_SIZE(early_changes); i++) {
        err = femu_pa_add(qs->qts, fe, early_changes[i]);
        g_test_message("%s: %s", early_changes[i], err ? err : "loaded");
        g_assert_nonnull(err);
        g_assert_nonnull(strstr(err, "other FTL properties"));
        g_free(err);
    }
    /* the FTL section has no record of a failed block */
    {
        g_autofree char *more = g_strconcat(aging, ",'erase_fail_ppm':10",
                                            NULL);

        err = femu_pa_add(qs->qts, fa, more);
        g_assert_nonnull(err);
        g_assert_nonnull(strstr(err, "persist_ftl is not supported with "
                                "erase_fail_ppm"));
        g_free(err);
    }
    /*
     * schema 1: refused with aging, then loaded without it (that unplug
     * saves the file again, in schema 2)
     */
    err = femu_pa_add(qs->qts, f1, aging);
    g_test_message("schema 1, aging: %s", err ? err : "loaded");
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "no aging state"));
    g_free(err);
    err = femu_pa_add(qs->qts, f1, "");
    g_assert_null(err);
    qpci_unplug_acpi_device_test(qs->qts, "pa", 6);
    /* data only: the aging history would start again */
    err = femu_pa_add(qs->qts, fd, aging);
    g_test_message("data only, aging: %s", err ? err : "loaded");
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "no FTL state"));
    g_free(err);
    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        femu_pa_patch(fa, fc, bad[i].idx, bad[i].v, bad[i].add);
        err = femu_pa_add(qs->qts, fc, aging);
        g_test_message("aging value %d: %s", bad[i].idx,
                       err ? err : "loaded");
        g_assert_nonnull(err);
        g_assert_nonnull(strstr(err, bad[i].msg));
        g_free(err);
        unlink(fc);
    }
    /* records the totals agree with, which the state rules refuse */
    {
        static const struct {
            char kind;
            int idx, off, size;
            uint64_t v;
            const char *msg;
        } rec[] = {
            /* a full or victim line without its close time */
            { 'l', 8, 32, 1, 0, "no close time" },
            /* a free line retired, with no worn block in it */
            { 'l', 0, 33, 1, 6, "no worn block" },
        };

        for (size_t i = 0; i < ARRAY_SIZE(rec); i++) {
            femu_pa_patch_rec(fa, fc, rec[i].kind, rec[i].idx, rec[i].off,
                              rec[i].size, rec[i].v);
            err = femu_pa_add(qs->qts, fc, aging);
            g_test_message("record %zu: %s", i, err ? err : "loaded");
            g_assert_nonnull(err);
            g_assert_nonnull(strstr(err, rec[i].msg));
            g_free(err);
            unlink(fc);
        }
        /* a block worn and kept overworn: eol_read_only retires it */
        femu_pa_patch_rec(fa, fc, 'b', 0, 0, 4, 100);
        femu_pa_patch_rec(fc, fc, 'b', 0, 28, 1, 1);
        err = femu_pa_add(qs->qts, fc, aging);
        g_assert_nonnull(err);
        g_assert_nonnull(strstr(err, "overworn block with eol_read_only"));
        g_free(err);
        unlink(fc);
        err = femu_pa_add(qs->qts, fc1, "");
        g_test_message("schema 1, reserve state: %s", err ? err : "loaded");
        g_assert_nonnull(err);
        g_assert_nonnull(strstr(err, "line state is out of range"));
        g_free(err);
        unlink(fc1);
    }
    qtest_pc_shutdown(qs);
    {
        const char *const files[] = { fa, f1, fd, fc, fc1, fe };

        for (size_t i = 0; i < ARRAY_SIZE(files); i++) {
            g_autofree char *lock = g_strconcat(files[i], ".lock", NULL);

            unlink(files[i]);
            unlink(lock);
        }
    }
    rmdir(dir);
}

/* hot-add bbssd device pd at slot 5 on a 384-page FTL, with @extra */
static void femu_ckpt_add_ftl(QTestState *qts, const char *extra)
{
    g_autofree char *args = g_strdup_printf(
        "{'driver':'femu','id':'pd','addr':'5','femu_mode':1,'devsz_mb':1,"
        "'secsz':512,'secs_per_pg':8,'pgs_per_blk':8,'blks_per_pl':12,"
        "'pls_per_lun':1,'luns_per_ch':2,'nchs':2,'persist_ftl':true%s}",
        extra);
    QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':%p}",
                           qobject_from_json(args, &error_abort));

    if (qdict_haskey(rsp, "error")) {
        g_test_message("device_add pd: %s", qdict_get_str(
                       qdict_get_qdict(rsp, "error"), "desc"));
    }
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/*
 * persist_load_only with persist_ftl: a checkpoint E of the FTL after one
 * write. Two readers in turn start with its lines and counters. Each
 * overwrites page 2: the valid pages stay as they were only if the
 * mapping of page 2 came back. The second starts as the first did, since
 * no reader saves E.
 */
void femu_test_checkpoint_reuse_ftl(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *dir = g_dir_make_tmp("femu-reuse-ftl-XXXXXX", NULL);
    g_autofree char *d = g_build_filename(dir, "d", NULL);
    g_autofree char *e = g_build_filename(dir, "e", NULL);
    g_autofree char *lock_d = g_strconcat(d, ".lock", NULL);
    g_autofree char *lock_e = g_strconcat(e, ".lock", NULL);
    g_autofree char *wd = g_strdup_printf(",'persist_file':'%s'", d);
    g_autofree char *re = g_strdup_printf(",'persist_file':'%s',"
                                          "'persist_load_only':true", e);
    g_autofree char *ctr0 = NULL;
    g_autofree char *lines0 = NULL;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t vpc0;
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;

    femu_ckpt_add_ftl(qts, wd);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&c, pdev, alloc);
    femu_create_io_queues(&c);
    femu_ns_page(&c, buf, 1, 2, 0x51, true);
    ctr0 = femu_ftl_counters(qts);
    lines0 = femu_ftl_dump(qts, "lines", 40);
    vpc0 = femu_ftl_vpc_sum(qts);
    g_assert_cmpuint(vpc0, >, 0);
    g_assert_null(femu_save_data(qts, "pd", e));
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    qpci_unplug_acpi_device_test(qts, "pd", 5);
    g_free(pdev);

    for (int i = 0; i < 2; i++) {
        g_autofree char *ctr = NULL;
        g_autofree char *lines = NULL;
        g_autofree char *after = NULL;

        memset(&c, 0, sizeof(c));
        femu_ckpt_add_ftl(qts, re);
        pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
        /* query-femu needs an enabled controller */
        femu_enable(&c, pdev, alloc);
        femu_create_io_queues(&c);
        ctr = femu_ftl_counters(qts);
        lines = femu_ftl_dump(qts, "lines", 40);
        g_assert_cmpstr(ctr, ==, ctr0);
        g_assert_cmpstr(lines, ==, lines0);
        g_assert_cmpuint(femu_ftl_vpc_sum(qts), ==, vpc0);
        femu_ns_page(&c, buf, 1, 2, 0x51, false);
        femu_ns_page(&c, buf, 1, 2, 0x61, true);
        g_assert_cmpuint(femu_ftl_vpc_sum(qts), ==, vpc0);
        after = femu_ftl_counters(qts);
        g_assert_cmpstr(after, !=, ctr0);
        femu_disable(&c);
        femu_queue_free(&c, &c.io);
        qpci_unplug_acpi_device_test(qts, "pd", 5);
        g_free(pdev);
    }
    guest_free(alloc, buf);
    unlink(lock_d);
    unlink(lock_e);
    unlink(d);
    unlink(e);
    rmdir(dir);
}

/* femu-save-data of device pd with background=true; an error or NULL */
static char *femu_save_data_bg(QTestState *qts, const char *file)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'femu-save-data','arguments':"
                           "{'path':'/machine/peripheral/pd','file':%s,"
                           "'background':true}}", file);
    char *err = NULL;

    if (qdict_haskey(rsp, "error")) {
        err = g_strdup(qdict_get_str(qdict_get_qdict(rsp, "error"), "desc"));
        g_test_message("femu-save-data background: %s", err);
    }
    qobject_unref(rsp);
    return err;
}

static void femu_save_hold(QTestState *qts, bool hold)
{
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/pd',"
                             "'property':'x-save-hold','value':%i}}", hold);
}

/* the LSI generation, and the log length in @len */
static uint16_t femu_save_lsi(FemuCtrlState *c, uint64_t buf, uint32_t *len)
{
    QTestState *qts = c->pdev->bus->qts;

    g_assert_cmphex(femu_lsi_read(c, buf, 4096, 0, false), ==, NVME_SUCCESS);
    *len = qtest_readl(qts, buf);
    return qtest_readw(qts, buf + 14);
}

static void femu_save_fails(char *err, const char *want)
{
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, want));
    g_free(err);
}

/*
 * femu-save-data background=true copies the state with the I/O paused and
 * writes it in a thread. x-save-hold keeps the writer after the copy, so
 * the test changes the device in between:
 *   before:  A at pages 0 and 1, LBA 24 and 32 uncorrectable, LSI read
 *   held:    B at pages 0 and 3 (LBA 24), page 1 deallocated, LBA 48
 *            uncorrectable and LSI read; I/O and query-femu still work
 * The checkpoint must hold the state before: counters (read first), LSI
 * generation and length, data, allocation (DULBE) and uncorrectable blocks.
 * Then a held save and an unplug: the unplug lets the writer finish.
 */
void femu_test_save_background(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *tmp = g_dir_make_tmp("femu-save-bg-XXXXXX", NULL);
    /* the event names the resolved file */
    g_autofree char *dir = realpath(tmp, NULL);
    g_autofree char *d = g_build_filename(dir, "d", NULL);
    g_autofree char *k = g_build_filename(dir, "k", NULL);
    g_autofree char *k2 = g_build_filename(dir, "k2", NULL);
    g_autofree char *wd = g_strdup_printf(",'persist_file':'%s','oncs':415",
                                          d);
    g_autofree char *rk = g_strdup_printf(",'persist_file':'%s',"
                                          "'persist_load_only':true,"
                                          "'oncs':415", k);
    g_autofree char *tk = g_strdup_printf(",'io_trace':'%s'", k);
    g_autofree char *pk = g_strdup_printf(",'pel_file':'%s'", k);
    g_autofree char *fk = g_strdup_printf(",'femu_mode':1,'persist_file':"
                                          "'%s'", k);
    g_autofree char *ctr0 = NULL;
    g_autofree char *ctr = NULL;
    g_autofree uint8_t *lsi0 = NULL;
    g_autofree uint8_t *lsi = NULL;
    uint64_t buf = guest_alloc(alloc, 8192);
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;
    QDict *ev;
    QDict *evd;
    uint16_t gen;
    uint16_t gen0;
    uint32_t len;
    uint32_t len0;

    femu_ckpt_add_ftl(qts, wd);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&c, pdev, alloc);
    femu_create_io_queues(&c);
    femu_ns_page(&c, buf, 1, 0, 0x41, true);
    femu_ns_page(&c, buf, 1, 1, 0x41, true);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE_UNCOR, 24, buf)), ==,
                    NVME_SUCCESS);
    femu_save_lsi(&c, buf, &len);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE_UNCOR, 32, buf)), ==,
                    NVME_SUCCESS);
    gen0 = femu_save_lsi(&c, buf, &len0);
    g_assert_cmpuint(gen0, >, 1);
    g_assert_cmpuint(len0, <=, 4096);
    lsi0 = g_malloc(len0);
    qtest_memread(qts, buf, lsi0, len0);
    ctr0 = femu_ftl_counters(qts);

    /* admission: the own persist_file is refused, and sends no event */
    femu_save_fails(femu_save_data_bg(qts, d), "own persist_file");
    femu_save_hold(qts, true);
    g_assert_null(femu_save_data_bg(qts, k));

    /* held: the device runs, and k is reserved */
    femu_ns_page(&c, buf, 1, 0, 0x42, true);
    g_assert_cmphex(femu_dealloc_pages(&c, 1, 1, buf), ==, NVME_SUCCESS);
    femu_ns_page(&c, buf, 1, 3, 0x42, true);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE_UNCOR, 48, buf)), ==,
                    NVME_SUCCESS);
    gen = femu_save_lsi(&c, buf, &len);
    g_test_message("LSI generation %u length %u, held %u length %u", gen0,
                   len0, gen, len);
    g_assert_true(gen != gen0 || len != len0);
    ctr = femu_ftl_counters(qts);
    g_assert_cmpstr(ctr, !=, ctr0);
    femu_save_fails(femu_save_data(qts, "pd", k2), "in progress");
    femu_save_fails(femu_save_data_bg(qts, k2), "in progress");
    femu_save_fails(femu_ckpt_try_add(qts, "t", 6, tk), "of a device");
    femu_save_fails(femu_ckpt_try_add(qts, "t", 6, pk), "background");
    femu_save_fails(femu_ckpt_try_add(qts, "t", 6, fk), "in use");

    femu_save_hold(qts, false);
    ev = qtest_qmp_eventwait_ref(qts, "FEMU_SAVE_DATA_DONE");
    evd = qdict_get_qdict(ev, "data");
    g_assert_cmpint(qdict_get_int(evd, "capture-us"), >=, 0);
    g_assert_cmpint(qdict_get_int(evd, "publication-us"), >=, 0);
    g_assert_false(qdict_haskey(evd, "error"));
    g_assert_cmpstr(qdict_get_str(evd, "file"), ==, k);
    g_assert_cmpstr(qdict_get_str(evd, "path"), ==, "/machine/peripheral/pd");
    qobject_unref(ev);
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    qpci_unplug_acpi_device_test(qts, "pd", 5);
    g_free(pdev);

    /* the checkpoint holds the state at the copy */
    memset(&c, 0, sizeof(c));
    femu_ckpt_add_ftl(qts, rk);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&c, pdev, alloc);
    femu_create_io_queues(&c);
    g_free(ctr);
    ctr = femu_ftl_counters(qts);
    g_assert_cmpstr(ctr, ==, ctr0);
    gen = femu_save_lsi(&c, buf, &len);
    g_assert_cmpuint(gen, ==, gen0);
    g_assert_cmpuint(len, ==, len0);
    /* the same descriptors: LBA 24 to 39, and not 48 */
    lsi = g_malloc(len);
    qtest_memread(qts, buf, lsi, len);
    g_assert_cmpmem(lsi, len, lsi0, len0);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_ERROR_RECOVERY, false,
                                             1, 1 << 16, NULL)), ==,
                    NVME_SUCCESS);
    femu_ns_page(&c, buf, 1, 0, 0x41, false);
    femu_ns_page(&c, buf, 1, 1, 0x41, false);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 40, buf)), ==,
                    NVME_DULB);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 24, buf)), ==,
                    NVME_UNRECOVERED_READ);
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    qpci_unplug_acpi_device_test(qts, "pd", 5);
    g_free(pdev);

    /* an unplug of a device with a held save lets the writer finish */
    memset(&c, 0, sizeof(c));
    femu_ckpt_add_ftl(qts, wd);
    femu_save_hold(qts, true);
    g_assert_null(femu_save_data_bg(qts, k2));
    qpci_unplug_acpi_device_test(qts, "pd", 5);
    g_assert_true(g_file_test(k2, G_FILE_TEST_IS_REGULAR));

    for (int i = 0; i < 3; i++) {
        const char *f = i == 0 ? d : i == 1 ? k : k2;
        g_autofree char *lock = g_strconcat(f, ".lock", NULL);

        unlink(f);
        unlink(lock);
    }
    rmdir(dir);
    guest_free(alloc, buf);
}

/* the FEMU_SAVE_DATA_DONE event of a QEMU with one device; its error */
static char *femu_save_done(QTestState *qts)
{
    QDict *ev = qtest_qmp_eventwait_ref(qts, "FEMU_SAVE_DATA_DONE");
    QDict *d = qdict_get_qdict(ev, "data");
    char *err = qdict_haskey(d, "error") ?
                g_strdup(qdict_get_str(d, "error")) : NULL;

    qobject_unref(ev);
    return err;
}

/*
 * The ends of a background save in a QEMU of its own (NoSSD, no
 * persist_file, so no exit save of the device):
 *   a writer that cannot create its file: the command passes, the event
 *   has an error, and the next save works;
 *   a held save, then quit: QEMU's end lets the writer finish the file.
 */
void femu_test_save_background_end(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    g_autofree char *tmp = g_dir_make_tmp("femu-save-end-XXXXXX", NULL);
    g_autofree char *dir = realpath(tmp, NULL);
    g_autofree char *ro = g_build_filename(dir, "ro", NULL);
    g_autofree char *f = g_build_filename(ro, "f", NULL);
    g_autofree char *f_lock = g_strconcat(f, ".lock", NULL);
    g_autofree char *g = g_build_filename(dir, "g", NULL);
    g_autofree char *g_lock = g_strconcat(g, ".lock", NULL);
    g_autofree char *h = g_build_filename(dir, "h", NULL);
    g_autofree char *h_lock = g_strconcat(h, ".lock", NULL);
    QTestState *qts = qtest_init("-machine pc -nodefaults -device femu,"
                                 "addr=5,id=q,femu_mode=2,devsz_mb=16");
    g_autofree char *err = NULL;
    struct stat st;
    off_t gsz;
    int fd;

    if (geteuid() != 0) {
        g_assert_cmpint(mkdir(ro, 0755), ==, 0);
        fd = open(f_lock, O_CREAT | O_RDWR, 0644);
        g_assert_cmpint(fd, >=, 0);
        close(fd);
        g_assert_cmpint(chmod(ro, 0555), ==, 0);
        qtest_qmp_assert_success(qts, "{'execute':'femu-save-data',"
                                 "'arguments':{'file':%s,'background':true}}",
                                 f);
        err = femu_save_done(qts);
        g_test_message("writer error: %s", err ? err : "(none)");
        g_assert_nonnull(err);
        g_assert_nonnull(strstr(err, "cannot create"));
        g_assert_false(g_file_test(f, G_FILE_TEST_EXISTS));
        g_assert_cmpint(chmod(ro, 0755), ==, 0);
    } else {
        g_test_message("root: the writer error case is skipped");
    }
    qtest_qmp_assert_success(qts, "{'execute':'femu-save-data','arguments':"
                             "{'file':%s,'background':true}}", g);
    g_free(err);
    err = femu_save_done(qts);
    g_assert_null(err);
    g_assert_cmpint(stat(g, &st), ==, 0);
    g_assert_cmpuint(st.st_size, >, 16 * MiB);
    gsz = st.st_size;

    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/q',"
                             "'property':'x-save-hold','value':true}}");
    qtest_qmp_assert_success(qts, "{'execute':'femu-save-data','arguments':"
                             "{'file':%s,'background':true}}", h);
    qtest_quit(qts);
    g_assert_cmpint(stat(h, &st), ==, 0);
    g_assert_cmpuint(st.st_size, ==, gsz);

    unlink(f_lock);
    rmdir(ro);
    unlink(g);
    unlink(g_lock);
    unlink(h);
    unlink(h_lock);
    rmdir(dir);
}

void femu_test_pel_file_invalid(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *dir = g_dir_make_tmp("femu-pel-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "events", NULL);
    g_autofree char *valid = NULL;
    gsize len;
    QDict *rsp;
    int i;

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                   "'driver':'femu','id':'pel-disk','addr':'5',"
                   "'devsz_mb':64,'femu_mode':2,'pel_file':%s}}", path);
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    qpci_unplug_acpi_device_test(qts, "pel-disk", 5);
    g_assert_true(g_file_get_contents(path, &valid, &len, NULL));

    /* Magic, version, size, checksum, truncation, and encoded event bounds. */
    for (i = 0; i < 6; i++) {
        g_autofree char *bad = g_memdup2(valid, len);
        g_autofree char *after = NULL;
        gsize bad_len = len;
        gsize after_len;
        const char *desc;

        switch (i) {
        case 0:
            bad[0] ^= 1;
            break;
        case 1:
            bad[8] = 2;
            break;
        case 2:
            bad[12] ^= 1;
            break;
        case 3:
            bad[len - 1] ^= 1;
            break;
        case 4:
            bad_len = 12;
            break;
        case 5:
            stw_le_p(bad + 64 + 22, 0xffff);
            break;
        }
        /* Keep structural corruption independent of checksum validation. */
        if (i < 3 || i == 5) {
            GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
            gsize digest_len = 32;

            g_checksum_update(sum, (uint8_t *)bad, 32);
            g_checksum_update(sum, (uint8_t *)bad + 64, len - 64);
            g_checksum_get_digest(sum, (uint8_t *)bad + 32, &digest_len);
            g_checksum_free(sum);
        }
        g_test_message("PEL corruption case %d", i);
        g_assert_true(g_file_set_contents(path, bad, bad_len, NULL));
        rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                       "'driver':'femu','id':'pel-disk','addr':'5',"
                       "'devsz_mb':64,'femu_mode':2,'pel_file':%s}}", path);
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_assert_nonnull(strstr(desc, "Invalid or incompatible PEL file"));
        qobject_unref(rsp);
        g_assert_true(g_file_get_contents(path, &after, &after_len, NULL));
        g_assert_cmpmem(after, after_len, bad, bad_len);
    }
    /* A refusal releases its resources, so the same slot and ID can retry. */
    g_assert_true(g_file_set_contents(path, valid, len, NULL));
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                   "'driver':'femu','id':'pel-disk','addr':'5',"
                   "'devsz_mb':64,'femu_mode':2,'pel_file':%s}}", path);
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    qpci_unplug_acpi_device_test(qts, "pel-disk", 5);
    unlink(path);
    rmdir(dir);
}

void femu_test_pel_events(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t mem, buf, e;
    uint32_t result, tnev;
    int64_t t0, allowed;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    mem = guest_alloc(alloc, 2 * 4096);
    buf = (mem + 4095) & ~4095ULL;

    g_assert_cmpint(femu_format(&c, 1, 0, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    e = femu_pel_at(qts, buf, 0);
    g_assert_cmpint(qtest_readb(qts, e), ==, 0x08);
    g_assert_cmpint(qtest_readb(qts, e + 1), ==, 2);
    g_assert_cmpuint(qtest_readl(qts, e + 24), ==, 1);          /* NSID */
    g_assert_cmpint(qtest_readb(qts, e + 24 + 5), ==, 0);       /* FNVMS */
    e = femu_pel_at(qts, buf, 1);
    g_assert_cmpint(qtest_readb(qts, e), ==, 0x07);
    g_assert_cmpuint(qtest_readl(qts, e + 24 + 8), ==, 0);      /* CDW10 */
    tnev = qtest_readl(qts, buf + 4);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);

    /* a refused Format changed nothing, so it leaves no events */
    g_assert_cmpint(femu_format(&c, 1, 15, 0), !=, NVME_SUCCESS);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, tnev);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);

    g_assert_cmpint(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, true,
                                       buf, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    e = femu_pel_at(qts, buf, 0);
    g_assert_cmpint(qtest_readb(qts, e), ==, 0x0c);
    g_assert_cmpint(qtest_readb(qts, e + 24), ==, FEMU_LOG_TELEMETRY_HOST);
    e = femu_pel_at(qts, buf, 1);
    g_assert_cmpint(qtest_readb(qts, e), ==, 0x0a);
    g_assert_cmpuint(qtest_readw(qts, e + 24), ==, 0xffff);     /* SPROG */
    g_assert_cmpuint(qtest_readl(qts, e + 24 + 8), ==, 0xffffffff);
    e = femu_pel_at(qts, buf, 2);
    g_assert_cmpint(qtest_readb(qts, e), ==, 0x09);
    g_assert_cmpuint(qtest_readl(qts, e + 24 + 4), ==, 0x2);    /* CDW10 */
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);

    /*
     * 100 unrecovered reads in a row: a burst of 10 is logged, then 10 a
     * second, so no more than 10 + 10 per elapsed second (+1 for rounding).
     * Counted by the change in TNEV, which sees every event, not only those
     * in the 4 KiB read back.
     */
    g_assert_cmpint(femu_pel(&c, 3, buf, 4096, 0), ==, NVME_SUCCESS);
    tnev = qtest_readl(qts, buf + 4);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_lba_cmd(&c, NVME_CMD_WRITE_UNCOR, 0, 8), ==,
                    NVME_SUCCESS);
    t0 = g_get_monotonic_time();
    for (i = 0; i < 100; i++) {
        g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 0, buf + 4096), ==,
                        FEMU_UNRECOVERED_READ | NVME_DNR);
    }
    allowed = 10 + (g_get_monotonic_time() - t0) / 100000 + 1;
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    e = femu_pel_at(qts, buf, 0);
    g_assert_cmpint(qtest_readb(qts, e), ==, 0x05);
    g_assert_cmpint(qtest_readb(qts, e + 1), ==, 2);
    g_assert_cmpuint(qtest_readw(qts, e + 24), ==, 0x0a);
    /* the completion itself, status in its top half with the phase */
    g_assert_cmpuint(qtest_readw(qts, e + 28 + 14) >> 1 & 0x7ff, ==,
                     FEMU_UNRECOVERED_READ);
    g_assert_cmpint(femu_pel_count(qts, buf, 0x05, 0x0a), >=, 10);
    g_assert_cmpuint(qtest_readl(qts, buf + 4) - tnev, >=, 10);
    g_assert_cmpuint(qtest_readl(qts, buf + 4) - tnev, <=,
                     MIN(allowed, 100));
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);

    /* a threshold at or under the temperature, twice: two events */
    for (i = 0; i < 2; i++) {
        g_assert_cmpint(femu_set_feature(&c, 0x04, false, 0, 0, &result), ==,
                        NVME_SUCCESS);
        g_assert_cmpint(femu_set_feature(&c, 0x04, false, 0, 0xffff,
                                         &result), ==, NVME_SUCCESS);
    }
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    e = femu_pel_at(qts, buf, 2);
    g_assert_cmpint(qtest_readb(qts, e), ==, 0x05);
    g_assert_cmpuint(qtest_readw(qts, e + 24), ==, 0x06);
    g_assert_cmpint(qtest_readb(qts, e + 28) & (1 << 1), !=, 0);
    g_assert_cmpint(femu_pel_count(qts, buf, 0x05, 0x06), ==, 2);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);

    guest_free(alloc, mem);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_ns_mgmt_pel(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t e;
    uint32_t nsid;
    uint8_t ev[48] = { 0 };
    uint8_t actual[48];

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 3, 1, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    e = femu_pel_at(qts, buf, 0);
    g_assert_cmpuint(qtest_readb(qts, e), ==, 6);
    g_assert_cmpuint(qtest_readb(qts, e + 1), ==, 2);
    g_assert_cmpuint(qtest_readb(qts, e + 2), ==, 21);
    g_assert_cmpuint(qtest_readw(qts, e + 22), ==, 48);
    stq_le_p(ev + 8, 3);
    stq_le_p(ev + 24, 3);
    ev[32] = 1;
    stl_le_p(ev + 44, 1);
    qtest_memread(qts, e + 24, actual, sizeof(actual));
    g_assert_cmpmem(ev, sizeof(ev), actual, sizeof(actual));
    g_assert_cmphex(qtest_readb(qts, buf + 480), ==, 0xfa);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, 0, true), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 3, 15, &nsid), ==, 0x10a);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    e = femu_pel_at(qts, buf, 0);
    stl_le_p(ev, 1);
    qtest_memread(qts, e + 24, actual, sizeof(actual));
    g_assert_cmpmem(ev, sizeof(ev), actual, sizeof(actual));
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, 5);
    g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
    /* Reset adds a SMART snapshot and a power-on/reset event. */
    e = femu_pel_at(qts, buf, 2);
    g_assert_cmpuint(qtest_readb(qts, e), ==, 6);
    memset(ev, 0, sizeof(ev));
    stl_le_p(ev, 1);
    stl_le_p(ev + 44, 0xffffffff);
    qtest_memread(qts, e + 24, actual, sizeof(actual));
    g_assert_cmpmem(ev, sizeof(ev), actual, sizeof(actual));
    e = femu_pel_at(qts, buf, 3);
    qtest_memread(qts, e + 24, actual, sizeof(actual));
    g_assert_cmpmem(ev, sizeof(ev), actual, sizeof(actual));
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, 11);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_streams_identify(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    bool enabled = GPOINTER_TO_INT(data);
    uint64_t buf = guest_alloc(alloc, 4096);
    int i;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & 0x20, ==,
                    enabled ? 0x20 : 0);
    if (!enabled) {
        g_assert_cmphex(femu_directive(&c, true, 1, 1, 0, buf, 4096, NULL),
                       ==, NVME_INVALID_OPCODE);
        g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x101, 0, 0, NULL),
                       ==, NVME_INVALID_OPCODE);
    } else {
        g_assert_cmphex(femu_directive(&c, true, 1, 1, 0, buf, 4096, NULL),
                       ==, NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, buf), ==, 3);
        g_assert_cmphex(qtest_readb(qts, buf + 32), ==, 1);
        for (i = 64; i < 4096; i++) {
            g_assert_cmphex(qtest_readb(qts, buf + i), ==, 0);
        }
        g_assert_cmphex(femu_directive(&c, false, 1, 1, 1, 0, 0, NULL),
                       ==, NVME_INVALID_FIELD);
        g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x101, 0, 0, NULL),
                       ==, NVME_SUCCESS);
        g_assert_cmphex(femu_directive(&c, true, 1, 1, 0, buf, 4096, NULL),
                       ==, NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, buf + 32), ==, 3);
        g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x100, 0, 0, NULL),
                       ==, NVME_SUCCESS);
        g_assert_cmphex(femu_directive(&c, true, 1, 1, 0, buf, 4, NULL),
                       ==, NVME_SUCCESS);
        g_assert_cmphex(femu_directive(&c, true, 0xffffffff, 1, 0,
                                     buf, 4096, NULL), ==, NVME_INVALID_FIELD);
        g_assert_cmphex(femu_directive(&c, true, 0, 1, 0, buf, 4096, NULL),
                       ==, NVME_INVALID_NSID);
        g_assert_cmphex(femu_directive(&c, true, 1, 0x201, 0, buf, 4096, NULL),
                       ==, NVME_INVALID_FIELD);
    }
    guest_free(alloc, buf);
    femu_disable(&c);
}

void femu_test_pause_mmio(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    FemuPauseDeadline d = { 0 };
    GThread *watchdog;
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeRwCmd rw = { .opcode = NVME_CMD_WRITE, .nsid = cpu_to_le32(1),
                     .nlb = cpu_to_le16(7),
                     .dptr.prp1 = cpu_to_le64(0xfed00000) };
    int i;
    int j;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_mutex_init(&d.lock);
    g_cond_init(&d.cond);
    watchdog = g_thread_new("pause-timeout", femu_pause_deadline, &d);
    for (i = 0; i < 64; i++) {
        /* HPET registers, then a read that would write the BIOS ROM */
        rw.opcode = i & 1 ? NVME_CMD_READ : NVME_CMD_WRITE;
        rw.dptr.prp1 = cpu_to_le64(i & 1 ? 0xfffc0000 : 0xfed00000);
        for (j = 0; j < 14; j++) {
            femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        }
        g_assert_cmphex(femu_format(&c, 1, 0, 0), ==, NVME_SUCCESS);
        for (j = 0; j < 14; j++) {
            femu_complete(&c, &c.io, NULL, NULL);
        }
    }
    rw.opcode = NVME_CMD_WRITE;
    rw.dptr.prp1 = cpu_to_le64(0xfed00000);
    g_mutex_lock(&d.lock);
    d.done = true;
    g_cond_signal(&d.cond);
    g_mutex_unlock(&d.lock);
    g_thread_join(watchdog);
    g_cond_clear(&d.cond);
    g_mutex_clear(&d.lock);
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                   NVME_DATA_TRAS_ERROR);
    rw.opcode = NVME_CMD_READ;
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                   NVME_DATA_TRAS_ERROR);

    /* a list the bus refuses reads as all ones, never as a register */
    rw.nlb = cpu_to_le16(23);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.dptr.prp2 = cpu_to_le64(0xfed00000);
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), !=, NVME_SUCCESS);

    /* ROM takes no writes, so a read into it would be served as I/O */
    rw.nlb = cpu_to_le16(7);
    rw.dptr.prp1 = cpu_to_le64(0xfffc0000);
    rw.dptr.prp2 = 0;
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                   NVME_DATA_TRAS_ERROR);

    /* memory pointers are unaffected */
    rw.nlb = cpu_to_le16(0);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.dptr.prp2 = 0;
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==, NVME_SUCCESS);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * An SGL entry in the controller memory buffer joins the scatter list. The
 * device copies it itself; its own handlers would need the BQL on a poller.
 */
void femu_test_cmb_sgl(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeSglDescriptor blk = { 0 };
    uint8_t want[FEMU_DATA_SIZE];
    uint8_t got[FEMU_DATA_SIZE];
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    QPCIBar cmb;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    cmb = qpci_iomap(&femu->dev, 2, NULL);
    memset(want, 0x6c, sizeof(want));
    qtest_memwrite(qts, cmb.addr, want, sizeof(want));

    blk.addr = cpu_to_le64(cmb.addr);
    blk.len = cpu_to_le32(FEMU_DATA_SIZE);
    g_assert_cmpint(femu_sgl_write(&c, &blk), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, got, sizeof(got));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_streams_config(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QDict *rsp;
    int modes[] = { 0, 3, 4, 5 };
    int i;

    for (i = 0; i < ARRAY_SIZE(modes); i++) {
        rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                        "'driver':'femu','id':'bad-streams','streams':true,"
                        "'femu_mode':%d,'devsz_mb':64}}", modes[i]);
        g_assert_true(qdict_haskey(rsp, "error"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                            "desc"), "streams requires"));
        qobject_unref(rsp);
    }
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'bad-streams','streams':true,"
                    "'femu_mode':2,'devsz_mb':64,'subsys':'fdpsub'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                        "desc"), "FDP disabled"));
    qobject_unref(rsp);
    for (i = 0; i < 2; i++) {
        rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                        "'driver':'femu','id':'bad-streams','streams':true,"
                        "'femu_mode':2,'devsz_mb':64,'streams.max':%d}}",
                        i ? 33 : 0);
        g_assert_true(qdict_haskey(rsp, "error"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                            "desc"), "streams.max"));
        qobject_unref(rsp);
    }
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'good-streams','streams':true,"
                    "'femu_mode':2,'devsz_mb':64,'subsys':'streamsub'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'other-streams',"
                    "'femu_mode':2,'devsz_mb':64,'subsys':'streamsub'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                        "desc"), "single controller"));
    qobject_unref(rsp);
}
