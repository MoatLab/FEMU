/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

/*
 * A joining controller runs the FTL of the owner, so gc_erase_order must
 * match it. The owner keeps the default, on: a joiner with it off is
 * refused, and the control, a joiner with the default, is accepted.
 */
void femu_test_gc_erase_order_shared(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QDict *rsp;
    const char *desc;

    femu_shared_add(qts, "order-owner", 5, 1);
    rsp = qtest_qmp(qts,
        "{'execute':'device_add','arguments':{'driver':'femu',"
        "'id':'order-join','addr':'6','subsys':'shared','devsz_mb':4,"
        "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,"
        "'blks_per_pl':80,'pls_per_lun':1,'luns_per_ch':1,'nchs':1,"
        "'gc_erase_order':false}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
    g_test_message("%s", desc);
    g_assert_nonnull(strstr(desc, "gc_erase_order must match"));
    qobject_unref(rsp);

    femu_shared_add(qts, "order-join", 6, 1);
    qos_invalidate_command_line();
}

void femu_test_namespace_failed_identity(void *obj, void *data,
                                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;
    QDict *rsp;
    uint64_t buf = guest_alloc(alloc, 4096);
    char serial[21] = { 0 };
    char nqn[256];

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'rejected','addr':'5',"
                    "'devsz_mb':64,'femu_mode':1,'secsz':0}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'rejected-mixed','addr':'5',"
                    "'devsz_mb':64,'femu_mode':1,'namespaces':2,"
                    "'namespace_modes':'bbssd,csd',"
                    "'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':80,"
                    "'pls_per_lun':1,'luns_per_ch':4,'nchs':4}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'accepted','addr':'5',"
                    "'devsz_mb':64,'femu_mode':1,'namespaces':2,"
                    "'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':80,"
                    "'pls_per_lun':1,'luns_per_ch':4,'nchs':4}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    g_assert_nonnull(pdev);
    femu_enable(&c, pdev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 4, serial, 20);
    g_strchomp(serial);
    g_assert_cmpstr(serial, ==, "vSSD2");
    qtest_memread(qts, buf + 768, nqn, sizeof(nqn));
    g_assert_cmpstr(nqn, ==, "nqn.2021-05.org.femu:vSSD2");
    femu_disable(&c);
    guest_free(alloc, buf);
    g_free(pdev);
    qos_invalidate_command_line();
}

/*
 * power_loss: an FUA write whose page finds no place leaves the buffered
 * copy and its undo record. A is durable, B is buffered over it, and C
 * (FUA) fails. A cut then restores A. Had the FUA dropped B first, the
 * page would read C, which no command made durable.
 */
void femu_test_power_fua_place_fail(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    NvmeRwCmd rw = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0xa1, true);
    femu_power_write(&c, buf, 1, 0, 8, 0xb2, false);
    femu_place_fail_id(c.pdev->bus->qts, "power", 1);
    qtest_memset(c.pdev->bus->qts, buf, 0xc3, 4096);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(7);
    rw.control = cpu_to_le16(NVME_RW_FUA);
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                    NVME_CAP_EXCEEDED);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0xa1);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* Bound the QMP wait even if the device holds up the main loop. */
typedef struct FemuPowerDeadline {
    GMutex lock;
    GCond cond;
    bool done;
} FemuPowerDeadline;

static void *femu_power_deadline(void *opaque)
{
    FemuPowerDeadline *d = opaque;
    gint64 end = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;

    g_mutex_lock(&d->lock);
    while (!d->done) {
        if (!g_cond_wait_until(&d->cond, &d->lock, end)) {
            g_error("power cut did not return within ten seconds");
        }
    }
    g_mutex_unlock(&d->lock);
    return NULL;
}

void femu_test_power_mmio_cut(void *obj, void *data,
                                      QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeRwCmd rw = { .opcode = NVME_CMD_WRITE, .nsid = cpu_to_le32(1),
                     .nlb = cpu_to_le16(7),
                     .dptr.prp1 = cpu_to_le64(0xfed00000) };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (int cut = 0; cut < 16; cut++) {
        FemuPowerDeadline d = { 0 };
        GThread *watchdog;

        femu_power_read(&c, buf, 1, 0, 0);
        g_mutex_init(&d.lock);
        g_cond_init(&d.cond);
        watchdog = g_thread_new("power-cut-timeout", femu_power_deadline, &d);
        for (int i = 0; i < 14; i++) {
            femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        }
        femu_power_cut(&c);
        g_mutex_lock(&d.lock);
        d.done = true;
        g_cond_signal(&d.cond);
        g_mutex_unlock(&d.lock);
        g_thread_join(watchdog);
        g_cond_clear(&d.cond);
        g_mutex_clear(&d.lock);
        femu_power_read(&c, buf, 1, 0, 0);
    }
    g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                   NVME_DATA_TRAS_ERROR);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_dma_pointers(void *obj, void *data,
                                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 12288);
    uint64_t list = guest_alloc(alloc, 4096);
    const uint8_t ops[] = { NVME_CMD_WRITE, NVME_CMD_READ, NVME_CMD_COMPARE };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (int op = 0; op < ARRAY_SIZE(ops); op++) {
        for (int kind = 0; kind < 8; kind++) {
            NvmeRwCmd rw = { .opcode = ops[op], .nsid = cpu_to_le32(1) };
            NvmeSglDescriptor desc[2] = { 0 };
            NvmeSglDescriptor seg = { 0 };

            qtest_memset(qts, buf, 0xa5, 12288);
            rw.dptr.prp1 = cpu_to_le64(0xfed00000);
            if (kind == 1) {
                /* A valid first page must not move before PRP2 is checked. */
                rw.nlb = cpu_to_le16(15);
                rw.dptr.prp1 = cpu_to_le64(buf);
                rw.dptr.prp2 = cpu_to_le64(0xfed00000);
            } else if (kind == 2 || kind == 3) {
                rw.nlb = cpu_to_le16(23);
                rw.dptr.prp1 = cpu_to_le64(buf);
                rw.dptr.prp2 = cpu_to_le64(0xfed00000);
                if (kind == 3) {
                    /* The last entry chains to an MMIO-resident list. */
                    qtest_writeq(qts, list + 4088, 0xfed00000);
                    rw.dptr.prp2 = cpu_to_le64(list + 4088);
                }
            } else if (kind >= 4) {
                rw.flags = 1 << 6;
                seg.addr = cpu_to_le64(0xfed00000);
                seg.len = cpu_to_le32(512);
                if (kind == 5) {
                    rw.nlb = cpu_to_le16(1);
                    desc[0].addr = cpu_to_le64(buf);
                    desc[0].len = cpu_to_le32(512);
                    desc[1] = seg;
                    qtest_memwrite(qts, list, desc, sizeof(desc));
                    seg.addr = cpu_to_le64(list);
                    seg.len = cpu_to_le32(sizeof(desc));
                    seg.type = NVME_SGL_DESCR_TYPE_LAST_SEGMENT << 4;
                } else if (kind == 6) {
                    seg.len = cpu_to_le32(sizeof(desc));
                    seg.type = NVME_SGL_DESCR_TYPE_LAST_SEGMENT << 4;
                } else if (kind == 7) {
                    /* A single descriptor crosses from RAM into VGA MMIO. */
                    rw.nlb = cpu_to_le16(1);
                    seg.addr = cpu_to_le64(0x9fe00);
                    seg.len = cpu_to_le32(1024);
                }
                memcpy(&rw.dptr.sgl, &seg, sizeof(seg));
            }
            g_test_message("opcode 0x%x, pointer case %d", ops[op], kind);
            g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                           NVME_DATA_TRAS_ERROR);
            if (ops[op] == NVME_CMD_READ) {
                uint8_t bytes[4096];

                qtest_memread(qts, buf, bytes, sizeof(bytes));
                for (int i = 0; i < sizeof(bytes); i++) {
                    g_assert_cmphex(bytes[i], ==, 0xa5);
                }
            }
        }
    }
    for (int op = 0; op < 2; op++) {
        NvmeCmd cmd = { .opcode = op ? FEMU_CMD_COPY : NVME_CMD_DSM,
                       .nsid = cpu_to_le32(1),
                       .dptr.prp1 = cpu_to_le64(0xfed00000),
                       .cdw11 = cpu_to_le32(op ? 0 : FEMU_DSM_AD) };

        g_assert_cmphex(FEMU_SC(femu_io(&c, &cmd)), ==, NVME_DATA_TRAS_ERROR);
    }
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_cmb(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    QPCIBar cmb;
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    cmb = qpci_iomap(&femu->dev, 2, NULL);
    femu_power_write(&c, cmb.addr, 1, 0, 8, 0x5a, false);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_COMPARE, 0, cmb.addr), ==,
                   NVME_SUCCESS);
    femu_power_read(&c, cmb.addr, 1, 0, 0x5a);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);
    femu_power_write(&c, cmb.addr, 1, 0, 8, 0x6b, true);
    femu_power_cut(&c);
    femu_power_read(&c, cmb.addr, 1, 0, 0x6b);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_no_drain(void *obj, void *data,
                                      QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    int action = GPOINTER_TO_INT(data);
    uint16_t status;
    uint16_t expected = NVME_SUCCESS;
    NvmeDsmRange ranges[2] = {
        { .nlb = cpu_to_le32(1), .slba = cpu_to_le64(8) },
        { .nlb = cpu_to_le32(1), .slba = cpu_to_le64(UINT64_MAX) },
    };
    NvmeCmd cmd = { .nsid = cpu_to_le32(1),
                    .dptr.prp1 = cpu_to_le64(list) };
    uint64_t src = 0;
    uint16_t nlb = 1;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x5a, false);
    switch (action) {
    case 0:
        cmd.opcode = 0x7f;
        expected = NVME_INVALID_OPCODE;
        status = femu_io(&c, &cmd);
        break;
    case 1:
        status = femu_lba_cmd(&c, NVME_CMD_VERIFY, 0, 8);
        break;
    case 2:
    case 3:
    case 6:
    case 9:
        cmd.opcode = NVME_CMD_DSM;
        if (action != 2) {
            cmd.cdw11 = cpu_to_le32(FEMU_DSM_AD);
        }
        if (action == 3) {
            ranges[0].nlb = 0;
        } else if (action == 6) {
            cmd.cdw10 = cpu_to_le32(1);
            expected = NVME_LBA_RANGE;
        } else if (action == 9) {
            cmd.dptr.prp1 = cpu_to_le64(0xfed00000);
            expected = NVME_DATA_TRAS_ERROR;
        }
        qtest_memwrite(c.pdev->bus->qts, list, ranges, sizeof(ranges));
        status = femu_io(&c, &cmd);
        break;
    case 4:
    case 5:
        status = femu_lba_cmd(&c, action == 4 ? NVME_CMD_WRITE_ZEROES :
                             NVME_CMD_WRITE_UNCOR, UINT64_MAX, 1);
        expected = NVME_LBA_RANGE;
        break;
    case 7:
    case 8:
        if (action == 8) {
            src = UINT64_MAX;
        }
        status = femu_copy(&c, list, 0, &src, &nlb, 1, 1, 0);
        expected = action == 7 ? FEMU_OVERLAP_IO_RANGE : NVME_LBA_RANGE;
        break;
    case 10:
        status = femu_format(&c, 1, 0, 2);
        expected = NVME_INVALID_FIELD;
        break;
    case 11:
    case 12:
        status = femu_sanitize(&c, action == 11 ? 1 : 0);
        expected = action == 11 ? NVME_SUCCESS : NVME_INVALID_FIELD;
        break;
    case 13:
        status = femu_rw(&c, NVME_CMD_COMPARE, 0, buf);
        /* a miscompare fails the same way if retried */
        qtest_writeb(c.pdev->bus->qts, buf,
                     qtest_readb(c.pdev->bus->qts, buf) ^ 0xff);
        g_assert_cmphex(femu_rw(&c, NVME_CMD_COMPARE, 0, buf), ==,
                        NVME_CMP_FAILURE | NVME_DNR);
        break;
    default:
        g_assert_not_reached();
    }
    g_assert_cmphex(FEMU_SC(status), ==, expected);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_mutation(void *obj, void *data,
                                      QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    int action = GPOINTER_TO_INT(data);
    NvmeRwCmd rw = { .opcode = NVME_CMD_WRITE_ZEROES,
                     .nsid = cpu_to_le32(1), .slba = cpu_to_le64(8) };
    NvmeDsmRange range = { .nlb = cpu_to_le32(1), .slba = cpu_to_le64(8) };
    NvmeCmd cmd = { .opcode = NVME_CMD_DSM, .nsid = cpu_to_le32(1),
                    .cdw11 = cpu_to_le32(FEMU_DSM_AD),
                    .dptr.prp1 = cpu_to_le64(list) };
    uint64_t src = 0;
    uint16_t nlb = 1;
    uint64_t programmed;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x5a, false);
    femu_power_write(&c, buf, 2, 0, 8, 0x6b, false);
    g_assert_cmpint(femu_get_log(&c, FEMU_LOG_FEMU_STATS, list, 512, 0), ==,
                   NVME_SUCCESS);
    programmed = qtest_readq(c.pdev->bus->qts, list + 24);
    switch (action) {
    case 0:
    case 1:
    case 2:
        if (action == 1) {
            rw.control = cpu_to_le16(1 << 9);
        } else if (action == 2) {
            rw.opcode = NVME_CMD_WRITE_UNCOR;
        }
        g_assert_cmphex(femu_io(&c, (NvmeCmd *)&rw), ==, NVME_SUCCESS);
        break;
    case 3:
        qtest_memwrite(c.pdev->bus->qts, list, &range, sizeof(range));
        g_assert_cmphex(femu_io(&c, &cmd), ==, NVME_SUCCESS);
        break;
    case 4:
        g_assert_cmphex(femu_copy(&c, list, 8, &src, &nlb, 1, 1, 0), ==,
                       NVME_SUCCESS);
        break;
    case 5:
        g_assert_cmphex(femu_format(&c, 1, 0, 0), ==, NVME_SUCCESS);
        break;
    case 6:
        g_assert_cmphex(femu_sanitize(&c, 2), ==, NVME_SUCCESS);
        break;
    default:
        g_assert_not_reached();
    }
    /* Erase hides the drained bytes; the media counter still proves a drain. */
    g_assert_cmpint(femu_get_log(&c, FEMU_LOG_FEMU_STATS, list, 512, 0), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(c.pdev->bus->qts, list + 24), >, programmed);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, action >= 5 ? 0 : 0x5a);
    femu_power_read(&c, buf, 2, 0, 0);
    if (action == 2) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 8, buf)), ==,
                       NVME_UNRECOVERED_READ);
    } else {
        femu_power_read(&c, buf, 1, 8, action == 4 ? 0x5a : 0);
    }
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_loss(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* Old bytes and untouched neighbors must survive partial overwrites. */
    femu_power_write(&c, buf, 1, 0, 8, 0x31, true);
    femu_power_write(&c, buf, 1, 2, 1, 0x5a, false);
    femu_power_write(&c, buf, 1, 4, 1, 0x6b, false);
    femu_power_write(&c, buf, 1, 8, 1, 0x7c, false);
    femu_power_read(&c, buf, 1, 2, 0x5a);
    femu_power_read(&c, buf, 1, 4, 0x6b);
    femu_power_cut(&c);
    for (int i = 0; i < 8; i++) {
        femu_power_read(&c, buf, 1, i, 0x31);
    }
    femu_power_read(&c, buf, 1, 8, 0);
    femu_power_read(&c, buf, 1, 9, 0);
    /* Recovery may accept another dirty write to the same page. */
    femu_power_write(&c, buf, 1, 2, 1, 0x8d, false);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 2, 0x31);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_durable(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool fua = GPOINTER_TO_INT(data);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x31, false);
    femu_power_write(&c, buf, 1, 8, 8, 0x42, fua);
    if (!fua) {
        femu_power_flush(&c, 1);
    }
    /* A write after the durability command must remain independently dirty. */
    femu_power_write(&c, buf, 1, 9, 1, 0x53, false);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, fua ? 0 : 0x31);
    femu_power_read(&c, buf, 1, 8, 0x42);
    femu_power_read(&c, buf, 1, 9, 0x42);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_destage(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* A one-page cache must program its old page to admit a new page. */
    femu_power_write(&c, buf, 1, 0, 8, 0x31, false);
    femu_power_write(&c, buf, 1, 8, 8, 0x42, false);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0x31);
    femu_power_read(&c, buf, 1, 8, 0);
    guest_free(alloc, buf);
    buf = guest_alloc(alloc, 8192);
    qtest_memset(c.pdev->bus->qts, buf, 0x53, 8192);
    /* Admission must also work within a request larger than the cache. */
    g_assert_cmpint(femu_write_8k(&c, buf, 16, 16), ==, NVME_SUCCESS);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 16, 0x53);
    femu_power_read(&c, buf, 1, 23, 0x53);
    femu_power_read(&c, buf, 1, 24, 0);
    femu_power_read(&c, buf, 1, 31, 0);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_cache_off(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x31, false);
    if (data) {
        QDict *response = qtest_qmp(c.pdev->bus->qts,
            "{'execute':'qom-set', 'arguments':{'path':'/machine/peripheral/power',"
            "'property':'simulate-power-loss', 'value':true}}");

        g_assert_true(qdict_haskey(response, "error"));
        qobject_unref(response);
    } else {
        femu_power_cut(&c);
    }
    femu_power_read(&c, buf, 1, 0, 0x31);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_namespaces(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x31, false);
    femu_power_write(&c, buf, 2, 0, 8, 0x42, false);
    if (data) {
        /* Protected cut drains both namespaces without a host Flush. */
        femu_power_cut(&c);
        femu_power_read(&c, buf, 1, 0, 0x31);
        femu_power_read(&c, buf, 2, 0, 0x42);
    } else {
        NvmeRwCmd rw = { .opcode = NVME_CMD_WRITE_UNCOR,
                         .nsid = cpu_to_le32(2) };

        femu_power_flush(&c, 2);
        femu_power_cut(&c);
        femu_power_read(&c, buf, 1, 0, 0);
        femu_power_read(&c, buf, 2, 0, 0x42);

        /* Reverse the roles and roll back a partial overwrite. */
        femu_power_write(&c, buf, 2, 7, 1, 0x53, false);
        femu_power_write(&c, buf, 1, 0, 8, 0x64, false);
        femu_power_flush(&c, 1);
        femu_power_cut(&c);
        femu_power_read(&c, buf, 1, 7, 0x64);
        femu_power_read(&c, buf, 2, 7, 0x42);

        /* Restore the error bit in NS2 only. */
        g_assert_cmphex(femu_io(&c, (NvmeCmd *)&rw), ==, NVME_SUCCESS);
        femu_power_write(&c, buf, 2, 0, 1, 0x75, false);
        femu_power_cut(&c);
        femu_power_read(&c, buf, 1, 0, 0x64);
        rw.opcode = NVME_CMD_READ;
        rw.dptr.prp1 = cpu_to_le64(buf);
        g_assert_cmphex(FEMU_SC(femu_io(&c, (NvmeCmd *)&rw)), ==,
                       NVME_UNRECOVERED_READ);
    }
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_lifecycle(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    int action = GPOINTER_TO_INT(data);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x31, false);
    if (action == 0) {
        g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_VOLATILE_WRITE_CACHE,
                                               false, 0, 0, NULL)), ==,
                       NVME_SUCCESS);
        /* Disabling the cache must also commit earlier writes. */
    } else if (action == 1) {
        uint32_t cc = qpci_io_readl(c.pdev, c.bar, 0x14);

        qpci_io_writel(c.pdev, c.bar, 0x14, cc | (1 << 14));
        g_assert_cmphex(qpci_io_readl(c.pdev, c.bar, 0x1c) & (3 << 2), ==,
                       NVME_CSTS_SHST_COMPLETE);
    } else {
        /* A controller reset alone neither loses nor commits dirty data. */
        femu_queue_free(&c, &c.io);
        femu_disable(&c);
        femu_enable(&c, &femu->dev, alloc);
        femu_create_io_queues(&c);
        femu_power_read(&c, buf, 1, 0, 0x31);
    }
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, action == 2 ? 0 : 0x31);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_validity(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeDsmRange range = { .nlb = cpu_to_le32(1), .slba = cpu_to_le64(2) };
    NvmeCmd cmd = { .opcode = NVME_CMD_DSM, .nsid = cpu_to_le32(1),
                   .cdw11 = cpu_to_le32(FEMU_DSM_AD) };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x31, false);
    qtest_memwrite(c.pdev->bus->qts, buf, &range, sizeof(range));
    cmd.dptr.prp1 = cpu_to_le64(buf);
    g_assert_cmpint(femu_io(&c, &cmd), ==, NVME_SUCCESS);
    femu_power_write(&c, buf, 1, 2, 1, 0x42, false);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 1, 0x31);
    femu_power_read(&c, buf, 1, 2, 0);
    femu_power_read(&c, buf, 1, 3, 0x31);

    g_assert_cmpint(femu_lba_cmd(&c, NVME_CMD_WRITE_ZEROES, 0, 8), ==,
                   NVME_SUCCESS);
    femu_power_write(&c, buf, 1, 0, 8, 0x53, false);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);

    g_assert_cmpint(femu_lba_cmd(&c, NVME_CMD_WRITE_UNCOR, 0, 8), ==,
                   NVME_SUCCESS);
    femu_power_write(&c, buf, 1, 0, 8, 0x64, false);
    femu_power_cut(&c);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                   NVME_UNRECOVERED_READ);
    femu_power_write(&c, buf, 1, 0, 8, 0x75, true);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0x75);

    femu_power_write(&c, buf, 1, 8, 8, 0x86, false);
    g_assert_cmpint(femu_format(&c, 1, 0, 0), ==, NVME_SUCCESS);
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0);
    femu_power_read(&c, buf, 1, 8, 0);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_flush_pending(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
    NvmeRwCmd rw = { .opcode = NVME_CMD_WRITE, .nsid = cpu_to_le32(1) };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_power_write(&c, buf, 1, 0, 8, 0x31, false);
    qtest_memset(c.pdev->bus->qts, buf, 0x42, 4096);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(7);
    femu_submit(&c, &c.io, &flush);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    for (int i = 0; i < 2; i++) {
        g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                       NVME_SUCCESS);
    }
    femu_power_cut(&c);
    femu_power_read(&c, buf, 1, 0, 0x31);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_power_log(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    QTestState *qts = femu->dev.bus->qts;
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (int cut = 1; cut <= 2; cut++) {
        femu_power_cut(&c);
        if (!data) {
            g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO,
                                               buf, 512, 0)), ==, NVME_SUCCESS);
            g_assert_cmpuint(qtest_readq(qts, buf + 144), ==, cut);
            g_assert_cmpuint(qtest_readq(qts, buf + 152), ==, 0);
        } else {
            uint64_t e;

            g_assert_cmpint(femu_pel(&c, 1, buf, 4096, 0), ==, NVME_SUCCESS);
            g_assert_cmpint(femu_pel_count(qts, buf, 0x05, 0x08), ==, cut);
            e = femu_pel_at(qts, buf, 0);
            g_assert_cmphex(qtest_readb(qts, e), ==, 0x05);
            g_assert_cmpint(qtest_readb(qts, e + 1), ==, 2);
            g_assert_cmpint(qtest_readb(qts, e + 2), ==, 21);
            g_assert_cmpint(qtest_readw(qts, e + 22), ==, 21);
            g_assert_cmphex(qtest_readw(qts, e + 24), ==, 0x08);
            g_assert_cmphex(qtest_readw(qts, e + 26), ==, 0);
            g_assert_cmpuint(qtest_readq(qts, e + 28), ==, cut);
            g_assert_cmpuint(qtest_readq(qts, e + 36), ==, 0);
            g_assert_cmphex(qtest_readb(qts, e + 44), ==, 0);
            g_assert_cmpint(femu_pel(&c, 2, 0, 4, 0), ==, NVME_SUCCESS);
        }
    }
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

static void femu_events_now(QTestState *qts, uint32_t ms)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/ev',"
                           "'property':'x-events-now','value':%u}}", ms);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

static char *femu_ana_states(QTestState *qts)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/ev',"
                           "'property':'ana-state'}}");
    char *v = g_strdup(qdict_get_str(rsp, "return"));

    qobject_unref(rsp);
    return v;
}

/*
 * events_file: ANA state 3 at 100 ms, back to 1 at 300 ms. The schedule
 * waits until the first enable. x-events-now steps the time: at 150 ms the
 * first event ran and the second waits. A controller reset keeps both the
 * results and the epoch, and at 350 ms the second runs.
 */
void femu_test_events(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-events-XXXXXX", NULL);
    g_autofree char *path = femu_events_file(dir,
        "# ANA path change and back\n100 ana=1:3\n300 ana=1:1\n");
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
        "femu_mode=1,ana=on,events_file=%s", path);
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    g_autofree char *ana = NULL;
    QDict *rsp;

    g_assert_cmpstr(qdict_get_str(femu_events_q(qts, "ev", &rsp), "state"),
                    ==, "waiting");
    qobject_unref(rsp);
    /* the test clock from the start: no event runs on host time */
    femu_events_now(qts, 0);
    femu_enable(&c, pdev, &qs->alloc);
    femu_events_now(qts, 150);
    g_assert_cmpstr(femu_events_field(qts, "ev", 0, "result", &rsp), ==,
                    "done");
    qobject_unref(rsp);
    g_assert_cmpstr(femu_events_field(qts, "ev", 1, "result", &rsp), ==,
                    "pending");
    qobject_unref(rsp);
    ana = femu_ana_states(qts);
    g_assert_cmpstr(ana, ==, "1:3");

    /* a reset keeps the epoch and what ran */
    femu_disable(&c);
    femu_enable(&c, pdev, &qs->alloc);
    g_assert_cmpstr(qdict_get_str(femu_events_q(qts, "ev", &rsp), "state"),
                    ==, "running");
    qobject_unref(rsp);
    femu_events_now(qts, 350);
    g_assert_cmpstr(femu_events_field(qts, "ev", 1, "result", &rsp), ==,
                    "done");
    qobject_unref(rsp);
    g_assert_cmpstr(qdict_get_str(femu_events_q(qts, "ev", &rsp), "state"),
                    ==, "done");
    qobject_unref(rsp);
    /* each event ran once: the reset did not start the list again */
    g_assert_cmpint(femu_events_ran(qts, "ev", 0), ==, 150);
    g_assert_cmpint(femu_events_ran(qts, "ev", 1), ==, 350);
    g_free(ana);
    ana = femu_ana_states(qts);
    g_assert_cmpstr(ana, ==, "1:1");

    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    unlink(path);
    rmdir(dir);
}

/* realize refuses a file it cannot run, and names the line */
/* device_add of femu @id at @addr with events_file @path */
static QDict *femu_events_add(QTestState *qts, const char *id, int addr,
                              const char *path)
{
    g_autofree char *add = g_strdup_printf(
        "{'execute':'device_add','arguments':{'driver':'femu','id':'%s',"
        "'addr':'%d','devsz_mb':16,'femu_mode':1,'ana':true,"
        "'events_file':'%s'}}", id, addr, path);

    return qtest_qmp(qts, "%p", qobject_from_json(add, NULL));
}

/*
 * A file that cannot be read is refused, not taken as empty: a directory
 * opens, then its read fails. The line limit counts physical lines: 1025
 * comment lines with no final newline are refused, and 1024 are not,
 * with a final newline or without. An empty file is accepted.
 */
static void femu_events_lines(QTestState *qts, const char *dir)
{
    static const struct {
        int nr;
        bool newline;
        bool ok;
    } k[] = {
        { 1025, false, false }, { 1024, false, true }, { 1024, true, true },
        { 0, false, true },
    };
    QDict *rsp;

    rsp = femu_events_add(qts, "evbad", 6, dir);
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), ": read failed"));
    qobject_unref(rsp);
    for (size_t i = 0; i < ARRAY_SIZE(k); i++) {
        GString *g = g_string_new(NULL);
        g_autofree char *path = NULL;
        g_autofree char *id = g_strdup_printf("evok%zu", i);

        for (int j = 0; j < k[i].nr; j++) {
            g_string_append(g, j ? "\n# c" : "# c");
        }
        if (k[i].newline) {
            g_string_append_c(g, '\n');
        }
        path = femu_events_file(dir, g->str);
        g_string_free(g, true);
        rsp = femu_events_add(qts, k[i].ok ? id : "evbad",
                              k[i].ok ? 7 + (int)i : 6, path);
        if (k[i].ok) {
            g_assert_true(qdict_haskey(rsp, "return"));
        } else {
            g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp,
                                                                  "error"),
                                                  "desc"),
                                    "more than 1024 lines"));
        }
        qobject_unref(rsp);
        unlink(path);
    }
}

void femu_test_events_bad(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-events-XXXXXX", NULL);
    QOSState *qs = qtest_pc_boot("-machine pc -nodefaults");
    static const struct {
        const char *text;
        const char *msg;
    } cases[] = {
        { "abc ana=1:2\n", "line 1: a time in ms" },
        { "# ok\n100 frob\n", "line 2: unknown action" },
        { "100+0~1 ana=1:2\n", "line 1: a window" },
        { "99999999999999999999 ana=1:2\n", "line 1: a time in ms" },
        { "100 ana=1:4\n", "line 1: ana state must be 1, 2 or 3" },
        { "100 ana=1:2 extra\n", "line 1: one action" },
        { "100 ana=4294967297:3\n", "line 1: ana takes" },
        { "100 power-loss\n", "needs power_loss=on" },
    };

    for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *path = femu_events_file(dir, cases[i].text);
        QDict *rsp = qtest_qmp(qs->qts, "{'execute':'device_add','arguments':{"
                               "'driver':'femu','id':'evbad','addr':'6',"
                               "'devsz_mb':16,'femu_mode':1,'ana':true,"
                               "'events_file':%s}}", path);
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("events refused: %s", desc);
        g_assert_nonnull(strstr(desc, cases[i].msg));
        qobject_unref(rsp);
        unlink(path);
    }
    femu_events_lines(qs->qts, dir);
    qtest_pc_shutdown(qs);
    rmdir(dir);
}

/* the real timer runs an event after the enable, with no test clock */
void femu_test_events_timer(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-events-XXXXXX", NULL);
    g_autofree char *path = femu_events_file(dir, "50 ana=1:2\n");
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
        "femu_mode=1,ana=on,events_file=%s", path);
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    g_autofree char *state = NULL;
    QDict *rsp;
    int i;

    femu_enable(&c, pdev, &qs->alloc);
    for (i = 0; i < 300; i++) {
        g_free(state);
        state = g_strdup(qdict_get_str(femu_events_q(qs->qts, "ev", &rsp),
                                       "state"));
        qobject_unref(rsp);
        if (!strcmp(state, "done")) {
            break;
        }
        g_usleep(10000);
    }
    g_assert_cmpstr(state, ==, "done");
    g_assert_cmpstr(femu_events_field(qs->qts, "ev", 0, "result", &rsp), ==,
                    "done");
    qobject_unref(rsp);
    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    unlink(path);
    rmdir(dir);
}

/* device_add of a femu with @props and events_file @path */
static QDict *femu_fs_add(QTestState *qts, const char *id, int addr,
                          const char *props, const char *path)
{
    g_autofree char *add = g_strdup_printf(
        "{'execute':'device_add','arguments':{'driver':'femu','id':'%s',"
        "'addr':'%d','devsz_mb':16,%s,'events_file':'%s'}}", id, addr,
        props, path);

    return qtest_qmp(qts, "%p", qobject_from_json(add, NULL));
}

#define FEMU_FS_BB      "'femu_mode':1"
#define FEMU_FS_ANA     "'femu_mode':1,'ana':true"
#define FEMU_FS_PL      "'femu_mode':1,'buffer_size':16,'vwc':1," \
                        "'power_loss':true"

/* @text padded with spaces to @len bytes, then a newline */
static void femu_fs_pad(GString *g, const char *text, size_t len)
{
    g_string_append(g, text);
    for (size_t i = strlen(text); i < len; i++) {
        g_string_append_c(g, ' ');
    }
    g_string_append_c(g, '\n');
}

/*
 * Realize refuses each bad command line and names its line. Each refusal
 * has an accepted twin that differs in one value, realized at the end,
 * so a check that refuses everything fails too. Time lines keep their
 * grammar: no option, and no new action.
 */
void femu_test_fsched_bad(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-fsched-XXXXXX", NULL);
    QOSState *qs = qtest_pc_boot("-machine pc -nodefaults");
    QTestState *qts = qs->qts;
    static const struct {
        const char *props;
        const char *text;
        const char *msg;
    } cases[] = {
        { FEMU_FS_BB, "# c\n\n@write#0 hang\n", "line 3: #N takes N from 1" },
        { FEMU_FS_BB, "@write#18446744073709551616 hang\n",
          "line 1: #N takes N" },
        { FEMU_FS_BB, "@write%1000001~1 hang\n", "line 1: %PPM~SEED takes" },
        { FEMU_FS_BB, "@write%5~9223372036854775808 hang\n",
          "line 1: %PPM~SEED takes" },
        { FEMU_FS_BB, "@write#1 delay ms=600001\n", "line 1: ms= takes" },
        { FEMU_FS_ANA, "100 ana=1:2\n@dsm#1 hang\n",
          "line 2: @dsm: Dataset Management and Copy are not matchable" },
        { FEMU_FS_BB, "@copy#1 hang\n", "line 1: @copy: Dataset Management" },
        { FEMU_FS_BB, "@write#1 hang\n@write#1 frob\n",
          "line 2: unknown action 'frob'" },
        { FEMU_FS_BB, "@write,ns=1,ns=1#1 hang\n", "line 1: ns= given twice" },
        { FEMU_FS_BB, "@write#1 delay ms=5 ms=6\n", "line 1: ms= given twice" },
        { FEMU_FS_BB, "@write#1 hang at=pre\n",
          "line 1: hang takes no option 'at'" },
        { FEMU_FS_BB, "@write,zone=1#1 hang\n", "line 1: unknown match key" },
        { FEMU_FS_BB, "@write,ns=2#1 hang\n", "line 1: ns= names no" },
        { FEMU_FS_BB, "@write,lba=0-99999999#1 hang\n",
          "line 1: lba= 0-99999999 is past the namespace" },
        { FEMU_FS_BB, "@flush,lba=0-1#1 hang\n", "line 1: @flush has no LBA" },
        { FEMU_FS_BB, "@read#1 write-fail\n",
          "line 1: action write-fail takes @write, @fua or @wzero only" },
        { FEMU_FS_PL, "@fua#1 wb-fail\n",
          "line 1: action wb-fail takes @write" },
        { FEMU_FS_BB, "@any#1 power-loss\n",
          "line 1: action power-loss needs power_loss=on" },
        { FEMU_FS_BB, "@any#1 cfs\n", "line 1: action cfs needs power_loss" },
        { FEMU_FS_BB, "@fua#1 fua-lie\n", "fua-lie needs power_loss=on" },
        { FEMU_FS_PL, "@any#1 power-loss keep=1000001\n",
          "line 1: keep= takes 0 to 1000000" },
        { FEMU_FS_PL, "@write#1 wb-fail mode=unc mode=old\n",
          "line 1: mode= given twice" },
        { FEMU_FS_PL, "@write#1 sdc kind=flip\n",
          "line 1: action sdc needs sdc=on" },
        { "'femu_mode':1,'buffer_size':16,'vwc':0,'power_loss':true",
          "@flush#1 flush-lie\n", "line 1: action flush-lie needs vwc=1" },
        { FEMU_FS_PL ",'durable_at_done':true", "@any#1 power-loss\n",
          "power-loss is not supported with durable_at_done" },
        { FEMU_FS_PL ",'awupf_lbas':2", "@any#1 power-loss keep=5 grain=lba\n",
          "line 1: grain=lba needs awupf_lbas of 0 or 1" },
        { "'femu_mode':2", "@any#1 hang\n",
          "line 1: command lines are not supported with a mode other" },
        { FEMU_FS_BB ",'ns_mgmt':true", "@any#1 hang\n",
          "command lines are not supported with ns_mgmt" },
        /* a time line keeps the time grammar */
        { FEMU_FS_PL, "5000 power-loss at=pre\n",
          "line 1: one action after the time" },
        { FEMU_FS_PL, "5000 cfs\n", "line 1: unknown action 'cfs'" },
    };
    GString *g;
    QDict *rsp;

    for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *path = femu_events_file(dir, cases[i].text);
        const char *desc;

        rsp = femu_fs_add(qts, "fsbad", 6, cases[i].props, path);
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("fsched refused: %s", desc);
        g_assert_nonnull(strstr(desc, cases[i].msg));
        qobject_unref(rsp);
        unlink(path);
    }

    /* the limits: a line of 257 bytes, 1025 lines, 65537 bytes, 1025 */
    g = g_string_new(NULL);
    femu_fs_pad(g, "@write#1 hang", 257);
    {
        g_autofree char *path = femu_events_file(dir, g->str);

        rsp = femu_fs_add(qts, "fsbad", 6, FEMU_FS_BB, path);
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"),
                                "line 1: longer than 256 bytes"));
        qobject_unref(rsp);
        unlink(path);
    }
    g_string_truncate(g, 0);
    for (int i = 0; i < 1025; i++) {
        g_string_append(g, "# c\n");
    }
    {
        g_autofree char *path = femu_events_file(dir, g->str);

        rsp = femu_fs_add(qts, "fsbad", 6, FEMU_FS_BB, path);
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"),
                                "more than 1024 lines"));
        qobject_unref(rsp);
        unlink(path);
    }
    /*
     * 1025 command lines and no final newline: the line limit refuses
     * it. Each event takes a line, so no file passes the line limit and
     * then fails the event limit; that check is only a guard.
     */
    g_string_truncate(g, 0);
    for (int i = 0; i < 1025; i++) {
        g_string_append(g, i ? "\n@write#1 hang" : "@write#1 hang");
    }
    {
        g_autofree char *path = femu_events_file(dir, g->str);

        rsp = femu_fs_add(qts, "fsbad", 6, FEMU_FS_BB, path);
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"),
                                "more than 1024 lines"));
        qobject_unref(rsp);
        unlink(path);
    }
    /* 1024 lines of 64 bytes: 65536 bytes, at every limit */
    g_string_truncate(g, 0);
    for (int i = 0; i < 1024; i++) {
        g_autofree char *l = g_strdup_printf("@write%%1~%d hang", i);

        femu_fs_pad(g, l, 63);
    }
    g_assert_cmpuint(g->len, ==, 65536);
    {
        g_autofree char *path = NULL;
        g_auto(GStrv) ent = NULL;
        g_autofree char *sel = NULL;

        g_string_append_c(g, '#');
        path = femu_events_file(dir, g->str);
        rsp = femu_fs_add(qts, "fsbad", 6, FEMU_FS_BB, path);
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"),
                                "a text file of at most 64 KiB"));
        qobject_unref(rsp);
        unlink(path);

        /* the twin, one byte shorter: every line kept, none cut */
        g_string_truncate(g, 65536);
        g_free(path);
        path = femu_events_file(dir, g->str);
        rsp = femu_fs_add(qts, "fsok1", 7, FEMU_FS_BB, path);
        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
        sel = femu_fault_sel(qts, "fsok1");
        ent = g_strsplit(sel, " ", -1);
        g_assert_cmpuint(g_strv_length(ent), ==, 1024);
        g_assert_cmpstr(ent[1023], ==, "1024:0:0:0:0:0");
        unlink(path);
    }

    /* the accepted twins of the refusals above */
    g_string_truncate(g, 0);
    g_string_append(g, "# the largest values\n100 ana=1:2\n");
    femu_fs_pad(g, "@write#18446744073709551615 hang", 256);
    g_string_append(g, "@write%1000000~9223372036854775807 delay ms=600000\n"
                    "@flush#1 hang\n@any#1 ana=1:3\n@wzero#1 write-fail\n"
                    "@read#1 read-unc\n@fua#1 write-fail\n");
    {
        g_autofree char *path = femu_events_file(dir, g->str);
        g_autofree char *sel = NULL;
        QDict *r;
        QList *ev;

        rsp = femu_fs_add(qts, "fsok2", 8, FEMU_FS_ANA, path);
        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
        sel = femu_fault_sel(qts, "fsok2");
        g_assert_cmpstr(sel, ==, "3:0:0:0:0:0 4:0:0:0:0:0 5:0:0:0:0:0 "
                        "6:0:0:0:0:0 7:0:0:0:0:0 8:0:0:0:0:0 9:0:0:0:0:0");
        /* query-femu-events lists the time line alone, as before */
        r = femu_events_q(qts, "fsok2", &rsp);
        ev = qdict_get_qlist(r, "events");
        g_assert_cmpuint(qlist_size(ev), ==, 1);
        g_assert_cmpint(qdict_get_int(qobject_to(QDict, qlist_peek(ev)),
                                      "line"), ==, 2);
        g_assert_cmpstr(qdict_get_str(r, "state"), ==, "waiting");
        qobject_unref(rsp);
        unlink(path);
    }
    {
        g_autofree char *path = femu_events_file(dir,
            "@any#1 power-loss at=pre keep=1000000 grain=page "
            "seed=9223372036854775807\n@any#1 cfs at=pre\n"
            "@write#1 wb-fail mode=old report=once aer=on\n@fua#1 fua-lie\n"
            "@flush#1 flush-lie\n@write#1 sdc kind=misdirect lba=0\n"
            "@any#1 power-loss keep=5 grain=lba\n");

        rsp = femu_fs_add(qts, "fsok3", 9, FEMU_FS_PL ",'sdc':true", path);
        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
        unlink(path);
    }
    g_string_free(g, true);
    qtest_pc_shutdown(qs);
    rmdir(dir);
}

/*
 * #N selects the Nth match only; a Read does not count for @write, nor
 * a Write that fails the view checks. lba= matches any overlap. Device
 * ev2 has one #2 line: its schedule is done after the second Write, and
 * ev has odds lines, so it stays running. ev3 has time lines only: it
 * has no matcher, so x-fault-sel fails.
 */
void femu_test_fsched_match(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-fsched-XXXXXX", NULL);
    g_autofree char *p1 = g_build_filename(dir, "m1", NULL);
    g_autofree char *p2 = g_build_filename(dir, "m2", NULL);
    g_autofree char *p3 = g_build_filename(dir, "m3", NULL);
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *pdev;
    QPCIDevice *pdev2;
    FemuCtrlState c = { 0 };
    FemuCtrlState c2 = { 0 };
    g_autofree char *sel = NULL;
    uint64_t buf;
    uint64_t nsze;
    uint32_t lbsz;
    QDict *rsp;

    g_assert_true(g_file_set_contents(p1,
        "# match lines\n"
        "@write#3 write-fail\n"
        "@read#2 read-unc\n"
        "@write,lba=8-15%1000000~1 delay ms=1\n"
        "@flush%1000000~3 delay ms=1\n", -1, NULL));
    g_assert_true(g_file_set_contents(p2, "@write#2 delay ms=1\n", -1,
                                      NULL));
    g_assert_true(g_file_set_contents(p3, "100 ana=1:2\n", -1, NULL));
    qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-device femu,id=ev,addr=5,devsz_mb=16,femu_mode=1,events_file=%s "
        "-device femu,id=ev2,addr=6,devsz_mb=16,femu_mode=1,events_file=%s "
        "-device femu,id=ev3,addr=7,devsz_mb=16,femu_mode=1,ana=on,"
        "events_file=%s", p1, p2, p3);
    qts = qs->qts;
    pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    pdev2 = qpci_device_find(qs->pcibus, QPCI_DEVFN(6, 0));
    buf = guest_alloc(&qs->alloc, 4096);

    /* no command line: no matcher, so nothing for x-fault-sel to show */
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/ev3',"
                    "'property':'x-fault-sel'}}");
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "needs a command line"));
    qobject_unref(rsp);

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    femu_identify_ns(&c, &nsze, &lbsz);
    g_assert_cmpuint(lbsz, ==, 512);

    /* Writes 1 and 2 match line 2, and the Read counts for line 3 only */
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 0, 8, false, buf), ==, 0);
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_READ, 0, 8, false, buf), ==, 0);
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 0, 8, false, buf), ==, 0);
    sel = femu_fault_sel(qts, "ev");
    g_assert_cmpstr(sel, ==, "2:2:0:0:0:0 3:1:0:0:0:0 4:0:0:0:0:0 "
                    "5:0:0:0:0:0");
    g_free(sel);
    /*
     * the 3rd Write is selected, and write-fail ends it with Write Fault;
     * the 4th (blocks 4 to 11) is not
     */
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 0, 8, false, buf), ==,
                    NVME_WRITE_FAULT);
    g_assert_cmpuint(femu_fault_sel_field(qts, "ev", 0, 3), ==, 1);
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 4, 8, false, buf), ==, 0);
    /* blocks 0 to 7 and 16 to 23 are next to 8-15 but outside it */
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 16, 8, false, buf), ==, 0);
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 15, 1, false, buf), ==, 0);
    /* past the namespace: the view check fails, so no line counts it */
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, nsze, 1, false, buf), !=,
                    0);
    /* the 2nd Read: read-unc ends it */
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_READ, 0, 8, false, buf), ==,
                    NVME_UNRECOVERED_READ);
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_FLUSH, 0, 1, false, buf), ==, 0);
    sel = femu_fault_sel(qts, "ev");
    g_assert_cmpstr(sel, ==, "2:6:1:1:0:0 3:2:1:1:0:0 4:2:2:2:0:0 "
                    "5:1:1:1:0:0");
    g_assert_cmpstr(qdict_get_str(femu_events_q(qts, "ev", &rsp), "state"),
                    ==, "running");
    qobject_unref(rsp);

    /* ev2: running until its one #2 line has seen its second Write */
    g_assert_cmpstr(qdict_get_str(femu_events_q(qts, "ev2", &rsp), "state"),
                    ==, "waiting");
    qobject_unref(rsp);
    femu_enable(&c2, pdev2, &qs->alloc);
    femu_create_io_queues(&c2);
    g_assert_cmphex(femu_fs_io(&c2, NVME_CMD_WRITE, 0, 8, false, buf), ==, 0);
    g_assert_cmpstr(qdict_get_str(femu_events_q(qts, "ev2", &rsp), "state"),
                    ==, "running");
    qobject_unref(rsp);
    g_assert_cmphex(femu_fs_io(&c2, NVME_CMD_WRITE, 0, 8, false, buf), ==, 0);
    g_assert_cmpstr(qdict_get_str(femu_events_q(qts, "ev2", &rsp), "state"),
                    ==, "done");
    qobject_unref(rsp);

    femu_queue_free(&c2, &c2.io);
    femu_disable(&c2);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev);
    g_free(pdev2);
    qtest_pc_shutdown(qs);
    unlink(p1);
    unlink(p2);
    unlink(p3);
    rmdir(dir);
}

/* the next draws of x-fault-draw after seed @seed */
static uint32_t femu_fault_draw(QTestState *qts, uint32_t seed, bool set)
{
    QDict *rsp;
    uint32_t d;

    if (set) {
        rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                        "'path':'/machine/peripheral/ev',"
                        "'property':'x-fault-draw','value':%u}}", seed);
        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
    }
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/ev',"
                    "'property':'x-fault-draw'}}");
    d = qdict_get_int(rsp, "return");
    qobject_unref(rsp);
    return d;
}

/*
 * %PPM~SEED at the ends of the draw range. Seed 1147169 draws 0 first and
 * seed 221237 draws 999999, as x-fault-draw shows: PPM 0 and 999999 then
 * do not select, PPM 1 and 1000000 do. Over 64 matches, seeds 1 and 2
 * give the masks that x-fault-draw predicts, which differ.
 */
void femu_test_fsched_ppm(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-fsched-XXXXXX", NULL);
    g_autofree char *path = femu_events_file(dir,
        "@write,lba=0-7%0~1147169 hang\n"
        "@write,lba=0-7%1~1147169 write-fail\n"
        "@write,lba=0-7%999999~221237 delay ms=1\n"
        "@write,lba=0-7%1000000~221237 delay ms=2\n"
        "@write,lba=100-107%500000~1 delay ms=1\n"
        "@write,lba=200-207%500000~2 delay ms=1\n");
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
        "femu_mode=1,events_file=%s", path);
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    g_autofree char *sel = NULL;
    uint64_t want[2] = { 0, 0 };
    uint64_t got[2] = { 0, 0 };

    g_assert_cmpuint(femu_fault_draw(qts, 1147169, true), ==, 0);
    g_assert_cmpuint(femu_fault_draw(qts, 221237, true), ==, 999999);
    for (int s = 0; s < 2; s++) {
        for (int i = 0; i < 64; i++) {
            if (femu_fault_draw(qts, s + 1, i == 0) < 500000) {
                want[s] |= 1ULL << i;
            }
        }
    }
    g_test_message("masks 0x%016" PRIx64 " 0x%016" PRIx64, want[0], want[1]);
    g_assert_cmphex(want[0], ==, 0xdc7631c660aa7582ULL);
    g_assert_cmphex(want[1], ==, 0xfabb7a286a7d1755ULL);

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    /* line 2 selects: write-fail ends the Write */
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 0, 1, false, buf), ==,
                    NVME_WRITE_FAULT);
    sel = femu_fault_sel(qts, "ev");
    g_assert_cmpstr(sel, ==, "1:1:0:0:0:0 2:1:1:1:0:0 3:1:0:0:0:0 "
                    "4:1:1:1:0:0 5:0:0:0:0:0 6:0:0:0:0:0");
    for (int s = 0; s < 2; s++) {
        for (int i = 0; i < 64; i++) {
            uint64_t before = femu_fault_sel_field(qts, "ev", 4 + s, 2);

            g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 100 + 100 * s, 1,
                                       false, buf), ==, 0);
            if (femu_fault_sel_field(qts, "ev", 4 + s, 2) != before) {
                got[s] |= 1ULL << i;
            }
        }
        g_assert_cmphex(got[s], ==, want[s]);
    }
    g_assert_cmphex(got[0], !=, got[1]);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    unlink(path);
    rmdir(dir);
}

/*
 * The view counts extended metadata toward MDTS, as nvme_rw() does. With
 * 512-byte blocks, 8 bytes of extended metadata and MDTS 8 KiB, a 16-block
 * Read moves 8320 bytes: the controller refuses it, and no line counts
 * it, though its data alone (8192 bytes) fits. A 7-block Read is the
 * control: it runs and counts.
 */
void femu_test_fsched_mdts(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-fsched-XXXXXX", NULL);
    g_autofree char *path = femu_events_file(dir,
                                             "@read%1000000~1 read-unc\n");
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
        "femu_mode=1,meta=8,mc=3,extended=1,mdts=1,events_file=%s", path);
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    g_autofree char *sel = NULL;

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_READ, 0, 16, false, buf), ==,
                    NVME_INVALID_FIELD);
    sel = femu_fault_sel(qs->qts, "ev");
    g_assert_cmpstr(sel, ==, "1:0:0:0:0:0");
    g_free(sel);
    /* the control runs, counts, and read-unc ends it */
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_READ, 0, 7, false, buf), ==,
                    NVME_UNRECOVERED_READ);
    sel = femu_fault_sel(qs->qts, "ev");
    g_assert_cmpstr(sel, ==, "1:1:1:1:0:0");

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    unlink(path);
    rmdir(dir);
}

/*
 * Unplug while the FTL thread holds the schedule. x-fault-hold parks the
 * FTL thread inside femu_fsched_step(), the lines in hand, for 1 s; the
 * time runs out on that thread, since the main loop is busy with the
 * unplug. Teardown must join the thread before it frees the schedule:
 * with the free moved back before femu_stop_pollers(), an ASan build
 * reports a use after free in femu_fs_match(). The unplug also takes
 * most of the hold, because the join waits for the parked reader.
 */
void femu_test_fsched_unplug(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *dir = g_dir_make_tmp("femu-fsched-XXXXXX", NULL);
    g_autofree char *path = femu_events_file(dir,
                                             "@write%1000000~1 hang\n");
    g_autofree char *add = g_strdup_printf(
        "{'execute':'device_add','arguments':{'driver':'femu','id':'fh',"
        "'addr':'5','femu_mode':1,'devsz_mb':16,'events_file':'%s'}}",
        path);
    FemuCtrlState c = { 0 };
    QPCIDevice *pdev;
    NvmeRwCmd rw = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    int64_t t0;
    int64_t ms;
    int waited = 0;
    QDict *rsp;

    rsp = qtest_qmp(qts, "%p", qobject_from_json(add, NULL));
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&c, pdev, alloc);
    femu_create_io_queues(&c);
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/fh',"
                             "'property':'x-fault-hold','value':1000}}");
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    for (;;) {
        rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                        "'path':'/machine/peripheral/fh',"
                        "'property':'x-fault-held'}}");
        if (qdict_get_int(rsp, "return") == 1) {
            qobject_unref(rsp);
            break;
        }
        qobject_unref(rsp);
        g_assert_cmpint(waited++, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }
    t0 = g_get_monotonic_time();
    qpci_unplug_acpi_device_test(qts, "fh", 5);
    ms = (g_get_monotonic_time() - t0) / 1000;
    g_test_message("unplug with a parked reader took %" PRId64 " ms", ms);
    g_assert_cmpint(ms, >=, 500);
    g_free(pdev);
    unlink(path);
    rmdir(dir);
    qos_invalidate_command_line();
}

/* one command line of femu_test_fsched_groups and its outcome */
typedef struct FemuFsCase {
    const char *text;
    char out;           /* N none, A applied, S superseded, X no effect */
} FemuFsCase;

/*
 * Conflict groups, on one power_loss device. Each scenario has its own
 * blocks and one command. The first selected line of a group wins, in
 * file order; each pair is also given in reverse order. Eligibility uses
 * the original command: after an applied fua-lie, a later @fua line still
 * matches, and wb-fail alone on a FUA Write has no effect. The same lines
 * on a plain Write are the control: neither @fua line matches. Lines of
 * other groups each apply. Each line here lets its command complete. A
 * terminal line holds the CQE, so test-fsched.c checks those pairs.
 */
void femu_test_fsched_groups(void *obj, void *data, QGuestAllocator *alloc)
{
    static const FemuFsCase k[] = {
        { "@write,lba=0-7#1 write-fail", 'A' },
        { "@write,lba=0-7#1 wb-fail", 'S' },
        { "@write,lba=8-15#1 wb-fail", 'A' },
        { "@write,lba=8-15#1 write-fail", 'S' },
        { "@write,lba=16-23#1 wb-fail mode=unc", 'A' },
        { "@write,lba=16-23#1 wb-fail mode=old", 'S' },
        { "@fua,lba=24-31#1 fua-lie", 'A' },            /* FUA Write */
        { "@fua,lba=24-31#1 delay ms=1", 'A' },
        { "@write,lba=24-31#1 wb-fail", 'S' },
        { "@fua,lba=32-39#1 fua-lie", 'N' },            /* plain Write */
        { "@fua,lba=32-39#1 delay ms=1", 'N' },
        { "@write,lba=32-39#1 wb-fail", 'A' },
        { "@write,lba=40-47#1 wb-fail", 'X' },          /* FUA Write */
        { "@write,lba=48-55#1 sdc kind=flip", 'A' },
        { "@write,lba=48-55#1 sdc kind=lost", 'S' },
        { "@write,lba=56-63#1 delay ms=1", 'A' },
        { "@write,lba=56-63#1 delay ms=2", 'S' },
        { "@write,lba=56-63#1 write-fail", 'A' },
        { "@write,lba=64-71#1 sdc kind=lost", 'A' },
        { "@write,lba=64-71#1 sdc kind=flip", 'S' },
        { "@write,lba=72-79#1 write-fail", 'A' },
        { "@write,lba=72-79#1 sdc kind=flip", 'A' },
        { "@write,lba=72-79#1 delay ms=1", 'A' },
    };
    g_autofree char *dir = g_dir_make_tmp("femu-fsched-XXXXXX", NULL);
    g_autofree char *path = NULL;
    g_autofree char *sel = NULL;
    GString *text = g_string_new(NULL);
    GString *want = g_string_new(NULL);
    QOSState *qs;
    QPCIDevice *pdev;
    FemuCtrlState c = { 0 };
    uint64_t buf;

    for (size_t i = 0; i < ARRAY_SIZE(k); i++) {
        bool m = k[i].out != 'N';

        g_string_append_printf(text, "%s\n", k[i].text);
        g_string_append_printf(want, "%s%zu:%d:%d:%d:%d:%d", i ? " " : "",
                               i + 1, m, m, k[i].out == 'A',
                               k[i].out == 'S', k[i].out == 'X');
    }
    path = femu_events_file(dir, text->str);
    qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
        "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,sdc=on,"
        "events_file=%s", path);
    pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    buf = guest_alloc(&qs->alloc, 4096);
    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    /*
     * one one-block Write per scenario; those at 24 and 40 have FUA. An
     * applied write-fail (at 0, 56 and 72) ends its Write with Write
     * Fault; a superseded one (at 8) does not.
     */
    for (uint64_t slba = 0; slba < 80; slba += 8) {
        bool wf = slba == 0 || slba == 56 || slba == 72;

        g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, slba, 1,
                                   slba == 24 || slba == 40, buf), ==,
                        wf ? NVME_WRITE_FAULT : 0);
    }
    sel = femu_fault_sel(qs->qts, "ev");
    g_test_message("x-fault-sel %s", sel);
    g_assert_cmpstr(sel, ==, want->str);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    g_string_free(text, true);
    g_string_free(want, true);
    unlink(path);
    rmdir(dir);
}

/*
 * The fault record ring (femu-frec.c). A record reads as one string here:
 * "<id> l<line> m<match> <action> <outcome>[/<reason>] s<step> q<sqid>
 * c<cid> o<opc> f<fua> <slba>+<nlb> n<nsid>".
 */
static char *femu_fault_str(QDict *r)
{
    const char *why = qdict_haskey(r, "reason") ?
                      qdict_get_str(r, "reason") : NULL;

    g_assert_cmpstr(qdict_get_str(r, "origin"), ==, "sched-cmd");
    g_assert_cmpstr(qdict_get_str(r, "phase"), ==, "select");
    g_assert_false(qdict_haskey(r, "cause"));
    g_assert_false(qdict_haskey(r, "status"));
    return g_strdup_printf("%" PRId64 " l%" PRId64 " m%" PRId64 " %s %s%s%s "
                           "s%" PRId64 " q%" PRId64 " c%" PRId64 " o%" PRId64
                           " f%d %" PRId64 "+%" PRId64 " n%" PRId64,
                           qdict_get_int(r, "id"), qdict_get_int(r, "line"),
                           qdict_get_int(r, "match"),
                           qdict_get_str(r, "action"),
                           qdict_get_str(r, "outcome"), why ? "/" : "",
                           why ? why : "", qdict_get_int(r, "step"),
                           qdict_get_int(r, "sqid"), qdict_get_int(r, "cid"),
                           qdict_get_int(r, "opc"), qdict_get_bool(r, "fua"),
                           qdict_get_int(r, "slba"), qdict_get_int(r, "nlb"),
                           qdict_get_int(r, "nsid"));
}

/*
 * The select records of device @id, each as femu_fault_str(), joined by
 * "; ". An apply record, which a wb-fail selection also writes, is left
 * out; the caller checks it.
 */
static char *femu_fault_list(QTestState *qts, const char *id)
{
    QDict *rsp;
    QDict *r = femu_events_q(qts, id, &rsp);
    GString *g = g_string_new(NULL);
    QListEntry *e;

    QLIST_FOREACH_ENTRY(qdict_get_qlist(r, "faults"), e) {
        QDict *x = qobject_to(QDict, qlist_entry_obj(e));
        g_autofree char *one = NULL;

        if (!strcmp(qdict_get_str(x, "phase"), "apply")) {
            continue;
        }
        one = femu_fault_str(x);
        g_string_append_printf(g, "%s%s", g->len ? "; " : "", one);
    }
    qobject_unref(rsp);
    return g_string_free(g, false);
}

/* the counter @key of query-femu-events of device @id */
static int64_t femu_fault_ctr(QTestState *qts, const char *id,
                              const char *key)
{
    QDict *rsp;
    int64_t v = qdict_get_int(femu_events_q(qts, id, &rsp), key);

    qobject_unref(rsp);
    return v;
}

/* @n one-block Writes at block 0 */
static void femu_fault_writes(FemuCtrlState *c, int n, uint64_t buf)
{
    for (int i = 0; i < n; i++) {
        g_assert_cmphex(femu_fs_io(c, NVME_CMD_WRITE, 0, 1, false, buf), ==,
                        0);
    }
}

/* the expected string of a record of a one-block command on queue 1 */
static char *femu_fault_want(int id, int line, int match, const char *act,
                             const char *out, int step, uint16_t cid,
                             int opc, bool fua, uint64_t slba)
{
    return g_strdup_printf("%d l%d m%d %s %s s%d q1 c%u o%d f%d %" PRIu64
                           "+1 n1", id, line, match, act, out, step, cid, opc,
                           fua, slba);
}

/*
 * One record per line a command selects, in file order: a #2 line on its
 * 2nd match, the line of its group that it beats (superseded) and a
 * wb-fail on a FUA Write (no effect, reason fua). Each has a control:
 * the 1st match makes no record, and wb-fail alone on a plain Write is
 * selected. Device ev3 has time lines only: no ring, no step.
 */
void femu_test_fsched_records(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-frec-XXXXXX", NULL);
    g_autofree char *p1 = g_build_filename(dir, "r1", NULL);
    g_autofree char *p3 = g_build_filename(dir, "r3", NULL);
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *pdev;
    FemuCtrlState c = { 0 };
    GString *want = g_string_new(NULL);
    uint16_t cid[4];
    uint64_t buf;
    char *got;
    QDict *rsp;
    QDict *r;

    g_assert_true(g_file_set_contents(p1,
        "@write,lba=0-7#2 write-fail\n"
        "@write,lba=0-7#2 wb-fail\n"
        "@write,lba=40-47#1 wb-fail\n"
        "@read#1 read-unc\n"
        "@write,lba=80-87#1 wb-fail\n", -1, NULL));
    g_assert_true(g_file_set_contents(p3, "100 ana=1:2\n", -1, NULL));
    qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-device femu,id=ev,addr=5,devsz_mb=16,femu_mode=1,buffer_size=16,"
        "vwc=1,power_loss=on,events_file=%s "
        "-device femu,id=ev3,addr=7,devsz_mb=16,femu_mode=1,ana=on,"
        "events_file=%s", p1, p3);
    qts = qs->qts;
    pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    buf = guest_alloc(&qs->alloc, 4096);

    /* the off case: a file of time lines has no ring and counts no step */
    r = femu_events_q(qts, "ev3", &rsp);
    g_assert_false(qdict_haskey(r, "faults"));
    g_assert_false(qdict_haskey(r, "step"));
    g_assert_false(qdict_haskey(r, "last-id"));
    qobject_unref(rsp);
    /* its control: the file with command lines has both, still empty */
    r = femu_events_q(qts, "ev", &rsp);
    g_assert_cmpuint(qlist_size(qdict_get_qlist(r, "faults")), ==, 0);
    g_assert_cmpint(qdict_get_int(r, "step"), ==, 0);
    qobject_unref(rsp);

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    g_assert_cmpint(c.io.qid, ==, 1);

    /* the 1st match of lines 1 and 2 counts a step and makes no record */
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 0, 1, false, buf), ==, 0);
    got = femu_fault_list(qts, "ev");
    g_assert_cmpstr(got, ==, "");
    g_free(got);
    g_assert_cmpint(femu_fault_ctr(qts, "ev", "step"), ==, 1);
    g_assert_cmpint(femu_fault_ctr(qts, "ev", "last-id"), ==, 0);

    cid[0] = c.cid;
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_READ, 0, 1, false, buf), ==,
                    NVME_UNRECOVERED_READ);
    cid[1] = c.cid;
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 0, 1, false, buf), ==,
                    NVME_WRITE_FAULT);
    cid[2] = c.cid;
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 40, 1, true, buf), ==, 0);
    cid[3] = c.cid;
    g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, 80, 1, false, buf), ==, 0);

    {
        /* read-unc and write-fail each write an apply record: 2 and 5 */
        g_autofree char *w1 = femu_fault_want(1, 4, 1, "read-unc", "selected",
                                              2, cid[0], 2, false, 0);
        g_autofree char *w2 = femu_fault_want(3, 1, 2, "write-fail",
                                              "selected", 3, cid[1], 1, false,
                                              0);
        g_autofree char *w3 = femu_fault_want(4, 2, 2, "wb-fail",
                                              "superseded", 3, cid[1], 1,
                                              false, 0);
        g_autofree char *w4 = femu_fault_want(6, 3, 1, "wb-fail",
                                              "no-effect/fua", 4, cid[2], 1,
                                              true, 40);
        g_autofree char *w5 = femu_fault_want(7, 5, 1, "wb-fail", "selected",
                                              5, cid[3], 1, false, 80);

        g_string_printf(want, "%s; %s; %s; %s; %s", w1, w2, w3, w4, w5);
    }
    got = femu_fault_list(qts, "ev");
    g_test_message("records %s", got);
    g_assert_cmpstr(got, ==, want->str);
    g_free(got);
    r = femu_events_q(qts, "ev", &rsp);
    g_assert_cmpint(qdict_get_int(r, "step"), ==, 5);
    /* the selected wb-fail marked its one buffered page: record 8 */
    g_assert_cmpint(qdict_get_int(r, "last-id"), ==, 8);
    {
        QList *fl = qdict_get_qlist(r, "faults");
        QDict *a = NULL;
        QListEntry *e;

        QLIST_FOREACH_ENTRY(fl, e) {
            a = qobject_to(QDict, qlist_entry_obj(e));
        }
        g_assert_cmpuint(qlist_size(fl), ==, 8);
        g_assert_cmpint(qdict_get_int(a, "id"), ==, 8);
        g_assert_cmpint(qdict_get_int(a, "cause"), ==, 7);
        g_assert_cmpstr(qdict_get_str(a, "phase"), ==, "apply");
        g_assert_cmpstr(qdict_get_str(a, "outcome"), ==, "marked");
        g_assert_cmpint(qdict_get_int(a, "pages"), ==, 1);
        g_assert_cmpint(qdict_get_int(a, "slot"), ==, 1);
    }
    g_assert_cmpint(qdict_get_int(r, "dropped"), ==, 0);
    g_assert_cmpint(qdict_get_int(r, "overwritten"), ==, 0);
    g_assert_cmpuint(qlist_size(qdict_get_qlist(r, "dropped-ids")), ==, 0);
    g_assert_false(qdict_haskey(r, "log-error"));
    qobject_unref(rsp);

    /* ev3 takes I/O and still counts no step: it has no schedule */
    {
        FemuCtrlState c3 = { 0 };

        femu_enable(&c3, qpci_device_find(qs->pcibus, QPCI_DEVFN(7, 0)),
                    &qs->alloc);
        femu_create_io_queues(&c3);
        femu_fault_writes(&c3, 2, buf);
        r = femu_events_q(qts, "ev3", &rsp);
        g_assert_false(qdict_haskey(r, "step"));
        g_assert_false(qdict_haskey(r, "faults"));
        qobject_unref(rsp);
        femu_queue_free(&c3, &c3.io);
        femu_disable(&c3);
        g_free(c3.pdev);
    }

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    g_string_free(want, true);
    unlink(p1);
    unlink(p3);
    rmdir(dir);
}

/* the ids of the records of device @id, joined by spaces */
static char *femu_fault_ids(QTestState *qts, const char *id)
{
    QDict *rsp;
    QDict *r = femu_events_q(qts, id, &rsp);
    GString *g = g_string_new(NULL);
    QListEntry *e;

    QLIST_FOREACH_ENTRY(qdict_get_qlist(r, "faults"), e) {
        g_string_append_printf(g, "%s%" PRId64, g->len ? " " : "",
                               qdict_get_int(qobject_to(QDict,
                                                        qlist_entry_obj(e)),
                                             "id"));
    }
    qobject_unref(rsp);
    return g_string_free(g, false);
}

/*
 * With no events_log the ring is a window: events_max_faults=4 and 10
 * selections leave ids 7 to 10, and 6 count as overwritten. The control
 * is ev2, with 16 slots: all 10 stay. Realize checks the two properties,
 * each refusal with an accepted twin.
 */
void femu_test_fsched_window(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-frec-XXXXXX", NULL);
    /*
     * An ana= command line has no effect (not-modelled), so each Write
     * gives one select record and no apply record. It needs ana=on.
     */
    g_autofree char *path = femu_events_file(dir,
        "@write%1000000~1 ana=1:2\n");
    g_autofree char *tpath = g_build_filename(dir, "time", NULL);
    g_autofree char *lpath = g_build_filename(dir, "log", NULL);
    QOSState *qs;
    QTestState *qts;
    FemuCtrlState c[2] = { { 0 }, { 0 } };
    uint64_t buf;
    char *ids;
    /* each with events_log when @log, and a file of time lines when @time */
    static const struct {
        const char *props;
        bool log;
        bool time;
        const char *msg;
    } bad[] = {
        { "'events_max_faults':0", false, false,
          "events_max_faults takes 1 to" },
        { "'events_max_faults':65537", false, false, "takes 1 to 65536" },
        /* each device here has ana=on: the log check is what refuses */
        { "'events_max_faults':4", true, true,
          "events_log needs a command line in events_file" },
    }, good[] = {
        { "'events_max_faults':1", false, false, NULL },
        { "'events_max_faults':65536", false, false, NULL },
        { "'events_max_faults':4", true, false, NULL },
    };
    QDict *rsp;

    g_assert_true(g_file_set_contents(tpath, "100 ana=1:2\n", -1, NULL));
    qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-device femu,id=ev,addr=5,devsz_mb=16,femu_mode=1,ana=on,"
        "events_max_faults=4,events_file=%s "
        "-device femu,id=ev2,addr=6,devsz_mb=16,femu_mode=1,ana=on,"
        "events_max_faults=16,events_file=%s", path, path);
    qts = qs->qts;
    buf = guest_alloc(&qs->alloc, 4096);
    for (int i = 0; i < 2; i++) {
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5 + i, 0));

        femu_enable(&c[i], pdev, &qs->alloc);
        femu_create_io_queues(&c[i]);
        femu_fault_writes(&c[i], 10, buf);
    }
    ids = femu_fault_ids(qts, "ev");
    g_assert_cmpstr(ids, ==, "7 8 9 10");
    g_free(ids);
    g_assert_cmpint(femu_fault_ctr(qts, "ev", "overwritten"), ==, 6);
    g_assert_cmpint(femu_fault_ctr(qts, "ev", "dropped"), ==, 0);
    g_assert_cmpint(femu_fault_ctr(qts, "ev", "last-id"), ==, 10);
    ids = femu_fault_ids(qts, "ev2");
    g_assert_cmpstr(ids, ==, "1 2 3 4 5 6 7 8 9 10");
    g_free(ids);
    g_assert_cmpint(femu_fault_ctr(qts, "ev2", "overwritten"), ==, 0);

    /* realize refusals, then their twins */
    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        g_autofree char *all = g_strdup_printf(
            "'femu_mode':1,'ana':true,%s%s%s%s", bad[i].props,
            bad[i].log ? ",'events_log':'" : "", bad[i].log ? lpath : "",
            bad[i].log ? "'" : "");
        const char *desc;

        rsp = femu_fs_add(qts, "frbad", 8, all, bad[i].time ? tpath : path);
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("refused: %s", desc);
        g_assert_nonnull(strstr(desc, bad[i].msg));
        qobject_unref(rsp);
    }
    /* events_log with no events_file at all */
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'frbad','addr':'8',"
                    "'devsz_mb':16,'femu_mode':1,'events_log':%s}}", lpath);
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"),
                            "events_log needs events_file"));
    qobject_unref(rsp);
    for (size_t i = 0; i < ARRAY_SIZE(good); i++) {
        g_autofree char *all = g_strdup_printf(
            "'femu_mode':1,'ana':true,%s%s%s%s", good[i].props,
            good[i].log ? ",'events_log':'" : "", good[i].log ? lpath : "",
            good[i].log ? "'" : "");
        g_autofree char *id = g_strdup_printf("frok%zu", i);

        rsp = femu_fs_add(qts, id, 9 + i, all, path);
        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
    }

    for (int i = 0; i < 2; i++) {
        femu_queue_free(&c[i], &c[i].io);
        femu_disable(&c[i]);
        g_free(c[i].pdev);
    }
    qtest_pc_shutdown(qs);
    unlink(path);
    unlink(tpath);
    unlink(lpath);
    rmdir(dir);
}

/* poll device @id until the log BH has emptied its ring; false on time out */
static bool femu_fault_drained(QTestState *qts, const char *id)
{
    for (int i = 0; i < 5000; i++) {
        QDict *rsp;
        QDict *r = femu_events_q(qts, id, &rsp);
        bool empty = qlist_empty(qdict_get_qlist(r, "faults"));

        qobject_unref(rsp);
        if (empty) {
            return true;
        }
        g_usleep(1000);
    }
    return false;
}

/* the "id" of each line of events_log file @path, joined by spaces */
static char *femu_fault_log_ids(const char *path)
{
    g_autofree char *text = NULL;
    g_auto(GStrv) lines = NULL;
    GString *g = g_string_new(NULL);

    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    lines = g_strsplit(text, "\n", -1);
    for (int i = 0; lines[i] && *lines[i]; i++) {
        QDict *d = qobject_to(QDict, qobject_from_json(lines[i],
                                                       &error_abort));

        g_assert_nonnull(d);
        g_string_append_printf(g, "%s%" PRId64, g->len ? " " : "",
                               qdict_get_int(d, "id"));
        qobject_unref(d);
    }
    return g_string_free(g, false);
}

/*
 * With events_log a full ring drops. events_max_faults=4, the writer held
 * by x-fault-log-hold, 10 selections: ids 1 to 4 stay, 5 to 10 are
 * dropped and named. The control is the release: the writer puts 1 to 4
 * in the file, and the next 2 selections are stored, so the drop count
 * stops at 6 and the file shows the gap. Device ev2 logs to /dev/full:
 * log-error is set, and records keep their ids; ev has no error, as its
 * control. Last, a quit with the writer held still writes ids 13 and 14,
 * which the file lacks just before the quit.
 */
void femu_test_fsched_overflow(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-frec-XXXXXX", NULL);
    /*
     * An ana= command line has no effect (not-modelled), so each Write
     * gives one select record and no apply record. It needs ana=on.
     */
    g_autofree char *path = femu_events_file(dir,
        "@write%1000000~1 ana=1:2\n");
    g_autofree char *lpath = g_build_filename(dir, "log", NULL);
    QOSState *qs;
    QTestState *qts;
    FemuCtrlState c[2] = { { 0 }, { 0 } };
    uint64_t buf;
    char *ids;
    QDict *rsp;
    QDict *r;
    QList *d;

    qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-device femu,id=ev,addr=5,devsz_mb=16,femu_mode=1,ana=on,"
        "events_max_faults=4,events_log=%s,events_file=%s "
        "-device femu,id=ev2,addr=6,devsz_mb=16,femu_mode=1,ana=on,"
        "events_log=/dev/full,events_file=%s", lpath, path, path);
    qts = qs->qts;
    buf = guest_alloc(&qs->alloc, 4096);
    for (int i = 0; i < 2; i++) {
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5 + i, 0));

        femu_enable(&c[i], pdev, &qs->alloc);
        femu_create_io_queues(&c[i]);
    }

    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/ev',"
                    "'property':'x-fault-log-hold','value':true}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    femu_fault_writes(&c[0], 10, buf);
    ids = femu_fault_ids(qts, "ev");
    g_assert_cmpstr(ids, ==, "1 2 3 4");
    g_free(ids);
    r = femu_events_q(qts, "ev", &rsp);
    g_assert_cmpint(qdict_get_int(r, "dropped"), ==, 6);
    g_assert_cmpint(qdict_get_int(r, "overwritten"), ==, 0);
    g_assert_cmpint(qdict_get_int(r, "last-id"), ==, 10);
    d = qdict_get_qlist(r, "dropped-ids");
    g_assert_cmpuint(qlist_size(d), ==, 1);
    g_assert_cmpint(qdict_get_int(qobject_to(QDict, qlist_peek(d)), "lo"),
                    ==, 5);
    g_assert_cmpint(qdict_get_int(qobject_to(QDict, qlist_peek(d)), "hi"),
                    ==, 10);
    qobject_unref(rsp);
    /* nothing is written while the BH is held */
    ids = femu_fault_log_ids(lpath);
    g_assert_cmpstr(ids, ==, "");
    g_free(ids);

    /* the release: 1 to 4 reach the file; 11 and 12 are stored */
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/ev',"
                    "'property':'x-fault-log-hold','value':false}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    g_assert_true(femu_fault_drained(qts, "ev"));
    femu_fault_writes(&c[0], 2, buf);
    g_assert_true(femu_fault_drained(qts, "ev"));
    ids = femu_fault_log_ids(lpath);
    g_assert_cmpstr(ids, ==, "1 2 3 4 11 12");
    g_free(ids);
    g_assert_cmpint(femu_fault_ctr(qts, "ev", "dropped"), ==, 6);
    g_assert_cmpint(femu_fault_ctr(qts, "ev", "last-id"), ==, 12);
    r = femu_events_q(qts, "ev", &rsp);
    g_assert_false(qdict_haskey(r, "log-error"));
    qobject_unref(rsp);

    /* /dev/full: the file stops, the records go on */
    femu_fault_writes(&c[1], 3, buf);
    g_assert_true(femu_fault_drained(qts, "ev2"));
    r = femu_events_q(qts, "ev2", &rsp);
    g_test_message("log-error %s", qdict_get_try_str(r, "log-error") ?: "");
    g_assert_nonnull(strstr(qdict_get_try_str(r, "log-error") ?: "",
                            "events_log /dev/full"));
    qobject_unref(rsp);
    femu_fault_writes(&c[1], 2, buf);
    g_assert_true(femu_fault_drained(qts, "ev2"));
    g_assert_cmpint(femu_fault_ctr(qts, "ev2", "last-id"), ==, 5);
    g_assert_cmpint(femu_fault_ctr(qts, "ev2", "dropped"), ==, 0);

    /* QEMU exit: the held records still reach the file */
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/ev',"
                    "'property':'x-fault-log-hold','value':true}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    femu_fault_writes(&c[0], 2, buf);
    ids = femu_fault_ids(qts, "ev");
    g_assert_cmpstr(ids, ==, "13 14");
    g_free(ids);
    ids = femu_fault_log_ids(lpath);
    g_assert_cmpstr(ids, ==, "1 2 3 4 11 12");
    g_free(ids);
    for (int i = 0; i < 2; i++) {
        femu_queue_free(&c[i], &c[i].io);
        femu_disable(&c[i]);
        g_free(c[i].pdev);
    }
    qtest_qmp_send(qts, "{'execute':'quit'}");
    qtest_set_expected_status(qts, 0);
    qtest_wait_qemu(qts);
    qtest_pc_shutdown(qs);
    ids = femu_fault_log_ids(lpath);
    g_assert_cmpstr(ids, ==, "1 2 3 4 11 12 13 14");
    g_free(ids);
    unlink(path);
    unlink(lpath);
    rmdir(dir);
}

/* device_add of femu @id with the members @fmt gives; the error, or NULL */
static char *femu_fault_add(QTestState *qts, const char *id, int addr,
                            const char *fmt, ...) G_GNUC_PRINTF(4, 5);

static char *femu_fault_add(QTestState *qts, const char *id, int addr,
                            const char *fmt, ...)
{
    g_autofree char *props = NULL;
    g_autofree char *add = NULL;
    QDict *rsp;
    char *err = NULL;
    va_list ap;

    va_start(ap, fmt);
    props = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    add = g_strdup_printf(
        "{'execute':'device_add','arguments':{'driver':'femu','id':'%s',"
        "'addr':'%d','devsz_mb':16,'femu_mode':1,%s}}", id, addr, props);
    rsp = qtest_qmp(qts, "%p", qobject_from_json(add, NULL));

    if (qdict_haskey(rsp, "error")) {
        err = g_strdup(qdict_get_str(qdict_get_qdict(rsp, "error"), "desc"));
        g_test_message("refused %s: %s", id, err);
    }
    qobject_unref(rsp);
    return err;
}

/* remove @dir and the files in it, whatever the devices made there */
static void femu_fault_rmdir(const char *dir)
{
    GDir *d = g_dir_open(dir, 0, NULL);
    const char *name;

    g_assert_nonnull(d);
    while ((name = g_dir_read_name(d))) {
        g_autofree char *p = g_build_filename(dir, name, NULL);

        g_assert_cmpint(unlink(p), ==, 0);
    }
    g_dir_close(d);
    g_assert_cmpint(rmdir(dir), ==, 0);
}

#define FEMU_FL_LOG     "'events_file':'%s','events_log':'%s'"

/*
 * The files events_log refuses, each with an accepted control: a path
 * that the device's own pel_file, events_file or io_trace uses, or the
 * io_trace or events_log of another device, by an alias or a hard link
 * too; a pel_file or persist_file of a later device on a live
 * events_log, and femu-save-data to it; a FIFO and /dev/zero, while two
 * devices share /dev/null; a link to nothing; a file that ends in a
 * partial line. A file that ends in a newline is appended to.
 */
void femu_test_fsched_log_files(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-frec-XXXXXX", NULL);
    g_autofree char *ev = femu_events_file(dir, "@write#1 hang\n");
    g_autofree char *log = g_build_filename(dir, "log", NULL);
    g_autofree char *alias = g_strdup_printf("%s/./log", dir);
    g_autofree char *hard = g_build_filename(dir, "hard", NULL);
    g_autofree char *dead = g_build_filename(dir, "dead", NULL);
    g_autofree char *none = g_build_filename(dir, "none", NULL);
    g_autofree char *other = g_build_filename(dir, "other", NULL);
    g_autofree char *pel = g_build_filename(dir, "pel", NULL);
    g_autofree char *trace = g_build_filename(dir, "trace", NULL);
    g_autofree char *fifo = g_build_filename(dir, "fifo", NULL);
    g_autofree char *part = g_build_filename(dir, "part", NULL);
    g_autofree char *text = NULL;
    QOSState *qs = qtest_pc_boot("-machine pc -nodefaults");
    QTestState *qts = qs->qts;
    const char *msg = "is the events_file, or a persist_file, pel_file, "
                      "io_trace or events_log of a device";
    char *err;

    /* the device's own files */
    err = femu_fault_add(qts, "a", 5, FEMU_FL_LOG ",'pel_file':'%s'", ev,
                         log, log);
    g_assert_nonnull(strstr(err ?: "", msg));
    g_free(err);
    err = femu_fault_add(qts, "a", 5, FEMU_FL_LOG, ev, ev);
    g_assert_nonnull(strstr(err ?: "", msg));
    g_free(err);
    err = femu_fault_add(qts, "a", 5, FEMU_FL_LOG ",'io_trace':'%s'", ev,
                         trace, trace);
    g_assert_nonnull(strstr(err ?: "", msg));
    g_free(err);
    unlink(trace);

    /* the control: distinct files; then a live log of device a */
    err = femu_fault_add(qts, "a", 5, FEMU_FL_LOG ",'pel_file':'%s'", ev,
                         log, pel);
    g_assert_null(err);
    /* another device: its events_log on a's log, by an alias */
    err = femu_fault_add(qts, "b", 6, FEMU_FL_LOG, ev, alias);
    g_assert_nonnull(strstr(err ?: "", msg));
    g_free(err);
    /* and by a hard link, and a hard link to a's pel_file */
    g_assert_cmpint(link(log, hard), ==, 0);
    err = femu_fault_add(qts, "b", 6, FEMU_FL_LOG, ev, hard);
    g_assert_nonnull(strstr(err ?: "", msg));
    g_free(err);
    g_assert_cmpint(unlink(hard), ==, 0);
    if (!g_file_test(pel, G_FILE_TEST_EXISTS)) {
        g_assert_true(g_file_set_contents(pel, "", 0, NULL));
    }
    g_assert_cmpint(link(pel, hard), ==, 0);
    err = femu_fault_add(qts, "b", 6, FEMU_FL_LOG, ev, hard);
    g_assert_nonnull(strstr(err ?: "", msg));
    g_free(err);
    g_assert_cmpint(unlink(hard), ==, 0);
    /* a later device's files on a's log; femu-save-data too */
    err = femu_fault_add(qts, "b", 6, "'pel_file':'%s'", log);
    g_assert_nonnull(strstr(err ?: "", "pel_file: "));
    g_assert_nonnull(strstr(err, "is an io_trace or events_log"));
    g_free(err);
    err = femu_fault_add(qts, "b", 6, "'persist_file':'%s'", log);
    g_assert_nonnull(strstr(err ?: "", "is an io_trace or events_log"));
    g_free(err);
    err = femu_fault_add(qts, "b", 6, "'io_trace':'%s'", log);
    g_assert_nonnull(strstr(err ?: "", "io_trace: "));
    g_free(err);
    err = femu_save_data(qts, "a", log);
    g_assert_nonnull(strstr(err ?: "", "io_trace or events_log"));
    g_free(err);
    /* the control: device b with a log of its own */
    err = femu_fault_add(qts, "b", 6, FEMU_FL_LOG, ev, other);
    g_assert_null(err);

    /* a FIFO: with no reader it would stall the writer */
    g_assert_cmpint(mkfifo(fifo, 0600), ==, 0);
    err = femu_fault_add(qts, "c", 7, FEMU_FL_LOG, ev, fifo);
    g_assert_nonnull(strstr(err ?: "", "not a regular file, /dev/null"));
    g_free(err);
    err = femu_fault_add(qts, "c", 7, FEMU_FL_LOG, ev, "/dev/zero");
    g_assert_nonnull(strstr(err ?: "", "not a regular file, /dev/null"));
    g_free(err);
    /* the control: a device is not a file, so two may share it */
    err = femu_fault_add(qts, "c", 7, FEMU_FL_LOG, ev, "/dev/null");
    g_assert_null(err);
    err = femu_fault_add(qts, "d", 8, FEMU_FL_LOG, ev, "/dev/null");
    g_assert_null(err);

    /* a link to nothing is refused by name; a missing file is made */
    g_assert_cmpint(symlink(none, dead), ==, 0);
    err = femu_fault_add(qts, "e", 9, FEMU_FL_LOG, ev, dead);
    g_assert_nonnull(strstr(err ?: "", "is a link to nothing"));
    g_free(err);
    g_assert_cmpint(unlink(dead), ==, 0);

    /* a partial last line, then its control with the newline */
    g_assert_true(g_file_set_contents(part, "{\"id\":1,\"or", -1, NULL));
    err = femu_fault_add(qts, "e", 9, FEMU_FL_LOG, ev, part);
    g_assert_nonnull(strstr(err ?: "", "ends in a partial line"));
    g_free(err);
    g_assert_true(g_file_set_contents(part, "{\"id\":1}\n", -1, NULL));
    err = femu_fault_add(qts, "e", 9, FEMU_FL_LOG, ev, part);
    g_assert_null(err);

    qtest_pc_shutdown(qs);
    /* the old line stays first; the device added nothing yet */
    g_assert_true(g_file_get_contents(part, &text, NULL, NULL));
    g_assert_true(g_str_has_prefix(text, "{\"id\":1}\n"));
    femu_fault_rmdir(dir);
}

/*
 * The writer ends with its device. A realize that fails after the writer
 * started (pel_file is checked after events_log) must join it and drop
 * its exit notifier, and free the path for reuse. An unplug with the
 * writer held must still put the held records in the file before it
 * returns. Each failure shows here:
 *   femu_events_free() left out of femu_realize_undo():
 *       the log path stays taken, so device u is refused;
 *   femu_events_free() left out of femu_exit(), or its log finish:
 *       the file lacks ids 1 to 3 after the unplug;
 *   the exit notifier kept in femu_fsched_free():
 *       the quit runs it on freed memory, and QEMU does not exit with 0.
 */
void femu_test_fsched_log_unplug(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-frec-XXXXXX", NULL);
    /* one select record per Write, with no apply record (ana=on) */
    g_autofree char *ev = femu_events_file(dir,
                                           "@write%1000000~1 ana=1:2\n");
    g_autofree char *log = g_build_filename(dir, "log", NULL);
    g_autofree char *lock = g_build_filename(dir, "pel.lock", NULL);
    QOSState *qs = qtest_pc_boot("-machine pc -nodefaults");
    QTestState *qts = qs->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    char *ids;
    char *err;

    /* realize fails at pel_file, after the writer of r started */
    err = femu_fault_add(qts, "r", 5,
                         FEMU_FL_LOG ",'ana':true,'pel_file':'%s'", ev, log,
                         lock);
    g_assert_nonnull(strstr(err ?: "", "ends in .lock"));
    g_free(err);
    /* the control: the same log, a good device */
    err = femu_fault_add(qts, "u", 5, FEMU_FL_LOG ",'ana':true", ev, log);
    g_assert_null(err);

    femu_enable(&c, qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0)),
                &qs->alloc);
    femu_create_io_queues(&c);
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/u',"
                             "'property':'x-fault-log-hold','value':true}}");
    femu_fault_writes(&c, 3, buf);
    ids = femu_fault_ids(qts, "u");
    g_assert_cmpstr(ids, ==, "1 2 3");
    g_free(ids);
    /* the control: held, so nothing is in the file yet */
    ids = femu_fault_log_ids(log);
    g_assert_cmpstr(ids, ==, "");
    g_free(ids);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(c.pdev);
    qpci_unplug_acpi_device_test(qts, "u", 5);
    ids = femu_fault_log_ids(log);
    g_assert_cmpstr(ids, ==, "1 2 3");
    g_free(ids);

    qtest_qmp_send(qts, "{'execute':'quit'}");
    qtest_set_expected_status(qts, 0);
    qtest_wait_qemu(qts);
    qtest_pc_shutdown(qs);
    femu_fault_rmdir(dir);
}

/*
 * One run of the selection replay: seed @seed on a %50 line and a #3
 * Read line, a fixed stream of 24 Writes with a Read after every 4th.
 * Returns the events_log text; @wstep gets the step of each Write.
 */
static char *femu_fault_replay_run(const char *dir, int run, uint32_t seed,
                                   int *wstep)
{
    g_autofree char *text = g_strdup_printf(
        "@write%%500000~%u delay ms=1\n@read#3 read-unc\n", seed);
    g_autofree char *name = g_strdup_printf("ev%d", run);
    g_autofree char *lname = g_strdup_printf("log%d", run);
    g_autofree char *path = g_build_filename(dir, name, NULL);
    g_autofree char *lpath = g_build_filename(dir, lname, NULL);
    QOSState *qs;
    QPCIDevice *pdev;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    char *log;
    int step = 0;

    g_assert_true(g_file_set_contents(path, text, -1, NULL));
    qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
        "femu_mode=1,events_log=%s,events_file=%s", lpath, path);
    pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    buf = guest_alloc(&qs->alloc, 4096);
    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    for (int i = 0; i < 24; i++) {
        g_assert_cmphex(femu_fs_io(&c, NVME_CMD_WRITE, i, 1, false, buf), ==,
                        0);
        wstep[i] = ++step;
        if (i % 4 == 3) {
            /* the 3rd Read, after Write 12, is the one read-unc ends */
            g_assert_cmphex(femu_fs_io(&c, NVME_CMD_READ, i, 1, false, buf),
                            ==, i == 11 ? NVME_UNRECOVERED_READ : 0);
            step++;
        }
    }
    g_assert_true(femu_fault_drained(qs->qts, "ev"));
    g_assert_cmpint(femu_fault_ctr(qs->qts, "ev", "step"), ==, step);
    g_assert_true(g_file_get_contents(lpath, &log, NULL, NULL));
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    unlink(path);
    unlink(lpath);
    return log;
}

/* the "step" of line @i of an events_log text, or -1 past its end */
static int64_t femu_fault_log_step(char **lines, int i)
{
    QDict *d;
    int64_t step;

    for (int k = 0; k <= i; k++) {
        if (!lines[k] || !*lines[k]) {
            return -1;
        }
    }
    d = qobject_to(QDict, qobject_from_json(lines[i], &error_abort));
    step = qdict_get_int(d, "step");
    qobject_unref(d);
    return step;
}

/*
 * Selection replay (design 17.6): two QEMU runs with equal input and no
 * lost record write equal events_log files. A third run with seed 960 in
 * place of 1 must differ first at the Write whose selection first
 * differs; x-fault-draw says that is draw 12 (from 0), the 13th Write,
 * so the logs agree up to its step.
 */
void femu_test_fsched_replay(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-frec-XXXXXX", NULL);
    g_autofree char *a = NULL;
    g_autofree char *b = NULL;
    g_autofree char *x = NULL;
    g_auto(GStrv) la = NULL;
    g_auto(GStrv) lx = NULL;
    int wstep[24];
    int first = -1;
    int i;

    /* where the draws of seeds 1 and 960 first part, from the device */
    {
        g_autofree char *e = femu_events_file(dir, "@write#1 hang\n");
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
            "femu_mode=1,events_file=%s", e);
        bool sel[2][24];

        for (int k = 0; k < 2; k++) {
            for (i = 0; i < 24; i++) {
                sel[k][i] = femu_fault_draw(qs->qts, k ? 960 : 1, i == 0) <
                            500000;
            }
        }
        for (i = 0; i < 24 && first < 0; i++) {
            if (sel[0][i] != sel[1][i]) {
                first = i;
            }
        }
        qtest_pc_shutdown(qs);
        unlink(e);
    }
    g_assert_cmpint(first, ==, 12);

    a = femu_fault_replay_run(dir, 1, 1, wstep);
    b = femu_fault_replay_run(dir, 2, 1, wstep);
    x = femu_fault_replay_run(dir, 3, 960, wstep);
    g_test_message("run 1: %s", a);
    g_assert_cmpuint(strlen(a), >, 0);
    g_assert_cmpstr(a, ==, b);
    g_assert_cmpstr(a, !=, x);

    /* the first line that differs is at the step of the 13th Write */
    la = g_strsplit(a, "\n", -1);
    lx = g_strsplit(x, "\n", -1);
    for (i = 0; la[i] && lx[i] && !strcmp(la[i], lx[i]); i++) {
        g_assert_cmpint(femu_fault_log_step(la, i), <, wstep[first]);
    }
    {
        int64_t sa = femu_fault_log_step(la, i);
        int64_t sx = femu_fault_log_step(lx, i);

        g_test_message("first difference: line %d, steps %" PRId64
                       " and %" PRId64 ", 13th Write at step %d", i, sa, sx,
                       wstep[first]);
        g_assert_cmpint(sa < 0 ? sx : sx < 0 ? sa : MIN(sa, sx), ==,
                        wstep[first]);
    }
    rmdir(dir);
}

/* CSTS.RDY of the controller of @c */
static bool femu_rdy(FemuCtrlState *c)
{
    return qpci_io_readl(c->pdev, c->bar, 0x1c) & NVME_CSTS_READY;
}

/*
 * ready_ms=200. CSTS.RDY stays 0 until 200 ms of guest time pass. An
 * Identify sent before then posts nothing, and completes at ready with
 * no new doorbell write. A reset before the time cancels the start: RDY
 * stays 0 past the old time, and a new enable waits the whole 200 ms.
 */
void femu_test_ready_delay(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t cc = (6 << 16) | (4 << 20) | 1;
    NvmeCmd cmd;
    uint16_t got;

    c.alloc = alloc;
    c.pdev = &femu->dev;
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_start(&c, &femu->dev, alloc, cc);
    g_assert_false(femu_rdy(&c));

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(1);
    femu_submit(&c, &c.admin, &cmd);
    qtest_clock_step(qts, 200 * 1000000LL - 1);
    g_assert_false(femu_rdy(&c));
    /* no completion yet: the phase bit of the first entry is still 0 */
    g_assert_cmpint(qtest_readw(qts, c.admin.cq_addr + 14) & 1, ==, 0);
    qtest_clock_step(qts, 1);
    g_assert_true(femu_rdy(&c));
    g_assert_cmpint(femu_complete(&c, &c.admin, &got, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(got, ==, c.cid - 1);
    femu_disable(&c);

    /* a reset at 100 ms cancels the start */
    memset(&c, 0, sizeof(c));
    c.alloc = alloc;
    c.pdev = &femu->dev;
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_start(&c, &femu->dev, alloc, cc);
    qtest_clock_step(qts, 100 * 1000000LL);
    qpci_io_writel(c.pdev, c.bar, 0x14, 0);
    qtest_clock_step(qts, 200 * 1000000LL);
    g_assert_false(femu_rdy(&c));
    qpci_io_writel(c.pdev, c.bar, 0x14, cc);
    qtest_clock_step(qts, 200 * 1000000LL - 1);
    g_assert_false(femu_rdy(&c));
    qtest_clock_step(qts, 1);
    g_assert_true(femu_rdy(&c));
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* enable, then the guest time in ms until CSTS.RDY, stepped 1 ms a time */
static int femu_ms_to_ready(FemuCtrlState *c, QGuestAllocator *alloc)
{
    QTestState *qts = c->pdev->bus->qts;
    int ms = 0;

    femu_queue_init(c, &c->admin, 0);
    femu_enable_start(c, c->pdev, alloc, (6 << 16) | (4 << 20) | 1);
    while (!femu_rdy(c)) {
        g_assert_cmpint(ms, <, 8000);
        qtest_clock_step(qts, 1000000LL);
        ms++;
    }
    return ms;
}

/*
 * ready_ms=50, recovery_ms=300. A power cut makes the next start take
 * 300 ms. A cut during that start ends it, and the start after it
 * takes 300 ms again. Once ready, a plain reset takes 50 ms.
 */
void femu_test_recovery_delay(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };

    c.alloc = alloc;
    c.pdev = &femu->dev;
    g_assert_cmpint(femu_ms_to_ready(&c, alloc), ==, 50);
    femu_cut_power(qts, "rec");
    femu_disable(&c);
    g_assert_cmpint(femu_ms_to_ready(&c, alloc), ==, 300);
    femu_disable(&c);
    g_assert_cmpint(femu_ms_to_ready(&c, alloc), ==, 50);

    /* a cut during recovery: the next start recovers again */
    femu_cut_power(qts, "rec");
    femu_disable(&c);
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_start(&c, c.pdev, alloc, (6 << 16) | (4 << 20) | 1);
    qtest_clock_step(qts, 100 * 1000000LL);
    g_assert_false(femu_rdy(&c));
    femu_cut_power(qts, "rec");
    /* the old start must not come ready */
    qtest_clock_step(qts, 300 * 1000000LL);
    g_assert_false(femu_rdy(&c));
    femu_disable(&c);
    g_assert_cmpint(femu_ms_to_ready(&c, alloc), ==, 300);

    /* a reset ends a recovery, but only ready ends the need for it */
    femu_cut_power(qts, "rec");
    femu_disable(&c);
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_start(&c, c.pdev, alloc, (6 << 16) | (4 << 20) | 1);
    qtest_clock_step(qts, 100 * 1000000LL);
    femu_disable(&c);
    g_assert_cmpint(femu_ms_to_ready(&c, alloc), ==, 300);
    femu_disable(&c);
}

/*
 * ready_ms=200 and no ocp. A system reset at 100 ms ends the start: the
 * Identify queued before it never runs, its buffer and the completion
 * queue keep their contents, and the controller is not ready after.
 */
void femu_test_ready_sysreset(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=rs,addr=5,devsz_mb=16,"
        "femu_mode=1,ready_ms=200");
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    NvmeCmd cmd;

    c.alloc = &qs->alloc;
    c.pdev = pdev;
    qtest_memset(qts, buf, 0xa5, 4096);
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_start(&c, pdev, &qs->alloc, (6 << 16) | (4 << 20) | 1);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(1);
    femu_submit(&c, &c.admin, &cmd);
    qtest_clock_step(qts, 100 * 1000000LL);
    qtest_qmp_assert_success(qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(qts, "RESET");
    qtest_clock_step(qts, 300 * 1000000LL);
    g_assert_cmpint(qtest_readb(qts, buf), ==, 0xa5);
    g_assert_cmpint(qtest_readw(qts, c.admin.cq_addr + 14) & 1, ==, 0);
    qpci_device_enable(pdev);
    qpci_iounmap(pdev, c.bar);
    c.bar = qpci_iomap(pdev, 0, NULL);
    g_assert_false(femu_rdy(&c));
    g_free(pdev);
    qtest_pc_shutdown(qs);
}

/* values the host could time out on, and recovery below ready, refuse */
void femu_test_ready_bad(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const char *const bad[] = {
        "'ready_ms':7500", "'recovery_ms':7500",
        "'ready_ms':100,'recovery_ms':50",
    };

    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        g_autofree char *json = g_strdup_printf(
            "{'driver':'femu','id':'rdb','addr':'6','devsz_mb':16,"
            "'femu_mode':1,%s}", bad[i]);
        QObject *args = qobject_from_json(json, &error_abort);
        QDict *rsp = qtest_qmp(qts, "{'execute':'device_add',"
                               "'arguments':%p}", args);

        g_assert_true(qdict_haskey(rsp, "error"));
        g_test_message("ready-bad %s: %s", bad[i],
                       qdict_get_str(qdict_get_qdict(rsp, "error"), "desc"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"), "_ms"));
        qobject_unref(rsp);
    }
}

/* the record of LUN @idx in a dies listing */
static QDict *femu_die_at(QList *dies, uint32_t idx)
{
    const QListEntry *e;
    uint32_t i = 0;

    QLIST_FOREACH_ENTRY(dies, e) {
        if (i++ == idx) {
            return qobject_to(QDict, qlist_entry_obj(e));
        }
    }
    g_assert_not_reached();
}

/*
 * die_stats=on, 20 ms reads. Page 0 is on LUN 0:0, page 1 on LUN 1:0.
 * Two reads of page 0 go in together: the second waits for the first.
 * LUN 0:0 then has 3 bookings (a program, two reads), 1 wait of at most
 * one read time, and the array time of a program and two reads; LUN 1:0
 * has its program only. A window of one LUN continues at 1.
 */
void femu_test_die_stats(void *obj, void *data,
                         QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    QDict *rsp;
    QDict *ns;
    QDict *md;
    QDict *d;
    QList *dies;
    uint64_t rd;
    uint64_t wr;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 8, buf)), ==,
                    NVME_SUCCESS);
    /* both reads are fetched in one sweep, so the second one waits */
    femu_fetch_hold(qts, "dst", 1);
    for (int i = 0; i < 2; i++) {
        NvmeRwCmd rw = { 0 };

        rw.opcode = NVME_CMD_READ;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c.lba_size - 1);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }
    femu_fetch_hold(qts, "dst", 0);
    for (int i = 0; i < 2; i++) {
        uint16_t cid;

        g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, &cid, NULL)), ==,
                        NVME_SUCCESS);
    }

    ns = femu_query_ns(qts, "'path':'/machine/peripheral/dst',"
                       "'kind':'dies','nsid':1", &rsp);
    md = qdict_get_qdict(ns, "media");
    rd = qdict_get_int(md, "read-ns");
    wr = qdict_get_int(md, "program-ns");
    dies = qdict_get_qlist(ns, "dies");
    g_assert_cmpuint(qlist_size(dies), ==, 64);
    d = femu_die_at(dies, 0);
    g_test_message("die 0:0: ops %" PRId64 " waits %" PRId64 " wait-ns %"
                   PRId64 " array-ns %" PRId64, qdict_get_int(d, "ops"),
                   qdict_get_int(d, "waits"), qdict_get_int(d, "wait-ns"),
                   qdict_get_int(d, "array-ns"));
    g_assert_cmpint(qdict_get_int(d, "ops"), ==, 3);
    g_assert_cmpint(qdict_get_int(d, "waits"), ==, 1);
    g_assert_cmpint(qdict_get_int(d, "wait-ns"), >, 0);
    g_assert_cmpint(qdict_get_int(d, "wait-ns"), <=, rd);
    g_assert_cmpint(qdict_get_int(d, "array-ns"), ==, wr + 2 * rd);
    if (data) {
        g_assert_cmpuint(qdict_get_int(d, "energy-nj"), ==, 20200000);
        g_assert_cmpuint(qdict_get_int(d, "active-power-uw"), ==,
                         20200000ULL * 1000000 / (wr + 2 * rd));
        g_assert_cmpuint(qdict_get_int(d, "peak-mk"), >, 300000);
        g_assert_cmpuint(qdict_get_int(d, "temperature-mk"), <=,
                         qdict_get_int(d, "peak-mk"));
        d = femu_die_at(dies, 1);
        g_assert_cmpuint(qdict_get_int(d, "temperature-mk"), ==, 300000);
        g_assert_cmpuint(qdict_get_int(d, "energy-nj"), ==, 0);
    } else {
        g_assert_false(qdict_haskey(d, "energy-nj"));
    }
    d = femu_die_at(dies, 8);
    g_assert_cmpint(qdict_get_int(d, "channel"), ==, 1);
    g_assert_cmpint(qdict_get_int(d, "lun"), ==, 0);
    g_assert_cmpint(qdict_get_int(d, "ops"), ==, 1);
    g_assert_cmpint(qdict_get_int(d, "waits"), ==, 0);
    g_assert_cmpint(qdict_get_int(d, "array-ns"), ==, wr);
    d = qdict_get_qdict(ns, "most-waited");
    g_assert_cmpint(qdict_get_int(d, "channel"), ==, 0);
    g_assert_cmpint(qdict_get_int(d, "lun"), ==, 0);
    qobject_unref(rsp);

    /* a window of one LUN at 8 continues at 9; the maximum is global */
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/dst',"
                       "'kind':'dies','nsid':1,'offset':8,'limit':1", &rsp);
    g_assert_cmpuint(qlist_size(qdict_get_qlist(ns, "dies")), ==, 1);
    g_assert_cmpint(qdict_get_int(ns, "next-offset"), ==, 9);
    d = qdict_get_qdict(ns, "most-waited");
    g_assert_cmpint(qdict_get_int(d, "channel"), ==, 0);
    g_assert_cmpint(qdict_get_int(d, "lun"), ==, 0);
    g_assert_cmpint(qdict_get_int(d, "ops"), ==, 3);
    qobject_unref(rsp);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * die_stats is refused where it cannot count, and kind dies without it.
 */
void femu_test_die_stats_refused(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        const char *opts;
        const char *want;
    } bad[] = {
        { "'femu_mode':1,'die_thermal_r':30", "die_thermal_tau_ms" },
        { "'femu_mode':1,'die_stats':true,'die_thermal_r':30,"
          "'die_thermal_tau_ms':10", "energy_read_nj" },
        { "'femu_mode':2,'die_stats':true", "die_stats requires bbssd" },
        { "'femu_mode':1,'die_stats':true,'plane_reads':true,"
          "'pls_per_lun':2", "die_stats does not count" },
        { "'femu_mode':1,'die_stats':true,'pe_suspend':1",
          "die_stats does not count" },
        { "'femu_mode':1,'die_stats':true,'read_prio':1",
          "die_stats does not count" },
    };

    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        g_autofree char *json = g_strdup_printf(
            "{'driver':'femu','id':'dsr','addr':'6','devsz_mb':16,%s}",
            bad[i].opts);
        QObject *args = qobject_from_json(json, &error_abort);
        QDict *rsp = qtest_qmp(qts, "{'execute':'device_add',"
                               "'arguments':%p}", args);

        g_assert_true(qdict_haskey(rsp, "error"));
        g_test_message("die-stats-refused %s: %s", bad[i].opts,
                       qdict_get_str(qdict_get_qdict(rsp, "error"), "desc"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"), bad[i].want));
        qobject_unref(rsp);
    }
    femu_query_fails(qts, "'path':'/machine/peripheral/dso','kind':'dies',"
                     "'nsid':1", "needs die_stats=on");
}

/* qom-set die-slow of device @id; returns the error text or NULL */
static char *femu_die_slow_set(QTestState *qts, const char *id,
                               const char *v)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':%s,'property':'die-slow','value':%s}}",
                           path, v);
    char *err = NULL;

    if (qdict_haskey(rsp, "error")) {
        err = g_strdup(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                     "desc"));
    }
    qobject_unref(rsp);
    return err;
}

static char *femu_die_slow_get(QTestState *qts, const char *id)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':'die-slow'}}", path);
    char *v = g_strdup(qdict_get_str(rsp, "return"));

    qobject_unref(rsp);
    return v;
}

/* the one slow LUN query-femu of device @id reports, as "<ch>:<lun>:<pct>" */
static char *femu_query_slow_luns(QTestState *qts, const char *id)
{
    g_autofree char *arg = g_strdup_printf("'path':'/machine/peripheral/%s'",
                                           id);
    QDict *rsp;
    QDict *md = qdict_get_qdict(femu_query_ns(qts, arg, &rsp), "media");
    QList *sl = qdict_haskey(md, "slow-luns") ?
                qdict_get_qlist(md, "slow-luns") : NULL;
    char *v;

    if (!sl) {
        v = g_strdup("");
    } else {
        QDict *e;

        g_assert_cmpuint(qlist_size(sl), ==, 1);
        e = qobject_to(QDict, qlist_peek(sl));
        v = g_strdup_printf("%" PRId64 ":%" PRId64 ":%" PRId64,
                            qdict_get_int(e, "channel"),
                            qdict_get_int(e, "lun"),
                            qdict_get_int(e, "percent"));
    }
    qobject_unref(rsp);
    return v;
}

/*
 * die_slow=on, 20 ms page reads. Page 0 is on LUN 0 of channel 0, page
 * 1 on channel 1 and page 8 on LUN 1 of channel 0. At 500% LUN 0:0 reads
 * take about 100 ms; channel 1 keeps 20 ms. Back at 100 both are nominal.
 * Bad values are refused and change nothing. LUN 0:1 at 500% slows page
 * 8 and leaves page 0 nominal.
 */
void femu_test_die_slow(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    static const char *const bad[] = {
        "0:0:99", "0:0:10001", "8:0:500", "0:8:500", "0:0", "0:0:500x",
        "x:0:500", "0:0:99999999999999999999",
    };
    g_autofree char *v = NULL;
    int64_t us;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x78, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 8, buf)), ==,
                    NVME_SUCCESS);
    /* pages 2 to 8: the write pointer crosses 8 channels, then LUN 1 */
    for (uint64_t pg = 2; pg <= 8; pg++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, pg * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    us = femu_timed_read(&c, 0, buf);
    g_test_message("die_slow: LUN 0:0 nominal %" PRId64 " us", us);
    g_assert_cmpint(us, <, 60000);

    g_assert_null(femu_die_slow_set(qts, "ds", "0:0:500"));
    v = femu_die_slow_get(qts, "ds");
    g_assert_cmpstr(v, ==, "0:0:500");
    g_free(v);
    v = femu_query_slow_luns(qts, "ds");
    g_assert_cmpstr(v, ==, "0:0:500");
    us = femu_timed_read(&c, 0, buf);
    g_test_message("die_slow: LUN 0:0 at 500%% %" PRId64 " us", us);
    g_assert_cmpint(us, >=, 80000);
    us = femu_timed_read(&c, 1, buf);
    g_test_message("die_slow: channel 1 %" PRId64 " us", us);
    g_assert_cmpint(us, <, 60000);

    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        g_autofree char *err = femu_die_slow_set(qts, "ds", bad[i]);

        g_assert_nonnull(err);
        g_assert_nonnull(strstr(err, "die-slow takes"));
    }
    g_free(v);
    v = femu_die_slow_get(qts, "ds");
    g_assert_cmpstr(v, ==, "0:0:500");

    g_assert_null(femu_die_slow_set(qts, "ds", "0:0:100"));
    g_free(v);
    v = femu_die_slow_get(qts, "ds");
    g_assert_cmpstr(v, ==, "");
    us = femu_timed_read(&c, 0, buf);
    g_assert_cmpint(us, <, 60000);

    /* LUN 1 of channel 0 is another die: LUN 0:0 keeps its time */
    g_assert_null(femu_die_slow_set(qts, "ds", "0:1:500"));
    g_free(v);
    v = femu_query_slow_luns(qts, "ds");
    g_assert_cmpstr(v, ==, "0:1:500");
    us = femu_timed_read(&c, 0, buf);
    g_test_message("die_slow: LUN 0:0 with 0:1 slow %" PRId64 " us", us);
    g_assert_cmpint(us, <, 60000);
    us = femu_timed_read(&c, 8, buf);
    g_test_message("die_slow: LUN 0:1 at 500%% %" PRId64 " us", us);
    g_assert_cmpint(us, >=, 80000);
    g_assert_null(femu_die_slow_set(qts, "ds", "0:1:100"));
    g_free(v);
    v = femu_query_slow_luns(qts, "ds");
    g_assert_cmpstr(v, ==, "");
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* without die_slow=on the property is refused */
void femu_test_die_slow_off(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *err = femu_die_slow_set(qts, "ds", "0:0:500");
    g_autofree char *v = NULL;
    QDict *rsp;

    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "die_slow=on"));
    v = femu_die_slow_get(qts, "ds");
    g_assert_cmpstr(v, ==, "");
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'dsz','addr':'6','devsz_mb':16,"
                    "'femu_mode':3,'die_slow':true}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "die_slow requires"));
    qobject_unref(rsp);
    /* "<ch>:<lun>" names no namespace: two namespaces are refused */
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'dsz','addr':'6','devsz_mb':16,"
                    "'femu_mode':1,'namespaces':2,'die_slow':true}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "one namespace"));
    qobject_unref(rsp);
    /* a bad geometry is an error reply, not an abort when sizing the table */
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'dsz','addr':'6','devsz_mb':16,"
                    "'femu_mode':1,'nchs':-1,'die_slow':true}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);
}

/* an events_file slows a die at 100 ms and restores it at 300 ms */
void femu_test_die_slow_events(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-events-XXXXXX", NULL);
    g_autofree char *path = femu_events_file(dir,
        "100 slow=0:1:300\n300 slow=0:1:100\n");
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ev,addr=5,devsz_mb=16,"
        "femu_mode=1,die_slow=on,events_file=%s", path);
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    g_autofree char *v = NULL;

    femu_events_now(qts, 0);
    femu_enable(&c, pdev, &qs->alloc);
    femu_events_now(qts, 150);
    v = femu_die_slow_get(qts, "ev");
    g_assert_cmpstr(v, ==, "0:1:300");
    femu_events_now(qts, 350);
    g_free(v);
    v = femu_die_slow_get(qts, "ev");
    g_assert_cmpstr(v, ==, "");
    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    unlink(path);
    rmdir(dir);
}

#define FEMU_PFTL_OPTS \
    "devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16," \
    "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=2,persist_ftl=on"

/*
 * persist_ftl: run 1 writes 1024 pages and overwrites 640, so collection
 * runs, then overwrites 11 more pages so victim lines wait in the heap,
 * and quits. Run 2 starts with the same lines, blocks and counters,
 * reads the data, and its next write lands on the open line of run 1. That
 * write replaces a mapped page: the valid pages stay 1024, one per LPN, as
 * the mapping came back. femu-save-data saves the live FTL. The file then
 * refuses another gc_policy and read_cache_mb.
 */
void femu_test_persist_ftl(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-pftl-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "data", NULL);
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    g_autofree char *lines = NULL;
    g_autofree char *blocks = NULL;
    g_autofree char *ctrs = NULL;
    QDict *rsp;

    for (int run = 1; run <= 2; run++) {
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults -device femu,id=pd,addr=5,"
            FEMU_PFTL_OPTS "%s,persist_file=%s",
            data ? (const char *)data : "", path);
        QTestState *qts = qs->qts;
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        FemuCtrlState c = { 0 };
        uint64_t buf = guest_alloc(&qs->alloc, 4096);

        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        if (run == 1) {
            for (int i = 0; i < 1024 + 640; i++) {
                qtest_memset(qts, buf, (i % 1024) & 0xff, 4096);
                g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                                (i % 1024) * 8, buf)), ==,
                                NVME_SUCCESS);
            }
            /* a page in each of many full lines: victims to restore */
            for (int i = 0; i < 1024; i += 97) {
                qtest_memset(qts, buf, i & 0xff, 4096);
                g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8,
                                                buf)), ==, NVME_SUCCESS);
            }
            lines = femu_ftl_dump(qts, "lines", 40);
            g_assert_nonnull(strstr(lines, "\"victim\""));
            blocks = femu_ftl_dump(qts, "blocks", 80);
            ctrs = femu_ftl_counters(qts);
            g_test_message("persist_ftl: run 1 %s", ctrs);
            g_assert_cmpuint(femu_ftl_vpc_sum(qts), ==, 1024);
            g_assert_null(strstr(ctrs, "gc 0 "));
            femu_disable(&c);
            femu_queue_free(&c, &c.io);
            qtest_qmp_send(qts, "{'execute':'quit'}");
            qtest_set_expected_status(qts, 0);
            qtest_wait_qemu(qts);
        } else {
            g_autofree char *l2 = femu_ftl_dump(qts, "lines", 40);
            g_autofree char *b2 = femu_ftl_dump(qts, "blocks", 80);
            g_autofree char *c2 = femu_ftl_counters(qts);
            uint8_t got;
            int open = -1;
            uint64_t vpc, vpc2;

            g_assert_cmpstr(l2, ==, lines);
            g_assert_cmpstr(b2, ==, blocks);
            g_assert_cmpstr(c2, ==, ctrs);
            g_assert_cmpuint(femu_ftl_vpc_sum(qts), ==, 1024);
            for (int i = 0; i < 1024; i += 97) {
                g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, i * 8,
                                                buf)), ==, NVME_SUCCESS);
                got = qtest_readb(qts, buf);
                g_assert_cmpuint(got, ==, i & 0xff);
            }
            /* the next program goes to the open line of run 1 */
            for (int i = 0; i < 40 && open < 0; i++) {
                g_autofree char *st = femu_line_state(
                    qts, "/machine/peripheral/pd", i, &vpc);

                if (!strcmp(st, "open")) {
                    open = i;
                }
            }
            g_assert_cmpint(open, >=, 0);
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 1023 * 8,
                                            buf)), ==, NVME_SUCCESS);
            g_free(femu_line_state(qts, "/machine/peripheral/pd", open,
                                   &vpc2));
            g_assert_true(vpc2 == vpc + 1 || vpc + 1 == 32);
            g_assert_cmpuint(femu_ftl_vpc_sum(qts), ==, 1024);
            {
                g_autofree char *p2 = g_build_filename(dir, "ckpt", NULL);
                g_autofree char *l2k = g_strconcat(p2, ".lock", NULL);
                g_autofree char *err = femu_save_data(qts, "pd", p2);

                g_assert_null(err);
                unlink(p2);
                unlink(l2k);
            }
            femu_disable(&c);
            femu_queue_free(&c, &c.io);
            qpci_unplug_acpi_device_test(qts, "pd", 5);
            rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                            "'driver':'femu','id':'pe','addr':'6',"
                            "'devsz_mb':4,'femu_mode':1,'secsz':512,"
                            "'secs_per_pg':8,'pgs_per_blk':16,"
                            "'blks_per_pl':40,'pls_per_lun':1,"
                            "'luns_per_ch':1,'nchs':2,'persist_ftl':true,"
                            "'gc_policy':'fifo','persist_file':%s}}", path);
            g_assert_true(qdict_haskey(rsp, "error"));
            g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp,
                             "error"), "desc"), "other FTL properties"));
            qobject_unref(rsp);
            rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                            "'driver':'femu','id':'pe','addr':'6',"
                            "'devsz_mb':4,'femu_mode':1,'persist_ftl':true,"
                            "'read_cache_mb':1,'persist_file':%s}}", path);
            g_assert_true(qdict_haskey(rsp, "error"));
            g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp,
                             "error"), "desc"), "read_cache_mb"));
            qobject_unref(rsp);
        }
        guest_free(&qs->alloc, buf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }
    unlink(lock);
    unlink(path);
    rmdir(dir);
}

/*
 * Check a live save, an incremental update and a torn second root.
 * The bytes after the first index must not affect the previous cut.
 */
void femu_test_incremental(void *obj, void *data, QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-inc-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "data", NULL);
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    g_autofree char *saved = NULL;
    gsize size = 0;

    for (int run = 0; run < 3; run++) {
        QOSState *qs;
        QTestState *qts;
        QPCIDevice *pdev;
        FemuCtrlState c = { 0 };
        uint64_t buf;

        if (run) {
            if (run == 2) {
                saved[4096 + 36] ^= 1;
            }
            g_assert_true(g_file_set_contents(path, saved, size, NULL));
        }
        qs = qtest_pc_boot("-machine pc -nodefaults -device femu,id=pd,"
                           "addr=5," FEMU_PFTL_OPTS ",persist_incremental=on,"
                           "persist_file=%s,persist_load_only=%s",
                           path, run ? "on" : "off");
        qts = qs->qts;
        pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        buf = guest_alloc(&qs->alloc, 4096);
        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        if (!run) {
            struct stat st;

            qtest_memset(qts, buf, 0x51, 4096);
            for (int i = 0; i < 64; i++) {
                g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, i * 128, buf),
                                ==, NVME_SUCCESS);
            }
            g_assert_null(femu_save_data(qts, "pd", path));
            g_assert_cmpint(stat(path, &st), ==, 0);
            qtest_memset(qts, buf, 0x72, 4096);
            g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 31 * 128 + 8, buf),
                            ==, NVME_SUCCESS);
            g_assert_null(femu_save_data(qts, "pd", path));
            g_assert_true(g_file_get_contents(path, &saved, &size, NULL));
            g_assert_cmpmem(saved, 8, "FEMUINC1", 8);
            g_assert_cmpuint(ldq_le_p(saved + 4096 + 8), ==, 2);
            g_assert_cmpuint(size, >, st.st_size);
            g_assert_cmpuint(size - st.st_size, <, st.st_size / 4);
            g_test_message("initial %zu bytes, increment %zu",
                           (size_t)st.st_size, size - (size_t)st.st_size);
        } else {
            g_assert_cmpuint(femu_ftl_vpc_sum(qts), ==, run == 1 ? 65 : 64);
            g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 63 * 128, buf),
                            ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, buf), ==, 0x51);
            g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 31 * 128 + 8, buf),
                            ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, buf), ==, run == 1 ? 0x72 : 0);
        }
        femu_disable(&c);
        femu_queue_free(&c, &c.io);
        guest_free(&qs->alloc, buf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }
    unlink(lock);
    unlink(path);
    rmdir(dir);
}

/* the byte of retention_refreshes in the FEMU statistics log */
#define FEMU_PA_REFRESH_OFF 48

/*
 * persist-retention: retention_limit_sec=3. Run 1 fills 32 lines and
 * quits 2 s later. Run 2 reads page 1023 and writes at once: the last line
 * closed with that page, so it is about 2 s old, below the limit, and no
 * refresh runs. 2 s later the same read and write refresh it: the age came
 * back. (Page 0 closed its line at the start of a long write loop.) QEMU
 * stays down 2 s between the runs. A load that lost the age would see 2 s
 * at the second read; one that aged the media by the downtime would see
 * 4 s and refresh at the first read.
 */
void femu_test_persist_retention(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-pret-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "data", NULL);
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    const char *opts;
    FemuPa p = { .trace = g_string_new(NULL) };
    uint8_t page[512];

    opts = "devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
           "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=2,"
           "retention_limit_sec=3";
    femu_pa_boot(&p, opts, path);
    for (int lpn = 0; lpn < 1024; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&p.c, NVME_CMD_WRITE, lpn * 8,
                                        p.buf)), ==, NVME_SUCCESS);
    }
    g_usleep(2 * G_USEC_PER_SEC);
    femu_pa_end(&p, true);
    /* the downtime: 2 s more would take the line past the limit */
    g_usleep(2 * G_USEC_PER_SEC);
    femu_pa_boot(&p, opts, path);
    for (int k = 0; k < 2; k++) {
        if (k) {
            g_usleep(2 * G_USEC_PER_SEC);
        }
        g_assert_cmpint(FEMU_SC(femu_rw(&p.c, NVME_CMD_READ, 1023 * 8,
                                        p.buf)), ==, NVME_SUCCESS);
        g_assert_cmpint(FEMU_SC(femu_rw(&p.c, NVME_CMD_WRITE, 0, p.buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmpint(FEMU_SC(femu_get_log(&p.c, FEMU_LOG_FEMU_STATS,
                                             p.log, 512, 0)), ==,
                        NVME_SUCCESS);
        qtest_memread(p.qts, p.log, page, 512);
        g_test_message("retention refreshes after read %d: %" PRIu64, k,
                       ldq_le_p(page + FEMU_PA_REFRESH_OFF));
        g_assert_cmpuint(ldq_le_p(page + FEMU_PA_REFRESH_OFF), ==, k);
    }
    femu_pa_end(&p, false);
    g_string_free(p.trace, true);
    unlink(lock);
    unlink(path);
    rmdir(dir);
}

/* device_add a femu device at slot 6 with @members; its error text */
static char *femu_mode_add(QTestState *qts, const char *members)
{
    g_autofree char *json = g_strdup_printf(
        "{'driver':'femu','id':'mx','addr':'6','devsz_mb':16,%s}", members);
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

/*
 * mode=bbssd (the device line of this test) builds a bbssd device: its
 * FTL answers query-femu. mode=bogus fails with the list of names, and
 * mode=zns with femu_mode=1 fails as two modes. Through QMP, a matching
 * pair in another letter case works, and femu_mode reads 1.
 */
void femu_test_mode_names(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    QDict *rsp;
    QDict *ns;
    g_autofree char *e1 = NULL;
    g_autofree char *e2 = NULL;

    /* query-femu answers an enabled controller */
    femu_enable(&c, &femu->dev, alloc);
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/mode-test',"
                       "'kind':'lines','offset':0,'limit':1", &rsp);
    g_assert_nonnull(qdict_get_qlist(ns, "lines"));
    qobject_unref(rsp);
    femu_disable(&c);
    e1 = femu_mode_add(qts, "'mode':'bogus'");
    g_assert_nonnull(e1);
    g_assert_nonnull(strstr(e1, "is not one of ocssd, bbssd"));
    e2 = femu_mode_add(qts, "'mode':'zns','femu_mode':1");
    g_assert_nonnull(e2);
    g_assert_nonnull(strstr(e2, "name different modes"));
    g_assert_null(femu_mode_add(qts, "'mode':'BBSSD','femu_mode':1"));
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/mx','property':'femu_mode'}}");
    g_assert_cmpint(qdict_get_int(rsp, "return"), ==, 1);
    qobject_unref(rsp);
}

/* the SHA-256 of @file */
static char *femu_ckpt_sum(const char *file)
{
    g_autofree char *buf = NULL;
    gsize len;

    g_assert_true(g_file_get_contents(file, &buf, &len, NULL));
    return g_compute_checksum_for_data(G_CHECKSUM_SHA256, (guchar *)buf, len);
}

/* @file has its bytes of @sum, and its inode is still @ino */
static void femu_ckpt_same(const char *file, const char *sum, uint64_t ino)
{
    g_autofree char *now = femu_ckpt_sum(file);
    struct stat st;

    g_assert_cmpstr(now, ==, sum);
    g_assert_cmpint(stat(file, &st), ==, 0);
    g_assert_cmpuint(st.st_ino, ==, ino);
}

/* open @file and return its inode; the open keeps the inode in use */
static uint64_t femu_ckpt_hold(const char *file, int *fd)
{
    struct stat st;

    *fd = open(file, O_RDONLY);
    g_assert_cmpint(*fd, >=, 0);
    g_assert_cmpint(fstat(*fd, &st), ==, 0);
    return st.st_ino;
}

void femu_test_checkpoint_reuse(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *dir = g_dir_make_tmp("femu-reuse-XXXXXX", NULL);
    g_autofree char *b = g_build_filename(dir, "b", NULL);
    g_autofree char *alias = g_build_filename(dir, "alias", NULL);
    g_autofree char *c_file = g_build_filename(dir, "c", NULL);
    g_autofree char *none = g_build_filename(dir, "none", NULL);
    g_autofree char *pel = g_build_filename(dir, "x.lock", NULL);
    g_autofree char *lock_b = g_strconcat(b, ".lock", NULL);
    g_autofree char *lock_c = g_strconcat(c_file, ".lock", NULL);
    g_autofree char *lock_n = g_strconcat(none, ".lock", NULL);
    g_autofree char *rb = g_strdup_printf(",'femu_mode':1,'persist_file':"
                                          "'%s','persist_load_only':true", b);
    g_autofree char *rc = g_strdup_printf(",'femu_mode':1,'persist_file':"
                                          "'%s','persist_load_only':true",
                                          c_file);
    g_autofree char *wb = g_strdup_printf(",'femu_mode':1,'persist_file':"
                                          "'%s'", b);
    g_autofree char *rn = g_strdup_printf(",'femu_mode':1,'persist_file':"
                                          "'%s','persist_load_only':true",
                                          none);
    g_autofree char *pl = g_strdup_printf(",'femu_mode':1,'pel_file':'%s'",
                                          pel);
    g_autofree char *rbp = g_strdup_printf("%s,'pel_file':'%s'", rb, pel);
    g_autofree char *sum_b = NULL;
    g_autofree char *sum_c = NULL;
    uint64_t buf = guest_alloc(alloc, 4096);
    FemuCtrlState c1 = { 0 };
    FemuCtrlState c2 = { 0 };
    QPCIDevice *p1;
    QPCIDevice *p2;
    QOSState *qs2;
    uint64_t ino_b;
    uint64_t ino_c;
    int fd_b;
    int fd_c;
    char *err;

    femu_ckpt_add(qts, "ck", 5, ",'femu_mode':1");
    p1 = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&c1, p1, alloc);
    femu_create_io_queues(&c1);
    femu_ns_page(&c1, buf, 1, 2, 0x21, true);
    g_assert_null(femu_save_data(qts, "ck", b));
    femu_disable(&c1);
    femu_queue_free(&c1, &c1.io);
    qpci_unplug_acpi_device_test(qts, "ck", 5);
    g_free(p1);
    sum_b = femu_ckpt_sum(b);
    ino_b = femu_ckpt_hold(b, &fd_b);
    g_assert_cmpint(symlink(b, alias), ==, 0);

    /* two readers of B, each with its own copy */
    memset(&c1, 0, sizeof(c1));
    femu_ckpt_add(qts, "r1", 5, rb);
    femu_ckpt_add(qts, "r2", 6, rb);
    p1 = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    p2 = qpci_device_find(femu->dev.bus, QPCI_DEVFN(6, 0));
    femu_enable(&c1, p1, alloc);
    femu_create_io_queues(&c1);
    femu_enable(&c2, p2, alloc);
    femu_create_io_queues(&c2);
    femu_ns_page(&c1, buf, 1, 2, 0x21, false);
    femu_ns_page(&c2, buf, 1, 2, 0x21, false);
    femu_ns_page(&c1, buf, 1, 2, 0x31, true);
    femu_ns_page(&c2, buf, 1, 2, 0x41, true);
    femu_ns_page(&c1, buf, 1, 2, 0x31, false);
    femu_ns_page(&c2, buf, 1, 2, 0x41, false);

    /* a writer of B and a save to B fail while a reader holds B */
    err = femu_ckpt_try_add(qts, "w", 7, wb);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "in use"));
    g_free(err);
    femu_ckpt_add(qts, "x", 7, ",'femu_mode':1");
    err = femu_save_data(qts, "x", b);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "in use"));
    g_free(err);
    qpci_unplug_acpi_device_test(qts, "x", 7);
    err = femu_save_data(qts, "r1", b);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "persist_load_only checkpoint"));
    g_free(err);
    g_assert_null(femu_save_data(qts, "r1", c_file));
    femu_ckpt_same(b, sum_b, ino_b);
    sum_c = femu_ckpt_sum(c_file);
    ino_c = femu_ckpt_hold(c_file, &fd_c);

    femu_disable(&c1);
    femu_queue_free(&c1, &c1.io);
    qpci_unplug_acpi_device_test(qts, "r1", 5);
    g_free(p1);
    femu_ckpt_same(b, sum_b, ino_b);
    err = femu_ckpt_try_add(qts, "w", 7, wb);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "in use"));
    g_free(err);
    /* r2 is the only reader: it still cannot save B, also through a link */
    err = femu_save_data(qts, "r2", b);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "persist_load_only checkpoint"));
    g_free(err);
    err = femu_save_data(qts, "r2", alias);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "persist_load_only checkpoint"));
    g_free(err);
    femu_disable(&c2);
    femu_queue_free(&c2, &c2.io);
    qpci_unplug_acpi_device_test(qts, "r2", 6);
    g_free(p2);
    femu_ckpt_same(b, sum_b, ino_b);

    /* the PEL fails after the load: realize must release B */
    err = femu_ckpt_try_add(qts, "rp", 5, rbp);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "ends in .lock"));
    g_free(err);
    /* a reader needs no write access to the directory of B */
    g_assert_cmpint(chmod(dir, 0500), ==, 0);
    femu_ckpt_add(qts, "r7", 5, rb);
    qpci_unplug_acpi_device_test(qts, "r7", 5);
    g_assert_cmpint(chmod(dir, 0700), ==, 0);
    femu_ckpt_same(b, sum_b, ino_b);

    /* the last reader left: a writer starts, and a reader cannot */
    femu_ckpt_add(qts, "w", 7, wb);
    err = femu_ckpt_try_add(qts, "r3", 5, rb);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "in use"));
    g_free(err);
    qpci_unplug_acpi_device_test(qts, "w", 7);

    /*
     * C holds the page of r1. While r4 holds C, a second QEMU loads it,
     * writes the page and quits with the reader plugged.
     */
    memset(&c1, 0, sizeof(c1));
    femu_ckpt_add(qts, "r4", 5, rc);
    p1 = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&c1, p1, alloc);
    femu_create_io_queues(&c1);
    femu_ns_page(&c1, buf, 1, 2, 0x31, false);
    qs2 = qtest_pc_boot("-machine pc -nodefaults -device femu,addr=5,id=q2,"
                        "devsz_mb=16,femu_mode=1,persist_file=%s,"
                        "persist_load_only=on", c_file);
    {
        QPCIDevice *pq = qpci_device_find(qs2->pcibus, QPCI_DEVFN(5, 0));
        uint64_t buf2 = guest_alloc(&qs2->alloc, 4096);
        FemuCtrlState cq = { 0 };

        femu_enable(&cq, pq, &qs2->alloc);
        femu_create_io_queues(&cq);
        femu_ns_page(&cq, buf2, 1, 2, 0x31, false);
        femu_ns_page(&cq, buf2, 1, 2, 0x71, true);
        femu_ns_page(&cq, buf2, 1, 2, 0x71, false);
        qtest_qmp_send(qs2->qts, "{'execute':'quit'}");
        qtest_set_expected_status(qs2->qts, 0);
        qtest_wait_qemu(qs2->qts);
        guest_free(&qs2->alloc, buf2);
        g_free(pq);
        qtest_pc_shutdown(qs2);
    }
    femu_ckpt_same(c_file, sum_c, ino_c);
    femu_disable(&c1);
    femu_queue_free(&c1, &c1.io);
    qpci_unplug_acpi_device_test(qts, "r4", 5);
    g_free(p1);
    femu_ckpt_same(c_file, sum_c, ino_c);

    /* no checkpoint to load; a PEL file that names a lock file */
    err = femu_ckpt_try_add(qts, "r5", 5, rn);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "needs an existing persist_file"));
    g_free(err);
    err = femu_ckpt_try_add(qts, "r6", 5, pl);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "ends in .lock"));
    g_free(err);

    close(fd_b);
    close(fd_c);
    guest_free(alloc, buf);
    unlink(alias);
    unlink(lock_b);
    unlink(lock_c);
    unlink(lock_n);
    unlink(b);
    unlink(c_file);
    rmdir(dir);
}

/*
 * persist_load_only in a read-only directory with no lock file: checkpoint
 * B holds page 2 = 0x21. Two readers load B, make no lock file and leave
 * the bytes and the inode of B. While a reader holds B, a writer of B and
 * a save to B fail in the directory made writable again. After the readers
 * leave, a save that cannot read B refuses, and the writer starts. The
 * readers need a local file system. A new lock file has mode 0644, and
 * the empty lock file of the writer stays after unplug. Root ignores the
 * directory mode, so root skips the test.
 */
void femu_test_checkpoint_ro_dir(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *dir = NULL;
    g_autofree char *b = NULL;
    g_autofree char *lock_b = NULL;
    g_autofree char *rb = NULL;
    g_autofree char *wb = NULL;
    g_autofree char *sum_b = NULL;
    FemuCtrlState c1 = { 0 };
    FemuCtrlState c2 = { 0 };
    QPCIDevice *p1;
    QPCIDevice *p2;
    struct stat st;
    uint64_t ino_b;
    uint64_t buf;
    int fd_b;
    char *err;

    if (geteuid() == 0) {
        g_test_skip("root can write a read-only directory");
        return;
    }
    dir = g_dir_make_tmp("femu-rodir-XXXXXX", NULL);
    b = g_build_filename(dir, "b", NULL);
    lock_b = g_strconcat(b, ".lock", NULL);
    rb = g_strdup_printf(",'femu_mode':1,'persist_file':'%s',"
                         "'persist_load_only':true", b);
    wb = g_strdup_printf(",'femu_mode':1,'persist_file':'%s'", b);
    buf = guest_alloc(alloc, 4096);

    femu_ckpt_add(qts, "ck", 5, ",'femu_mode':1");
    p1 = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    femu_enable(&c1, p1, alloc);
    femu_create_io_queues(&c1);
    femu_ns_page(&c1, buf, 1, 2, 0x21, true);
    g_assert_null(femu_save_data(qts, "ck", b));
    femu_disable(&c1);
    femu_queue_free(&c1, &c1.io);
    qpci_unplug_acpi_device_test(qts, "ck", 5);
    g_free(p1);
    sum_b = femu_ckpt_sum(b);
    ino_b = femu_ckpt_hold(b, &fd_b);

    /* the save made the lock file for every user; the test removes it */
    g_assert_cmpint(stat(lock_b, &st), ==, 0);
    g_assert_cmpuint(st.st_mode & 0777, ==, 0644);
    g_assert_cmpint(unlink(lock_b), ==, 0);
    g_assert_cmpint(chmod(dir, 0500), ==, 0);

    memset(&c1, 0, sizeof(c1));
    femu_ckpt_add(qts, "r1", 5, rb);
    femu_ckpt_add(qts, "r2", 6, rb);
    p1 = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    p2 = qpci_device_find(femu->dev.bus, QPCI_DEVFN(6, 0));
    femu_enable(&c1, p1, alloc);
    femu_create_io_queues(&c1);
    femu_enable(&c2, p2, alloc);
    femu_create_io_queues(&c2);
    femu_ns_page(&c1, buf, 1, 2, 0x21, false);
    femu_ns_page(&c2, buf, 1, 2, 0x21, false);
    g_assert_false(g_file_test(lock_b, G_FILE_TEST_EXISTS));

    /* the readers hold B itself: a writer and a save see them */
    g_assert_cmpint(chmod(dir, 0700), ==, 0);
    err = femu_ckpt_try_add(qts, "w", 7, wb);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "in use"));
    g_free(err);
    femu_ckpt_add(qts, "x", 7, ",'femu_mode':1");
    err = femu_save_data(qts, "x", b);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "in use"));
    g_free(err);
    qpci_unplug_acpi_device_test(qts, "x", 7);
    femu_ckpt_same(b, sum_b, ino_b);

    /* one reader still holds B; with none, the writer starts */
    femu_disable(&c1);
    femu_queue_free(&c1, &c1.io);
    qpci_unplug_acpi_device_test(qts, "r1", 5);
    g_free(p1);
    err = femu_ckpt_try_add(qts, "w", 7, wb);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "in use"));
    g_free(err);
    femu_disable(&c2);
    femu_queue_free(&c2, &c2.io);
    qpci_unplug_acpi_device_test(qts, "r2", 6);
    g_free(p2);
    femu_ckpt_same(b, sum_b, ino_b);

    /* a save that cannot test B for a reader refuses, and keeps B */
    g_assert_cmpint(chmod(b, 0), ==, 0);
    femu_ckpt_add(qts, "x", 7, ",'femu_mode':1");
    err = femu_save_data(qts, "x", b);
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, "cannot lock"));
    g_free(err);
    qpci_unplug_acpi_device_test(qts, "x", 7);
    g_assert_cmpint(chmod(b, 0644), ==, 0);
    femu_ckpt_same(b, sum_b, ino_b);
    femu_ckpt_add(qts, "w", 7, wb);
    qpci_unplug_acpi_device_test(qts, "w", 7);
    /* the writer made FILE.lock, and it stays after unplug */
    g_assert_cmpint(stat(lock_b, &st), ==, 0);
    g_assert_cmpuint(st.st_mode & 0777, ==, 0644);
    g_assert_cmpint(st.st_size, ==, 0);

    close(fd_b);
    guest_free(alloc, buf);
    unlink(lock_b);
    unlink(b);
    rmdir(dir);
    qos_invalidate_command_line();
}

void femu_test_streams_gc(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    QDict *rsp;
    gchar **fields;
    unsigned i;
    unsigned j;
    uint64_t gc_pages;
    uint32_t result;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x101, 0, 0, NULL),
                   ==, NVME_SUCCESS);
    g_assert_cmphex(femu_directive(&c, true, 1, 0x103, 2, 0, 0, &result),
                   ==, NVME_SUCCESS);
    for (i = 0; i < 1024; i++) {
        unsigned lpn = i < 256 ? i : (i % 64 / 2) * 4 + i % 2;

        qtest_memset(qts, buf, lpn % 128, 4096);
        g_assert_cmphex(femu_stream_write(&c, 1, lpn * 8, buf,
                                         1, lpn % 2 ? 99 : 7),
                       ==, NVME_SUCCESS);
    }
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/streams-test',"
                    "'property':'x-stream-test'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    fields = g_strsplit(qdict_get_str(rsp, "return"), " ", -1);
    g_assert_cmpuint(g_strv_length(fields), ==, 130);
    gc_pages = g_ascii_strtoull(fields[1], NULL, 10);
    g_assert_cmpuint(gc_pages, >, 0);
    for (i = 0; i < 128; i += 2) {
        for (j = 1; j < 128; j += 2) {
            g_assert_cmpstr(fields[i + 2], !=, fields[j + 2]);
        }
    }
    g_strfreev(fields);
    qobject_unref(rsp);
    for (i = 0; i < 128; i++) {
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, i * 8, buf),
                       ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, buf), ==, i);
    }
    g_assert_cmphex(femu_directive(&c, false, 1, 0x102, 0, 0, 0, NULL),
                   ==, NVME_SUCCESS);
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/streams-test',"
                    "'property':'x-stream-test'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(qdict_get_str(rsp, "return")[0], ==, '0');
    qobject_unref(rsp);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_streams_subpage(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    unsigned lines[2];
    unsigned i;
    unsigned j;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x101, 0, 0, NULL),
                   ==, NVME_SUCCESS);
    /* Both LBAs share LPN 0, which follows the most recent stream write. */
    for (i = 0; i < 2; i++) {
        NvmeCmd cmd = { 0 };
        QDict *rsp;
        unsigned frontiers;
        uint64_t gc_pages;

        qtest_memset(qts, buf, i ? 0x22 : 0x11, 512);
        cmd.opcode = NVME_CMD_WRITE;
        cmd.nsid = cpu_to_le32(1);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(i);
        cmd.cdw12 = cpu_to_le32(1 << 20);
        cmd.cdw13 = cpu_to_le32((i ? 99 : 7) << 16);
        femu_submit(&c, &c.io, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)),
                       ==, NVME_SUCCESS);
        rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                        "'path':'/machine/peripheral/streams-test',"
                        "'property':'x-stream-test'}}");
        g_assert_true(qdict_haskey(rsp, "return"));
        g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                              "%u %" SCNu64 " %u",
                              &frontiers, &gc_pages, &lines[i]), ==, 3);
        qobject_unref(rsp);
    }
    g_assert_cmpuint(lines[0], !=, lines[1]);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    for (j = 0; j < 512; j++) {
        g_assert_cmphex(qtest_readb(qts, buf + j), ==, 0x11);
        g_assert_cmphex(qtest_readb(qts, buf + 512 + j), ==, 0x22);
    }
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_streams_sws(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    unsigned i;
    QDict *rsp;
    const QListEntry *entry;
    bool found = false;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x101, 0, 0, NULL),
                   ==, NVME_SUCCESS);
    for (i = 0; i < 2; i++) {
        unsigned lba_bytes = i ? 4096 : 512;

        g_assert_cmphex(femu_directive(&c, true, 1, 0x101, 0,
                                     buf, 32, NULL), ==, NVME_SUCCESS);
        /* This fixture has sixteen 512-byte sectors per FTL page. */
        g_assert_cmpuint(qtest_readl(qts, buf + 16) * lba_bytes, ==, 8192);
        if (!i) {
            g_assert_cmphex(femu_format(&c, 1, 3, 0), ==, NVME_SUCCESS);
        }
    }
    rsp = qtest_qmp(qts, "{'execute':'device-list-properties',"
                    "'arguments':{'typename':'femu'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    QLIST_FOREACH_ENTRY(qdict_get_qlist(rsp, "return"), entry) {
        QDict *prop = qobject_to(QDict, qlist_entry_obj(entry));

        if (!strcmp(qdict_get_str(prop, "name"), "streams")) {
            const char *desc = qdict_get_try_str(prop, "description");

            g_assert_nonnull(desc);
            g_assert_nonnull(strstr(desc, "FTL page (SWS)"));
            found = true;
        }
    }
    g_assert_true(found);
    qobject_unref(rsp);
    guest_free(alloc, buf);
    femu_disable(&c);
}

void femu_test_streams_churn(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint16_t status;
    unsigned i;
    bool retained[41] = { false };
    bool exhausted = false;
    uint8_t expected[4096];
    uint8_t actual[4096];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x101, 0, 0, NULL),
                   ==, NVME_SUCCESS);
    /* Preserve old data while repeatedly opening distinct stream lifetimes. */
    for (i = 1; i <= 40; i++) {
        qtest_memset(qts, buf, i, 4096);
        status = femu_stream_write(&c, 1, i * 8, buf, 1, i);
        if (i <= 8) {
            g_assert_cmphex(status, ==, NVME_SUCCESS);
        } else {
            g_assert_true(status == NVME_SUCCESS ||
                          status == NVME_CAP_EXCEEDED);
        }
        retained[i] = status == NVME_SUCCESS;
        exhausted |= status == NVME_CAP_EXCEEDED;
        g_assert_cmphex(femu_directive(&c, false, 1, (i << 16) | 0x101,
                                     0, 0, 0, NULL), ==, NVME_SUCCESS);
    }
    g_assert_true(exhausted);
    for (i = 1; i <= 40; i++) {
        if (!retained[i]) {
            continue;
        }
        memset(expected, i, sizeof(expected));
        qtest_memset(qts, buf, 0, sizeof(actual));
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, i * 8, buf),
                       ==, NVME_SUCCESS);
        qtest_memread(qts, buf, actual, sizeof(actual));
        g_assert_cmpmem(actual, sizeof(actual), expected, sizeof(expected));
    }
    for (i = 0; i <= 16; i++) {
        status = femu_stream_write(&c, 1, (64 + i) * 8, buf, 0, 0);
        g_assert_cmphex(status, ==, i < 16 ? NVME_SUCCESS : NVME_CAP_EXCEEDED);
    }
    g_assert_cmphex(femu_format(&c, 1, 0, 0), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0x5a, sizeof(expected));
    g_assert_cmphex(femu_stream_write(&c, 1, 0, buf, 0, 0), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0, sizeof(actual));
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    memset(expected, 0x5a, sizeof(expected));
    qtest_memread(qts, buf, actual, sizeof(actual));
    g_assert_cmpmem(actual, sizeof(actual), expected, sizeof(expected));
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/* Two LBAs straddle a NAND page boundary. Check every byte of both pairs. */
static void power_check_pair(FemuCtrlState *c, uint64_t dbuf, uint64_t mbuf,
                             unsigned type, bool extended)
{
    QTestState *qts = c->pdev->bus->qts;
    uint8_t data[1024], meta[32];

    for (unsigned i = 0; i < sizeof(data); i++) {
        data[i] = i;
    }
    memset(meta, 0xa5, sizeof(meta));
    if (type) {
        /* Known T10 guard for these data and eight application bytes. */
        femu_pi_tuple(meta + 8, 0xe876, 0x1234, 7);
        femu_pi_tuple(meta + 24, 0xe876, 0x1234, type == 3 ? 7 : 8);
    }
    qtest_memset(qts, dbuf, 0x33, 4096);
    qtest_memset(qts, mbuf, 0x33, 4096);
    g_assert_cmphex(femu_pi_io(c, NVME_CMD_READ, 1, 7, 2, dbuf, mbuf,
                               type ? 7 : 0, 7, 0x1234, 0xffff), ==,
                    NVME_SUCCESS);
    femu_pi_result(qts, dbuf, mbuf, data, meta, 16, extended);
}

void femu_test_power_metadata(void *obj, void *arg, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t dbuf = guest_alloc(alloc, 4096);
    uint64_t mbuf = guest_alloc(alloc, 4096);
    uint8_t data[1024], meta[32];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (unsigned fmt = 0; fmt < 8; fmt++) {
        unsigned type = fmt >> 1;
        bool extended = fmt & 1;

        g_test_message("PI type %u, extended %u", type, extended);
        g_assert_cmphex(femu_format_dw10(&c, FEMU_MD_NLBAF |
                                        (type << 5) | (extended << 4)), ==,
                        NVME_SUCCESS);
        for (unsigned i = 0; i < sizeof(data); i++) {
            data[i] = i;
        }
        memset(meta, 0xa5, sizeof(meta));
        femu_pi_host(qts, dbuf, mbuf, data, meta, 16, extended);
        g_assert_cmphex(femu_pi_io(&c, NVME_CMD_WRITE, 1, 7, 2, dbuf, mbuf,
                                   type ? 8 : 0, 7, 0x1234, 0xffff), ==,
                        NVME_SUCCESS);
        femu_power_flush(&c, 1);
        power_check_pair(&c, dbuf, mbuf, type, extended);
        /* First change only metadata. The next write changes all bytes. */
        for (int pass = 0; pass < 2; pass++) {
            if (pass) {
                memset(data, 0x87, sizeof(data));
            }
            memset(meta, 0x4b, sizeof(meta));
            femu_pi_host(qts, dbuf, mbuf, data, meta, 16, extended);
            g_assert_cmphex(femu_pi_io(&c, NVME_CMD_WRITE, 1, 7, 2, dbuf,
                                       mbuf, type ? 8 : 0, 7, 0x5678, 0xffff),
                            ==, NVME_SUCCESS);
            qtest_memset(qts, dbuf, 0, 4096);
            qtest_memset(qts, mbuf, 0, 4096);
            g_assert_cmphex(femu_pi_io(&c, NVME_CMD_READ, 1, 7, 2, dbuf,
                                       mbuf, type ? 7 : 0, 7, 0x5678, 0xffff),
                            ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, extended ? dbuf + 512 : mbuf),
                            ==, 0x4b);
            g_assert_cmphex(qtest_readb(qts, dbuf), ==, data[0]);
        }
        femu_power_cut(&c);
        power_check_pair(&c, dbuf, mbuf, type, extended);
        /* Copy regenerates the reference tags for its destination. */
        femu_pi_range(qts, mbuf, 0, 7, 7);
        g_assert_cmphex(femu_pi_copy(&c, mbuf, 16, 0, 1, type ? 15 : 0,
                                     type ? 15 : 0, 16, 0x3456), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(femu_pi_io(&c, NVME_CMD_READ, 1, 16, 2, dbuf, mbuf,
                                   type ? 7 : 0, 16, 0x3456, 0xffff), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, dbuf + 1), ==, 1);
        g_assert_cmphex(qtest_readb(qts, extended ? dbuf + 512 : mbuf), ==,
                        0xa5);
        femu_power_cut(&c);
        g_assert_cmphex(femu_pi_io(&c, NVME_CMD_READ, 1, 16, 2, dbuf, mbuf,
                                   0, 16, 0, 0), ==, NVME_SUCCESS);
        femu_g1_all(qts, dbuf, 512, 0);
        femu_g1_all(qts, extended ? dbuf + 512 : mbuf, 8, 0);
        g_assert_cmphex(femu_pi_io(&c, NVME_CMD_WRITE_ZEROES, 1, 7, 2,
                                   0, 0, type ? 8 : 0, 7, 0x6789, 0xffff),
                        ==, NVME_SUCCESS);
        g_assert_cmphex(femu_pi_io(&c, NVME_CMD_READ, 1, 7, 2, dbuf, mbuf,
                                   type ? 7 : 0, 7, 0x6789, 0xffff), ==,
                        NVME_SUCCESS);
        femu_g1_all(qts, dbuf, 512, 0);
        femu_power_cut(&c);
        power_check_pair(&c, dbuf, mbuf, type, extended);
    }
    guest_free(alloc, dbuf);
    guest_free(alloc, mbuf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}
