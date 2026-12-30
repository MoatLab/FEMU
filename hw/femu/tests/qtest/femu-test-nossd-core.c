/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-nossd.h"
/* the femu device's queues property default, which these tests do not set */
#define FEMU_DEFAULT_IO_QUEUES  8

/* Rejected commands must not inherit a recycled transfer. */
void femu_test_invalid_nsid_reuse(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf;
    int64_t start;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    for (i = 0; i < FEMU_QSIZE; i++) {
        g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    }

    cmd.opcode = NVME_CMD_READ;
    cmd.nsid = cpu_to_le32(2);
    start = g_get_monotonic_time();
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                   NVME_INVALID_NSID);
    g_assert_cmpint(g_get_monotonic_time() - start, <, G_USEC_PER_SEC);

    /* A valid namespace alone does not mean the read moved any data. */
    cmd.nsid = cpu_to_le32(1);
    cmd.cdw11 = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    start = g_get_monotonic_time();
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    NVME_LBA_RANGE);
    g_assert_cmpint(g_get_monotonic_time() - start, <, G_USEC_PER_SEC);

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/* Writes recover only the invalid blocks they replace (NVM 1.2, 3.3.7). */
static void femu_uncorrectable_recovery(FemuCtrlState *c)
{
    static const uint8_t repair[] = {
        NVME_CMD_WRITE, NVME_CMD_WRITE_ZEROES,
    };
    QTestState *qts = c->pdev->bus->qts;
    uint64_t buf = guest_alloc(c->alloc, FEMU_DATA_SIZE);
    uint64_t stride = FEMU_DATA_SIZE / c->lba_size;
    uint8_t actual[FEMU_DATA_SIZE];
    NvmeCmd cmd = { 0 };
    unsigned int i;
    unsigned int j;

    for (i = 0; i < G_N_ELEMENTS(repair); i++) {
        qtest_memset(qts, buf, 0x5a, FEMU_DATA_SIZE);
        for (j = 0; j < 3; j++) {
            g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE_UNCOR,
                                            j * stride, 0)), ==, NVME_SUCCESS);
        }
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_READ, stride, buf)),
                        ==, NVME_UNRECOVERED_READ);
        g_assert_cmpint(FEMU_SC(femu_rw(c, repair[i], stride, buf)),
                        ==, NVME_SUCCESS);
        qtest_memset(qts, buf, 0xff, FEMU_DATA_SIZE);
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_READ, stride, buf)),
                        ==, NVME_SUCCESS);
        qtest_memread(qts, buf, actual, sizeof(actual));
        for (j = 0; j < sizeof(actual); j++) {
            g_assert_cmpint(actual[j], ==,
                            repair[i] == NVME_CMD_WRITE ? 0x5a : 0);
        }
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_COMPARE, stride, buf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_READ, 0, buf)),
                        ==, NVME_UNRECOVERED_READ);
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_READ, 2 * stride, buf)),
                        ==, NVME_UNRECOVERED_READ);
    }

    /* An invalid block is allocated, so Compare must not report DULB. */
    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.nsid = cpu_to_le32(1);
    cmd.cdw10 = cpu_to_le32(NVME_ERROR_RECOVERY);
    cmd.cdw11 = cpu_to_le32(1 << 16);
    g_assert_cmpint(FEMU_SC(femu_admin(c, &cmd)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE_UNCOR,
                                    4 * stride, 0)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_COMPARE, 4 * stride, buf)),
                    ==, NVME_UNRECOVERED_READ);
    cmd.cdw11 = 0;
    g_assert_cmpint(FEMU_SC(femu_admin(c, &cmd)), ==, NVME_SUCCESS);
    guest_free(c->alloc, buf);
}

/*
 * A host that never issues Doorbell Buffer Config must still get its I/O
 * served. The controller used to start its data path only from that command.
 */
void femu_test_io_by_doorbell(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t log = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* The first inline write must clear Global Data Erased. */
    g_assert_cmpint(femu_get_log(&c, 0x81, log, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(c.pdev->bus->qts, log + 2) & 0x100, ==, 0x100);
    femu_round_trip(&c, 1);
    g_assert_cmpint(femu_get_log(&c, 0x81, log, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(c.pdev->bus->qts, log + 2) & 0x100, ==, 0);
    guest_free(alloc, log);
    femu_round_trip(&c, 2);
    femu_uncorrectable_recovery(&c);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * An admin queue the controller cannot map whole must stop it coming ready. The
 * host chooses both addresses and both sizes, so a completion queue that failed
 * left the submission queue asserting on it and took the process down.
 */
void femu_test_admin_queue_refused(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIDevice *pdev = &femu->dev;
    QPCIBar bar;
    uint64_t sq_addr;
    uint32_t csts;
    int waited = 0;

    qpci_device_enable(pdev);
    bar = qpci_iomap(pdev, 0, NULL);

    sq_addr = guest_alloc(alloc, 4096);
    qtest_memset(femu->dev.bus->qts, sq_addr, 0, 4096);

    /*
     * A completion queue of four thousand entries is sixty-four kilobytes, and
     * nothing is assigned at this address, so the whole ring cannot be mapped.
     */
    qpci_io_writel(pdev, bar, 0x24, (4095 << 16) | (FEMU_QSIZE - 1));
    qpci_io_writeq(pdev, bar, 0x28, sq_addr);
    qpci_io_writeq(pdev, bar, 0x30, 0xffffffff00000000ULL);
    qpci_io_writel(pdev, bar, 0x14, (6 << 16) | (4 << 20) | 1);

    for (;;) {
        csts = qpci_io_readl(pdev, bar, 0x1c);
        if (csts & NVME_CSTS_FAILED) {
            break;
        }
        g_assert_cmpint(csts & NVME_CSTS_READY, ==, 0);
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        qtest_clock_step(femu->dev.bus->qts, 1000000);
        waited++;
    }

    /*
     * Leave the controller as it was found. A disable is a reset, so the fatal
     * status goes with it and the next test on this machine can enable -- the
     * tests share one QEMU when they share device options, which is how this
     * test left the one after it unable to start.
     */
    qpci_io_writel(pdev, bar, 0x14, 0);
    csts = qpci_io_readl(pdev, bar, 0x1c);
    g_assert_cmpint(csts & NVME_CSTS_FAILED, ==, 0);

    guest_free(alloc, sq_addr);
}

void femu_test_discontig_64k_pages(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd;
    uint64_t raw[5];
    uint64_t list, cq_page;
    uint64_t entry;
    uint16_t want, got;

    /* every queue page sits on a 64 KiB boundary; the helpers align to 4 KiB */
    c.pdev = &femu->dev;
    c.alloc = alloc;
    c.admin.qid = 0;
    c.admin.sq_addr = femu_alloc_64k(alloc, &raw[0]);
    c.admin.cq_addr = femu_alloc_64k(alloc, &raw[1]);
    c.admin.phase = 1;
    qtest_memset(qts, c.admin.cq_addr, 0, FEMU_QSIZE * sizeof(NvmeCqe));

    /* 64-byte SQEs, 16-byte CQEs, memory page size 2^(12 + 4) */
    femu_enable_cc(&c, &femu->dev, alloc, (6 << 16) | (4 << 20) | (4 << 7) | 1);

    /* a one-page list naming the page the completion queue lives on */
    list = femu_alloc_64k(alloc, &raw[2]);
    cq_page = femu_alloc_64k(alloc, &raw[3]);
    qtest_memset(qts, list, 0, 64);
    qtest_memset(qts, cq_page, 0, FEMU_QSIZE * sizeof(NvmeCqe));
    entry = cpu_to_le64(cq_page);
    qtest_memwrite(qts, list, &entry, sizeof(entry));

    c.io.qid = 1;
    c.io.sq_addr = femu_alloc_64k(alloc, &raw[4]);
    c.io.cq_addr = cq_page;
    c.io.phase = 1;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
    cmd.dptr.prp1 = cpu_to_le64(list);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | c.io.qid);
    cmd.cdw11 = 0;                          /* not physically contiguous */
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_SQ;
    cmd.dptr.prp1 = cpu_to_le64(c.io.sq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | c.io.qid);
    cmd.cdw11 = cpu_to_le32((c.io.qid << 16) | NVME_SQ_PC);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

    /* the completion lands on the listed page, entry zero */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_CMD_FLUSH;
    cmd.nsid = cpu_to_le32(1);
    want = c.cid;
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(got, ==, want);

    qpci_io_writel(c.pdev, c.bar, 0x14, 0);
    qpci_iounmap(c.pdev, c.bar);
    for (int i = 0; i < 5; i++) {
        guest_free(alloc, raw[i]);
    }
}

/*
 * A queue the controller cannot map must be refused. The ring is addressed
 * through a host pointer the mapping returns, so accepting the command leaves
 * the poller writing completions through whatever came back -- a null pointer
 * for an address that is not memory at all, and a short mapping for one that
 * is not all memory.
 */
void femu_test_queue_mapping(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd;

    femu_enable(&c, &femu->dev, alloc);
    femu_queue_init(&c, &c.io, 1);

    /*
     * Nothing is assigned at this address, so the whole ring cannot be mapped:
     * a thousand entries of sixteen bytes is past what a bounce buffer holds.
     * Asking for the entry count instead of the byte length made a ring this
     * size fit in its own entry count of bytes and the command was accepted.
     */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
    cmd.dptr.prp1 = cpu_to_le64(0xffffffff00000000ULL);
    cmd.cdw10 = cpu_to_le32((1023 << 16) | c.io.qid);
    cmd.cdw11 = cpu_to_le32(NVME_CQ_PC);
    g_assert_cmpint(femu_admin(&c, &cmd), !=, NVME_SUCCESS);

    /* the real one still works, so the refusal above left nothing behind */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
    cmd.dptr.prp1 = cpu_to_le64(c.io.cq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | c.io.qid);
    cmd.cdw11 = cpu_to_le32(NVME_CQ_PC);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_SQ;
    cmd.dptr.prp1 = cpu_to_le64(0xffffffff00000000ULL);
    cmd.cdw10 = cpu_to_le32((1023 << 16) | c.io.qid);
    cmd.cdw11 = cpu_to_le32((c.io.qid << 16) | NVME_SQ_PC);
    g_assert_cmpint(femu_admin(&c, &cmd), !=, NVME_SUCCESS);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_SQ;
    cmd.dptr.prp1 = cpu_to_le64(c.io.sq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | c.io.qid);
    cmd.cdw11 = cpu_to_le32((c.io.qid << 16) | NVME_SQ_PC);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

    femu_round_trip(&c, 1);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_io_by_shadow_doorbell(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd;
    uint64_t eis_addr;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_round_trip(&c, 3);

    c.dbs_addr = guest_alloc(alloc, 4096);
    eis_addr = guest_alloc(alloc, 4096);
    qtest_memset(c.pdev->bus->qts, c.dbs_addr, 0, 4096);
    qtest_memset(c.pdev->bus->qts, eis_addr, 0, 4096);

    /*
     * The buffer handed over is zeroed while the queue has already advanced
     * through the registers, so the controller has to publish the current
     * cursors into it. If it does not, it reads a stale zero and replays
     * every command submitted so far.
     */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_DBBUF_CONFIG;
    cmd.dptr.prp1 = cpu_to_le64(c.dbs_addr);
    cmd.dptr.prp2 = cpu_to_le64(eis_addr);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

    /* a second configuration is refused */
    g_assert_cmpint(femu_admin(&c, &cmd), !=, NVME_SUCCESS);

    /* the controller published the cursors rather than leaving them zero */
    {
        uint32_t tail = 0, head = 0;

        qtest_memread(c.pdev->bus->qts,
                      c.dbs_addr + femu_sq_doorbell(&c, 1) - 0x1000,
                      &tail, sizeof(tail));
        qtest_memread(c.pdev->bus->qts,
                      c.dbs_addr + femu_cq_doorbell(&c, 1) - 0x1000,
                      &head, sizeof(head));
        g_assert_cmpint(tail, ==, c.io.sq_tail);
        g_assert_cmpint(head, ==, c.io.cq_head);
    }

    /* an address the controller cannot map is refused, not accepted */
    {
        NvmeCmd bad;

        memset(&bad, 0, sizeof(bad));
        bad.opcode = NVME_ADM_CMD_DBBUF_CONFIG;
        bad.dptr.prp1 = cpu_to_le64(0xffffffff00000000ULL);
        bad.dptr.prp2 = cpu_to_le64(0xffffffff00001000ULL);
        g_assert_cmpint(femu_admin(&c, &bad), !=, NVME_SUCCESS);
    }

    /*
     * A doorbell is a position in the ring. The register path drops a write at
     * or past the queue size; the shadow doorbell is guest memory, so the same
     * value can be put there directly. Abort walks the ring towards the tail
     * one slot at a time, so a tail outside it is never reached and the walk
     * runs on the thread holding the big lock: the command has to come back.
     */
    {
        uint32_t bogus = 0xffffffffU;
        uint32_t good;
        NvmeCmd abort;

        good = c.io.sq_tail;
        qtest_memwrite(c.pdev->bus->qts,
                       c.dbs_addr + femu_sq_doorbell(&c, 1) - 0x1000,
                       &bogus, sizeof(bogus));

        memset(&abort, 0, sizeof(abort));
        abort.opcode = NVME_ADM_CMD_ABORT;
        abort.cdw10 = cpu_to_le32(1);
        g_assert_cmpint(femu_admin(&c, &abort), ==, NVME_SUCCESS);

        qtest_memwrite(c.pdev->bus->qts,
                       c.dbs_addr + femu_sq_doorbell(&c, 1) - 0x1000,
                       &good, sizeof(good));
    }

    femu_round_trip(&c, 4);
    femu_round_trip(&c, 5);

    guest_free(alloc, eis_addr);
    guest_free(alloc, c.dbs_addr);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * The shadow doorbell buffers are one memory page each, holding two entries per
 * queue. A controller with more queues than a page holds cannot use them, and
 * the seeding loop wrote past the mapping instead of saying so.
 */
void femu_test_dbbuf_geometry(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd;
    uint64_t dbs, eis;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    dbs = guest_alloc(alloc, 4096);
    eis = guest_alloc(alloc, 4096);
    qtest_memset(femu->dev.bus->qts, dbs, 0, 4096);
    qtest_memset(femu->dev.bus->qts, eis, 0, 4096);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_DBBUF_CONFIG;
    cmd.dptr.prp1 = cpu_to_le64(dbs);
    cmd.dptr.prp2 = cpu_to_le64(eis);
    if (data) {
        g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
    } else {
        g_assert_cmpint(femu_admin(&c, &cmd), !=, NVME_SUCCESS);
        /* Rejection leaves ordinary register I/O intact. */
        femu_round_trip(&c, 1);
    }
    femu_disable(&c);
    guest_free(alloc, eis);
    guest_free(alloc, dbs);
    femu_queue_free(&c, &c.io);
}

/*
 * Creating and deleting a completion queue repeatedly must not cost the host
 * anything that it keeps. Each create took an interrupt route and a file
 * descriptor and only the controller shutdown gave them back, and the delete
 * freed the queue while the pollers could still reach it.
 */
void femu_test_cq_churn(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_round_trip(&c, 1);

    for (i = 0; i < 64; i++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
        cmd.dptr.prp1 = cpu_to_le64(c.io.cq_addr);
        cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | 2);
        cmd.cdw11 = cpu_to_le32(NVME_CQ_PC | FEMU_CQ_IEN);
        g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_DELETE_CQ;
        cmd.cdw10 = cpu_to_le32(2);
        g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
    }

    /* the queue that was there all along still works */
    femu_round_trip(&c, 2);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * Byte accesses at the end of the controller memory buffer. With a 2-byte
 * minimum access size, QEMU widened each one. The write at the last byte
 * then went past the buffer, which ASan reports. The write before it also
 * cleared the last byte, so the word check fails in any build.
 */
void femu_test_cmb_last_byte(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const uint64_t size = 0x400000;
    QPCIBar cmb;
    uint64_t last;

    qpci_device_enable(&femu->dev);
    cmb = qpci_iomap(&femu->dev, 2, NULL);
    last = cmb.addr + size - 1;

    qtest_writeb(qts, last - 2, 0x11);
    qtest_writeb(qts, last, 0xa5);
    g_assert_cmphex(qtest_readb(qts, last), ==, 0xa5);
    qtest_writeb(qts, last - 1, 0x5a);
    g_assert_cmphex(qtest_readw(qts, last - 1), ==, 0xa55a);
    /* a byte write leaves its neighbour as it was */
    g_assert_cmphex(qtest_readb(qts, last - 2), ==, 0x11);
}

/*
 * A data buffer inside the controller memory buffer is described by an iovec
 * rather than a scatter list, and the media path takes the scatter list, so the
 * transfer moves nothing. The assertion that the two agreed aborted the process
 * on a guest command; it has to be refused.
 */
void femu_test_cmb_data_buffer(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    QPCIBar cmb;
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    cmb = qpci_iomap(&femu->dev, 2, NULL);

    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, cmb.addr)), !=,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, cmb.addr)), !=,
                    NVME_SUCCESS);

    /* an ordinary buffer on the same controller still works */
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(femu->dev.bus->qts, buf, 0x33, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * Get and Set Features carry the identifier in the low byte of CDW10 and a
 * selector or the save bit above it. The selector chooses the current,
 * default, saved or capability value; a save request must be refused rather
 * than obeyed, and an identifier the controller does not implement is an
 * invalid field.
 */
void femu_test_features(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint32_t result;

    femu_enable(&c, &femu->dev, alloc);

    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_CURRENT, 0, 0, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, FEMU_WCTEMP);

    /*
     * Under CC.CSS 000b the profile has no effect, so any index succeeds
     * and changes nothing (Base 2.3, 5.2.26.1.17). kv-css checks 110b.
     */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, FEMU_FEAT_CMD_SET_PROFILE,
                            false, 0, 0, NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, FEMU_FEAT_CMD_SET_PROFILE,
                            false, 0, 1, NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, FEMU_FEAT_CMD_SET_PROFILE,
                            NVME_GETFEAT_SELECT_CURRENT, 0, 0, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, 0);

    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_CAP, 0, 0, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result & NVME_FEAT_CAP_CHANGE, !=, 0);
    g_assert_cmpint(result & NVME_FEAT_CAP_SAVE, ==, 0);

    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            false, 0, 0x150, NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_CURRENT, 0, 0, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, 0x150);
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_DEFAULT, 0, 0, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, FEMU_WCTEMP);
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_SAVED, 0, 0, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, FEMU_WCTEMP);

    /* nothing is saveable */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            true, 0, 0x150, NULL)),
                    ==, NVME_FID_NOT_SAVEABLE);

    /* a selector the specification does not define */
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            4, 0, 0, &result)), ==, NVME_INVALID_FIELD);

    /* THSEL 2 and 3 are reserved; "all sensors" is for Set only */
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_CURRENT, 0, 2 << 20, &result)),
                    ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_DEFAULT, 0, 3 << 20, &result)),
                    ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_CURRENT, 0, 0xf << 16,
                            &result)), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            false, 0, (2 << 20) | 0x150, NULL)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            false, 0, (0xf << 16) | 0x150, NULL)), ==,
                    NVME_SUCCESS);

    /*
     * At 323 K, an under threshold of 336 K is met, so SMART critical warning
     * bit 1 is set; an under threshold of 0 clears it again.
     */
    {
        uint64_t log = guest_alloc(alloc, 512);
        uint8_t warning;

        g_assert_cmpint(FEMU_SC(femu_set_feature(&c,
                                NVME_TEMPERATURE_THRESHOLD, false, 0,
                                (1 << 20) | 0x150, NULL)), ==, NVME_SUCCESS);
        g_assert_cmpuint(femu_smart_temp(&c, log, &warning), ==, 323);
        g_assert_cmphex(warning & NVME_SMART_TEMPERATURE, ==,
                        NVME_SMART_TEMPERATURE);
        g_assert_cmpint(FEMU_SC(femu_set_feature(&c,
                                NVME_TEMPERATURE_THRESHOLD, false, 0,
                                1 << 20, NULL)), ==, NVME_SUCCESS);
        femu_smart_temp(&c, log, &warning);
        g_assert_cmphex(warning & NVME_SMART_TEMPERATURE, ==, 0);
        guest_free(alloc, log);
    }

    /* autonomous power state transitions are not implemented */
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, 0x0c,
                            NVME_GETFEAT_SELECT_CURRENT, 0, 0, &result)),
                    ==, NVME_INVALID_FIELD);

    /*
     * A controller-wide feature addressed to one namespace. Volatile Write
     * Cache is not supported without vwc=1, so it is an invalid field first.
     */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_ARBITRATION,
                            false, 1, 0, NULL)),
                    ==, NVME_FEAT_NOT_NS_SPEC);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_VOLATILE_WRITE_CACHE,
                            false, 1, 0, NULL)),
                    ==, NVME_INVALID_FIELD);

    /*
     * A host learns it may use the Select field and the Save bit from
     * Save/Select Feature Support in Identify Controller. Serving them while
     * reporting the bit clear leaves the whole path unreachable for a host
     * that checks first.
     */
    {
        uint64_t buf = guest_alloc(alloc, 4096);
        NvmeIdCtrl id;
        NvmeCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_IDENTIFY;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_CTRL);
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
        qtest_memread(c.pdev->bus->qts, buf, &id, sizeof(id));
        g_assert_cmpint(le16_to_cpu(id.oncs) & NVME_ONCS_FEATURES, !=, 0);
        guest_free(alloc, buf);
    }

    /*
     * LBA Range Type answers with a descriptor list, not a value, so the
     * default and saved selectors have to transfer one. Returning success
     * without writing the buffer leaves the host parsing what was already
     * there.
     */
    {
        uint64_t buf = guest_alloc(alloc, 4096);
        uint8_t rt[64];
        NvmeCmd cmd;
        int i;

        qtest_memset(c.pdev->bus->qts, buf, 0xff, sizeof(rt));
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
        cmd.nsid = cpu_to_le32(1);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(NVME_LBA_RANGE_TYPE |
                                (NVME_GETFEAT_SELECT_DEFAULT << 8));
        cmd.cdw11 = cpu_to_le32(1);
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
        qtest_memread(c.pdev->bus->qts, buf, rt, sizeof(rt));
        for (i = 0; i < (int)sizeof(rt); i++) {
            g_assert_cmpint(rt[i], ==, 0);
        }
        guest_free(alloc, buf);
    }

    /*
     * Only the composite sensor exists, so every other selector's default is
     * zero rather than the composite's threshold.
     */
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                            NVME_GETFEAT_SELECT_DEFAULT, 0, 3 << 16, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, 0);

    /*
     * Error Recovery is namespace-scoped, so a value set on one namespace must
     * not be what another reads back. This device has one namespace, so the
     * check that survives here is that the value round-trips through it.
     */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_ERROR_RECOVERY,
                            false, 1, 0x10005, NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_ERROR_RECOVERY,
                            NVME_GETFEAT_SELECT_CURRENT, 1, 0, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, 0x10005);
    /* and its default is still zero */
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_ERROR_RECOVERY,
                            NVME_GETFEAT_SELECT_DEFAULT, 1, 0, &result)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, 0);

    /* a device with no Flexible Data Placement refuses the feature outright */
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_FDP_MODE,
                            NVME_GETFEAT_SELECT_CURRENT, 0, 0, &result)),
                    ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_get_feature(&c, NVME_FDP_MODE,
                            NVME_GETFEAT_SELECT_DEFAULT, 0, 0, &result)),
                    ==, NVME_INVALID_FIELD);

    /*
     * The queue count comes back in dword 0 of the completion, as the number
     * allocated rather than the number asked for, and 0's based in both
     * halves. This controller allocates its queues property's worth however
     * many the host requests, so ask for four and expect the default eight.
     * Comparing the two halves to each other passes on a pair of zeroes.
     */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_NUMBER_OF_QUEUES,
                            false, 0, 0x00030003, &result)), ==, NVME_SUCCESS);
    g_assert_cmpint(result, ==, (FEMU_DEFAULT_IO_QUEUES - 1) |
                                ((FEMU_DEFAULT_IO_QUEUES - 1) << 16));

    femu_disable(&c);
}

/*
 * Supported Log Pages says which identifiers the controller answers, and the
 * media counters live on their own page rather than in the SMART log's
 * temperature fields. Both must agree with what Get Log Page actually does,
 * and both must serve a request from the offset it was given -- returning the
 * start of the page whatever was asked for is the failure this covers.
 */
void femu_test_log_pages(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { .pdev = &femu->dev, .alloc = alloc };
    uint64_t buf;
    uint32_t lids[256];
    uint8_t page[512], slice[64];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);

    /* the supported-pages list itself */
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_SUPPORTED, buf,
                                         sizeof(lids), 0)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, lids, sizeof(lids));

    g_assert_cmpint(le32_to_cpu(lids[FEMU_LOG_SUPPORTED]) & FEMU_LIDS_LSUPP,
                    ==, FEMU_LIDS_LSUPP);
    g_assert_cmpint(le32_to_cpu(lids[NVME_LOG_SMART_INFO]) & FEMU_LIDS_LSUPP,
                    ==, FEMU_LIDS_LSUPP);
    g_assert_cmpint(le32_to_cpu(lids[FEMU_LOG_FEMU_STATS]) & FEMU_LIDS_LSUPP,
                    ==, FEMU_LIDS_LSUPP);
    /*
     * This controller has no subsystem and no zoned namespace, so the pages
     * that need one must be reported as unsupported rather than listed
     * unconditionally.
     */
    g_assert_cmpint(le32_to_cpu(lids[NVME_LOG_ENDGRP]), ==, 0);
    g_assert_cmpint(le32_to_cpu(lids[FEMU_LOG_CHANGED_ZONE_LIST]), ==, 0);

    /*
     * Every identifier claimed must actually answer. The Persistent Event log
     * reads only within a reporting context, which its own test covers.
     */
    for (i = 0; i < 256; i++) {
        if (!(le32_to_cpu(lids[i]) & FEMU_LIDS_LSUPP) || i == 0x0d) {
            continue;
        }
        g_assert_cmpint(FEMU_SC(femu_get_log(&c, i, buf, 512, 0)),
                        ==, NVME_SUCCESS);
    }

    /*
     * A read from an offset must start there. Use the SMART log rather than
     * the counter page: this controller has no FTL, so every counter is zero
     * and comparing one run of zeroes against another proves nothing. SMART
     * carries the spare figures, so the assertion below has something to bite
     * on -- which the check right after it confirms before relying on it.
     */
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, page, sizeof(page));
    g_assert_cmpint(page[4], !=, page[0]);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, buf,
                                         sizeof(slice), 4)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, slice, sizeof(slice));
    g_assert_cmpint(memcmp(slice, page + 4, sizeof(slice)), ==, 0);

    /*
     * The firmware slot log the same way. Its active-slot byte is at the front
     * and the revision string eight bytes in, so a read from eight starts on
     * something different from a read from zero -- which the first assertion
     * below establishes before the second relies on it.
     */
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_FW_SLOT_INFO, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, page, sizeof(page));
    g_assert_cmpint(page[8], !=, page[0]);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_FW_SLOT_INFO, buf,
                                         sizeof(slice), 8)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, slice, sizeof(slice));
    g_assert_cmpint(memcmp(slice, page + 8, sizeof(slice)), ==, 0);

    /* an offset past the end is a bad field, not a wrapped read */
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, buf, 64,
                                         4096)), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf, 64,
                                         4096)), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_FW_SLOT_INFO, buf, 64,
                                         4096)), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_ERROR_INFO, buf, 64,
                                         4096)), ==, NVME_INVALID_FIELD);

    guest_free(alloc, buf);
    femu_disable(&c);
}

void femu_test_log_length(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf;
    const uint32_t counts[] = { 0x40000000, 0x3fffffff, 0xffffffff };
    size_t i;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);
    qtest_memset(femu->dev.bus->qts, buf, 0xa5, 4096);
    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);

    for (i = 0; i < G_N_ELEMENTS(counts); i++) {
        cmd.cdw10 = cpu_to_le32(NVME_LOG_SMART_INFO |
                                ((counts[i] & 0xffff) << 16));
        cmd.cdw11 = cpu_to_le32(counts[i] >> 16);
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
    }
    g_assert_cmpint(qtest_readb(femu->dev.bus->qts, buf), ==, 0xa5);
    cmd.cdw10 = cpu_to_le32(NVME_LOG_SMART_INFO | (127 << 16));
    cmd.cdw11 = 0;
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * Format NVM changes the logical block size, so the block count and the
 * per-block bookkeeping the controller keeps must follow it, and the data
 * that was there must be gone.
 *
 * The namespace starts with 4 KiB blocks here (lba_index=3) so that
 * formatting to 512-byte blocks multiplies the block count by eight. The
 * per-LBA bitmaps were sized once at realize, so a write near the end of the
 * larger space used to run off them.
 */
void femu_test_format(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t nsze_4k, nsze_512;
    uint32_t lba_size;
    uint64_t buf;
    uint8_t *rbuf = g_malloc(FEMU_DATA_SIZE);
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    femu_identify_ns(&c, &nsze_4k, &lba_size);
    g_assert_cmpint(lba_size, ==, 4096);
    c.lba_size = lba_size;

    femu_round_trip(&c, 1);

    /* an index past the formats the namespace offers */
    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, 15, 0)), ==,
                    NVME_INVALID_FORMAT);

    /* the same format again: the data must not survive */
    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, 3, 0)), ==, NVME_SUCCESS);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(c.pdev->bus->qts, buf, 0xa5, FEMU_DATA_SIZE);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 8, buf), ==, NVME_SUCCESS);
    qtest_memread(c.pdev->bus->qts, buf, rbuf, FEMU_DATA_SIZE);
    for (i = 0; i < FEMU_DATA_SIZE; i++) {
        g_assert_cmpint(rbuf[i], ==, 0);
    }
    guest_free(alloc, buf);

    /* 512-byte blocks: eight times the count, and I/O at the new size works */
    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    femu_identify_ns(&c, &nsze_512, &lba_size);
    g_assert_cmpint(lba_size, ==, 512);
    g_assert_cmpint(nsze_512, ==, nsze_4k * 8);
    c.lba_size = lba_size;
    femu_round_trip(&c, 2);

    /*
     * The last blocks of the grown space are the ones the old bookkeeping did
     * not cover. Writing and reading them is what walks off the bitmaps.
     */
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE,
                            nsze_512 - FEMU_DATA_SIZE / 512, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_READ,
                            nsze_512 - FEMU_DATA_SIZE / 512, buf), ==,
                    NVME_SUCCESS);
    /* and one block past the end is refused */
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, nsze_512, buf)), ==,
                    NVME_LBA_RANGE);
    guest_free(alloc, buf);

    /* back to 4 KiB blocks: the smaller count returns */
    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, 3, 0)), ==, NVME_SUCCESS);
    femu_identify_ns(&c, &nsze_512, &lba_size);
    g_assert_cmpint(lba_size, ==, 4096);
    g_assert_cmpint(nsze_512, ==, nsze_4k);
    c.lba_size = lba_size;
    femu_round_trip(&c, 3);

    g_free(rbuf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

#define FEMU_GC_SEED_WRITES  2048
#define FEMU_GC_SEED_SAMPLE  32

/*
 * Hot-add a small black-box device: 80 lines of 16 pages behind 4 MiB, so a
 * few thousand random page writes run garbage collection many times.
 */
static QPCIDevice *femu_gc_seed_add(QFemu *femu, const char *id, int slot,
                                    const char *policy, int seed)
{
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *addr = g_strdup_printf("%d", slot);
    QDict *rsp;

    if (seed < 0) {
        rsp = qtest_qmp(qts,
            "{'execute':'device_add','arguments':{'driver':'femu','id':%s,"
            "'addr':%s,'devsz_mb':4,'femu_mode':1,'secsz':512,"
            "'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':80,"
            "'pls_per_lun':1,'luns_per_ch':1,'nchs':1,'gc_policy':%s}}",
            id, addr, policy);
    } else {
        rsp = qtest_qmp(qts,
            "{'execute':'device_add','arguments':{'driver':'femu','id':%s,"
            "'addr':%s,'devsz_mb':4,'femu_mode':1,'secsz':512,"
            "'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':80,"
            "'pls_per_lun':1,'luns_per_ch':1,'nchs':1,'gc_policy':%s,"
            "'gc_seed':%d}}",
            id, addr, policy, seed);
    }
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    return qpci_device_find(femu->dev.bus, QPCI_DEVFN(slot, 0));
}

/*
 * Run the same random overwrite sequence and record the relocation count
 * every FEMU_GC_SEED_SAMPLE writes. Each collection relocates its victim's
 * valid pages, so the trace follows the victim sequence; the last entry is
 * the write amplification.
 */
static void femu_gc_seed_run(QFemu *femu, QGuestAllocator *alloc,
                             QPCIDevice *pdev, const char *id, int slot,
                             uint64_t *trace)
{
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t data = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t log = guest_alloc(alloc, 512);
    uint32_t lcg = 12345;
    uint8_t page[512];
    unsigned i;

    femu_enable(&c, pdev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, data, 0x6b, FEMU_DATA_SIZE);
    for (i = 0; i < FEMU_GC_SEED_WRITES; i++) {
        lcg = lcg * 1103515245u + 12345u;
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        ((lcg >> 8) % 1024) * 8, data)), ==,
                        NVME_SUCCESS);
        if ((i + 1) % FEMU_GC_SEED_SAMPLE == 0) {
            g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                                 sizeof(page), 0)), ==,
                            NVME_SUCCESS);
            qtest_memread(qts, log, page, sizeof(page));
            trace[i / FEMU_GC_SEED_SAMPLE] = ldq_le_p(page + 16);
        }
    }
    trace[FEMU_GC_SEED_WRITES / FEMU_GC_SEED_SAMPLE] = ldl_le_p(page);
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    qpci_unplug_acpi_device_test(qts, id, slot);
    g_free(pdev);
    guest_free(alloc, log);
    guest_free(alloc, data);
}

/*
 * The policies that sample victims draw from a generator seeded by gc_seed,
 * so two devices with the same configuration and workload pick the same
 * victims and report the same write amplification. A third device with
 * another seed must differ, or the trace could not tell runs apart. FIFO
 * takes the oldest line and must not depend on the seed at all.
 */
void femu_test_gc_seed(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    const char *policy = data;
    enum { N = FEMU_GC_SEED_WRITES / FEMU_GC_SEED_SAMPLE + 1 };
    uint64_t a[N];
    uint64_t b[N];
    uint64_t other[N];
    uint64_t digest = 0xcbf29ce484222325ULL;
    unsigned i;

    femu_gc_seed_run(femu, alloc,
                     femu_gc_seed_add(femu, "gc-a", 5, policy, -1),
                     "gc-a", 5, a);
    femu_gc_seed_run(femu, alloc,
                     femu_gc_seed_add(femu, "gc-b", 6, policy, -1),
                     "gc-b", 6, b);
    femu_gc_seed_run(femu, alloc,
                     femu_gc_seed_add(femu, "gc-c", 7, policy, 7),
                     "gc-c", 7, other);

    for (i = 0; i < N; i++) {
        digest = (digest ^ a[i]) * 0x100000001b3ULL;
    }
    g_test_message("%s: relocated %" PRIu64 "/%" PRIu64 "/%" PRIu64
                   ", WAF x1000 %" PRIu64 "/%" PRIu64 "/%" PRIu64
                   ", trace %016" PRIx64, policy, a[N - 2], b[N - 2],
                   other[N - 2], a[N - 1], b[N - 1], other[N - 1], digest);
    g_assert_cmpuint(a[N - 2], >, 0);           /* GC ran */
    g_assert_cmpuint(a[N - 1], >, 1000);        /* WAF above 1 */
    g_assert_cmpmem(a, sizeof(a), b, sizeof(b));
    if (!strcmp(policy, "fifo")) {
        /* FIFO samples nothing, so the seed cannot change its victims */
        g_assert_cmpmem(a, sizeof(a), other, sizeof(other));
    } else {
        g_assert_true(memcmp(a, other, sizeof(a)) != 0);
    }
}

/* A namespace query-femu does not cover yet fails with a clear error. */
void femu_test_query_unsupported(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    femu_query_fails(femu->dev.bus->qts, "", data);
    femu_query_fails(femu->dev.bus->qts, "'nsid':1,'kind':'lines'", data);
    femu_disable(&c);
}

/* power_meas off (default): no PMS bit, no log 25h, no feature 25h */
void femu_test_pmeas_off(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t log = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, log), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, log + 96) & (1u << 21), ==, 0);
    g_assert_cmphex(qtest_readw(qts, log + 392), ==, 0);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, FEMU_LOG_POWER_MEAS, log, 64, 0)),
                    ==, NVME_INVALID_LOG_ID);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x00, log, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, log + 4 * FEMU_LOG_POWER_MEAS), ==, 0);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FID_POWER_MEAS, 0, 0, 0,
                                             NULL)), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, false, 0,
                                             0x1, NULL)), ==,
                    NVME_INVALID_FIELD);
    guest_free(alloc, log);
    femu_disable(&c);
}

void femu_test_sgl(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeSglDescriptor blk = { 0 };
    NvmeSglDescriptor seg = { 0 };
    uint64_t buf, list;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    list = guest_alloc(alloc, 4096);
    qtest_memset(qts, buf, 0x5a, FEMU_DATA_SIZE);

    /* one data block, then the same block through a last segment */
    blk.addr = cpu_to_le64(buf);
    blk.len = cpu_to_le32(FEMU_DATA_SIZE);
    g_assert_cmpint(femu_sgl_write(&c, &blk), ==, NVME_SUCCESS);
    qtest_memwrite(qts, list, &blk, sizeof(blk));
    seg.addr = cpu_to_le64(list);
    seg.len = cpu_to_le32(sizeof(blk));
    seg.type = NVME_SGL_DESCR_TYPE_LAST_SEGMENT << 4;
    g_assert_cmpint(femu_sgl_write(&c, &seg), ==, NVME_SUCCESS);

    /* a segment length that is not a whole number of descriptors */
    seg.len = cpu_to_le32(sizeof(blk) + 4);
    g_assert_cmpint(femu_sgl_write(&c, &seg), ==, NVME_INVALID_SGL_SEG_DESCR);
    seg.len = cpu_to_le32(sizeof(blk));

    /* a block shorter than the transfer, with nothing after it */
    blk.len = cpu_to_le32(FEMU_DATA_SIZE / 2);
    g_assert_cmpint(femu_sgl_write(&c, &blk), ==, NVME_DATA_SGL_LEN_INVALID);
    blk.len = cpu_to_le32(FEMU_DATA_SIZE);

    /* the offset subtype, which only fabrics define, directly and listed */
    blk.type = 0x1;
    g_assert_cmpint(femu_sgl_write(&c, &blk), ==, NVME_SGL_DESCR_TYPE_INVALID);
    qtest_memwrite(qts, list, &blk, sizeof(blk));
    g_assert_cmpint(femu_sgl_write(&c, &seg), ==, NVME_SGL_DESCR_TYPE_INVALID);
    seg.type |= 0x1;
    blk.type = 0;
    qtest_memwrite(qts, list, &blk, sizeof(blk));
    g_assert_cmpint(femu_sgl_write(&c, &seg), ==, NVME_SGL_DESCR_TYPE_INVALID);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * Write atomicity (NVM Express 2.1, AWUN): Identify reports AWUN 0, so a
 * one-block Write must reach the media whole with respect to other commands.
 * Two pollers run at once here: queue 1 overwrites block 0 with one of two
 * patterns, by Write or by Copy, and queue 2 reads block 0 into a buffer of
 * its own for each read. Every read must hold one pattern whole.
 *
 * @data names the case: "write" and "copy" use 64 KiB blocks, which make the
 * copy long enough for the race to show, and an SGL; "write-4k" uses 4 KiB
 * blocks and a PRP, the shape the NoSSD inline path takes.
 *
 * Nothing forces the two pollers to overlap. Reads that all run before or all
 * after the writes of their round see one pattern, so a round whose reads see
 * both shows an overlap. The test runs rounds until RWA_WANT such rounds have
 * passed, and skips when a host never overlaps the pollers.
 */
#define RWA_MAX_BS  65536
#define RWA_PER_Q   32
#define RWA_ROUNDS  200
#define RWA_WANT    8
#define RWA_A       0xa5
#define RWA_B       0x5a

static void femu_rwa_queue_rw(FemuCtrlState *c, FemuQueue *q, uint8_t opcode,
                              uint64_t slba, uint64_t buf, uint32_t bs)
{
    NvmeRwCmd rw;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = opcode;
    rw.nsid = cpu_to_le32(1);
    if (bs > 4096) {
        rw.flags = 1 << 6;                  /* PSDT: SGL */
        rw.dptr.sgl.addr = cpu_to_le64(buf);
        rw.dptr.sgl.len = cpu_to_le32(bs);
    } else {
        rw.dptr.prp1 = cpu_to_le64(buf);
    }
    rw.slba = cpu_to_le64(slba);
    femu_zap_queue(c, q, (NvmeCmd *)&rw);
}

static void femu_rwa_queue_copy(FemuCtrlState *c, FemuQueue *q, uint64_t desc)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_CMD_COPY;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(desc);
    femu_zap_queue(c, q, &cmd);
}

void femu_test_rw_atomic(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool copy = !strcmp(data, "copy");
    uint32_t bs = strcmp(data, "write-4k") ? RWA_MAX_BS : 4096;
    FemuCtrlState c = { 0 };
    FemuQueue q1, q2;
    uint64_t pat[2], desc[2], rd[RWA_PER_Q];
    g_autofree uint8_t *got = g_malloc(bs);
    uint8_t d[32];
    int round, i, torn = 0, mixed = 0, reads = 0;
    size_t k;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q1, 1);
    femu_zap_create_queue(&c, &q2, 2);

    for (i = 0; i < 2; i++) {
        pat[i] = guest_alloc(alloc, bs);
        qtest_memset(qts, pat[i], i ? RWA_B : RWA_A, bs);
        /* blocks 1 and 2 hold the patterns for Copy to take */
        femu_rwa_queue_rw(&c, &q1, NVME_CMD_WRITE, 1 + i, pat[i], bs);
        femu_zap_ring(&c, &q1);
        g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==, NVME_SUCCESS);
        desc[i] = guest_alloc(alloc, 4096);
        memset(d, 0, sizeof(d));
        stq_le_p(d + 8, 1 + i);             /* one block from block 1 + i */
        qtest_memwrite(qts, desc[i], d, sizeof(d));
    }
    femu_rwa_queue_rw(&c, &q1, NVME_CMD_WRITE, 0, pat[0], bs);
    femu_zap_ring(&c, &q1);
    g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==, NVME_SUCCESS);
    for (i = 0; i < RWA_PER_Q; i++) {
        rd[i] = guest_alloc(alloc, bs);
    }

    for (round = 0; round < RWA_ROUNDS && mixed < RWA_WANT; round++) {
        int seen_a = 0, seen_b = 0;

        for (i = 0; i < RWA_PER_Q; i++) {
            if (copy) {
                femu_rwa_queue_copy(&c, &q1, desc[(round + i) & 1]);
            } else {
                femu_rwa_queue_rw(&c, &q1, NVME_CMD_WRITE, 0,
                                  pat[(round + i) & 1], bs);
            }
            femu_rwa_queue_rw(&c, &q2, NVME_CMD_READ, 0, rd[i], bs);
        }
        /* Let both pollers start together even with short inline writes. */
        femu_fetch_hold(qts, "rwa", 1);
        femu_zap_ring(&c, &q1);
        femu_zap_ring(&c, &q2);
        femu_fetch_hold(qts, "rwa", 0);
        for (i = 0; i < RWA_PER_Q; i++) {
            g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==,
                            NVME_SUCCESS);
            g_assert_cmpint(femu_zap_complete(&c, &q2, NULL), ==,
                            NVME_SUCCESS);
        }
        for (i = 0; i < RWA_PER_Q; i++) {
            qtest_bufread(qts, rd[i], got, bs);
            g_assert_true(got[0] == RWA_A || got[0] == RWA_B);
            seen_a += got[0] == RWA_A;
            seen_b += got[0] == RWA_B;
            for (k = 1; k < bs && got[k] == got[0]; k++) {
            }
            if (k < bs) {
                torn++;
            }
        }
        reads += RWA_PER_Q;
        mixed += seen_a && seen_b;
    }
    g_test_message("%s: %d rounds, %d reads, %d torn, %d rounds overlapped",
                   (char *)data, round, reads, torn, mixed);
    g_assert_cmpint(torn, ==, 0);
    if (mixed < RWA_WANT) {
        g_test_skip("the pollers did not overlap often enough on this host");
    }

    for (i = 0; i < RWA_PER_Q; i++) {
        guest_free(alloc, rd[i]);
    }
    for (i = 0; i < 2; i++) {
        guest_free(alloc, desc[i]);
        guest_free(alloc, pat[i]);
    }
    femu_queue_free(&c, &q2);
    femu_queue_free(&c, &q1);
    femu_disable(&c);
}

void femu_test_rw_atomic_split(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool copy = !strcmp(data, "copy");
    FemuCtrlState c = { 0 };
    FemuQueue q1, q2;
    uint64_t pat[2], desc, rd;
    g_autofree uint8_t *got = g_malloc(RWA_MAX_BS);
    uint8_t d[32] = { 0 };
    bool early = false;
    uint64_t waits;
    size_t k;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q1, 1);
    femu_zap_create_queue(&c, &q2, 2);

    /* block 0 holds A; block 1 holds B for Copy to take */
    for (i = 0; i < 2; i++) {
        pat[i] = guest_alloc(alloc, RWA_MAX_BS);
        qtest_memset(qts, pat[i], i ? RWA_B : RWA_A, RWA_MAX_BS);
        femu_rwa_queue_rw(&c, &q1, NVME_CMD_WRITE, i, pat[i], RWA_MAX_BS);
        femu_zap_ring(&c, &q1);
        g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==, NVME_SUCCESS);
    }
    desc = guest_alloc(alloc, 4096);
    stq_le_p(d + 8, 1);
    qtest_memwrite(qts, desc, d, sizeof(d));
    rd = guest_alloc(alloc, RWA_MAX_BS);

    femu_rwa_hold(qts, 1);
    if (copy) {
        femu_rwa_queue_copy(&c, &q1, desc);
    } else {
        femu_rwa_queue_rw(&c, &q1, NVME_CMD_WRITE, 0, pat[1], RWA_MAX_BS);
    }
    femu_zap_ring(&c, &q1);
    for (i = 0; i < FEMU_POLL_LIMIT_MS && !femu_rwa_get(qts, "x-copy-held");
         i++) {
        g_usleep(1000);
    }
    g_assert_cmpuint(femu_rwa_get(qts, "x-copy-held"), ==, 1);

    waits = femu_rwa_get(qts, "x-range-waits");
    femu_rwa_queue_rw(&c, &q2, NVME_CMD_READ, 0, rd, RWA_MAX_BS);
    femu_zap_ring(&c, &q2);
    for (i = 0; i < FEMU_POLL_LIMIT_MS && !early &&
         femu_rwa_get(qts, "x-range-waits") == waits; i++) {
        g_usleep(1000);
        early = femu_rwa_cq_ready(&c, &q2);
    }
    /* the read finished or blocked while the write was still stopped */
    g_assert_true(early || femu_rwa_get(qts, "x-range-waits") != waits);
    g_assert_cmpuint(femu_rwa_get(qts, "x-copy-held"), ==, 1);
    femu_rwa_hold(qts, 0);
    g_assert_cmpint(femu_zap_complete(&c, &q2, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==, NVME_SUCCESS);

    g_assert_cmpuint(femu_qstats_ctrl_value(qts, "/machine/peripheral/rwa",
                                            "backend-range-waits"), >, waits);
    qtest_bufread(qts, rd, got, RWA_MAX_BS);
    for (k = 0; k < RWA_MAX_BS && got[k] == RWA_B; k++) {
    }
    if (k < RWA_MAX_BS) {
        g_test_message("%s: byte %zu reads 0x%02x, not the new 0x%02x",
                       (char *)data, k, got[k], RWA_B);
    }
    g_assert_false(early);
    g_assert_cmpuint(k, ==, RWA_MAX_BS);

    guest_free(alloc, rd);
    guest_free(alloc, desc);
    for (i = 0; i < 2; i++) {
        guest_free(alloc, pat[i]);
    }
    femu_queue_free(&c, &q2);
    femu_queue_free(&c, &q1);
    femu_disable(&c);
}

/*
 * Write Uncorrectable marks its blocks in the range lock a write holds
 * while it copies. With the write held halfway (x-copy-hold), the mark
 * must wait for it, and the block then reads as uncorrectable: Write,
 * then Write Uncorrectable. A mark made beside the copy finishes first,
 * and the write's own mark then clears it.
 */
void femu_test_rw_atomic_wu(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q1, q2;
    uint64_t pat[2], rd;
    bool early = false;
    uint64_t waits;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q1, 1);
    femu_zap_create_queue(&c, &q2, 2);

    for (i = 0; i < 2; i++) {
        pat[i] = guest_alloc(alloc, RWA_MAX_BS);
        qtest_memset(qts, pat[i], i ? RWA_B : RWA_A, RWA_MAX_BS);
    }
    rd = guest_alloc(alloc, RWA_MAX_BS);
    femu_rwa_queue_rw(&c, &q1, NVME_CMD_WRITE, 0, pat[0], RWA_MAX_BS);
    femu_zap_ring(&c, &q1);
    g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==, NVME_SUCCESS);

    femu_rwa_hold(qts, 1);
    femu_rwa_queue_rw(&c, &q1, NVME_CMD_WRITE, 0, pat[1], RWA_MAX_BS);
    femu_zap_ring(&c, &q1);
    for (i = 0; i < FEMU_POLL_LIMIT_MS && !femu_rwa_get(qts, "x-copy-held");
         i++) {
        g_usleep(1000);
    }
    g_assert_cmpuint(femu_rwa_get(qts, "x-copy-held"), ==, 1);

    waits = femu_rwa_get(qts, "x-range-waits");
    femu_rwa_queue_rw(&c, &q2, NVME_CMD_WRITE_UNCOR, 0, 0, RWA_MAX_BS);
    femu_zap_ring(&c, &q2);
    for (i = 0; i < FEMU_POLL_LIMIT_MS && !early &&
         femu_rwa_get(qts, "x-range-waits") == waits; i++) {
        g_usleep(1000);
        early = femu_rwa_cq_ready(&c, &q2);
    }
    g_assert_cmpuint(femu_rwa_get(qts, "x-copy-held"), ==, 1);
    femu_rwa_hold(qts, 0);
    g_assert_cmpint(femu_zap_complete(&c, &q2, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==, NVME_SUCCESS);
    g_assert_false(early);

    femu_rwa_queue_rw(&c, &q1, NVME_CMD_READ, 0, rd, RWA_MAX_BS);
    femu_zap_ring(&c, &q1);
    g_assert_cmpint(FEMU_SC(femu_zap_complete(&c, &q1, NULL)), ==,
                    NVME_UNRECOVERED_READ);

    guest_free(alloc, rd);
    for (i = 0; i < 2; i++) {
        guest_free(alloc, pat[i]);
    }
    femu_queue_free(&c, &q2);
    femu_queue_free(&c, &q1);
    femu_disable(&c);
}

/* Two pollers, opposite directions, one 1 MB/s controller buffer port. */
void femu_test_dram_port(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    FemuQueue q[2];
    uint64_t buf = guest_alloc(alloc, 8192);
    int64_t start;

    femu_enable(&c, &femu->dev, alloc);
    for (int i = 0; i < 2; i++) {
        NvmeRwCmd rw = { 0 };

        femu_zap_create_queue(&c, &q[i], i + 1);
        rw.opcode = i ? NVME_CMD_READ : NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.slba = cpu_to_le64(8 * i);
        rw.nlb = cpu_to_le16(7);
        rw.dptr.prp1 = cpu_to_le64(buf + 4096 * i);
        femu_zap_queue(&c, &q[i], (NvmeCmd *)&rw);
    }
    start = g_get_monotonic_time();
    femu_zap_ring(&c, &q[0]);
    femu_zap_ring(&c, &q[1]);
    for (int i = 0; i < 2; i++) {
        g_assert_cmpint(femu_zap_complete(&c, &q[i], NULL), ==, NVME_SUCCESS);
    }
    g_assert_cmpint(g_get_monotonic_time() - start, >=, 4 * 4096);
    femu_queue_free(&c, &q[0]);
    femu_queue_free(&c, &q[1]);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The shortest of @tries rounds, each of @nr commands @op sent together from
 * @slba on, in microseconds. A round completes before the next starts, so
 * the engine is idle at its start. A host stall slows one round; time the
 * device adds to every command slows each round.
 */
static int64_t femu_crypto_min_us(FemuCtrlState *c, uint8_t op, uint64_t slba,
                                  uint64_t buf, int nr, bool ok, int tries)
{
    int64_t best = INT64_MAX;

    for (int t = 0; t < tries; t++) {
        int64_t t0 = g_get_monotonic_time();

        for (int i = 0; i < nr; i++) {
            femu_crypto_submit(c, op, slba + 16 * i, buf, 0);
        }
        for (int i = 0; i < nr; i++) {
            uint16_t sc = FEMU_SC(femu_complete(c, &c->io, NULL, NULL));

            if (ok) {
                g_assert_cmpint(sc, ==, NVME_SUCCESS);
            } else {
                g_assert_cmpint(sc, !=, NVME_SUCCESS);
            }
        }
        best = MIN(best, g_get_monotonic_time() - t0);
    }
    return best;
}

#define FEMU_CRYPTO_TRIES 5

/* engine time of one 8 KiB command at crypto_mbps=1 */
#define FEMU_CRYPTO_OP_US 8192

/* bytes of one Write Zeroes in the reset check: 65.536 ms at 1 MB/s */
#define FEMU_CRYPTO_WZ 65536

/* one Write Zeroes of FEMU_CRYPTO_WZ bytes at @slba; it moves no data */
static void femu_crypto_wz(FemuCtrlState *c, uint64_t slba)
{
    NvmeRwCmd rw;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE_ZEROES;
    rw.nsid = cpu_to_le32(1);
    rw.slba = cpu_to_le64(slba);
    rw.nlb = cpu_to_le16(FEMU_CRYPTO_WZ / c->lba_size - 1);
    femu_submit(c, &c->io, (NvmeCmd *)&rw);
}

/*
 * Inline encryption engine on NoSSD, where nothing else adds time. At
 * crypto_mbps=1 an 8 KiB write, read or Write Zeroes holds the engine for
 * 8.192 ms. Two writes in one ring share the one engine and take 16.384 ms.
 * A rejected read moves no data and pays nothing, and a reset drops the
 * time of the commands it discards (eight 64 KiB Write Zeroes, 524 ms). Each
 * figure with no engine time (every figure off, and the rejected read) stays
 * under one engine time, FEMU_CRYPTO_OP_US: engine time at crypto_mbps=1 on
 * any of them adds at least that much.
 * An untimed first write pays the start cost of the first I/O.
 *
 * Each figure is the shortest of FEMU_CRYPTO_TRIES rounds. Engine time is in
 * every round, so the minimum keeps it, and a lower bound on the minimum
 * holds for each round. A busy host slows some rounds, so an upper bound
 * needs only one quick round. The check after a reset repeats the reset in
 * each round, as only the first command meets the discarded engine time.
 */
void femu_test_crypto(void *obj, void *data, QGuestAllocator *alloc)
{
    static const uint8_t ops[] = {
        NVME_CMD_WRITE, NVME_CMD_READ, NVME_CMD_WRITE_ZEROES,
    };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool on = g_str_equal(data, "on");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    int64_t t0, us;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x4e, 8192);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 64, buf)), ==,
                    NVME_SUCCESS);
    for (size_t i = 0; i < ARRAY_SIZE(ops); i++) {
        us = femu_crypto_min_us(&c, ops[i], 0, buf, 1, true,
                                FEMU_CRYPTO_TRIES);
        g_test_message("crypto %s: opcode 0x%x %" PRId64 " us",
                       on ? "on" : "off", ops[i], us);
        if (on) {
            g_assert_cmpint(us, >=, FEMU_CRYPTO_OP_US);
        } else {
            g_assert_cmpint(us, <, FEMU_CRYPTO_OP_US);
        }
    }

    /* two writes in one ring wait for each other at the engine */
    us = femu_crypto_min_us(&c, NVME_CMD_WRITE, 0, buf, 2, true,
                            FEMU_CRYPTO_TRIES);
    g_test_message("crypto %s: two writes %" PRId64 " us", on ? "on" : "off",
                   us);
    if (on) {
        g_assert_cmpint(us, >=, 2 * FEMU_CRYPTO_OP_US);
    } else {
        g_assert_cmpint(us, <, FEMU_CRYPTO_OP_US);
    }

    /*
     * A read past the end fails and books no engine time. 8 KiB reads first
     * fill every request slot of the queue with their block count, so each
     * rejected read reuses one, and engine time on it would add a full
     * FEMU_CRYPTO_OP_US.
     */
    for (int i = 0; i < FEMU_QSIZE; i++) {
        femu_crypto_submit(&c, NVME_CMD_READ, 0, buf, 0);
        g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }
    us = femu_crypto_min_us(&c, NVME_CMD_READ, 1ull << 40, buf, 1, false,
                            FEMU_CRYPTO_TRIES);
    g_test_message("crypto %s: rejected read %" PRId64 " us",
                   on ? "on" : "off", us);
    g_assert_cmpint(us, <, FEMU_CRYPTO_OP_US);

    /*
     * A reset drops the engine time of the commands it discards. Eight
     * 64 KiB Write Zeroes book 524 ms; once the first completes, the rest
     * hold the engine for 459 ms, and the reset comes before they end.
     * The time runs from that first completion, so a slow reset cannot
     * use up the kept time. A round counts only when the test sees that
     * completion within two Write Zeroes of the burst; then at least six
     * stay booked (393 ms). Each round must take one Write Zeroes
     * (65.5 ms); kept time makes it at least 459 ms.
     */
    us = INT64_MAX;
    for (int k = 0; k < (on ? FEMU_CRYPTO_TRIES : 1); k++) {
        int64_t t_burst = g_get_monotonic_time();
        bool counts;

        for (int i = 0; i < 8; i++) {
            femu_crypto_wz(&c, i * (FEMU_CRYPTO_WZ / c.lba_size));
        }
        g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
        t0 = g_get_monotonic_time();
        counts = t0 - t_burst < 2 * FEMU_CRYPTO_WZ;
        femu_disable(&c);
        femu_queue_free(&c, &c.io);
        femu_enable(&c, &femu->dev, alloc);
        femu_create_io_queues(&c);
        if (on) {
            femu_crypto_wz(&c, 0);
            g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)),
                            ==, NVME_SUCCESS);
            if (counts) {
                us = MIN(us, g_get_monotonic_time() - t0);
            }
        }
    }
    if (!on) {
        us = femu_crypto_min_us(&c, NVME_CMD_WRITE, 0, buf, 1, true,
                                FEMU_CRYPTO_TRIES);
    }
    g_test_message("crypto %s: write after reset %" PRId64 " us",
                   on ? "on" : "off", us);
    if (on) {
        g_assert_cmpint(us, !=, INT64_MAX);
        g_assert_cmpint(us, >=, FEMU_CRYPTO_WZ);
        g_assert_cmpint(us, <, 3 * FEMU_CRYPTO_WZ);
    } else {
        g_assert_cmpint(us, <, FEMU_CRYPTO_OP_US);
    }

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Firmware time per opcode and per core, on NoSSD so nothing else adds time.
 * @data names the case: "read" charges reads only, "other" charges commands
 * other than reads and writes (a Flush here), "cores1" and "cores2" send two
 * reads at once to one and to two firmware cores. Each figure is 200 ms, so
 * the bounds below hold however loaded the host is, except the two-core one,
 * which leaves 150 ms of slack.
 */
#define FW_COST_MS 200

static int64_t femu_fw_elapsed_ms(FemuCtrlState *c, FemuQueue *q,
                                  NvmeCmd *cmds, int n)
{
    int64_t t0 = g_get_monotonic_time();
    int i;

    for (i = 0; i < n; i++) {
        femu_zap_queue(c, q, &cmds[i]);
    }
    femu_zap_ring(c, q);
    for (i = 0; i < n; i++) {
        g_assert_cmpint(femu_zap_complete(c, q, NULL), ==, NVME_SUCCESS);
    }
    return (g_get_monotonic_time() - t0) / 1000;
}

void femu_test_fw_cost(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    FemuQueue q;
    NvmeCmd cmd[2];
    uint64_t buf;
    int64_t ms;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q, 1);
    buf = guest_alloc(alloc, 4096);
    memset(cmd, 0, sizeof(cmd));
    for (int i = 0; i < 2; i++) {
        cmd[i].opcode = NVME_CMD_READ;
        cmd[i].nsid = cpu_to_le32(1);
        cmd[i].dptr.prp1 = cpu_to_le64(buf);
        cmd[i].cdw12 = cpu_to_le32(7);
    }

    if (g_str_equal(mode, "read")) {
        ms = femu_fw_elapsed_ms(&c, &q, cmd, 1);
        g_assert_cmpint(ms, >=, FW_COST_MS);
        cmd[0].opcode = NVME_CMD_WRITE;
        ms = femu_fw_elapsed_ms(&c, &q, cmd, 1);
        g_assert_cmpint(ms, <, FW_COST_MS / 2);
    } else if (g_str_equal(mode, "reset")) {
        FemuCtrlState c2 = { 0 };
        FemuQueue q2;

        /* eight reads hold the firmware core for 1.6 s; reset after 50 ms */
        for (int i = 0; i < 8; i++) {
            femu_zap_queue(&c, &q, &cmd[0]);
        }
        femu_zap_ring(&c, &q);
        g_usleep(50 * 1000);
        femu_disable(&c);
        femu_enable(&c2, &femu->dev, alloc);
        femu_zap_create_queue(&c2, &q2, 1);
        ms = femu_fw_elapsed_ms(&c2, &q2, cmd, 1);
        g_test_message("first read after reset took %" PRId64 " ms", ms);
        g_assert_cmpint(ms, <, 2 * FW_COST_MS);
        guest_free(alloc, buf);
        femu_queue_free(&c2, &q2);
        femu_disable(&c2);
        return;
    } else if (g_str_equal(mode, "other")) {
        ms = femu_fw_elapsed_ms(&c, &q, cmd, 1);
        g_assert_cmpint(ms, <, FW_COST_MS / 2);
        memset(&cmd[0], 0, sizeof(cmd[0]));
        cmd[0].opcode = NVME_CMD_FLUSH;
        cmd[0].nsid = cpu_to_le32(1);
        ms = femu_fw_elapsed_ms(&c, &q, cmd, 1);
        g_assert_cmpint(ms, >=, FW_COST_MS);
    } else {
        ms = femu_fw_elapsed_ms(&c, &q, cmd, 2);
        g_test_message("two reads took %" PRId64 " ms", ms);
        if (g_str_equal(mode, "cores1")) {
            g_assert_cmpint(ms, >=, 2 * FW_COST_MS);
        } else {
            g_assert_cmpint(ms, >=, FW_COST_MS);
            g_assert_cmpint(ms, <, FW_COST_MS + 150);
        }
    }

    guest_free(alloc, buf);
    femu_queue_free(&c, &q);
    femu_disable(&c);
}

/*
 * Submission queues 1 and 2 both report to completion queue 1, and there is no
 * completion queue 2 (Base 2.3, 3.3.1). The second queue has to be served
 * anyway, and its completions have to land in queue 1 naming queue 2.
 */
void femu_test_shared_cq(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue sq2;
    NvmeRwCmd rw;
    NvmeCqe cqe;
    uint64_t buf;
    uint8_t *wbuf = g_malloc(FEMU_DATA_SIZE);
    uint8_t *rbuf = g_malloc0(FEMU_DATA_SIZE);
    uint16_t want;
    uint16_t got;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_share_cq(&c, &sq2);

    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    for (i = 0; i < FEMU_DATA_SIZE; i++) {
        wbuf[i] = (uint8_t)(i * 13 + 5);
    }
    qtest_memwrite(qts, buf, wbuf, FEMU_DATA_SIZE);

    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(64);
    rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c.lba_size - 1);
    want = c.cid;
    femu_submit(&c, &sq2, (NvmeCmd *)&rw);
    qtest_memread(qts, c.io.cq_addr + c.io.cq_head * sizeof(NvmeCqe), &cqe,
                  sizeof(cqe));
    g_assert_cmpint(femu_complete(&c, &c.io, &got, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(got, ==, want);
    qtest_memread(qts, c.io.cq_addr +
                  ((c.io.cq_head + FEMU_QSIZE - 1) % FEMU_QSIZE) *
                  sizeof(NvmeCqe), &cqe, sizeof(cqe));
    g_assert_cmpint(le16_to_cpu(cqe.sq_id), ==, sq2.qid);

    /* and what went in through queue 2 reads back through queue 1 */
    qtest_memset(qts, buf, 0, FEMU_DATA_SIZE);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 64, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, rbuf, FEMU_DATA_SIZE);
    g_assert_cmpint(memcmp(wbuf, rbuf, FEMU_DATA_SIZE), ==, 0);

    g_assert_cmpint(femu_delete_sq(&c, sq2.qid), ==, NVME_SUCCESS);
    guest_free(alloc, buf);
    femu_queue_free(&c, &sq2);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(rbuf);
    g_free(wbuf);
}

/*
 * Both SQs reuse the same command IDs. Fill the shared CQ twice per
 * round, accepting either posting order. Each round shifts the first
 * completion by two slots so the full queue straddles the phase change.
 */
void femu_test_shared_cq_wrap(void *obj, void *data, QGuestAllocator *alloc)
{
    enum { DEPTH = FEMU_QSIZE - 1, TOTAL = 2 * DEPTH };
    QFemu *f = obj;
    QTestState *qts = f->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue sq2;
    FemuQueue *sq[] = { &c.io, &sq2 };
    uint64_t eis = guest_alloc(alloc, 4096);
    uint64_t buf = guest_alloc(alloc, TOTAL * FEMU_DATA_SIZE);
    uint8_t page[FEMU_DATA_SIZE];

    femu_enable(&c, &f->dev, alloc);
    femu_create_shared_io(&c, &sq2, eis);

    for (int i = 0; i < TOTAL; i++) {
        qtest_memset(qts, buf, i + 1, FEMU_DATA_SIZE);
        g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, i * FEMU_DATA_SIZE /
                                c.lba_size, buf), ==, NVME_SUCCESS);
    }
    for (int round = 0; round < FEMU_QSIZE / 2; round++) {
        bool seen[2][DEPTH] = { 0 };
        uint16_t first = c.cid;
        NvmeCqe ring[FEMU_QSIZE];
        unsigned gap = (c.io.cq_head + DEPTH) % FEMU_QSIZE;
        NvmeCqe spare;

        qtest_memread(qts, c.io.cq_addr + gap * sizeof(spare), &spare,
                      sizeof(spare));
        qtest_memset(qts, buf, 0, TOTAL * FEMU_DATA_SIZE);
        for (int i = 0; i < 2; i++) {
            for (int j = 0; j < DEPTH; j++) {
                unsigned block = i * DEPTH + j;
                NvmeRwCmd rw = { .opcode = NVME_CMD_READ,
                                 .cid = cpu_to_le16(first + j),
                                 .nsid = cpu_to_le32(1) };

                rw.slba = cpu_to_le64(block * FEMU_DATA_SIZE / c.lba_size);
                rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c.lba_size - 1);
                rw.dptr.prp1 = cpu_to_le64(buf + block * FEMU_DATA_SIZE);
                qtest_memwrite(qts, sq[i]->sq_addr +
                               sq[i]->sq_tail * sizeof(rw), &rw, sizeof(rw));
                sq[i]->sq_tail = (sq[i]->sq_tail + 1) % FEMU_QSIZE;
            }
        }
        c.cid += DEPTH;
        for (int i = 0; i < 2; i++) {
            FemuQueue *q = sq[(i + round) % 2];

            qtest_writel(qts, c.dbs_addr + femu_sq_doorbell(&c, q->qid) -
                         0x1000, q->sq_tail);
        }
        for (int lap = 0; lap < 2; lap++) {
            unsigned last = femu_wait_full_cq(&c);

            qtest_memread(qts, c.io.cq_addr, ring, sizeof(ring));
            g_assert_cmpmem(&ring[gap], sizeof(spare), &spare, sizeof(spare));
            gap = last;
            spare = ring[last];
            for (int j = 0; j < DEPTH; j++) {
                NvmeCqe *entry = &ring[c.io.cq_head];
                unsigned id = le16_to_cpu(entry->sq_id);
                unsigned tag = le16_to_cpu(entry->cid) - first;
                uint16_t cid;

                g_assert_cmpuint(le16_to_cpu(entry->status), ==, c.io.phase);
                g_assert_true(id == 1 || id == 2);
                g_assert_cmpuint(tag, <, DEPTH);
                g_assert_false(seen[id - 1][tag]);
                seen[id - 1][tag] = true;
                g_assert_cmpint(femu_complete(&c, &c.io, &cid, NULL), ==,
                                NVME_SUCCESS);
                g_assert_cmpuint(cid, ==, first + tag);
            }
        }
        g_assert_false(femu_cq_ready(&c, &c.io));
        for (int i = 0; i < TOTAL; i++) {
            qtest_memread(qts, buf + i * FEMU_DATA_SIZE, page, sizeof(page));
            for (int j = 0; j < sizeof(page); j++) {
                g_assert_cmpuint(page[j], ==, i + 1);
            }
        }
    }
    if (data) {
        FemuQueue other;
        NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
        uint16_t cid, survivor;

        femu_burst_queue(&c, &other, 3);
        for (int j = 0; j < DEPTH; j++) {
            femu_submit(&c, &c.io, &flush);
        }
        femu_wait_full_cq(&c);

        /* Both SQs wait for CQ1. CQ3 must progress on the same poller. */
        femu_submit(&c, &sq2, &flush);
        survivor = c.cid;
        femu_submit(&c, &c.io, &flush);
        femu_submit(&c, &other, &flush);
        g_assert_cmpint(femu_complete(&c, &other, &cid, NULL), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(cid, ==, le16_to_cpu(flush.cid));

        /* Delete one producer while the shared queue is still full. */
        g_assert_cmpint(femu_delete_sq(&c, sq2.qid), ==, NVME_SUCCESS);
        for (int j = 0; j <= DEPTH; j++) {
            g_assert_cmpint(femu_complete(&c, &c.io, &cid, NULL), ==,
                            NVME_SUCCESS);
        }
        g_assert_cmpuint(cid, ==, survivor);
        g_assert_false(femu_cq_ready(&c, &c.io));
        femu_queue_free(&c, &other);
    }
    femu_disable(&c);
    femu_queue_free(&c, &sq2);
    femu_queue_free(&c, &c.io);
    guest_free(alloc, c.dbs_addr);
    guest_free(alloc, eis);
    guest_free(alloc, buf);
}

#define FEMU_BURST_QUEUES   4
#define FEMU_BURST_ROUNDS   64

/*
 * A poller fetches a submission queue entry by reading and advancing the head
 * without a lock, so each queue must have exactly one poller. Fill several
 * queues, ring them together, and expect every command to complete exactly
 * once, in the queue it was submitted to.
 */
void femu_test_poller_burst(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q[FEMU_BURST_QUEUES];
    uint16_t first[FEMU_BURST_QUEUES];
    const int depth = FEMU_QSIZE - 1;
    uint64_t buf;
    NvmeCqe cqe;
    int r, i, k;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    for (i = 0; i < FEMU_BURST_QUEUES; i++) {
        femu_burst_queue(&c, &q[i], i + 1);
    }

    for (r = 0; r < FEMU_BURST_ROUNDS; r++) {
        for (i = 0; i < FEMU_BURST_QUEUES; i++) {
            first[i] = c.cid;
            for (k = 0; k < depth; k++) {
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
        }
        for (i = 0; i < FEMU_BURST_QUEUES; i++) {
            qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, q[i].qid),
                           q[i].sq_tail);
        }
        for (i = 0; i < FEMU_BURST_QUEUES; i++) {
            uint32_t done = 0;

            for (k = 0; k < depth; k++) {
                uint16_t cid;

                g_assert_cmpint(FEMU_SC(femu_complete(&c, &q[i], &cid, NULL)),
                                ==, NVME_SUCCESS);
                cid -= first[i];
                g_assert_cmpuint(cid, <, depth);
                g_assert_false(done & (1u << cid));
                done |= 1u << cid;
            }
        }
    }

    /* nothing completed twice after its first completion was read */
    g_usleep(10 * 1000);
    for (i = 0; i < FEMU_BURST_QUEUES; i++) {
        qtest_memread(qts, q[i].cq_addr + q[i].cq_head * sizeof(cqe), &cqe,
                      sizeof(cqe));
        g_assert_cmpint(le16_to_cpu(cqe.status) & 1, !=, q[i].phase);
        femu_queue_free(&c, &q[i]);
    }
    guest_free(alloc, buf);
    femu_disable(&c);
}

/* settings realize must refuse, and the property its error has to name */
static const struct {
    const char *args;
    const char *names;
} femu_refused[] = {
    { "'femu_mode':2,'controller_iops_limit':100", "rate_per_ns" },
    { "'femu_mode':1,'namespaces':2,'shared_nand_bus':true",
      "shared_nand_bus" },
    { "'femu_mode':1,'pg_xfer_lat':20,'shared_nand_bus':true",
      "shared_nand_bus" },
    { "'femu_mode':1,'namespaces':3,'ns_channel_groups':2",
      "ns_channel_groups" },
    { "'femu_mode':1,'namespaces':2,'ns_channel_groups':1,'luns_per_ch':3",
      "ns_channel_groups" },
    { "'femu_mode':1,'namespaces':2,'ns_channel_groups':2,'nchs':3",
      "ns_channel_groups" },
    { "'femu_mode':1,'hot_window_lines':4", "hot_window_lines" },
    { "'femu_mode':1,'cache_evict':'fifo'", "unknown cache_evict" },
    { "'max_sqes':5", "max_sqes" },
    { "'max_sqes':7", "max_sqes" },
    { "'max_cqes':3", "max_cqes" },
    { "'max_cqes':5", "max_cqes" },
    { "'nand_block_ppm':1000001", "nand_block_ppm" },
    { "'numa_local_memory':true", "io_numa_node" },
    { "'io_numa_node':-2", "io_numa_node" },
    { "'io_numa_node':2147483647", "io_numa_node" },
    { "'multipoller_enabled':2", "multipoller_enabled" },
    { "'multipoller_enabled':255", "multipoller_enabled" },
    { "'femu_mode':6", "femu_mode" },
    { "'femu_mode':7", "femu_mode" },
    { "'femu_mode':255", "femu_mode" },
    { "'namespaces':2,'namespace_modes':'bbssd,smartssd'", "namespace_modes" },
    { "'femu_mode':0,'lver':0", "lver" },
    { "'femu_mode':0,'lver':3", "lver" },
    { "'femu_mode':0,'lver':2,'flash_type':0", "flash_type" },
    { "'femu_mode':0,'lver':2,'flash_type':5", "flash_type" },
    { "'femu_mode':0,'lver':2,'flash_type':6", "flash_type" },
    { "'femu_mode':0,'lver':2,'flash_type':255", "flash_type" },
    { "'tplpbsy':-1", "tplpbsy" },
    { "'tplrbsy':-1", "tplrbsy" },
    { "'femu_mode':5,'gc_policy':'fifo'", "gc_policy" },
    { "'femu_mode':5,'gc_policy':'random'", "gc_policy" },
    { "'csd_slm_size':4", "csd_slm_size" },
    { "'femu_mode':4,'fdm_size':16,'csd_cp':true", "csd_cp" },
    { "'femu_mode':4,'fdm_size':16,'csd_slm_size':2048", "csd_slm_size" },
    { "'femu_mode':4,'fdm_size':16,'namespaces':2,"
      "'namespace_modes':'nossd,nossd','csd_slm_size':4", "csd_slm_size" },
    { "'csd_legacy_opcodes':true", "csd_legacy_opcodes" },
    { "'csd_pause':true", "csd_pause" },
    { "'femu_mode':4,'fdm_size':16,'namespaces':2,"
      "'namespace_modes':'csd,nossd','csd_pause':true", "csd_pause" },
    { "'femu_mode':4,'fdm_size':16,'csd_pause':true,'csd_pause_max_ms':0",
      "csd_pause_max_ms" },
    { "'femu_mode':4,'fdm_size':16,'csd_pause':true,"
      "'csd_pause_max_ms':60001", "csd_pause_max_ms" },
    { "'femu_mode':4,'fdm_size':16,'namespaces':2,"
      "'namespace_modes':'nossd,nossd','csd_legacy_opcodes':true",
      "csd_legacy_opcodes" },
};

void femu_test_config_refused(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    int i;

    for (i = 0; i < ARRAY_SIZE(femu_refused); i++) {
        g_autofree char *cmd = g_strdup_printf("{'execute':'device_add',"
            "'arguments':{'driver':'femu','id':'refused','addr':'5',"
            "'devsz_mb':64,%s}}", femu_refused[i].args);
        QDict *rsp = qtest_qmp(femu->dev.bus->qts, "%p",
                               qobject_from_json(cmd, NULL));

        g_test_message("%s", femu_refused[i].args);
        g_assert_true(qdict_haskey(rsp, "error"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"),
                                femu_refused[i].names));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

static void femu_check_held_back(FemuCtrlState *c, uint64_t cq_addr,
                                 uint16_t qid, uint16_t first_cid, int total)
{
    QTestState *qts = c->pdev->bus->qts;
    uint16_t head = 0;
    uint8_t phase = 1;
    NvmeCqe cqe;
    int waited = 0;
    int i;

    /* wait for the entries that fit, then give the rest time to overrun */
    for (;;) {
        qtest_memread(qts, cq_addr + (FEMU_SMALL_CQ - 2) * sizeof(cqe), &cqe,
                      sizeof(cqe));
        if (le16_to_cpu(cqe.status) & 1) {
            break;
        }
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
        waited++;
    }
    g_usleep(200 * 1000);

    for (i = 0; i < FEMU_SMALL_CQ - 1; i++) {
        qtest_memread(qts, cq_addr + i * sizeof(cqe), &cqe, sizeof(cqe));
        g_assert_cmpint(le16_to_cpu(cqe.status) & 1, ==, 1);
        g_assert_cmpint(le16_to_cpu(cqe.cid), ==, first_cid + i);
    }
    qtest_memread(qts, cq_addr + (FEMU_SMALL_CQ - 1) * sizeof(cqe), &cqe,
                  sizeof(cqe));
    g_assert_cmpint(le16_to_cpu(cqe.status), ==, 0);
    g_assert_cmpint(le16_to_cpu(cqe.cid), ==, 0);

    for (i = 0; i < total; i++) {
        uint64_t slot = cq_addr + head * sizeof(cqe);

        waited = 0;
        for (;;) {
            qtest_memread(qts, slot, &cqe, sizeof(cqe));
            if ((le16_to_cpu(cqe.status) & 1) == phase) {
                break;
            }
            g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
            g_usleep(1000);
            waited++;
        }
        g_assert_cmpint(le16_to_cpu(cqe.cid), ==, first_cid + i);
        g_assert_cmpint(le16_to_cpu(cqe.status) >> 1, ==, NVME_SUCCESS);
        head = (head + 1) % FEMU_SMALL_CQ;
        if (head == 0) {
            phase ^= 1;
        }
        qpci_io_writel(c->pdev, c->bar, femu_cq_doorbell(c, qid), head);
    }
}

void femu_test_cq_full(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { .acq_entries = FEMU_SMALL_CQ };
    const int total = 8;
    uint64_t buf;
    uint16_t first;
    NvmeCmd cmd;
    int i;

    /* the admin queue: sixteen submission entries, four completion entries */
    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);
    first = c.cid;
    for (i = 0; i < total; i++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_IDENTIFY;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_CTRL);
        femu_submit(&c, &c.admin, &cmd);
    }
    femu_check_held_back(&c, c.admin.cq_addr, 0, first, total);
    femu_disable(&c);

    /* an I/O queue pair of the same shape */
    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    femu_queue_init(&c, &c.io, 1);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
    cmd.dptr.prp1 = cpu_to_le64(c.io.cq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_SMALL_CQ - 1) << 16) | c.io.qid);
    cmd.cdw11 = cpu_to_le32(NVME_CQ_PC);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_SQ;
    cmd.dptr.prp1 = cpu_to_le64(c.io.sq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | c.io.qid);
    cmd.cdw11 = cpu_to_le32((c.io.qid << 16) | NVME_SQ_PC);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

    qtest_memset(qts, c.io.cq_addr, 0, FEMU_QSIZE * sizeof(NvmeCqe));
    first = c.cid;
    for (i = 0; i < total; i++) {
        NvmeRwCmd rw;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_READ;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.slba = cpu_to_le64(i * 8);
        rw.nlb = cpu_to_le16(7);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }
    femu_check_held_back(&c, c.io.cq_addr, c.io.qid, first, total);

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

static bool femu_intx_asserted(FemuCtrlState *c)
{
    return qpci_config_readw(c->pdev, PCI_STATUS) & PCI_STATUS_INTERRUPT;
}

/*
 * I/O completions interrupt the host without a KVM route of their own, by
 * each of the three mechanisms the device offers: the pin, which is level
 * triggered and masked by INTMS; MSI, held back while INTMS masks its vector;
 * and MSI-X, which records a masked vector as pending.
 */
void femu_test_io_interrupts(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIDevice *dev = &femu->dev;
    QTestState *qts = dev->bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    uint64_t msi_addr;
    uint8_t msi;
    uint16_t flags;

    /* pin based */
    femu_enable(&c, dev, alloc);
    buf = guest_alloc(alloc, 4096);
    femu_create_io_queues_irq(&c, 0);
    g_assert_false(femu_intx_asserted(&c));
    femu_read_unconsumed(&c, buf);
    FEMU_WAIT_FOR(femu_intx_asserted(&c));
    qpci_io_writel(dev, c.bar, 0xc, 1);         /* INTMS */
    g_assert_false(femu_intx_asserted(&c));
    qpci_io_writel(dev, c.bar, 0x10, 1);        /* INTMC */
    g_assert_true(femu_intx_asserted(&c));
    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    g_assert_false(femu_intx_asserted(&c));
    femu_queue_free(&c, &c.io);
    femu_disable(&c);

    /* MSI, one vector, delivered into guest memory the test can read */
    msi = qpci_find_capability(dev, PCI_CAP_ID_MSI, 0);
    g_assert_cmpint(msi, !=, 0);
    msi_addr = guest_alloc(alloc, 4096);
    qtest_writel(qts, msi_addr, 0);
    qpci_config_writel(dev, msi + PCI_MSI_ADDRESS_LO, (uint32_t)msi_addr);
    qpci_config_writel(dev, msi + PCI_MSI_ADDRESS_HI, msi_addr >> 32);
    qpci_config_writew(dev, msi + PCI_MSI_DATA_64, 0x4321);
    flags = qpci_config_readw(dev, msi + PCI_MSI_FLAGS);
    qpci_config_writew(dev, msi + PCI_MSI_FLAGS,
                       (flags & ~PCI_MSI_FLAGS_QSIZE) | PCI_MSI_FLAGS_ENABLE);

    memset(&c, 0, sizeof(c));
    femu_enable(&c, dev, alloc);
    femu_create_io_queues_irq(&c, 0);
    qpci_io_writel(dev, c.bar, 0xc, 1);         /* INTMS */
    qtest_writel(qts, msi_addr, 0);
    femu_read_unconsumed(&c, buf);
    g_usleep(100 * 1000);
    g_assert_cmphex(qtest_readl(qts, msi_addr), ==, 0);
    qpci_io_writel(dev, c.bar, 0x10, 1);        /* INTMC */
    g_assert_cmphex(qtest_readl(qts, msi_addr), ==, 0x4321);
    qtest_writel(qts, msi_addr, 0);
    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    femu_read_unconsumed(&c, buf);
    FEMU_WAIT_FOR(qtest_readl(qts, msi_addr) == 0x4321);
    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    flags = qpci_config_readw(dev, msi + PCI_MSI_FLAGS);
    qpci_config_writew(dev, msi + PCI_MSI_FLAGS,
                       flags & ~PCI_MSI_FLAGS_ENABLE);

    /* MSI-X with the function masked, so a notification shows as pending */
    qpci_msix_enable(dev);
    flags = qpci_config_readw(dev, qpci_find_capability(dev, PCI_CAP_ID_MSIX,
                                                        0) + PCI_MSIX_FLAGS);
    qpci_config_writew(dev, qpci_find_capability(dev, PCI_CAP_ID_MSIX, 0) +
                       PCI_MSIX_FLAGS, flags | PCI_MSIX_FLAGS_MASKALL);
    memset(&c, 0, sizeof(c));
    femu_enable(&c, dev, alloc);
    femu_create_io_queues_irq(&c, 1);
    g_assert_false(qpci_msix_pending(dev, 1));
    femu_read_unconsumed(&c, buf);
    FEMU_WAIT_FOR(qpci_msix_pending(dev, 1));
    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qpci_msix_disable(dev);

    guest_free(alloc, msi_addr);
    guest_free(alloc, buf);
}

/*
 * Interrupt coalescing on its own MSI-X vector, with the function masked so
 * an interrupt shows as the pending bit of vector 1. On the pin nothing is
 * held, since the pin is a level the controller recomputes from the queues.
 * @data "held": one entry is signalled after the aggregation time (25.5 ms).
 * @data "clear": clearing Feature 08h while an entry is held signals it at
 * once. The pending bit stays set, so each case runs on its own device.
 * A case without a hold must signal before the 25.5 ms it would be held;
 * a crowded host can take 20 ms to run the device thread.
 */
#define FEMU_INTC_MSIX_UNHELD_MS 24

void femu_test_intc_msix(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIDevice *dev = &femu->dev;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool held = !g_str_equal(data, "clear");
    uint16_t vector = g_str_equal(data, "sharded") ? 130 : 1;
    uint8_t cap;
    uint16_t flags;
    int64_t t0, ms;

    /* pin based: the threshold and time are set, the pin rises at once */
    femu_enable(&c, dev, alloc);
    femu_create_io_queues_irq(&c, 0);
    g_assert_cmpint(femu_set_feature(&c, 0x08, false, 0, 3 | (255 << 8),
                                     NULL), ==, NVME_SUCCESS);
    t0 = g_get_monotonic_time();
    femu_read_unconsumed(&c, buf);
    FEMU_WAIT_FOR(femu_intx_asserted(&c));
    ms = (g_get_monotonic_time() - t0) / 1000;
    g_test_message("pin: asserted after %" PRId64 " ms", ms);
    g_assert_cmpint(ms, <, FEMU_INTC_MSIX_UNHELD_MS);
    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);

    qpci_msix_enable(dev);
    cap = qpci_find_capability(dev, PCI_CAP_ID_MSIX, 0);
    flags = qpci_config_readw(dev, cap + PCI_MSIX_FLAGS);
    qpci_config_writew(dev, cap + PCI_MSIX_FLAGS,
                       flags | PCI_MSIX_FLAGS_MASKALL);
    memset(&c, 0, sizeof(c));
    femu_enable(&c, dev, alloc);
    femu_create_io_queues_irq(&c, vector);
    g_assert_cmpint(femu_set_feature(&c, 0x08, false, 0, 3 | (255 << 8),
                                     NULL), ==, NVME_SUCCESS);

    t0 = g_get_monotonic_time();
    femu_read_unconsumed(&c, buf);
    g_assert_false(qpci_msix_pending(dev, vector));
    if (held) {
        FEMU_WAIT_FOR(qpci_msix_pending(dev, vector));
        ms = (g_get_monotonic_time() - t0) / 1000;
        g_test_message("MSI-X, THR 3, TIME 25.5 ms: pending after %" PRId64
                       " ms", ms);
        g_assert_cmpint(ms, >=, 25);
        g_assert_cmpint(ms, <, 120);
    } else {
        t0 = g_get_monotonic_time();
        g_assert_cmpint(femu_set_feature(&c, 0x08, false, 0, 0, NULL), ==,
                        NVME_SUCCESS);
        FEMU_WAIT_FOR(qpci_msix_pending(dev, vector));
        ms = (g_get_monotonic_time() - t0) / 1000;
        g_test_message("Feature 08h cleared: pending after %" PRId64 " ms",
                       ms);
        g_assert_cmpint(ms, <, FEMU_INTC_MSIX_UNHELD_MS);
    }
    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qpci_msix_disable(dev);
    guest_free(alloc, buf);
}

/* submit one read on @q and wait until its entry is posted, unconsumed */
static void femu_read_posted(FemuCtrlState *c, FemuQueue *q, uint64_t buf)
{
    uint64_t slot = q->cq_addr + q->cq_head * sizeof(NvmeCqe);
    NvmeRwCmd rw;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(7);
    femu_submit(c, q, (NvmeCmd *)&rw);
    FEMU_WAIT_FOR((le16_to_cpu(qtest_readw(c->pdev->bus->qts, slot + 14)) &
                   1) == q->phase);
}

/*
 * Two completion queues on MSI-X vector 1 with THR 3 and TIME 25.5 ms. Queue
 * 1 holds one entry, then queue 2 posts one. @data "delete": queue 2 is
 * deleted before the time runs out; the delete signals the vector at once,
 * so queue 1's entry is not lost. @data "ien": queue 2 has interrupts off, so
 * it must not take the
 * vector's interrupt away from queue 1.
 */
void femu_test_intc_shared(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIDevice *dev = &femu->dev;
    FemuCtrlState c = { 0 };
    bool del = g_str_equal(data, "delete");
    uint64_t buf = guest_alloc(alloc, 4096);
    bool early;
    FemuQueue q2;
    NvmeCmd cmd;
    uint8_t cap;
    uint16_t flags;
    int64_t t0, ms;

    qpci_msix_enable(dev);
    cap = qpci_find_capability(dev, PCI_CAP_ID_MSIX, 0);
    flags = qpci_config_readw(dev, cap + PCI_MSIX_FLAGS);
    qpci_config_writew(dev, cap + PCI_MSIX_FLAGS,
                       flags | PCI_MSIX_FLAGS_MASKALL);
    femu_enable(&c, dev, alloc);
    femu_create_io_queues_irq(&c, 1);
    femu_create_pair_irq(&c, &q2, 2, 1, del);
    g_assert_cmpint(femu_set_feature(&c, 0x08, false, 0, 3 | (255 << 8),
                                     NULL), ==, NVME_SUCCESS);

    t0 = g_get_monotonic_time();
    femu_read_posted(&c, &c.io, buf);
    femu_read_posted(&c, &q2, buf);
    /*
     * Two of three completions: nothing fires before the 25.5 ms time.
     * A slow host (a sanitizer build) can take that long for two reads,
     * and then the time has rightly fired the vector. Read the bit first:
     * a read that ended within 20 ms also started within 20 ms.
     */
    early = qpci_msix_pending(dev, 1);
    if ((g_get_monotonic_time() - t0) / 1000 < 20) {
        g_assert_false(early);
    }
    if (del) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_DELETE_SQ;
        cmd.cdw10 = cpu_to_le32(2);
        g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
        /* the delete signals what the vector holds, at once */
        t0 = g_get_monotonic_time();
        cmd.opcode = NVME_ADM_CMD_DELETE_CQ;
        g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
    }
    FEMU_WAIT_FOR(qpci_msix_pending(dev, 1));
    ms = (g_get_monotonic_time() - t0) / 1000;
    g_test_message("shared vector, %s: pending after %" PRId64 " ms",
                   del ? "queue 2 deleted" : "queue 2 without IEN", ms);
    g_assert_cmpint(ms, <, del ? 15 : 200);

    g_assert_cmpint(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    if (!del) {
        g_assert_cmpint(femu_complete(&c, &q2, NULL, NULL), ==, NVME_SUCCESS);
    }
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    femu_queue_free(&c, &q2);
    qpci_msix_disable(dev);
    guest_free(alloc, buf);
}

#define FEMU_PRP_PAGES      40
#define FEMU_PRP_LIST_OFF   0xf00

/* one transfer of FEMU_PRP_PAGES pages described by the list set up below */
static uint16_t femu_prp_list_rw(FemuCtrlState *c, uint8_t opcode,
                                 uint64_t first, uint64_t list)
{
    NvmeRwCmd rw;
    uint16_t want = c->cid;
    uint16_t got;
    uint16_t status;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = opcode;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(first);
    rw.dptr.prp2 = cpu_to_le64(list);
    rw.slba = cpu_to_le64(0);
    rw.nlb = cpu_to_le16(FEMU_PRP_PAGES * 4096 / c->lba_size - 1);
    femu_submit(c, &c->io, (NvmeCmd *)&rw);
    status = femu_complete(c, &c->io, &got, NULL);
    g_assert_cmpint(got, ==, want);

    return status;
}

/*
 * A PRP list may start part way into a page, and then the last entry before
 * the end of that page points at the next list (Base 2.3, Figure 110). The
 * list here starts 0xf00 into its page, so it holds 31 data pages and the
 * pointer to a second list with the other 8. Pages are listed in reverse, so
 * a list read from the wrong place moves data to the wrong place.
 */
void femu_test_prp_list_offset(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const size_t size = FEMU_PRP_PAGES * 4096;
    uint8_t *wbuf = g_malloc(size);
    uint8_t *rbuf = g_malloc0(size);
    uint64_t pages, list_a, list_b;
    uint64_t entry;
    int slots = (4096 - FEMU_PRP_LIST_OFF) / 8;
    int i;
    int k;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    pages = guest_alloc(alloc, size);
    list_a = guest_alloc(alloc, 4096);
    list_b = guest_alloc(alloc, 4096);

    /* page 0 of the transfer is PRP1; list entry k names transfer page k + 1 */
    for (k = 0; k < FEMU_PRP_PAGES - 1; k++) {
        uint64_t slot;

        entry = cpu_to_le64(pages + (FEMU_PRP_PAGES - 1 - k) * 4096);
        slot = k < slots - 1 ? list_a + FEMU_PRP_LIST_OFF + k * 8
                             : list_b + (k - (slots - 1)) * 8;
        qtest_memwrite(qts, slot, &entry, sizeof(entry));
    }
    entry = cpu_to_le64(list_b);
    qtest_memwrite(qts, list_a + 4096 - 8, &entry, sizeof(entry));

    for (i = 0; i < size; i++) {
        wbuf[i] = (uint8_t)(i / 4096 * 3 + i);
    }
    /* transfer page p lives at buffer page 0 for p == 0, else 40 - p */
    for (k = 0; k < FEMU_PRP_PAGES; k++) {
        int at = k ? FEMU_PRP_PAGES - k : 0;

        qtest_memwrite(qts, pages + at * 4096, wbuf + k * 4096, 4096);
    }
    g_assert_cmpint(femu_prp_list_rw(&c, NVME_CMD_WRITE, pages,
                                     list_a + FEMU_PRP_LIST_OFF),
                    ==, NVME_SUCCESS);

    qtest_memset(qts, pages, 0, size);
    g_assert_cmpint(femu_prp_list_rw(&c, NVME_CMD_READ, pages,
                                     list_a + FEMU_PRP_LIST_OFF),
                    ==, NVME_SUCCESS);
    for (k = 0; k < FEMU_PRP_PAGES; k++) {
        int at = k ? FEMU_PRP_PAGES - k : 0;

        qtest_memread(qts, pages + at * 4096, rbuf + k * 4096, 4096);
    }
    g_assert_cmpint(memcmp(wbuf, rbuf, size), ==, 0);

    /* and the blocks hold the pages in transfer order */
    memset(rbuf, 0, size);
    for (k = 0; k < 8; k++) {
        g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, k * 8, pages),
                        ==, NVME_SUCCESS);
        qtest_memread(qts, pages, rbuf + k * 4096, 4096);
    }
    g_assert_cmpint(memcmp(wbuf, rbuf, 8 * 4096), ==, 0);

    guest_free(alloc, list_b);
    guest_free(alloc, list_a);
    guest_free(alloc, pages);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(rbuf);
    g_free(wbuf);
}
#define FEMU_INVALID_PRP_OFFSET 0x13

/*
 * The status each queue command returns for what it refuses (Base 2.3,
 * Figures 505, 510, 512 and 514), and Number of Queues, which may only be
 * set before any I/O queue exists (5.2.26.2.1).
 */
void femu_test_queue_create_status(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t ring = guest_alloc(alloc, 2 * 4096);
    uint64_t page = (ring + 4095) & ~4095ULL;

    femu_enable(&c, &femu->dev, alloc);

    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, FEMU_FEAT_NUM_QUEUES, false,
                                             0, 0xffff, NULL)),
                    ==, NVME_INVALID_FIELD);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, FEMU_FEAT_NUM_QUEUES, false,
                                             0, 0, NULL)),
                    ==, NVME_SUCCESS);

    /* completion queues: the admin id, one out of range, a base mid page */
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_CQ, 0, page,
                                   NVME_CQ_PC), ==, FEMU_INVALID_QID);
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_CQ,
                                   FEMU_DEFAULT_IO_QUEUES + 1, page,
                                   NVME_CQ_PC), ==, FEMU_INVALID_QID);
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_CQ, 1, page + 0x200,
                                   NVME_CQ_PC), ==, FEMU_INVALID_PRP_OFFSET);
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_CQ, 1, page,
                                   NVME_CQ_PC), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_CQ, 1, page,
                                   NVME_CQ_PC), ==, FEMU_INVALID_QID);

    /* a submission queue whose base is not on a page */
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_SQ, 1,
                                   page + 0x200, (1 << 16) | NVME_SQ_PC),
                    ==, FEMU_INVALID_PRP_OFFSET);

    /* and now that an I/O queue exists, the queue count is fixed */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, FEMU_FEAT_NUM_QUEUES, false,
                                             0, 0, NULL)),
                    ==, FEMU_CMD_SEQ_ERROR);

    /* deleting the admin queue, or one that was never made */
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_DELETE_CQ, 0, 0, 0),
                    ==, FEMU_INVALID_QID);
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_DELETE_CQ, 5, 0, 0),
                    ==, FEMU_INVALID_QID);
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_DELETE_SQ, 5, 0, 0),
                    ==, FEMU_INVALID_QID);
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_DELETE_CQ, 1, 0, 0),
                    ==, NVME_SUCCESS);

    femu_disable(&c);
    guest_free(alloc, ring);
}

/*
 * The controller configuration and status registers (Base 2.3, Figures 41-42
 * and 3.5): a write that disables and shuts down at once does both, a reset
 * clears the shutdown status, the I/O entry sizes may be left at 0 until an
 * I/O queue is made, and ASQ may be written as two dwords in either order.
 */
void femu_test_cc_states(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIDevice *dev = &femu->dev;
    FemuCtrlState c = { 0 };
    uint64_t ring = guest_alloc(alloc, 2 * 4096);
    uint64_t page = (ring + 4095) & ~4095ULL;
    uint32_t csts;

    femu_enable(&c, dev, alloc);
    qpci_io_writel(dev, c.bar, 0x14, (FEMU_CC_ENABLE & ~1) |
                   FEMU_CC_SHN_NORMAL);
    csts = qpci_io_readl(dev, c.bar, 0x1c);
    g_assert_cmpint(csts & NVME_CSTS_READY, ==, 0);
    g_assert_cmpint(FEMU_CSTS_SHST(csts), ==, 2);
    /* clearing SHN has no shutdown effect: SHST stays to the next enable */
    qpci_io_writel(dev, c.bar, 0x14, 0);
    g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(dev, c.bar, 0x1c)), ==, 2);
    femu_queue_free(&c, &c.admin);
    qpci_iounmap(dev, c.bar);

    /* shut down while enabled, then reset with SHN still set */
    memset(&c, 0, sizeof(c));
    femu_enable(&c, dev, alloc);
    qpci_io_writel(dev, c.bar, 0x14, FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
    g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(dev, c.bar, 0x1c)), ==, 2);
    /* the teardown keeps CC as the host wrote it */
    g_assert_cmphex(qpci_io_readl(dev, c.bar, 0x14), ==,
                    FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
    qpci_io_writel(dev, c.bar, 0x14, FEMU_CC_SHN_NORMAL);
    csts = qpci_io_readl(dev, c.bar, 0x1c);
    g_assert_cmpint(FEMU_CSTS_SHST(csts), ==, 0);
    g_assert_cmpint(csts & NVME_CSTS_FAILED, ==, 0);
    qpci_io_writel(dev, c.bar, 0x14, 0);
    femu_queue_free(&c, &c.admin);
    qpci_iounmap(dev, c.bar);

    /* no I/O entry sizes yet: ready, but no I/O queue can be made */
    memset(&c, 0, sizeof(c));
    c.pdev = dev;
    c.alloc = alloc;
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_cc(&c, dev, alloc, 1);
    g_assert_cmpint(femu_queue_cmd(&c, NVME_ADM_CMD_CREATE_CQ, 1, page,
                                   NVME_CQ_PC), ==, FEMU_INVALID_QSIZE);
    femu_disable(&c);

    /* ASQ high dword first, then low; and the reserved bits of AQA */
    c.bar = qpci_iomap(dev, 0, NULL);
    qpci_io_writel(dev, c.bar, 0x2c, 0x1);
    qpci_io_writel(dev, c.bar, 0x28, 0x2000);
    g_assert_cmphex(qpci_io_readq(dev, c.bar, 0x28), ==, 0x100002000ULL);
    qpci_io_writel(dev, c.bar, 0x28, 0x3fff);
    g_assert_cmphex(qpci_io_readq(dev, c.bar, 0x28), ==, 0x100003000ULL);
    qpci_io_writel(dev, c.bar, 0x24, 0xffffffff);
    g_assert_cmphex(qpci_io_readl(dev, c.bar, 0x24), ==, 0x0fff0fff);
    qpci_iounmap(dev, c.bar);

    guest_free(alloc, ring);
}

/*
 * Features other than the saveable ones return to their defaults on a
 * Controller Level Reset (Base 2.3, 4.4). Volatile Write Cache exists only
 * on a controller that reports a write cache, and keeps only its enable bit;
 * Power Management takes only a power state the controller describes.
 */
void femu_test_features_reset(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    bool vwc = data && *(bool *)data;
    FemuCtrlState c = { 0 };
    uint32_t result;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_ARBITRATION, false, 0,
                                             0x1, NULL)), ==, NVME_SUCCESS);
    /* Default (SEL 1) and Saved (SEL 2) keep the reset value */
    for (uint8_t sel = 1; sel <= 2; sel++) {
        g_assert_cmpint(femu_get_feature(&c, NVME_ARBITRATION, sel, 0, 0,
                                         &result), ==, NVME_SUCCESS);
        g_assert_cmphex(result, ==, FEMU_ARB_DEFAULT);
    }
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_ASYNCHRONOUS_EVENT_CONF,
                                             false, 0, 0x2, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_POWER_MANAGEMENT, false,
                                             0, 1, NULL)),
                    ==, NVME_INVALID_FIELD);
    if (vwc) {
        g_assert_cmpint(FEMU_SC(femu_set_feature(&c,
                                                 NVME_VOLATILE_WRITE_CACHE,
                                                 false, 0, 0xfe, NULL)),
                        ==, NVME_SUCCESS);
        g_assert_cmpint(femu_get_feature(&c, NVME_VOLATILE_WRITE_CACHE, 0, 0,
                                         0, &result), ==, NVME_SUCCESS);
        g_assert_cmpint(result, ==, 0);
    } else {
        g_assert_cmpint(FEMU_SC(femu_set_feature(&c,
                                                 NVME_VOLATILE_WRITE_CACHE,
                                                 false, 0, 1, NULL)),
                        ==, NVME_INVALID_FIELD);
        g_assert_cmpint(FEMU_SC(femu_get_feature(&c,
                                                 NVME_VOLATILE_WRITE_CACHE, 0,
                                                 0, 0, &result)),
                        ==, NVME_INVALID_FIELD);
    }
    femu_disable(&c);

    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_get_feature(&c, NVME_ARBITRATION, 0, 0, 0, &result),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, FEMU_ARB_DEFAULT);
    g_assert_cmpint(femu_get_feature(&c, NVME_ASYNCHRONOUS_EVENT_CONF, 0, 0,
                                     0, &result), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0);
    if (vwc) {
        g_assert_cmpint(femu_get_feature(&c, NVME_VOLATILE_WRITE_CACHE, 0, 0,
                                         0, &result), ==, NVME_SUCCESS);
        g_assert_cmpint(result, ==, 1);
    }
    femu_disable(&c);
}

/* Match the configured Identify fields to the live log and Feature 08h. */
void femu_test_ctrl_defaults(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint16_t first;
    uint32_t result;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + offsetof(NvmeIdCtrl, sqes)), ==,
                    0x66);
    g_assert_cmphex(qtest_readb(qts, buf + offsetof(NvmeIdCtrl, cqes)), ==,
                    0x44);
    g_assert_cmpuint(qtest_readb(qts, buf + offsetof(NvmeIdCtrl, elpe)), ==, 1);

    /* ELPE is zero based. Three errors wrap the two-entry ring. */
    femu_create_io_queues(&c);
    first = c.cid;
    for (int i = 0; i < 3; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0xfffff000, buf)),
                        ==, NVME_LBA_RANGE);
    }
    g_assert_cmphex(femu_get_log(&c, FEMU_LOG_ERROR_INFO, buf, 128, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf + 10), ==, first + 2);
    g_assert_cmpuint(qtest_readw(qts, buf + 74), ==, first + 1);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, FEMU_LOG_ERROR_INFO, buf, 64,
                                         128)), ==, NVME_INVALID_FIELD);

    g_assert_cmphex(femu_get_feature(&c, NVME_INTERRUPT_COALESCING, 0,
                                     0, 0, &result), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0x2b07);
    g_assert_cmphex(femu_set_feature(&c, NVME_INTERRUPT_COALESCING, false,
                                     0, 0x0304, NULL), ==, NVME_SUCCESS);
    for (int sel = 0; sel <= 1; sel++) {
        g_assert_cmphex(femu_get_feature(&c, NVME_INTERRUPT_COALESCING, sel,
                                         0, 0, &result), ==, NVME_SUCCESS);
        g_assert_cmphex(result, ==, sel ? 0x2b07 : 0x0304);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);

    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_get_feature(&c, NVME_INTERRUPT_COALESCING, 0,
                                     0, 0, &result), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0x2b07);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

#define FEMU_INVALID_NSID       0x0b
#define FEMU_AEC_TEMPERATURE    0x02

/*
 * The Error Information log counts from 1 and lists the newest error first
 * (Base 2.3, 5.2.12.1.2). Reading SMART or the error log with Retain
 * Asynchronous Event keeps the event reported, so the same event cannot be
 * raised again until a read without it; SMART for a namespace that does not
 * exist is refused; and no log page offers an index offset.
 */
void femu_test_error_log(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    uint16_t second;
    uint16_t cid;
    NvmeCmd aer;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0xfffff000, buf)), ==,
                    NVME_LBA_RANGE);
    second = c.cid;
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0xfffff000, buf)), ==,
                    NVME_LBA_RANGE);
    g_assert_cmpint(femu_log_cmd(&c, 0xffffffff, FEMU_LOG_ERROR_INFO, 0, buf,
                                 128), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readq(qts, buf) - qtest_readq(qts, buf + 64), ==, 1);
    g_assert_cmpint(qtest_readq(qts, buf + 64), >=, 1);
    g_assert_cmpint(qtest_readw(qts, buf + 10), ==, second);

    g_assert_cmpint(femu_log_cmd(&c, 99, FEMU_LOG_SMART, 0, buf, 512), ==,
                    FEMU_INVALID_NSID);
    g_assert_cmpint(femu_log_cmd(&c, 1, FEMU_LOG_SMART, 0, buf, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_log_cmd(&c, 0xffffffff, FEMU_LOG_SMART, 1u << 23,
                                 buf, 512), ==, NVME_INVALID_FIELD);

    /* a temperature event, reported once to an Async Event Request */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_ASYNCHRONOUS_EVENT_CONF,
                                             false, 0, FEMU_AEC_TEMPERATURE,
                                             NULL)), ==, NVME_SUCCESS);
    memset(&aer, 0, sizeof(aer));
    aer.opcode = NVME_ADM_CMD_ASYNC_EV_REQ;
    femu_submit(&c, &c.admin, &aer);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                                             false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(femu_complete(&c, &c.admin, NULL, NULL), ==,
                    NVME_SUCCESS);

    /*
     * Read with RAE: the event stays reported, so moving the threshold away
     * and back does not raise it again. The next completion must be the log
     * read's own, not the second request's.
     */
    memset(&aer, 0, sizeof(aer));
    aer.opcode = NVME_ADM_CMD_ASYNC_EV_REQ;
    cid = c.cid;
    femu_submit(&c, &c.admin, &aer);
    g_assert_cmpint(femu_log_cmd(&c, 0xffffffff,
                                 FEMU_LOG_SMART | FEMU_LOG_RAE, 0, buf, 512),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                                             false, 0, 0xffff, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                                             false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    g_usleep(100 * 1000);
    g_assert_cmpint(femu_log_cmd(&c, 0xffffffff, FEMU_LOG_SMART, 0, buf, 512),
                    ==, NVME_SUCCESS);

    /* read without RAE: now it can be raised again */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                                             false, 0, 0xffff, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                                             false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    {
        uint16_t got;

        g_assert_cmpint(femu_complete(&c, &c.admin, &got, NULL), ==,
                        NVME_SUCCESS);
        g_assert_cmpint(got, ==, cid);
    }

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * Identify fields a version 1.4 controller must fill (Base 2.3, Figure 328),
 * the command-set-independent namespace structure (CNS 08h, Figure 335) with
 * the namespace ready, a UUID per namespace that is not zero and does not
 * change, CNS read from bits 7:0 only, and CNS 00h ignoring CSI.
 */
void femu_test_identify_fields(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint8_t uuid1[16];
    uint8_t uuid2[16];
    uint8_t again[16];
    uint8_t zero[16] = { 0 };
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 111), ==, 1);        /* CNTRLTYPE */
    g_assert_cmpint(qtest_readw(qts, buf + 266), !=, 0);        /* WCTEMP */
    g_assert_cmpint(qtest_readw(qts, buf + 268), >,
                    qtest_readw(qts, buf + 266));               /* CCTEMP */
    g_assert_cmpint((qtest_readb(qts, buf + 525) >> 1) & 3, ==, 2);

    qtest_memset(qts, buf, 0, 4096);
    g_assert_cmpint(femu_identify(&c, 1, FEMU_CNS_NS_CS_INDEP, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 14) & 1, ==, 1);     /* NRDY */
    g_assert_cmpint(femu_identify(&c, 0, FEMU_CNS_NS_CS_INDEP, 0, buf), ==,
                    FEMU_INVALID_NSID);
    g_assert_cmpint(femu_identify(&c, 99, FEMU_CNS_NS_CS_INDEP, 0, buf), ==,
                    FEMU_INVALID_NSID);

    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS_DESCR_LIST, 0, buf),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf), ==, 3);              /* NIDT UUID */
    qtest_memread(qts, buf + 4, uuid1, 16);
    g_assert_cmpint(femu_identify(&c, 2, NVME_ID_CNS_NS_DESCR_LIST, 0, buf),
                    ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 4, uuid2, 16);
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS_DESCR_LIST, 0, buf),
                    ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 4, again, 16);
    g_assert_cmpint(memcmp(uuid1, zero, 16), !=, 0);
    g_assert_cmpint(memcmp(uuid1, uuid2, 16), !=, 0);
    g_assert_cmpint(memcmp(uuid1, again, 16), ==, 0);

    /* a controller identifier above CNS, and a CSI CNS 00h does not use */
    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL | (5 << 16), 0, buf),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 2 << 24, buf), ==,
                    NVME_SUCCESS);

    guest_free(alloc, buf);
    femu_disable(&c);
}

#define FEMU_RW_PRACT       (1u << 29)      /* CDW12 */

static uint16_t femu_read_prps(FemuCtrlState *c, uint64_t prp1, uint64_t prp2,
                               uint32_t blocks, uint32_t dw12_flags)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_CMD_READ;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(prp1);
    cmd.dptr.prp2 = cpu_to_le64(prp2);
    cmd.cdw12 = cpu_to_le32((blocks - 1) | dw12_flags);
    return femu_io(c, &cmd);
}

/*
 * A PRP entry with an offset it may not have is PRP Offset Invalid (Base 2.3,
 * Figure 110): the first on a byte that is not a dword, a second entry that is
 * not a page. PRACT on a namespace without protection information is
 * ignored rather than refused.
 */
void femu_test_prp_status(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t raw = 0;
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = femu_alloc_64k(alloc, &raw);

    g_assert_cmpint(femu_read_prps(&c, buf + 1, 0, 1, 0), ==,
                    FEMU_INVALID_PRP_OFFSET);
    g_assert_cmpint(femu_read_prps(&c, buf, buf + 4096 + 0x10, 16, 0), ==,
                    FEMU_INVALID_PRP_OFFSET);
    g_assert_cmpint(femu_read_prps(&c, buf + 0x200, 0, 1, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_read_prps(&c, buf, 0, 8, FEMU_RW_PRACT), ==,
                    NVME_SUCCESS);

    guest_free(alloc, raw);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * MDTS is a power of two in units of the minimum page size (CAP.MPSMIN), not
 * of the page size the host picked. With MDTS 1 and 8 KiB pages chosen, the
 * limit is still 8 KiB.
 */
void femu_test_mdts_unit(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t raw = 0;
    uint64_t base = femu_alloc_64k(alloc, &raw);
    uint32_t mps1 = (6 << 16) | (4 << 20) | (1 << 7) | 1;

    c.pdev = &femu->dev;
    c.alloc = alloc;
    c.admin.qid = 0;
    c.admin.sq_addr = base;
    c.admin.cq_addr = base + 8192;
    c.admin.phase = 1;
    qtest_memset(qts, c.admin.cq_addr, 0, 8192);
    femu_enable_cc(&c, &femu->dev, alloc, mps1);

    g_assert_cmpint(femu_log_cmd(&c, 0xffffffff, FEMU_LOG_SMART, 0,
                                 base + 16384, 8192), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_log_cmd(&c, 0xffffffff, FEMU_LOG_SMART, 0,
                                 base + 16384, 12288), ==, NVME_INVALID_FIELD);

    qpci_io_writel(c.pdev, c.bar, 0x14, 0);
    qpci_iounmap(c.pdev, c.bar);
    guest_free(alloc, raw);
}

/*
 * A write to a doorbell that does not exist, or past the end of its queue,
 * is an Error event, 00h and 01h (Base 2.3, Figure 152). After Doorbell
 * Buffer Config the admin queue's EventIdx follows the values written, so a
 * host that consults it keeps ringing (Annex B.5).
 */
void femu_test_doorbell_errors(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t raw = 0;
    uint64_t pages;
    uint32_t result;
    uint16_t cid;
    uint16_t want;
    NvmeCmd cmd;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    pages = femu_alloc_64k(alloc, &raw);

    want = femu_aer(&c);
    qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, 5), 1);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &result), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(result & 0xffffff, ==, 0x010000);
    g_assert_cmpint(femu_log_cmd(&c, 0xffffffff, FEMU_LOG_ERROR_INFO, 0,
                                 pages, 64), ==, NVME_SUCCESS);

    want = femu_aer(&c);
    qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, 1), FEMU_QSIZE + 3);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &result), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(result & 0xffffff, ==, 0x010100);
    g_assert_cmpint(femu_log_cmd(&c, 0xffffffff, FEMU_LOG_ERROR_INFO, 0,
                                 pages, 64), ==, NVME_SUCCESS);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = FEMU_ADM_DBBUF_CONFIG;
    cmd.dptr.prp1 = cpu_to_le64(pages + 8192);
    cmd.dptr.prp2 = cpu_to_le64(pages + 16384);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, pages), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, pages + 16384), ==, c.admin.sq_tail);
    g_assert_cmpint(qtest_readl(qts, pages + 16384 + (4 << c.db_stride)), ==,
                    c.admin.cq_head);

    guest_free(alloc, raw);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * Protection information lives in the metadata, eight bytes of it, so a
 * format that turns it on must pick an LBA format with at least that much
 * (NVM 1.2, Format NVM). Advertising a protection type in DPC is not enough:
 * every format here has no metadata, and the command used to succeed and
 * leave the namespace reporting protection it had nowhere to keep.
 */
void femu_test_format_pi_needs_metadata(void *obj, void *data,
                                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readw(femu->dev.bus->qts, buf + 128 + 0), ==, 0);

    /* Type 1, with and without PIL */
    g_assert_cmpint(femu_format_dw10(&c, 1 << 5), ==, NVME_INVALID_FORMAT);
    g_assert_cmpint(femu_format_dw10(&c, (1 << 5) | (1 << 8)), ==,
                    NVME_INVALID_FORMAT);

    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(femu->dev.bus->qts, buf + 29), ==, 0); /* DPS */
    /* the plain format still works */
    g_assert_cmpint(femu_format_dw10(&c, 0), ==, NVME_SUCCESS);

    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Secure Erase Settings are bits 11:9 of CDW10 (Base 2.3, Figure 193). No
 * erase and a user data erase are accepted; without encryption FNA has no
 * CRYES, so a cryptographic erase is refused, and 011b and above are
 * reserved. Bit 8 is PIL, not part of it.
 */
void femu_test_format_ses(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_format_dw10(&c, 1 << 8), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_format_dw10(&c, 1 << 9), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_format_dw10(&c, 2 << 9), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(femu_format_dw10(&c, 7 << 9), ==, NVME_INVALID_FIELD);
    femu_disable(&c);
}

/* BAR0 bits 13:4 are read only, so it is at least 16 KiB (PCIe 1.3, Fig 20) */
void femu_test_bar0_size(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIBar bar;
    uint64_t size = 0;

    qpci_device_enable(&femu->dev);
    bar = qpci_iomap(&femu->dev, 0, &size);
    g_assert_cmpint(size, >=, 16384);
    qpci_iounmap(&femu->dev, bar);
}

#define FEMU_AER_LIMIT_EXCEEDED     0x105   /* command specific */

/*
 * AERL is 0's based, so 255 allows 256 outstanding requests. The count of
 * held requests was 8 bits wide and wrapped at the 256th, after which the
 * next request was taken as well and overwrote the first.
 */
void femu_test_aer_limit(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint16_t want;
    uint16_t cid;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    for (i = 0; i < 256; i++) {
        femu_aer(&c);
    }
    want = femu_aer(&c);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.admin, &cid, NULL)), ==,
                    FEMU_AER_LIMIT_EXCEEDED);
    g_assert_cmpint(cid, ==, want);
    femu_disable(&c);
}

#define FEMU_CMD_VERIFY         0x0c

/*
 * Verify (NVM 1.2, 3.3.4) moves no data and fails where a Read would: on an
 * uncorrectable block, and past the end of the namespace. It is listed in the
 * effects log when ONCS offers it.
 */
void femu_test_verify(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_lba_cmd(&c, FEMU_CMD_VERIFY, 0, 16), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_lba_cmd(&c, NVME_CMD_WRITE_UNCOR, 8, 8), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_lba_cmd(&c, FEMU_CMD_VERIFY, 0, 16), ==,
                    FEMU_UNRECOVERED_READ);
    g_assert_cmpint(femu_lba_cmd(&c, FEMU_CMD_VERIFY, 0, 8), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_lba_cmd(&c, FEMU_CMD_VERIFY, 0xfffff000, 8), ==,
                    NVME_LBA_RANGE);

    /* a write repairs the blocks, and Verify then passes */
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 8, buf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_lba_cmd(&c, FEMU_CMD_VERIFY, 0, 16), ==,
                    NVME_SUCCESS);

    /*
     * Write Zeroes with Deallocate repairs its own blocks, which then read
     * zeros; a marked block past its range stays marked.
     */
    qtest_memset(qts, buf, 0x5a, 4096);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 8, buf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_lba_cmd(&c, NVME_CMD_WRITE_UNCOR, 8, 16), ==,
                    NVME_SUCCESS);
    {
        NvmeRwCmd rw;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE_ZEROES;
        rw.nsid = cpu_to_le32(1);
        rw.slba = cpu_to_le64(8);
        rw.nlb = cpu_to_le16(7);
        rw.control = cpu_to_le16(1 << 9);           /* DEAC */
        g_assert_cmpint(femu_io(&c, (NvmeCmd *)&rw), ==, NVME_SUCCESS);
    }
    g_assert_cmpint(femu_lba_cmd(&c, FEMU_CMD_VERIFY, 0, 16), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_lba_cmd(&c, FEMU_CMD_VERIFY, 16, 8), ==,
                    FEMU_UNRECOVERED_READ);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 8, buf), ==, NVME_SUCCESS);
    for (int i = 0; i < 4096; i += 512) {
        g_assert_cmphex(qtest_readb(qts, buf + i), ==, 0);
    }

    g_assert_cmpint(femu_log_cmd(&c, 0, FEMU_LOG_CMD_EFFECTS, 0, buf, 4096),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf + 1024 + 4 * FEMU_CMD_VERIFY) & 1,
                    ==, 1);

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}
#define FEMU_LOG_DEV_SELF_TEST  0x06

static uint16_t femu_self_test(FemuCtrlState *c, uint32_t nsid, uint32_t stc)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = FEMU_ADM_DEV_SELF_TEST;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.cdw10 = cpu_to_le32(stc);
    return FEMU_SC(femu_admin(c, &cmd));
}

/*
 * Device Self-test (Base 2.3, 5.2.8): OACS offers it, a short or extended test
 * leaves its result at the head of log 06h, and codes it does not offer, or a
 * namespace that does not exist, are refused.
 */
void femu_test_self_test(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readw(qts, buf + 256) & (1 << 4), !=, 0);
    g_assert_cmpint(qtest_readw(qts, buf + 316), !=, 0);        /* EDSTT */

    g_assert_cmpint(femu_self_test(&c, 0, 0x1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_self_test(&c, NVME_NSID_BROADCAST, 0x2), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_log_cmd(&c, 0, FEMU_LOG_DEV_SELF_TEST, 0, buf, 564),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf), ==, 0);      /* none in progress */
    g_assert_cmphex(qtest_readb(qts, buf + 4), ==, 0x20);
    g_assert_cmphex(qtest_readl(qts, buf + 4 + 12), ==, NVME_NSID_BROADCAST);
    g_assert_cmphex(qtest_readb(qts, buf + 4 + 28), ==, 0x10);
    g_assert_cmphex(qtest_readl(qts, buf + 4 + 28 + 12), ==, 0);

    g_assert_cmpint(femu_self_test(&c, 0, 0xf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_self_test(&c, 0, 0x3), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(femu_self_test(&c, 0, 0x0), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(femu_self_test(&c, 99, 0x1), ==, FEMU_INVALID_NSID);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/* One read must produce exactly one visible completion with its own CID. */
static void femu_intx_read_one(FemuCtrlState *c, uint64_t buf)
{
    QTestState *qts = c->pdev->bus->qts;
    uint16_t want = c->cid, got;
    uint64_t next;

    femu_read_unconsumed(c, buf);
    FEMU_WAIT_FOR(femu_intx_asserted(c));
    g_assert_cmphex(femu_complete(c, &c->io, &got, NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(got, ==, want);
    next = c->io.cq_addr + c->io.cq_head * sizeof(NvmeCqe);
    g_assert_cmphex(qtest_readw(qts, next + offsetof(NvmeCqe, status)) & 1,
                    !=, c->io.phase);
}

/*
 * On the pin with shadow doorbells, the host consumes a completion by moving
 * the shadow head and rings the register only when EventIdx asks. EventIdx
 * has to ask, and the ring has to drop the level: otherwise it stays asserted,
 * the line storms, and Linux disables the interrupt and falls back to polling.
 */
void femu_test_intx_shadow_doorbell(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    uint64_t eis_addr;
    NvmeCmd cmd;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);
    c.dbs_addr = guest_alloc(alloc, 4096);
    eis_addr = guest_alloc(alloc, 4096);
    qtest_memset(qts, c.dbs_addr, 0, 4096);
    qtest_memset(qts, eis_addr, 0, 4096);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_DBBUF_CONFIG;
    cmd.dptr.prp1 = cpu_to_le64(c.dbs_addr);
    cmd.dptr.prp2 = cpu_to_le64(eis_addr);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
    femu_create_io_queues_irq(&c, 0);
    g_assert_false(femu_intx_asserted(&c));

    for (i = 0; i < 3; i++) {
        uint16_t old_head = c.io.cq_head;
        uint16_t ei;

        femu_intx_read_one(&c, buf);
        /* ring only when EventIdx asks, as Linux's nvme_dbbuf_need_event() */
        ei = qtest_readl(qts, eis_addr + femu_cq_doorbell(&c, c.io.qid) -
                         0x1000);
        if ((uint16_t)(c.io.cq_head - ei - 1) <
            (uint16_t)(c.io.cq_head - old_head)) {
            qpci_io_writel(c.pdev, c.bar, femu_cq_doorbell(&c, c.io.qid),
                           c.io.cq_head);
        }
        g_assert_false(femu_intx_asserted(&c));

        /* Repeating an empty CQ's head must leave the next IRQ intact. */
        if (!i) {
            qpci_io_writel(c.pdev, c.bar, femu_cq_doorbell(&c, c.io.qid),
                           c.io.cq_head);
            g_assert_false(femu_intx_asserted(&c));
        }
    }

    /* Clear CC.EN with a visible completion still holding the pin high. */
    femu_read_unconsumed(&c, buf);
    FEMU_WAIT_FOR(femu_intx_asserted(&c));
    femu_disable(&c);
    g_assert_false(femu_intx_asserted(&c));
    femu_queue_free(&c, &c.io);
    guest_free(alloc, c.dbs_addr);
    guest_free(alloc, eis_addr);

    /* Recreate the queues without DBBUF and acknowledge by MMIO. */
    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues_irq(&c, 0);
    g_assert_false(femu_intx_asserted(&c));
    femu_intx_read_one(&c, buf);
    g_assert_false(femu_intx_asserted(&c));

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}
