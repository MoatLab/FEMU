/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-nossd.h"

/*
 * An SGL descriptor has its type in the high nibble and a subtype in the low
 * one, and over PCIe only the address subtype exists; a segment is a whole
 * number of 16-byte descriptors. Lists breaking either rule were mapped.
 */
uint16_t femu_sgl_write(FemuCtrlState *c, const NvmeSglDescriptor *sgl)
{
    NvmeRwCmd rw;
    uint16_t want = c->cid;
    uint16_t got;
    uint16_t status;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE;
    rw.flags = 1 << 6;                      /* PSDT: SGL */
    rw.nsid = cpu_to_le32(1);
    memcpy(&rw.dptr.sgl, sgl, sizeof(*sgl));
    rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c->lba_size - 1);

    femu_submit(c, &c->io, (NvmeCmd *)&rw);
    status = femu_complete(c, &c->io, &got, NULL);
    g_assert_cmpint(got, ==, want);
    return FEMU_SC(status);
}

unsigned femu_wait_full_cq(FemuCtrlState *c)
{
    NvmeCqe cqe;
    unsigned waited = 0;
    /*
     * Earlier I/O moved the head, so the last entry need not be in the last
     * slot. Wait for it at the phase its lap carries; otherwise the queue may
     * still have room when the caller snapshots it.
     */
    uint16_t last = (c->io.cq_head + FEMU_QSIZE - 2) % FEMU_QSIZE;
    uint16_t phase = last < c->io.cq_head ? !c->io.phase : c->io.phase;

    do {
        qtest_memread(c->pdev->bus->qts, c->io.cq_addr + last * sizeof(cqe),
                      &cqe, sizeof(cqe));
        g_assert_cmpuint(waited++, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    } while ((le16_to_cpu(cqe.status) & 1) != phase);
    return last;
}

/* queue pair @q on interrupt vector @vector, interrupts on when @ien */
void femu_create_pair_irq(FemuCtrlState *c, FemuQueue *q, uint16_t qid,
                                 uint16_t vector, bool ien)
{
    NvmeCmd cmd;

    femu_queue_init(c, q, qid);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
    cmd.dptr.prp1 = cpu_to_le64(q->cq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | qid);
    cmd.cdw11 = cpu_to_le32((vector << 16) | NVME_CQ_PC |
                            (ien ? FEMU_CQ_IEN : 0));
    g_assert_cmpint(femu_admin(c, &cmd), ==, NVME_SUCCESS);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CREATE_SQ;
    cmd.dptr.prp1 = cpu_to_le64(q->sq_addr);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | qid);
    cmd.cdw11 = cpu_to_le32((qid << 16) | NVME_SQ_PC);
    g_assert_cmpint(femu_admin(c, &cmd), ==, NVME_SUCCESS);
}

uint16_t femu_queue_cmd(FemuCtrlState *c, uint8_t opcode, uint16_t qid,
                               uint64_t prp1, uint32_t dw11)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = opcode;
    cmd.dptr.prp1 = cpu_to_le64(prp1);
    cmd.cdw10 = cpu_to_le32(((FEMU_QSIZE - 1) << 16) | qid);
    cmd.cdw11 = cpu_to_le32(dw11);
    return FEMU_SC(femu_admin(c, &cmd));
}

/* the event type of the i'th event reported, counting from the newest */
uint8_t femu_pel_event(QTestState *qts, uint64_t buf, int i)
{
    uint64_t e = buf + 512;

    while (i--) {
        e += 3 + qtest_readb(qts, e + 2) + qtest_readw(qts, e + 22);
    }
    return qtest_readb(qts, e);
}

void femu_ns_notice_complete(FemuCtrlState *c, uint16_t want)
{
    uint32_t result;
    uint16_t cid;

    g_assert_cmpint(femu_complete(c, &c->admin, &cid, &result), ==,
                   NVME_SUCCESS);
    g_assert_cmpuint(cid, ==, want);
    g_assert_cmphex(result, ==, 0x040002);
}

void femu_shared_start(QFemu *femu, QGuestAllocator *alloc,
                               FemuCtrlState *a, FemuCtrlState *b, int mode)
{
    QTestState *qts = femu->dev.bus->qts;
    QPCIDevice *pa;
    QPCIDevice *pb;

    femu_shared_add(qts, "shared-a", 5, mode);
    femu_shared_add(qts, "shared-b", 6, mode);
    pa = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    pb = qpci_device_find(femu->dev.bus, QPCI_DEVFN(6, 0));
    femu_enable(a, pa, alloc);
    femu_enable(b, pb, alloc);
    femu_create_io_queues(a);
    femu_create_io_queues(b);
}

void femu_shared_stop(FemuCtrlState *a, FemuCtrlState *b)
{
    QTestState *qts = a->pdev->bus->qts;

    femu_disable(a);
    femu_disable(b);
    femu_queue_free(a, &a->io);
    femu_queue_free(b, &b->io);
    qpci_unplug_acpi_device_test(qts, "shared-a", 5);
    qpci_unplug_acpi_device_test(qts, "shared-b", 6);
    g_free(a->pdev);
    g_free(b->pdev);
}

void femu_shared_ctrl_list(FemuCtrlState *c, uint64_t buf, uint8_t cns,
                                   uint16_t min, uint16_t count,
                                   uint16_t first)
{
    NvmeCmd cmd = { 0 };
    QTestState *qts = c->pdev->bus->qts;

    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(cns | ((uint32_t)min << 16));
    g_assert_cmpint(femu_admin(c, &cmd), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf), ==, count);
    if (count) {
        g_assert_cmpuint(qtest_readw(qts, buf + 2), ==, first);
    }
    if (count == 2) {
        g_assert_cmpuint(qtest_readw(qts, buf + 4), ==, 1);
    }
    g_assert_cmpuint(qtest_readw(qts, buf + 2 * (count + 1)), ==, 0);
}

uint16_t femu_shared_create(FemuCtrlState *c, uint64_t buf,
                                    uint8_t flbas, bool shared, uint32_t *nsid)
{
    QTestState *qts = c->pdev->bus->qts;
    NvmeCmd cmd = { 0 };

    qtest_memset(qts, buf, 0, 4096);
    qtest_writeq(qts, buf, 1024);
    qtest_writeq(qts, buf + 8, 1024);
    qtest_writeb(qts, buf + 26, flbas);
    qtest_writeb(qts, buf + 30, shared);
    cmd.opcode = 0x0d;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    return FEMU_SC(femu_admin_result(c, &cmd, nsid));
}

void femu_shared_remove(FemuCtrlState *c, const char *id, int slot)
{
    QTestState *qts = c->pdev->bus->qts;

    femu_disable(c);
    femu_queue_free(c, &c->io);
    qpci_unplug_acpi_device_test(qts, id, slot);
    g_free(c->pdev);
    memset(c, 0, sizeof(*c));
}

void *femu_pause_deadline(void *opaque)
{
    FemuPauseDeadline *d = opaque;
    gint64 end = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;

    g_mutex_lock(&d->lock);
    while (!d->done) {
        if (!g_cond_wait_until(&d->cond, &d->lock, end)) {
            g_error("pause with MMIO DMA did not return within ten seconds");
        }
    }
    g_mutex_unlock(&d->lock);
    return NULL;
}

void femu_doc_collect(QPCIDevice *dev, int devfn, void *data)
{
    FemuDocCtrls *f = data;

    if (qpci_config_readw(dev, PCI_CLASS_DEVICE) == 0x0108 &&
        f->n < FEMU_DOC_MAX_CTRLS) {
        f->dev[f->n++] = dev;
        return;
    }
    g_free(dev);
}

/* one command on the I/O queue against namespace 1; returns the status */
uint16_t femu_doc_io(FemuCtrlState *c, NvmeCmd *cmd)
{
    uint16_t want = c->cid;
    uint16_t got;
    uint16_t status;

    cmd->nsid = cpu_to_le32(1);
    femu_submit(c, &c->io, cmd);
    status = femu_complete(c, &c->io, &got, NULL);
    g_assert_cmpint(got, ==, want);
    return FEMU_SC(status);
}

/* Identify, then exercise namespace 1; returns whether data moved */
bool femu_doc_ctrl(FemuCtrlState *c, const char *io)
{
    QTestState *qts = c->pdev->bus->qts;
    uint64_t buf = guest_alloc(c->alloc, 4096);
    uint8_t *wbuf = g_malloc(4096);
    uint8_t *rbuf = g_malloc(4096);
    NvmeIdCtrl id;
    NvmeIdNs ns;
    NvmeCmd cmd;
    uint32_t len = 0;
    bool moved = false;
    int i;

    qtest_memset(qts, buf, 0, 4096);
    g_assert_cmpint(femu_identify(c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, &id, sizeof(id));
    /* a controller that answered with an empty structure is no answer */
    g_assert_cmpint(id.mn[0], !=, 0);
    g_assert_cmpint(id.mn[0], !=, ' ');
    if (!strcmp(io, "identify")) {
        goto out;
    }

    femu_create_io_queues(c);
    for (i = 0; i < 4096; i++) {
        wbuf[i] = (uint8_t)(0x3c + i * 11);
    }
    if (!strcmp(io, "kv")) {
        len = 64;
        qtest_memwrite(qts, buf, wbuf, len);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = FEMU_KV_CMD_STORE;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.res1 = cpu_to_le64(0x53434f44ULL);  /* the key "DOCS" */
        cmd.cdw10 = cpu_to_le32(len);
        cmd.cdw11 = cpu_to_le32(4);
        g_assert_cmpint(femu_doc_io(c, &cmd), ==, NVME_SUCCESS);
        cmd.opcode = FEMU_KV_CMD_RETRIEVE;
    } else {
        qtest_memset(qts, buf, 0, 4096);
        if (femu_identify(c, 1, NVME_ID_CNS_NS, 0, buf) != NVME_SUCCESS) {
            g_test_message("namespace 1 is not attached here; Identify only");
            goto queues;
        }
        qtest_memread(qts, buf, &ns, sizeof(ns));
        if (!ns.nsze) {
            g_test_message("namespace 1 is not attached here; Identify only");
            goto queues;
        }
        len = 1u << ns.lbaf[NVME_ID_NS_FLBAS_INDEX(ns.flbas)].ds;
        g_assert_cmpint(len, <=, 4096);
        qtest_memwrite(qts, buf, wbuf, len);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_CMD_WRITE;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        g_assert_cmpint(femu_doc_io(c, &cmd), ==, NVME_SUCCESS);
        cmd.opcode = NVME_CMD_READ;
    }
    qtest_memset(qts, buf, 0, 4096);
    g_assert_cmpint(femu_doc_io(c, &cmd), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, rbuf, len);
    g_assert_cmpint(memcmp(wbuf, rbuf, len), ==, 0);
    moved = true;
queues:
    femu_queue_free(c, &c->io);
out:
    g_free(rbuf);
    g_free(wbuf);
    guest_free(c->alloc, buf);
    return moved;
}

void femu_doc_example(const char *name, const char *ios,
                             const char *args)
{
    g_auto(GStrv) io = g_strsplit(ios, ",", -1);
    FemuDocCtrls ctrls = { 0 };
    QGuestAllocator alloc;
    QTestState *qts;
    QPCIBus *bus;
    bool need_data = false;
    bool moved = false;
    int i;

    g_test_message("doc-example %s: start", name);
    qts = qtest_init(args);
    pc_alloc_init(&alloc, qts, ALLOC_NO_FLAGS);
    bus = qpci_new_pc(qts, &alloc);
    qpci_device_foreach(bus, -1, -1, femu_doc_collect, &ctrls);
    g_assert_cmpint(ctrls.n, ==, g_strv_length(io));

    for (i = 0; i < ctrls.n; i++) {
        FemuCtrlState c = { 0 };

        /* key-value I/O runs only with CC.CSS 110b */
        if (!strcmp(io[i], "kv")) {
            femu_enable_csi(&c, ctrls.dev[i], &alloc);
        } else {
            femu_enable(&c, ctrls.dev[i], &alloc);
        }
        need_data |= strcmp(io[i], "identify") != 0;
        moved |= femu_doc_ctrl(&c, io[i]);
        femu_disable(&c);
        g_free(ctrls.dev[i]);
    }
    g_assert_true(moved || !need_data);

    qpci_free_pc(bus);
    alloc_destroy(&alloc);
    qtest_quit(qts);
    g_test_message("doc-example %s: ok", name);
}
