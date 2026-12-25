/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

void femu_test_streams_recovery(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint16_t status;
    unsigned i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x101, 0, 0, NULL),
                   ==, NVME_SUCCESS);
    for (i = 1; i <= 40; i++) {
        status = femu_stream_write(&c, 1, i * 8, buf, 1, i);
        g_assert_true(status == NVME_SUCCESS || status == NVME_CAP_EXCEEDED);
        g_assert_cmphex(femu_directive(&c, false, 1, (i << 16) | 0x101,
                                     0, 0, 0, NULL), ==, NVME_SUCCESS);
    }
    for (i = 0; i <= 16; i++) {
        status = femu_stream_write(&c, 1, (64 + i) * 8, buf, 0, 0);
        g_assert_cmphex(status, ==, i < 16 ? NVME_SUCCESS : NVME_CAP_EXCEEDED);
    }
    g_assert_cmphex(femu_format(&c, 1, 0, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_stream_write(&c, 1, 0, buf, 0, 0), ==, NVME_SUCCESS);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * A stream frontier on a device whose forced watermark would round to zero.
 * Spread the data so every line keeps most of its pages valid, then rewrite
 * it through a stream: the stream takes the last free lines, and collection,
 * which refuses a victim with valid pages when no line is free, could then
 * never run again.
 */
void femu_test_streams_gc_floor(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans;
    QDict *rsp;
    unsigned i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_directive(&c, false, 1, 1, 0x101, 0, 0, NULL),
                    ==, NVME_SUCCESS);
    for (i = 0; i < 256; i++) {
        g_assert_cmphex(femu_stream_write(&c, 1, ((17 * i) % 256) * 8, buf,
                                          0, 0), ==, NVME_SUCCESS);
    }
    /* 128 pages per command: no background collection in between */
    for (i = 0; i < 128; i++) {
        qtest_writeq(qts, list + i * 8, buf);
    }
    for (i = 0; i < 256; i += 128) {
        NvmeCmd cmd = { 0 };

        cmd.opcode = NVME_CMD_WRITE;
        cmd.nsid = cpu_to_le32(1);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.dptr.prp2 = cpu_to_le64(list);
        cmd.cdw10 = cpu_to_le32(i * (4096 / c.lba_size));
        cmd.cdw12 = cpu_to_le32((128 * (4096 / c.lba_size) - 1) | (1u << 20));
        cmd.cdw13 = cpu_to_le32(1u << 16);
        femu_submit(&c, &c.io, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-test',"
                    "'property':'x-ftl-check'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           &mapped, &lost, &orphans), ==, 3);
    qobject_unref(rsp);
    g_assert_cmpuint(mapped, ==, 256);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * The limit applies to realize only. A Format and a namespace Create
 * after realize allocate with no take, so x-mem-taken keeps its value.
 * The reply drops after the Delete and grows after the Create, so the
 * commands did free and allocate.
 */
void femu_test_mem_limit_commands(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t taken = femu_mem_taken(qts, "mlc");
    uint64_t deleted;
    uint32_t nsid;
    uint16_t cntlid;

    g_assert_cmpuint(taken, >, 0);
    g_assert_cmpuint(taken, ==, femu_mem_total(qts, "mlc", NULL));
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    cntlid = qtest_readw(qts, buf + 78);
    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_mem_taken(qts, "mlc"), ==, taken);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    /* the delete frees, and the create allocates: the commands ran */
    deleted = femu_mem_total(qts, "mlc", NULL);
    g_assert_cmpuint(deleted, <, taken);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_attach(&c, buf, nsid, cntlid, true), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_format(&c, nsid, 0, 0)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_mem_total(qts, "mlc", NULL), >, deleted);
    g_assert_cmpuint(femu_mem_taken(qts, "mlc"), ==, taken);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The tables per NAND page: 8 bytes of L2P, 8 of reverse map and 1 of
 * page state. Twice the pages per block adds 384 pages to the geometry.
 */
void femu_test_memory_page_tables(void *obj, void *data,
                                  QGuestAllocator *unused)
{
    uint64_t small[3];
    uint64_t big[3];

    femu_mem_ftl_bytes(FEMU_MEM_FTL, small);
    femu_mem_ftl_bytes("femu_mode=1,devsz_mb=1,secsz=512,secs_per_pg=8,"
                       "pgs_per_blk=16,blks_per_pl=12,pls_per_lun=1,"
                       "luns_per_ch=2,nchs=2", big);
    g_assert_cmpuint(big[0] - small[0], ==, (8 + 8) * 384);
    g_assert_cmpuint(big[1] - small[1], ==, 1 * 384);
    g_assert_cmpuint(big[2], ==, small[2]);
}

/*
 * Multi-plane settings warn wherever they change nothing: a busy time
 * without its enable, one plane per LUN, a mode other than bbssd and CSD,
 * and FDP. The full set on two-plane bbssd is quiet.
 */
#define FEMU_MP_BB ",femu_mode=1,devsz_mb=1,secsz=512,secs_per_pg=8," \
                   "blks_per_pl=19,luns_per_ch=2,nchs=2"
#define FEMU_MP_ALL ",mp_program=1,mp_read=1,tplpbsy=100,tplrbsy=100," \
                    "plane_first=1"

void femu_test_multiplane_warnings(void *obj, void *data,
                                   QGuestAllocator *unused)
{
    g_autofree char *busy = femu_realize_stderr(
        FEMU_MP_BB ",pgs_per_blk=2,pls_per_lun=2,tplpbsy=100,tplrbsy=100");
    g_autofree char *one = femu_realize_stderr(
        FEMU_MP_BB ",pgs_per_blk=4,pls_per_lun=1,mp_program=1");
    g_autofree char *nossd = femu_realize_stderr(",pls_per_lun=2" FEMU_MP_ALL);
    g_autofree char *fdp = femu_realize_stderr_after(
        "-device femu-subsys,id=mpsub,nqn=mpsub,fdp=on,fdp.nruh=4",
        FEMU_MP_BB ",pgs_per_blk=2,blks_per_pl=25,pls_per_lun=2,subsys=mpsub"
        FEMU_MP_ALL);
    g_autofree char *full = femu_realize_stderr(
        FEMU_MP_BB ",pgs_per_blk=2,pls_per_lun=2" FEMU_MP_ALL);
    g_autofree char *mixed = femu_realize_stderr(
        ",femu_mode=1,devsz_mb=2,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
        "blks_per_pl=64,pls_per_lun=2,luns_per_ch=1,nchs=2,namespaces=2,"
        "namespace_modes=bbssd,,kvssd,plane_first=1");
    const char *prog = "femu: tplpbsy has no effect unless mp_program";
    const char *read = "femu: tplrbsy has no effect unless mp_read";
    const char *unsupported = "multi-plane program and read need bbssd";
    const char *names[] = { "mp_program", "mp_read", "tplpbsy", "tplrbsy",
                            "plane_first" };
    int i;

    g_assert_nonnull(strstr(busy, prog));
    g_assert_nonnull(strstr(busy, read));
    g_assert_null(strstr(busy, unsupported));
    g_assert_nonnull(strstr(one, "femu: mp_program has no effect"));
    g_assert_null(strstr(one, prog));
    for (i = 0; i < ARRAY_SIZE(names); i++) {
        g_autofree char *needle =
            g_strdup_printf("femu: %s has no effect; multi-plane", names[i]);

        g_assert_nonnull(strstr(nossd, needle));
        g_assert_nonnull(strstr(fdp, needle));
    }
    g_assert_null(strstr(full, "no effect"));
    g_assert_nonnull(strstr(mixed, "femu: plane_first has no effect on "
                                   "namespace 2; only bbssd and CSD"));
    g_assert_null(strstr(mixed, "namespace 1;"));
}
#define FEMU_ACL_EXCEEDED       0x103
#define FEMU_ID_ACL             258     /* Identify Controller byte offsets */

/* queue an entry without ringing, so several are fetched in one go */
static void femu_queue_only(FemuCtrlState *c, FemuQueue *q, NvmeCmd *cmd)
{
    cmd->cid = cpu_to_le16(c->cid++);
    qtest_memwrite(c->pdev->bus->qts,
                   q->sq_addr + q->sq_tail * sizeof(NvmeCmd), cmd,
                   sizeof(*cmd));
    q->sq_tail = (q->sq_tail + 1) % FEMU_QSIZE;
}

static void femu_queue_read(FemuCtrlState *c, FemuQueue *q, uint64_t buf)
{
    NvmeRwCmd rw;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(7);
    femu_queue_only(c, q, (NvmeCmd *)&rw);
}

/* a Zone Append of 4 KiB at @slba on namespace 1 */
static NvmeRwCmd femu_append_cmd(uint64_t slba, uint64_t buf)
{
    NvmeRwCmd rw = { 0 };

    rw.opcode = NVME_CMD_ZONE_APPEND;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(slba);
    rw.nlb = cpu_to_le16(7);
    return rw;
}

/*
 * io_trace gives a Zone Append the LBA where it landed, from CQE Dword 0
 * and 1, and the submitted SLBA when it failed. Every third write fails
 * (err_write_fail_ppm=333333), after the append took its place. The
 * zones are not zone 0, so a zero result cannot pass for a start. An
 * append that Abort ends before the fetch has no namespace, so its line
 * keeps an empty range. Each line must carry the queue, command ID and
 * full status of its command. The landed LBAs fit in 32 bits, so this
 * test cannot see a lost CQE Dword 1.
 */
void femu_test_io_trace_append(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-iotrace-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "trace.csv", NULL);
    g_autofree char *text = NULL;
    g_auto(GStrv) lines = NULL;
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=zt,addr=5,devsz_mb=32,"
        "femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,zns_num_plane=2,"
        "zns_num_blk=32,err_write_fail_ppm=333333,io_trace=%s", path);
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t page = guest_alloc(&qs->alloc, 4096);
    uint8_t report[192];
    uint64_t zsze, res[2];
    uint64_t want_slba[5];
    uint16_t sc[6], st[6], cids[6], cid;
    NvmeRwCmd rw;
    NvmeCmd abort = { 0 };
    int n = 0;

    femu_enable_csi(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    femu_zone_report(&c, page, report);
    zsze = ldq_le_p(report + 128 + 16);
    g_assert_cmpuint(zsze, >, 8);
    g_assert_cmpuint(ldq_le_p(report), >=, 4);     /* zones 1 to 3 exist */

    /* two appends land one after the other, the third fails */
    for (int i = 0; i < 3; i++) {
        rw = femu_append_cmd(zsze, buf);
        cids[i] = c.cid;
        sc[i] = femu_io(&c, (NvmeCmd *)&rw);
        st[i] = femu_io_status;
        if (i < 2) {
            res[i] = femu_last_res64(&c, &c.io);
        }
    }
    g_assert_cmphex(sc[0], ==, NVME_SUCCESS);
    g_assert_cmphex(sc[1], ==, NVME_SUCCESS);
    g_assert_cmphex(st[2], ==, NVME_WRITE_FAULT | NVME_DNR);
    g_assert_cmpuint(res[0], ==, zsze);
    g_assert_cmpuint(res[1], ==, zsze + 8);

    /* a full zone, and a submitted SLBA that is not a zone start */
    g_assert_cmphex(femu_zone_action(&c, 2 * zsze, NVME_ZONE_ACTION_FINISH),
                    ==, NVME_SUCCESS);
    rw = femu_append_cmd(2 * zsze, buf);
    cids[3] = c.cid;
    sc[3] = femu_io(&c, (NvmeCmd *)&rw);
    st[3] = femu_io_status;
    g_assert_cmphex(sc[3], ==, NVME_ZONE_FULL);
    rw = femu_append_cmd(3 * zsze + 8, buf);
    cids[4] = c.cid;
    sc[4] = femu_io(&c, (NvmeCmd *)&rw);
    st[4] = femu_io_status;
    g_assert_cmphex(st[4], ==, NVME_INVALID_FIELD | NVME_DNR);

    /* Abort ends a queued append before the fetch */
    femu_fetch_hold(qts, "zt", 1);
    rw = femu_append_cmd(3 * zsze, buf);
    femu_queue_only(&c, &c.io, (NvmeCmd *)&rw);
    cid = c.cid - 1;
    qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, c.io.qid),
                   c.io.sq_tail);
    abort.opcode = NVME_ADM_CMD_ABORT;
    abort.cdw10 = cpu_to_le32(((uint32_t)cid << 16) | c.io.qid);
    g_assert_cmphex(FEMU_SC(femu_admin(&c, &abort)), ==, NVME_SUCCESS);
    femu_fetch_hold(qts, "zt", 0);
    {
        uint16_t got;

        st[5] = femu_complete(&c, &c.io, &got, NULL);
        sc[5] = FEMU_SC(st[5]);
        g_assert_cmpint(got, ==, cid);
        cids[5] = cid;
    }
    g_assert_cmphex(sc[5], ==, FEMU_CMD_ABORT_REQ);

    guest_free(&qs->alloc, page);
    guest_free(&qs->alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev);
    qtest_qmp_send(qts, "{'execute':'quit'}");
    qtest_set_expected_status(qts, 0);
    qtest_wait_qemu(qts);
    qtest_pc_shutdown(qs);

    want_slba[0] = zsze;
    want_slba[1] = zsze + 8;
    want_slba[2] = zsze;
    want_slba[3] = 2 * zsze;
    want_slba[4] = 3 * zsze + 8;
    g_assert_true(g_file_get_contents(path, &text, NULL, NULL));
    lines = g_strsplit(text, "\n", 0);
    for (int i = 1; lines[i] && lines[i][0]; i++) {
        g_auto(GStrv) f = g_strsplit(lines[i], ",", 0);
        g_assert_cmpuint(g_strv_length(f), ==, 9);
        if (strcmp(f[5], "0x7d")) {
            continue;
        }
        g_test_message("io_trace: %s", lines[i]);
        g_assert_cmpint(n, <, 6);
        g_assert_cmpuint(g_ascii_strtoull(f[2], NULL, 10), ==, c.io.qid);
        g_assert_cmpuint(g_ascii_strtoull(f[3], NULL, 10), ==, cids[n]);
        g_assert_cmpstr(f[4], ==, "1");
        g_assert_cmphex(g_ascii_strtoull(f[8], NULL, 16), ==, st[n]);
        if (n < 5) {
            g_assert_cmpuint(g_ascii_strtoull(f[6], NULL, 10), ==,
                             want_slba[n]);
            g_assert_cmpstr(f[7], ==, "8");
        } else {
            g_assert_cmpstr(f[6], ==, "");
            g_assert_cmpstr(f[7], ==, "");
        }
        n++;
    }
    g_assert_cmpint(n, ==, 6);
    unlink(path);
    rmdir(dir);
}

/* the command in slot @slot of @q is still the one the host wrote */
static void femu_check_sqe(FemuCtrlState *c, FemuQueue *q, uint16_t slot,
                           uint8_t opcode, uint16_t cid)
{
    NvmeCmd back;

    qtest_memread(c->pdev->bus->qts, q->sq_addr + slot * sizeof(NvmeCmd),
                  &back, sizeof(back));
    g_assert_cmphex(back.opcode, ==, opcode);
    g_assert_cmpint(le16_to_cpu(back.cid), ==, cid);
}

/*
 * Abort (Base 2.3, 5.2.1) marks a queued command in the controller: the host's
 * submission queue is never written, and the command completes with Command
 * Abort Requested when fetched, without running. ACL + 2 Aborts and their
 * targets go into the admin queue under one doorbell, so all the Aborts are
 * outstanding together and one is refused with Abort Command Limit Exceeded,
 * while every target is still queued when the Abort naming it runs.
 */
void femu_test_abort(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint16_t abort_sc[FEMU_QSIZE], target_sc[FEMU_QSIZE];
    uint32_t ianp[FEMU_QSIZE];
    uint16_t first, start, cid, target, head;
    uint8_t phase;
    uint32_t result;
    uint64_t buf;
    NvmeCmd cmd;
    NvmeCqe cqe;
    int acl, nr, i, waited, aborted;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    acl = qtest_readb(qts, buf + FEMU_ID_ACL);
    nr = acl + 2;
    g_assert_cmpint(2 * nr, <, FEMU_QSIZE);

    start = c.admin.sq_tail;
    first = c.cid;
    for (i = 0; i < nr; i++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_ABORT;
        cmd.cdw10 = cpu_to_le32((uint32_t)(first + nr + i) << 16);
        femu_queue_only(&c, &c.admin, &cmd);
    }
    for (i = 0; i < nr; i++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
        cmd.cdw10 = cpu_to_le32(NVME_NUMBER_OF_QUEUES);
        femu_queue_only(&c, &c.admin, &cmd);
    }
    qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, 0), c.admin.sq_tail);

    for (i = 0; i < nr; i++) {
        abort_sc[i] = FEMU_SC(femu_complete(&c, &c.admin, &cid, &ianp[i]));
        g_assert_cmpint(cid, ==, first + i);
    }
    for (i = 0; i < nr; i++) {
        target_sc[i] = FEMU_SC(femu_complete(&c, &c.admin, &cid, NULL));
        g_assert_cmpint(cid, ==, first + nr + i);
    }

    /* the host's queue still holds exactly what the host wrote */
    for (i = 0; i < nr; i++) {
        femu_check_sqe(&c, &c.admin, (start + nr + i) % FEMU_QSIZE,
                       NVME_ADM_CMD_GET_FEATURES, first + nr + i);
    }

    /*
     * The first Abort ran with ACL + 1 more behind it, one more than the limit,
     * so it is refused and its target runs. The rest abort theirs at once.
     */
    g_assert_cmphex(abort_sc[0], ==, FEMU_ACL_EXCEEDED);
    g_assert_cmphex(target_sc[0], ==, NVME_SUCCESS);
    for (i = 1; i < nr; i++) {
        g_assert_cmphex(abort_sc[i], ==, NVME_SUCCESS);
        g_assert_cmpint(ianp[i] & 1, ==, 0);
        g_assert_cmphex(target_sc[i], ==, FEMU_CMD_ABORT_REQ);
    }

    /* one Abort at a time is never over the limit, however many are run */
    for (i = 0; i < nr; i++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_ABORT;
        cmd.cdw10 = cpu_to_le32((uint32_t)(c.cid + 1) << 16);
        femu_queue_only(&c, &c.admin, &cmd);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
        cmd.cdw10 = cpu_to_le32(NVME_NUMBER_OF_QUEUES);
        femu_queue_only(&c, &c.admin, &cmd);
        qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, 0),
                       c.admin.sq_tail);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, &result)),
                        ==, NVME_SUCCESS);
        g_assert_cmpint(result & 1, ==, 0);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                        FEMU_CMD_ABORT_REQ);
    }

    /*
     * An I/O queue. Its completion queue holds three entries, so once three
     * reads have completed the rest wait for room, each holding one of the
     * queue's requests, and when those run out the last reads stay queued.
     */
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

    first = c.cid;
    for (i = 0; i < FEMU_QSIZE - 1; i++) {
        femu_queue_read(&c, &c.io, buf);
    }
    qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, 1), c.io.sq_tail);
    for (waited = 0;; waited++) {
        qtest_memread(qts, c.io.cq_addr + (FEMU_SMALL_CQ - 2) * sizeof(cqe),
                      &cqe, sizeof(cqe));
        if (le16_to_cpu(cqe.status) & 1) {
            break;
        }
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }
    /* let the poller take every request it can */
    g_usleep(200 * 1000);
    for (i = 0; i < 6; i++) {
        femu_queue_read(&c, &c.io, buf);
    }
    qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, 1), c.io.sq_tail);
    g_usleep(200 * 1000);

    target = c.cid - 1;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_ABORT;
    cmd.cdw10 = cpu_to_le32(((uint32_t)target << 16) | c.io.qid);
    g_assert_cmphex(FEMU_SC(femu_admin_result(&c, &cmd, &result)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(result & 1, ==, 0);
    femu_check_sqe(&c, &c.io, (c.io.sq_tail + FEMU_QSIZE - 1) % FEMU_QSIZE,
                   NVME_CMD_READ, target);

    /* return the slots one at a time; only the target is aborted */
    head = 0;
    phase = 1;
    aborted = 0;
    for (i = 0; i < FEMU_QSIZE - 1 + 6; i++) {
        uint64_t slot = c.io.cq_addr + head * sizeof(cqe);

        for (waited = 0;; waited++) {
            qtest_memread(qts, slot, &cqe, sizeof(cqe));
            if ((le16_to_cpu(cqe.status) & 1) == phase) {
                break;
            }
            g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
            g_usleep(1000);
        }
        cid = le16_to_cpu(cqe.cid);
        g_assert_cmpint(cid, >=, first);
        g_assert_cmpint(cid, <=, target);
        if (cid == target) {
            g_assert_cmphex(FEMU_SC(le16_to_cpu(cqe.status) >> 1), ==,
                            FEMU_CMD_ABORT_REQ);
            aborted++;
        } else {
            g_assert_cmphex(le16_to_cpu(cqe.status) >> 1, ==, NVME_SUCCESS);
        }
        head = (head + 1) % FEMU_SMALL_CQ;
        if (head == 0) {
            phase ^= 1;
        }
        qpci_io_writel(c.pdev, c.bar, femu_cq_doorbell(&c, 1), head);
    }
    g_assert_cmpint(aborted, ==, 1);

    /* a command not queued cannot be aborted at once */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_ABORT;
    cmd.cdw10 = cpu_to_le32(((uint32_t)target << 16) | c.io.qid);
    g_assert_cmphex(FEMU_SC(femu_admin_result(&c, &cmd, &result)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(result & 1, ==, 1);

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}
#define FEMU_FID_SCOPE_ENDGRP   0x8

/*
 * With an endurance group the placement features are listed: FDP with
 * endurance group scope, FDP Events with none, as its scope (a reclaim unit
 * handle) has no bit. Without one, neither is.
 */
void femu_test_fid_effects_fdp(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint32_t fis[256];
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_get_log_csi(&c, FEMU_LOG_FID_EFFECTS, 0, buf,
                                     sizeof(fis), 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, fis, sizeof(fis));
    femu_check_fid_effects(&c, fis);
    g_assert_cmphex(le32_to_cpu(fis[FEMU_FEAT_FDP]), ==,
                    1 | FEMU_FID_SCOPE_ENDGRP << 20);
    g_assert_cmphex(le32_to_cpu(fis[FEMU_FEAT_FDP_EVENTS]), ==, 1);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * What a 2.x controller refuses (Base 2.3): a CC.AMS that CAP.AMS does not
 * offer, Identify CNS 00h for a Key Value namespace (Invalid I/O Command Set,
 * 5.2.13.2.1), a CSI-specific log page for a set the controller does not
 * have (I/O Command Set Not Supported, Figure 321), and the CSI-specific
 * namespace list for a set CC.CSS does not enable (5.2.13.2.7). A log page
 * of one command set answers only for that set, and with CC.CSS 000b the
 * logs ignore CDW14.CSI and serve NVM (Figure 205, 5.2.12.1.1).
 */
void femu_test_v2_refusals(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIDevice *pdev = &femu->dev;
    FemuCtrlState c = { .pdev = pdev, .alloc = alloc };
    uint32_t cc_nvm = (6 << 16) | (4 << 20) | 1;
    uint32_t cc_csi = cc_nvm | (FEMU_CC_CSS_CSI << 4);
    uint32_t csts = 0;
    uint64_t buf;
    int waited;

    /* round robin is the only arbitration offered */
    femu_queue_init(&c, &c.admin, 0);
    qpci_device_enable(pdev);
    c.bar = qpci_iomap(pdev, 0, NULL);
    qpci_io_writel(pdev, c.bar, 0x24, ((FEMU_QSIZE - 1) << 16) |
                   (FEMU_QSIZE - 1));
    qpci_io_writeq(pdev, c.bar, 0x28, c.admin.sq_addr);
    qpci_io_writeq(pdev, c.bar, 0x30, c.admin.cq_addr);
    qpci_io_writel(pdev, c.bar, 0x14, cc_csi | (1 << 11));
    for (waited = 0; waited < FEMU_POLL_LIMIT_MS; waited++) {
        csts = qpci_io_readl(pdev, c.bar, 0x1c);
        if (csts & (NVME_CSTS_READY | NVME_CSTS_FAILED)) {
            break;
        }
        g_usleep(1000);
    }
    g_assert_cmphex(csts & (NVME_CSTS_READY | NVME_CSTS_FAILED), ==,
                    NVME_CSTS_FAILED);
    femu_disable(&c);

    femu_queue_init(&c, &c.admin, 0);
    femu_enable_cc(&c, pdev, alloc, cc_csi);
    buf = guest_alloc(alloc, 4096);

    /* namespaces 1, 2 and 3 run NVM, Zoned and Key Value */
    g_assert_cmphex(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_identify(&c, 2, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_identify(&c, 3, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_INVALID_IOCS);
    g_assert_cmphex(femu_identify(&c, 3, FEMU_CNS_NS_CS_INDEP, 0, buf), ==,
                    NVME_SUCCESS);

    g_assert_cmphex(femu_get_log_csi(&c, FEMU_LOG_SUPPORTED, FEMU_CSI_KV,
                                     buf, 1024, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_get_log_csi(&c, FEMU_LOG_SUPPORTED, 0x3, buf, 1024,
                                     0), ==, NVME_IOCS_NOT_SUPPORTED);
    g_assert_cmphex(femu_get_log_csi(&c, 0x05, 0x3, buf, 4096, 0), ==,
                    NVME_IOCS_NOT_SUPPORTED);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CS_NS_ACTIVE_LIST,
                                  (uint32_t)FEMU_CSI_KV << 24, buf), ==,
                    NVME_SUCCESS);
    /* the Changed Zone List is a zoned page; namespace 2 is zoned */
    g_assert_cmphex(femu_log_cmd(&c, 2, 0xbf, (uint32_t)NVME_CSI_ZONED << 24,
                                 buf, 512), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_log_cmd(&c, 2, 0xbf, (uint32_t)NVME_CSI_NVM << 24,
                                 buf, 512), ==, NVME_INVALID_LOG_ID);
    g_assert_cmphex(femu_log_cmd(&c, 2, 0xbf, 0x3 << 24, buf, 512), ==,
                    NVME_IOCS_NOT_SUPPORTED);
    g_assert_cmphex(femu_get_log_csi(&c, FEMU_LOG_SUPPORTED, NVME_CSI_ZONED,
                                     buf, 1024, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(c.pdev->bus->qts, buf + 4 * 0xbf) & 1, ==, 1);
    femu_disable(&c);

    /* with CC.CSS 000b only the NVM Command Set is enabled */
    femu_queue_init(&c, &c.admin, 0);
    femu_enable_cc(&c, pdev, alloc, cc_nvm);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CS_NS_ACTIVE_LIST,
                                  (uint32_t)FEMU_CSI_KV << 24, buf), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CS_NS_ACTIVE_LIST,
                                  (uint32_t)NVME_CSI_NVM << 24, buf), ==,
                    NVME_SUCCESS);
    /* the allocated list (1Ah) asks only that the set be supported */
    g_assert_cmphex(femu_identify(&c, 0, 0x1a, (uint32_t)FEMU_CSI_KV << 24,
                                  buf), ==, NVME_SUCCESS);
    /* the logs read NVM whatever CDW14.CSI names */
    g_assert_cmphex(femu_log_cmd(&c, 2, 0xbf, (uint32_t)NVME_CSI_ZONED << 24,
                                 buf, 512), ==, NVME_INVALID_LOG_ID);
    g_assert_cmphex(femu_get_log_csi(&c, FEMU_LOG_SUPPORTED, NVME_CSI_ZONED,
                                     buf, 1024, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(c.pdev->bus->qts, buf + 4 * 0xbf), ==, 0);
    g_assert_cmphex(qtest_readl(c.pdev->bus->qts, buf + 4 * 0x02) & 1, ==, 1);

    /* CNS 1Fh: CNS 08h for an allocated NSID, never the broadcast one */
    qtest_memset(c.pdev->bus->qts, buf, 0, 4096);
    g_assert_cmphex(femu_identify(&c, 3, 0x1f, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(c.pdev->bus->qts, buf + 14), ==, 0x1);
    g_assert_cmphex(femu_identify(&c, 0xffffffff, 0x1f, 0, buf), ==,
                    NVME_INVALID_NSID);
    g_assert_cmphex(femu_identify(&c, 0, 0x1f, 0, buf), ==,
                    NVME_INVALID_NSID);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * A subsystem has one endurance group, which log 09h reports whether or not
 * FDP is on: Identify Controller and every namespace have to say so as well,
 * a Key Value namespace in its own Identify structure too (KV 1.3, Figure 41).
 * FDP is fixed at realize, so with it off the controller has no FDP
 * capability: CTRATT.FDPS is clear, and the placement pages, features and
 * I/O Management are neither listed nor answered.
 */
void femu_test_endgrp_reported(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    NvmeIdCtrl id;
    NvmeIdNs ns;
    NvmeCmd iom;
    uint32_t result;
    uint8_t indep[4096];

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, &id, sizeof(id));
    g_assert_cmphex(le32_to_cpu(id.ctratt) & NVME_CTRATT_ENDGRPS, ==,
                    NVME_CTRATT_ENDGRPS);
    g_assert_cmphex(le32_to_cpu(id.ctratt) & NVME_CTRATT_FDPS, ==, 0);
    g_assert_cmpuint(le16_to_cpu(id.endgidmax), ==, 1);
    g_assert_cmphex(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, &ns, sizeof(ns));
    g_assert_cmpuint(le16_to_cpu(ns.endgid), ==, 1);
    for (uint32_t nsid = 1; nsid <= 2; nsid++) {
        g_assert_cmphex(femu_identify(&c, nsid, FEMU_CNS_NS_CS_INDEP, 0, buf),
                        ==, NVME_SUCCESS);
        qtest_memread(qts, buf, indep, sizeof(indep));
        g_assert_cmpuint(indep[12] | indep[13] << 8, ==, 1);
    }
    g_assert_cmphex(femu_identify(&c, 2, NVME_ID_CNS_CS_NS,
                                  (uint32_t)FEMU_CSI_KV << 24, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf + 46), ==, 1);

    /* Endurance Group List: identifiers at least CDW11 bits 15:0 */
    for (uint32_t min = 0; min <= 2; min++) {
        qtest_memset(qts, buf, 0xa5, 4096);
        g_assert_cmphex(femu_identify(&c, 0, FEMU_CNS_ENDGRP_LIST, min, buf),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readw(qts, buf), ==, min <= 1 ? 1 : 0);
        g_assert_cmpuint(qtest_readw(qts, buf + 2), ==, min <= 1 ? 1 : 0);
        g_assert_cmpuint(qtest_readw(qts, buf + 4), ==, 0);
        g_assert_cmpuint(qtest_readw(qts, buf + 4094), ==, 0);
    }
    g_assert_cmphex(femu_identify(&c, 0, FEMU_CNS_ENDGRP_LIST, 0xffff, buf),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf), ==, 0);

    g_assert_cmphex(femu_endgrp_log(&c, FEMU_LOG_SUPPORTED, 0, buf, 1024), ==,
                    NVME_SUCCESS);
    for (uint32_t lid = 0x20; lid <= 0x23; lid++) {
        g_assert_cmphex(qtest_readl(qts, buf + 4 * lid), ==, 0);
        g_assert_cmphex(femu_endgrp_log(&c, lid, 0, buf, 64), ==,
                        NVME_INVALID_LOG_ID);
    }
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, NVME_FDP_MODE,
                            NVME_GETFEAT_SELECT_CURRENT, 0, 1, &result)),
                    ==, NVME_INVALID_FIELD);
    femu_create_io_queues(&c);
    for (uint32_t nsid = 1; nsid <= 2; nsid++) {
        memset(&iom, 0, sizeof(iom));
        iom.opcode = FEMU_CMD_IO_MGMT_RECV;
        iom.nsid = cpu_to_le32(nsid);
        iom.dptr.prp1 = cpu_to_le64(buf);
        g_assert_cmphex(FEMU_SC(femu_io(&c, &iom)), ==, NVME_INVALID_OPCODE);
        iom.opcode = FEMU_CMD_IO_MGMT_SEND;
        g_assert_cmphex(FEMU_SC(femu_io(&c, &iom)), ==, NVME_INVALID_OPCODE);
    }

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

#define FEMU_LOG_ROTATIONAL     0x16
#define FEMU_FEAT_SPINUP        0x1a
#define FEMU_RMEDIA             (1 << 4)
#define FEMU_VWCNP              (1 << 5)

/*
 * rotational on a femu-subsys (Base 2.1, 8.1.23). @data "on": endurance
 * group 1 is rotational media. Its namespace sets NSFEAT.RMEDIA in CNS 08h
 * and 1Fh next to VWCNP, log 09h sets EGRMEDIA, log 16h reports one
 * actuator, one spinup and one load, LID 00h lists 16h with LSUPP only, and
 * Spinup Control (FID 1Ah) is supported with NVM subsystem scope, fixed at
 * zero. @data "on-vwc": the same with a write cache, so VWCNP is clear.
 * @data "off": a subsystem without the property has none of that.
 * Every buffer is poisoned first, so a missing transfer cannot pass.
 */
void femu_test_rotational(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    bool on = g_str_has_prefix(data, "on");
    bool vwc = g_str_has_suffix(data, "vwc");
    uint8_t log[512], indep[4096];
    uint32_t result;
    uint64_t buf;
    NvmeIdCtrl id;
    NvmeIdNs ns;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, &id, sizeof(id));
    g_assert_cmphex(le32_to_cpu(id.ctratt) & NVME_CTRATT_ENDGRPS, ==,
                    NVME_CTRATT_ENDGRPS);
    g_assert_cmpuint(le16_to_cpu(id.endgidmax), ==, 1);
    g_assert_cmphex(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, &ns, sizeof(ns));
    g_assert_cmpuint(le16_to_cpu(ns.endgid), ==, 1);
    for (uint32_t cns = FEMU_CNS_NS_CS_INDEP; cns <= 0x1f; cns += 0x17) {
        qtest_memset(qts, buf, on ? 0x00 : 0xff, 4096);
        g_assert_cmphex(femu_identify(&c, 1, cns, 0, buf), ==, NVME_SUCCESS);
        qtest_memread(qts, buf, indep, sizeof(indep));
        g_assert_cmphex(indep[0] & FEMU_RMEDIA, ==, on ? FEMU_RMEDIA : 0);
        g_assert_cmphex(indep[0] & FEMU_VWCNP, ==, vwc ? 0 : FEMU_VWCNP);
        g_assert_cmpuint(indep[12] | indep[13] << 8, ==, 1);
    }

    qtest_memset(qts, buf, 0xa5, 4096);
    g_assert_cmphex(femu_endgrp_log(&c, FEMU_LOG_SUPPORTED, 0, buf, 1024), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * FEMU_LOG_ROTATIONAL), ==,
                    on ? 1 : 0);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * NVME_LOG_ENDGRP), ==, 1);

    qtest_memset(qts, buf, 0xa5, 4096);
    g_assert_cmphex(femu_endgrp_log(&c, NVME_LOG_ENDGRP, 0, buf, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 1), ==, on ? 1 : 0);
    g_assert_cmphex(qtest_readb(qts, buf + 2), ==, 0);

    qtest_memset(qts, buf, 0xa5, 4096);
    g_assert_cmphex(femu_endgrp_log(&c, FEMU_LOG_FID_EFFECTS, 0, buf, 1024),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * FEMU_FEAT_SPINUP), ==,
                    on ? 1 | 1u << 25 : 0);

    if (!on) {
        g_assert_cmphex(femu_endgrp_log(&c, FEMU_LOG_ROTATIONAL, 0, buf, 512),
                        ==, NVME_INVALID_LOG_ID);
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FEAT_SPINUP,
                                NVME_GETFEAT_SELECT_CURRENT, 0, 0, &result)),
                        ==, NVME_INVALID_FIELD);
        for (int sv = 0; sv <= 1; sv++) {
            g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FEAT_SPINUP, sv,
                                                     0, 0, NULL)), ==,
                            NVME_INVALID_FIELD);
        }
        goto out;
    }

    /* log 16h, twice: the counters do not move between reads */
    for (int i = 0; i < 2; i++) {
        qtest_memset(qts, buf, 0xa5, 4096);
        g_assert_cmphex(femu_endgrp_log(&c, FEMU_LOG_ROTATIONAL, 0, buf, 512),
                        ==, NVME_SUCCESS);
        qtest_memread(qts, buf, log, sizeof(log));
        g_assert_cmpuint(lduw_le_p(&log[0]), ==, 1);    /* ENDGID */
        g_assert_cmpuint(lduw_le_p(&log[2]), ==, 1);    /* NUMA */
        g_assert_cmpuint(lduw_le_p(&log[4]), ==, 0);    /* NRS */
        g_assert_cmpuint(ldl_le_p(&log[8]), ==, 1);     /* SPINC */
        g_assert_cmpuint(ldl_le_p(&log[12]), ==, 0);    /* FSPINC */
        g_assert_cmpuint(ldl_le_p(&log[16]), ==, 1);    /* LDC */
        g_assert_cmpuint(ldl_le_p(&log[20]), ==, 0);    /* FLDC */
        g_assert_cmpuint(log[6] | log[7], ==, 0);
        for (int b = 24; b < sizeof(log); b++) {
            g_assert_cmpuint(log[b], ==, 0);
        }
    }
    /* an offset read, and a group that does not exist */
    qtest_memset(qts, buf, 0xa5, 4096);
    g_assert_cmphex(femu_endgrp_log(&c, FEMU_LOG_ROTATIONAL, 16, buf, 4), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 1);
    {
        NvmeCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
        cmd.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(FEMU_LOG_ROTATIONAL | (127 << 16));
        cmd.cdw11 = cpu_to_le32(2 << 16);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==,
                        NVME_INVALID_FIELD);
    }

    /* Spinup Control: fixed off, not changeable, not saveable */
    for (uint8_t sel = 0; sel <= 3; sel++) {
        result = 0xdeadbeef;
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FEAT_SPINUP, sel,
                                                 0, 0, &result)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(result, ==, 0);
    }
    for (uint32_t sce = 0; sce <= 1; sce++) {
        g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FEAT_SPINUP, false,
                                                 0, sce, NULL)), ==,
                        NVME_FEAT_NOT_CHANGEABLE);
    }
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FEAT_SPINUP, true, 0, 0,
                                             NULL)), ==,
                    NVME_FID_NOT_SAVEABLE);

out:
    guest_free(alloc, buf);
    femu_disable(&c);
}

static const uint8_t femu_ocp_uuid[16] = {
    0xc1, 0x94, 0xd5, 0x5b, 0xe0, 0x94, 0x47, 0x94,
    0xa2, 0x1d, 0x29, 0x99, 0x8f, 0x56, 0xbe, 0x6f,
};
static const uint8_t femu_femu_uuid[16] = {
    0x2f, 0xf9, 0x29, 0x65, 0x47, 0xbe, 0x4c, 0xe0,
    0x92, 0x3d, 0x64, 0x9d, 0x30, 0x07, 0x92, 0x03,
};
static const uint8_t femu_ocp_c0_guid[16] = {
    0xc5, 0xaf, 0x10, 0x28, 0xea, 0xbf, 0xf2, 0xa4,
    0x9c, 0x4f, 0x6f, 0x7c, 0xc9, 0x14, 0xd5, 0xaf,
};
static const uint8_t femu_ocp_c1_guid[16] = {
    0x44, 0xd9, 0x31, 0x21, 0xfe, 0x30, 0x34, 0xae,
    0xab, 0x4d, 0xfd, 0x3d, 0xba, 0x83, 0x19, 0x5a,
};

/*
 * Event Injection (Feature C0h) through the OCP UUID index; @buf is the
 * 4 KiB data buffer of both Set and Get.
 */
static uint16_t femu_inj(FemuCtrlState *c, bool set, uint8_t sel_or_sv,
                         uint32_t dw11, uint64_t buf, uint32_t *result)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = set ? NVME_ADM_CMD_SET_FEATURES : NVME_ADM_CMD_GET_FEATURES;
    cmd.cdw10 = cpu_to_le32(0xc0 | (set ? (uint32_t)sel_or_sv << 31 :
                                          (uint32_t)sel_or_sv << 8));
    cmd.cdw11 = cpu_to_le32(dw11);
    cmd.cdw14 = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    return FEMU_SC(femu_admin_result(c, &cmd, result));
}

/* one Event Injection entry of @type at @buf, the rest of 4 KiB zero */
static void femu_inj_entry(QTestState *qts, uint64_t buf, uint16_t type,
                           uint16_t nrtde)
{
    uint8_t e[32] = { 0x3 };

    stw_le_p(e + 2, type);
    stw_le_p(e + 4, nrtde);
    qtest_memset(qts, buf, 0, 4096);
    qtest_memwrite(qts, buf, e, sizeof(e));
}

/* read page @lpn of femu_test_rain_inject(): each page has its own byte */
static void femu_rain_read1(FemuCtrlState *c, uint64_t buf, int lpn)
{
    g_assert_cmphex(FEMU_SC(femu_rw(c, NVME_CMD_READ, lpn * 8, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(c->pdev->bus->qts, buf), ==, 0x40 + lpn);
    g_assert_cmphex(qtest_readb(c->pdev->bus->qts, buf + 4095), ==,
                    0x40 + lpn);
}

/* read the 24 pages of femu_test_rain_inject() */
static void femu_rain_inject_reads(FemuCtrlState *c, uint64_t buf)
{
    for (int i = 0; i < 24; i++) {
        femu_rain_read1(c, buf, i);
    }
}

/* degraded reads and media reads (x-ftl-trace field 6) so far */
static void femu_rain_counts(QTestState *qts, uint64_t *deg, uint64_t *rd)
{
    uint64_t parity;
    double waf;

    femu_parity_counters(qts, &parity, deg, &waf);
    *rd = femu_ftl_trace_id(qts, "gc-test", 6);
}

/*
 * Read page @lpn and check what it cost: @deg degraded reads and @rd
 * media reads.
 */
static void femu_rain_read_cost(FemuCtrlState *c, uint64_t buf, int lpn,
                                uint64_t deg, uint64_t rd)
{
    QTestState *qts = c->pdev->bus->qts;
    uint64_t d0, d1, r0, r1;

    femu_rain_counts(qts, &d0, &r0);
    femu_rain_read1(c, buf, lpn);
    femu_rain_counts(qts, &d1, &r1);
    g_assert_cmpuint(d1 - d0, ==, deg);
    g_assert_cmpuint(r1 - r0, ==, rd);
}

/*
 * OCP event 0016h with rain_parity: inject_die goes offline for reads
 * only, and each live stripe must keep one lost member at most. Four
 * dies (two channels of two LUNs), 8-page blocks. A line holds 24 data
 * pages, so 24 writes fill one line and every stripe has its parity on
 * NAND. Page 2 is on die 1 (channel 0, LUN 1), page 1 on die 2. @data:
 *   "base":    accepted at once; every page reads back; the 6 pages of
 *              die 1 each read the 3 other dies (36 media reads); page 2
 *              costs a reconstruction, page 1 does not; log C0h counts
 *              each XOR; x-rain-fail of die 3 is refused; NUME 0 ends the
 *              degraded reads, and then die 3 can fail
 *   "pending": NRTDE 3: the die goes offline when the third read (page 2)
 *              completes, so 5 reads are degraded, not 6; x-rain-fail of
 *              die 3 is refused before and after, until NUME 0
 *   "open":    inject_die=0 after one page: the stripe is open and its
 *              parity is in controller RAM, so page 0 reads no NAND; after
 *              page 1 is written, page 0 reads it
 *   "old":     die 0 fails first and its old lines keep their data: the
 *              event is refused (Invalid Field)
 *   "same":    die 1 fails first: the event on the same die is accepted
 *   "trim":    die 0 fails, then one LBA of each page is deallocated; the
 *              pages stay mapped on the old lines, so the event is refused
 */
void femu_test_rain_inject(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *kind = data;
    bool open = !strcmp(kind, "open");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t ibuf = guest_alloc(alloc, 4096);
    uint64_t d0, d1, r0, r1, x0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (int i = 0; i < (open ? 1 : 24); i++) {
        qtest_memset(qts, buf, 0x40 + i, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    if (!strcmp(kind, "old") || !strcmp(kind, "trim")) {
        g_assert_true(femu_rain_fail(qts, 0));
    } else if (!strcmp(kind, "same")) {
        g_assert_true(femu_rain_fail(qts, 1));
    }
    if (!strcmp(kind, "trim")) {
        for (int i = 0; i < 24; i++) {
            g_assert_cmphex(femu_dealloc_lba(&c, i * 8 + 1, ibuf), ==,
                            NVME_SUCCESS);
        }
    }
    femu_inj_entry(qts, ibuf, 0x0016, !strcmp(kind, "pending") ? 3 : 0);
    if (!strcmp(kind, "old") || !strcmp(kind, "trim")) {
        g_assert_cmphex(femu_inj(&c, true, 0, 1, ibuf, NULL), ==,
                        NVME_INVALID_FIELD);
        goto out;
    }
    g_assert_cmphex(femu_inj(&c, true, 0, 1, ibuf, NULL), ==, NVME_SUCCESS);
    if (!strcmp(kind, "same")) {
        femu_rain_inject_reads(&c, buf);
        goto out;
    }
    if (open) {
        /* no other member and no parity on NAND yet */
        femu_rain_read_cost(&c, buf, 0, 1, 0);
        qtest_memset(qts, buf, 0x41, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 8, buf)), ==,
                        NVME_SUCCESS);
        femu_rain_read_cost(&c, buf, 0, 1, 1);
        femu_rain_read_cost(&c, buf, 1, 0, 1);
        goto out;
    }
    g_assert_false(femu_rain_fail(qts, 3));
    x0 = femu_ocp_c0h_field(&c, buf, 48);
    femu_rain_counts(qts, &d0, &r0);
    femu_rain_inject_reads(&c, buf);
    femu_rain_counts(qts, &d1, &r1);
    g_test_message("%s: %" PRIu64 " degraded reads, %" PRIu64 " media reads",
                   kind, d1 - d0, r1 - r0);
    if (!strcmp(kind, "base")) {
        /* 18 pages read once, the 6 of die 1 read the other 3 dies */
        g_assert_cmpuint(d1 - d0, ==, 6);
        g_assert_cmpuint(r1 - r0, ==, 36);
    } else {
        /* pages 0 to 2 read before the die went offline */
        g_assert_cmpuint(d1 - d0, ==, 5);
        g_assert_cmpuint(r1 - r0, ==, 34);
    }
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 48) - x0, ==, d1 - d0);
    femu_rain_read_cost(&c, buf, 2, 1, 3);
    femu_rain_read_cost(&c, buf, 1, 0, 1);
    g_assert_false(femu_rain_fail(qts, 3));
    g_assert_cmphex(femu_inj(&c, true, 0, 0, ibuf, NULL), ==, NVME_SUCCESS);
    femu_rain_counts(qts, &d0, &r0);
    femu_rain_inject_reads(&c, buf);
    femu_rain_counts(qts, &d1, &r1);
    g_assert_cmpuint(d1, ==, d0);
    g_assert_cmpuint(r1 - r0, ==, 24);
    femu_rain_read_cost(&c, buf, 2, 0, 1);
    g_assert_true(femu_rain_fail(qts, 3));
out:
    femu_disable(&c);
    guest_free(alloc, ibuf);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* query-femu end-of-life state of gc-test and its reserve lines */
static void femu_rain_ro_eol(QTestState *qts, bool *ro, uint64_t *cap,
                             uint64_t *pages, uint64_t *reqs,
                             uint64_t *reserve)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "", &rsp);
    QDict *eol = qdict_get_qdict(ns, "end-of-life");

    g_assert_nonnull(eol);
    *ro = qdict_get_bool(eol, "read-only");
    *cap = qdict_get_int(eol, "credit-pages");
    *pages = qdict_get_int(eol, "held-pages");
    *reqs = qdict_get_int(eol, "held-requests");
    *reserve = qdict_get_int(qdict_get_qdict(ns, "line-counts"), "reserve");
    qobject_unref(rsp);
}

/* free lines of gc-test */
static uint64_t femu_rain_ro_free(QTestState *qts)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "", &rsp);
    uint64_t n = qdict_get_int(qdict_get_qdict(ns, "line-counts"), "free");

    qobject_unref(rsp);
    return n;
}

/*
 * Write @npages 4 KiB pages from @page, each from @data, and do not wait for
 * the completion. Returns the command identifier.
 */
static uint16_t femu_rain_ro_submit(FemuCtrlState *c, uint64_t page,
                                    uint32_t npages, uint64_t data,
                                    uint64_t list)
{
    NvmeRwCmd rw;
    uint16_t cid = c->cid;

    for (uint32_t i = 0; i + 1 < npages; i++) {
        qtest_writeq(c->pdev->bus->qts, list + i * 8, data);
    }
    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(data);
    rw.dptr.prp2 = cpu_to_le64(npages > 2 ? list : npages == 2 ? data : 0);
    rw.slba = cpu_to_le64(page * 8);
    rw.nlb = cpu_to_le16(npages * 8 - 1);
    femu_submit(c, &c->io, (NvmeCmd *)&rw);
    return cid;
}

/*
 * rain_read_only, 4 dies (2 channels, 2 LUNs), one plane, 8-page blocks:
 * a line holds 24 data pages, 16 after one failure, 8 after two. mdts=4
 * (64 KiB) costs 17 pages a write, so the reserve is 3 lines of 8 pages
 * (a line of two dies) and the credit cap 24. Usable lines leave out the
 * forced GC lines, the open line and the reserve. @data:
 *   "base":  1 MiB (256 pages), 44 lines, high 78 (9 forced): 31 usable.
 *            Die 1 fails: writable, spare 100 * 240 / 488 = 49 %; the
 *            rebuild moves the old lines. Die 0 fails: cap 8 * 31 = 248 is
 *            below 256, so read-only: Critical Warning 0Dh, spare 0, a write
 *            fails with Write to Read Only Media, every page reads back
 *   "off":   as "base" with rain_read_only=off and 41 lines (31 usable, no
 *            reserve): the second failure is refused, the media stays
 *            writable
 *   "zero":  as "base" with high 80 (8 forced): 32 usable; the second
 *            failure leaves cap 256, equal to the namespace: spare 0, so
 *            read-only
 *   "round": 16 MiB (4096 pages), 263 lines, high 99: 257 usable; the
 *            first failure leaves cap 4112 but spare 100 * 16 / 2072 = 0 %:
 *            read-only
 *   "gc":    2 MiB (512 pages), 44 lines, high 100: no forced GC line, so
 *            the first failure has no room for GC while the spare would be
 *            100 * 128 / 448 = 28 %. On the empty device it goes read-only
 *            with spare 0; die 3 then fails only because the media is
 *            read-only; die 1 again is accepted
 *   "held":  as "gc", with overwrites until at most one free line is left.
 *            Two writes (17 and 6 credits) wait in the held FTL when die 1
 *            fails: read-only, still 23 pages held. Let go, both complete,
 *            21 host pages program, and the data reads back
 */
void femu_test_rain_ro(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *kind = data;
    bool off = !strcmp(kind, "off");
    bool second = off || !strcmp(kind, "base") || !strcmp(kind, "zero");
    bool held = !strcmp(kind, "held");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t list2 = guest_alloc(alloc, 4096);
    uint64_t nfail, left, moved, cap, pages, reqs, reserve, nsze;
    uint64_t mapped, lost, orphans, host0;
    uint8_t cw;
    bool ro;
    int w = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_identify_ns(&c, &nsze, &c.lba_size);
    g_assert_cmpint(c.lba_size, ==, 512);
    if (!off) {
        femu_rain_ro_eol(qts, &ro, &cap, &pages, &reqs, &reserve);
        g_assert_false(ro);
        g_assert_cmpuint(reserve, ==, 3);
        g_assert_cmpuint(cap, ==, 24);
    }
    if (second) {
        for (int l = 0; l < 40; l++) {
            qtest_memset(qts, buf, 0x80 | l, 4096);
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, l * 8, buf)),
                            ==, NVME_SUCCESS);
        }
        g_assert_true(femu_rain_fail(qts, 1));
        g_assert_cmpuint(femu_rain_spare(&c, buf, &cw), ==, off ? 49 :
                         !strcmp(kind, "zero") ? 50 : 49);
        g_assert_cmphex(cw & 0x0d, ==, 0x04);
        qtest_memset(qts, buf, 0x11, 4096);
        femu_rain_check(qts, &nfail, &left, &moved);
        while (left && w < 20) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                            (100 + w) * 8, buf)), ==,
                            NVME_SUCCESS);
            w++;
            femu_rain_check(qts, &nfail, &left, &moved);
        }
        g_assert_cmpuint(left, ==, 0);
        if (off) {
            g_assert_false(femu_rain_fail(qts, 0));
            femu_rain_check(qts, &nfail, &left, &moved);
            g_assert_cmpuint(nfail, ==, 1);
            g_assert_cmpuint(femu_rain_spare(&c, buf, &cw), ==, 49);
            g_assert_cmphex(cw & 0x08, ==, 0);
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 200 * 8,
                                            buf)), ==, NVME_SUCCESS);
            goto out;
        }
        g_assert_true(femu_rain_fail(qts, 0));
    } else if (held) {
        /* fill the namespace, then overwrite until the free lines run out */
        qtest_memset(qts, buf, 0x33, 4096);
        for (int p = 0; p < 512; p += 16) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, p, 16, buf, list)),
                            ==, NVME_SUCCESS);
        }
        for (w = 0; w < 400 && femu_rain_ro_free(qts) > 1; w++) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (w * 16) % 512, 16,
                                                     buf, list)), ==,
                            NVME_SUCCESS);
        }
        g_assert_cmpuint(femu_rain_ro_free(qts), <=, 1);
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, 512);
        /* field 3: NAND programs of host pages, not host accounting */
        host0 = femu_rain_trace(qts, 3);
        /* 16 pages cost 17 credits, 5 pages cost 6 */
        femu_zns_ftl_hold(qts, true);
        qtest_memset(qts, buf, 0x5c, 4096);
        femu_rain_ro_submit(&c, 0, 16, buf, list);
        femu_rain_ro_submit(&c, 32, 5, buf, list2);
        for (w = 0; w < 2000; w++) {
            femu_rain_ro_eol(qts, &ro, &cap, &pages, &reqs, &reserve);
            if (reqs == 2) {
                break;
            }
            g_usleep(1000);
        }
        g_assert_cmpuint(reqs, ==, 2);
        g_assert_cmpuint(pages, ==, 23);
        g_assert_true(femu_rain_fail(qts, 1));
        femu_rain_ro_eol(qts, &ro, &cap, &pages, &reqs, &reserve);
        g_assert_true(ro);
        g_assert_cmpuint(pages, ==, 23);
        femu_zns_ftl_hold(qts, false);
        for (int i = 0; i < 2; i++) {
            uint16_t cid;

            g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &cid, NULL)),
                            ==, NVME_SUCCESS);
        }
        g_assert_cmpuint(femu_rain_trace(qts, 3) - host0, ==, 21);
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, 512);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
        femu_rain_ro_eol(qts, &ro, &cap, &pages, &reqs, &reserve);
        g_assert_cmpuint(reqs, ==, 0);
        g_assert_cmpuint(pages, ==, 0);
        for (int p = 0; p < 37; p++) {
            g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, p * 8, buf)),
                            ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, buf + 4095), ==,
                            p < 16 || (p >= 32 && p < 37) ? 0x5c : 0x33);
        }
    } else {
        /* "round" and "gc": the first failure, on an empty device */
        g_assert_true(femu_rain_fail(qts, 1));
    }

    femu_rain_ro_eol(qts, &ro, &cap, &pages, &reqs, &reserve);
    g_assert_true(ro);
    g_assert_cmpuint(femu_rain_spare(&c, buf, &cw), ==, 0);
    g_assert_cmphex(cw, ==, 0x0d);
    qtest_memset(qts, buf, 0x77, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 10 * 8, buf)), ==,
                    NVME_WRITE_TO_RO);
    if (second) {
        for (int l = 0; l < 40; l++) {
            g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l * 8, buf)),
                            ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, buf), ==, 0x80 | l);
            g_assert_cmphex(qtest_readb(qts, buf + 4095), ==, 0x80 | l);
        }
    }
    if (!strcmp(kind, "gc")) {
        /* three members and no old data: only read-only refuses die 3 */
        g_assert_false(femu_rain_fail(qts, 3));
        femu_rain_check(qts, &nfail, &left, &moved);
        g_assert_cmpuint(nfail, ==, 1);
        g_assert_true(femu_rain_fail(qts, 1));
    }
out:
    femu_disable(&c);
    guest_free(alloc, list2);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* the mapping of LPN @lpn of device gc-test (x-ftl-probe) */
static char *femu_rain_probe(QTestState *qts, uint64_t lpn)
{
    g_autofree char *v = g_strdup_printf("%" PRIu64, lpn);
    QDict *rsp;
    char *s;

    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/gc-test',"
                             "'property':'x-ftl-probe','value':%s}}", v);
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-test',"
                    "'property':'x-ftl-probe'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    s = g_strdup(qdict_get_str(rsp, "return"));
    qobject_unref(rsp);
    return s;
}

/* query-femu lost-pages and lost-blocks */
static void femu_rain_lost(QTestState *qts, uint64_t *pages, uint64_t *blocks)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "", &rsp);
    QDict *ctr = qdict_get_qdict(ns, "counters");

    *pages = qdict_get_int(ctr, "lost-pages");
    *blocks = qdict_get_int(ctr, "lost-blocks");
    qobject_unref(rsp);
}

/* SMART Media and Data Integrity Errors */
static uint64_t femu_rain_media(FemuCtrlState *c, uint64_t log)
{
    g_assert_cmphex(FEMU_SC(femu_get_log(c, NVME_LOG_SMART_INFO, log, 512,
                                         0)), ==, NVME_SUCCESS);
    return qtest_readq(c->pdev->bus->qts, log + 160);
}

/* Get LBA Status 10h of namespace 1: blocks in 001b runs and in 011b runs */
static void femu_rain_gls(FemuCtrlState *c, uint64_t buf, uint64_t *lost,
                          uint64_t *wu)
{
    QTestState *qts = c->pdev->bus->qts;
    uint32_t nlsd;

    g_assert_cmphex(femu_get_lba_status(c, buf, 0, 1023, 0x10, 0), ==,
                    NVME_SUCCESS);
    nlsd = qtest_readl(qts, buf);
    g_assert_cmphex(qtest_readb(qts, buf + 4), ==, 0x2);
    *lost = *wu = 0;
    for (uint32_t i = 0; i < nlsd; i++) {
        uint64_t d = buf + 8 + 16 * (uint64_t)i;
        uint64_t nb = (uint64_t)qtest_readl(qts, d + 8) + 1;
        uint8_t st = qtest_readb(qts, d + 13);

        g_assert_true(st == 1 || st == 3);
        *(st == 1 ? lost : wu) += nb;
    }
}

/* a Read of one 512-byte block */
static uint16_t femu_rain_read_blk(FemuCtrlState *c, uint64_t slba,
                                   uint64_t buf)
{
    NvmeRwCmd rw = { 0 };

    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.slba = cpu_to_le64(slba);
    rw.dptr.prp1 = cpu_to_le64(buf);
    return femu_io(c, (NvmeCmd *)&rw);
}

/* Dataset Management deallocate of @nlb blocks at @slba */
static void femu_rain_trim(FemuCtrlState *c, uint64_t buf, uint64_t slba,
                           uint32_t nlb)
{
    uint8_t range[16] = { 0 };
    NvmeCmd cmd = { 0 };

    stl_le_p(range + 4, nlb);
    stq_le_p(range + 8, slba);
    qtest_memwrite(c->pdev->bus->qts, buf, range, sizeof(range));
    cmd.opcode = NVME_CMD_DSM;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw11 = cpu_to_le32(FEMU_DSM_AD);
    g_assert_cmphex(femu_io(c, &cmd), ==, NVME_SUCCESS);
}

/*
 * Set a mode-2 x-ftl-hold, then write page @p with @pat. The poller takes
 * the write, and it holds credits in the FTL ring when this returns.
 */
static void femu_rain_held_write(FemuCtrlState *c, uint64_t buf, int p,
                                 uint8_t pat)
{
    QTestState *qts = c->pdev->bus->qts;
    NvmeRwCmd rw = { 0 };
    QDict *rsp;

    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/gc-test',"
                    "'property':'x-ftl-hold','value':2}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    qtest_memset(qts, buf, pat, 4096);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.slba = cpu_to_le64(p * 8);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(7);
    femu_submit(c, &c->io, (NvmeCmd *)&rw);
    femu_eol_wait_held(qts, 1);
}

/*
 * A failure that the drain would refuse keeps a mode-2 x-ftl-hold, and
 * the write held in front of the FTL stays there.
 *
 *   hold 2 --> write waits --> fail die 2: refused --> hold still 2,
 *   same mapping, credits held --> hold 0 --> the write completes
 */
static void femu_rain_refuse_held(FemuCtrlState *c, uint64_t buf, int p)
{
    QTestState *qts = c->pdev->bus->qts;
    g_autofree char *was = femu_rain_probe(qts, p);
    g_autofree char *now = NULL;
    uint64_t cap, pages, reqs;
    NvmeCqe cqe;
    QDict *rsp;
    bool ro;

    femu_rain_held_write(c, buf, p, 0x33);
    /* three members fail at most of four: refused before the drain */
    g_assert_false(femu_rain_fail(qts, 2));
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-test',"
                    "'property':'x-ftl-hold'}}");
    g_assert_cmpint(qdict_get_int(rsp, "return"), ==, 2);
    qobject_unref(rsp);
    /* a drained write would have a new page and no credits */
    now = femu_rain_probe(qts, p);
    g_assert_cmpstr(now, ==, was);
    g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
    g_assert_cmpuint(reqs, ==, 1);
    qtest_memread(qts, c->io.cq_addr + c->io.cq_head * sizeof(cqe), &cqe,
                  sizeof(cqe));
    g_assert_cmpint(le16_to_cpu(cqe.status) & 1, !=, c->io.phase);
    femu_zns_ftl_hold(qts, false);
    g_assert_cmphex(FEMU_SC(femu_complete(c, &c->io, NULL, NULL)), ==,
                    NVME_SUCCESS);
}

/*
 * rain_loss (design R2b), 4 dies (2 channels, 2 LUNs), one plane, 8-page
 * blocks, 64 lines, high 78: the second failure leaves the media
 * writable. 48 page writes fill lines 0 and 1 at epoch 0. Die 1 fails
 * (no rebuild, so the lines keep their data), then die 0. A full row has
 * both dies programmed (data or parity), so every data page on die 0 or 1
 * is lost: 12 of the 24 of a line. The oracle is x-ftl-probe before the
 * failures. @data:
 *   "base":    reads, SMART media errors, lost-pages and lost-blocks, GLS
 *              (001b), Notice 05h, x-ftl-check; a rewrite repairs
 *   "partial": one page: row 0 has one failed member programmed, so none
 *   "wu":      WU before the scan on a lost and a kept page: 001b and 011b
 *              runs; WU after it on a lost block: a read of that block
 *              adds no media error, a read of its neighbour adds one
 *   "trim":    half of a lost page deallocated first: only the other half
 *   "hold":    x-ftl-hold=1 with a scan due: refused, no change; then the
 *              failure goes through
 *   "off":     rain_loss=off: refused, no change
 */
void femu_test_rain_loss(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *kind = data;
    bool partial = !strcmp(kind, "partial");
    bool hold = !strcmp(kind, "hold");
    bool wu = !strcmp(kind, "wu");
    bool trim = !strcmp(kind, "trim");
    int np = partial ? 1 : 48;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    char *map[48] = { NULL };
    bool gone[48] = { false };
    uint64_t nfail, left, moved, lp, lb, glost, gwu;
    uint64_t mapped, lost, orphans, media;
    uint16_t want;
    int nlost = 0;
    int kept = -1;
    int kept2 = -1;
    int l0 = -1;
    int l1 = -1;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_lsi_aec(&c, true);
    for (int p = 0; p < np; p++) {
        qtest_memset(qts, buf, 0x80 | p, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, p * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    for (int p = 0; p < np; p++) {
        int ch;
        int lun;

        map[p] = femu_rain_probe(qts, p);
        g_assert_cmpint(sscanf(map[p], "%d %d", &ch, &lun), ==, 2);
        gone[p] = !partial && ch * 2 + lun < 2;
        nlost += gone[p];
        if (!gone[p]) {
            if (kept >= 0 && kept2 < 0) {
                kept2 = p;
            }
            kept = kept < 0 ? p : kept;
        } else if (l0 < 0) {
            l0 = p;
        } else if (l1 < 0) {
            l1 = p;
        }
    }
    g_assert_cmpint(nlost, ==, partial ? 0 : 24);
    if (wu) {
        femu_mark_uncor(&c, l0 * 8 + 2, 1);
        femu_mark_uncor(&c, kept * 8 + 3, 1);
    }
    if (trim) {
        femu_rain_trim(&c, buf, l0 * 8, 4);
    }
    g_assert_true(femu_rain_fail(qts, 1));
    femu_rain_check(qts, &nfail, &left, &moved);
    g_assert_cmpuint(nfail, ==, 1);
    g_assert_cmpuint(left, ==, partial ? 1 : 2);
    media = femu_rain_media(&c, log);

    if (hold || !strcmp(kind, "off")) {
        if (hold) {
            femu_zns_ftl_hold(qts, true);
        }
        g_assert_false(femu_rain_fail(qts, 0));
        femu_rain_check(qts, &nfail, &left, &moved);
        g_assert_cmpuint(nfail, ==, 1);
        for (int p = 0; p < np; p++) {
            g_autofree char *now = femu_rain_probe(qts, p);

            g_assert_cmpstr(now, ==, map[p]);
        }
        femu_rain_lost(qts, &lp, &lb);
        g_assert_cmpuint(lp, ==, 0);
        if (!hold) {
            goto out;
        }
        /*
         * Mode 2: the drain ends the hold and lands the held rewrite of
         * page l0 before the scan. Its new page is on a live line, so it
         * stays.
         */
        femu_zns_ftl_hold(qts, false);
        femu_rain_held_write(&c, buf, l0, 0x44);
        g_assert_true(femu_rain_fail(qts, 0));
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
        for (int p = 0; p < np; p++) {
            g_autofree char *now = femu_rain_probe(qts, p);

            if (p == l0) {
                g_assert_cmpstr(now, !=, "unmapped");
            } else {
                g_assert_cmpstr(now, ==, gone[p] ? "unmapped" : map[p]);
            }
        }
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l0 * 8, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, buf + 7), ==, 0x44);
        femu_rain_lost(qts, &lp, &lb);
        g_assert_cmpuint(lp, ==, nlost - 1);
        goto out;
    }

    want = femu_aer(&c);
    g_assert_true(femu_rain_fail(qts, 0));
    /* the component failure: Notice 05h at once */
    g_assert_true(femu_lsi_after(&c, 1000));
    femu_lsi_alert(&c, want);
    femu_rain_check(qts, &nfail, &left, &moved);
    g_assert_cmpuint(nfail, ==, 2);
    for (int p = 0; p < np; p++) {
        g_autofree char *now = femu_rain_probe(qts, p);
        uint16_t st = FEMU_SC(femu_rw(&c, NVME_CMD_READ, p * 8, buf));

        g_assert_cmpstr(now, ==, gone[p] ? "unmapped" : map[p]);
        if (gone[p] || (wu && p == kept)) {
            g_assert_cmphex(st, ==, NVME_UNRECOVERED_READ);
        } else {
            g_assert_cmphex(st, ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, buf), ==, 0x80 | p);
            g_assert_cmphex(qtest_readb(qts, buf + 4095), ==, 0x80 | p);
        }
    }
    /* a WU-only failure is the host's: no media error for page kept */
    g_assert_cmpuint(femu_rain_media(&c, log), ==, media + nlost);
    femu_rain_lost(qts, &lp, &lb);
    g_assert_cmpuint(lp, ==, nlost);
    g_assert_cmpuint(lb, ==, nlost * 8 - (trim ? 4 : 0));
    femu_rain_gls(&c, buf, &glost, &gwu);
    g_assert_cmpuint(glost, ==, lb);
    g_assert_cmpuint(gwu, ==, wu ? 1 : 0);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, np - nlost);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    if (partial) {
        goto out;
    }
    if (!strcmp(kind, "sanitize")) {
        /*
         * A Block Erase Sanitize clears the lost map with the rest: GLS
         * lists nothing, and a read of page l0 that fails on a new WU
         * block 0 adds no media error.
         *
         *   sanitize --> wait for SSTAT done --> GLS 0 --> WU l0 --> +0
         */
        uint16_t sprog;
        int i;

        g_assert_cmphex(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
        for (i = 0; i < 100 && (femu_sstat(&c, log, &sprog) & 0x7) != 0x1;
             i++) {
            qtest_clock_step(qts, 100 * 1000 * 1000LL);
        }
        g_assert_cmpint(i, <, 100);
        femu_rain_gls(&c, buf, &glost, &gwu);
        g_assert_cmpuint(glost, ==, 0);
        femu_mark_uncor(&c, l0 * 8, 1);
        media = femu_rain_media(&c, log);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l0 * 8, buf)), ==,
                        NVME_UNRECOVERED_READ);
        g_assert_cmpuint(femu_rain_media(&c, log), ==, media);
        goto out;
    }
    if (!strcmp(kind, "copy")) {
        /*
         * Copy stops at its first failing source range, so that range
         * decides the media error count:
         *
         *   readable, lost  --> +1     WU only, lost --> 0
         *   lost, lost      --> +1
         */
        uint64_t s[2];
        /* MCL is 8 blocks: 64 KiB (mdts=4) at the 8 KiB format */
        uint16_t nb[2] = { 4, 4 };

        /* both destination pages hold a sentinel each Copy must keep */
        for (int p = 200; p < 202; p++) {
            qtest_memset(qts, buf, 0x66, 4096);
            g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, p * 8, buf)),
                            ==, NVME_SUCCESS);
        }
        s[0] = kept * 8;
        s[1] = l0 * 8;
        media = femu_rain_media(&c, log);
        g_assert_cmphex(FEMU_SC(femu_copy(&c, list, 200 * 8, s, nb, 2, 2, 0)),
                        ==, NVME_UNRECOVERED_READ);
        g_assert_cmpuint(femu_rain_media(&c, log), ==, media + 1);
        femu_mark_uncor(&c, kept2 * 8 + 1, 1);
        s[0] = kept2 * 8;
        s[1] = l1 * 8;
        media = femu_rain_media(&c, log);
        g_assert_cmphex(FEMU_SC(femu_copy(&c, list, 200 * 8, s, nb, 2, 2, 0)),
                        ==, NVME_UNRECOVERED_READ);
        g_assert_cmpuint(femu_rain_media(&c, log), ==, media);
        s[0] = l0 * 8;
        media = femu_rain_media(&c, log);
        g_assert_cmphex(FEMU_SC(femu_copy(&c, list, 200 * 8, s, nb, 2, 2, 0)),
                        ==, NVME_UNRECOVERED_READ);
        g_assert_cmpuint(femu_rain_media(&c, log), ==, media + 1);
        /* no Copy wrote its destination */
        for (int p = 200; p < 202; p++) {
            qtest_memset(qts, buf, 0, 4096);
            g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, p * 8, buf)),
                            ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, buf), ==, 0x66);
            g_assert_cmphex(qtest_readb(qts, buf + 4095), ==, 0x66);
        }
        goto out;
    }

    /* a rewrite clears the mark and maps a new page */
    qtest_memset(qts, buf, 0x55, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, l1 * 8, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l1 * 8, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 100), ==, 0x55);
    femu_rain_gls(&c, buf, &glost, &gwu);
    g_assert_cmpuint(glost, ==, lb - 8);
    femu_rain_lost(qts, &lp, &lb);
    g_assert_cmpuint(lp, ==, nlost);
    if (!strcmp(kind, "base")) {
        /*
         * Subset rule: the rewrite cleared the lost bits of page l1. A
         * read of the page that fails on a new WU block 0 adds no media
         * error, as blocks 1 to 7 hold no stale lost bit.
         */
        femu_mark_uncor(&c, l1 * 8, 1);
        media = femu_rain_media(&c, log);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l1 * 8, buf)), ==,
                        NVME_UNRECOVERED_READ);
        g_assert_cmpuint(femu_rain_media(&c, log), ==, media);
    }
    if (wu) {
        int l2 = -1;

        for (int p = l1 + 1; p < np && l2 < 0; p++) {
            l2 = gone[p] ? p : -1;
        }
        /* the last write of block 0 is WU now; blocks 1 to 7 stay lost */
        femu_mark_uncor(&c, l2 * 8, 1);
        media = femu_rain_media(&c, log);
        g_assert_cmphex(femu_rain_read_blk(&c, l2 * 8, buf), ==,
                        NVME_UNRECOVERED_READ);
        g_assert_cmpuint(femu_rain_media(&c, log), ==, media);
        g_assert_cmphex(femu_rain_read_blk(&c, l2 * 8 + 1, buf), ==,
                        NVME_UNRECOVERED_READ);
        g_assert_cmpuint(femu_rain_media(&c, log), ==, media + 1);
    }
    if (!strcmp(kind, "base")) {
        femu_rain_refuse_held(&c, buf, kept);
        /*
         * Format gives new maps: no lost block stays. A read of page l0
         * that fails on a new WU block 0 adds no media error.
         */
        g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
        femu_rain_gls(&c, buf, &glost, &gwu);
        g_assert_cmpuint(glost, ==, 0);
        femu_mark_uncor(&c, l0 * 8, 1);
        media = femu_rain_media(&c, log);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l0 * 8, buf)), ==,
                        NVME_UNRECOVERED_READ);
        g_assert_cmpuint(femu_rain_media(&c, log), ==, media);
    }

out:
    for (int p = 0; p < np; p++) {
        g_free(map[p]);
    }
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, log);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* rain_loss refusals, each against a device that realizes without it */
void femu_test_rain_loss_props(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    g_autofree char *dir = g_dir_make_tmp("femu-rl-XXXXXX", NULL);
    g_autofree char *file = g_build_filename(dir, "data", NULL);
    g_autofree char *lock = g_strconcat(file, ".lock", NULL);
    g_autofree char *pf = g_strdup_printf(
        "'rain_read_only':true,'persist_file':'%s'", file);
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'rain_read_only':true", NULL },
        { "'rain_read_only':false", "rain_loss needs rain_read_only" },
        { pf, "rain_loss is not supported with persist_file" },
    };

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'rl%d','addr':'%d','devsz_mb':1,"
            "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':8,"
            "'luns_per_ch':2,'nchs':2,'pls_per_lun':1,'rain_parity':1,"
            "'mdts':4,'blks_per_pl':64,'rain_loss':true,%s}}", i, 5 + i,
            cases[i].opts);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

        if (!cases[i].msg) {
            g_assert_false(qdict_haskey(rsp, "error"));
        } else {
            const char *desc;

            g_assert_true(qdict_haskey(rsp, "error"));
            desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
            g_test_message("%s: %s", cases[i].opts, desc);
            g_assert_nonnull(strstr(desc, cases[i].msg));
        }
        qobject_unref(rsp);
    }
    unlink(lock);
    unlink(file);
    rmdir(dir);
    qos_invalidate_command_line();
}

/*
 * OCP event 0016h, NAND Die Offline, takes die inject_die=3 offline. Four
 * dies, two channels of two LUNs; LBA page 3 sits on channel 1, LUN 1,
 * die 3. @data names the case. "parity": 100 ms page reads, die parity
 * with 50 ms of XOR time; the event waits for two reads, then a read of
 * page 3 reads the three other dies in parallel (about 150 ms, not 350)
 * and counts in SMART-5 and degraded-reads; NUME 0 brings the die back.
 * "noparity", with a read cache: a read of page 3 fails with Unrecovered
 * Read Error, again on a retry, and counts in SMART-6; a failed Read
 * counts toward NRTDE. "off": without ocp, Feature C0h does not exist.
 */
void femu_test_ocp_die_offline(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t ibuf = guest_alloc(alloc, 4096);
    uint8_t got[32];
    uint32_t res;
    int64_t us;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_inj_entry(qts, ibuf, 0x0016, 0);
    if (g_str_equal(mode, "off")) {
        g_assert_cmphex(femu_inj(&c, true, 0, 1, ibuf, NULL), ==,
                        NVME_INVALID_FIELD);
        femu_disable(&c);
        guest_free(alloc, ibuf);
        guest_free(alloc, buf);
        return;
    }
    qtest_memset(qts, buf, 0x5a, 4096);
    for (int i = 0; i < 4; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        NVME_SUCCESS);
    }

    /* Four data pages complete a stripe and, with parity, one extra program. */
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 0), ==,
                     (g_str_equal(mode, "parity") ? 5 : 4) * 4096);

    /* ERRI-5, SERRI-10, SERRI-14, UUID-3 */
    femu_inj_entry(qts, ibuf, 0x0001, 0);
    g_assert_cmphex(femu_inj(&c, true, 0, 1, ibuf, NULL), ==,
                    NVME_INVALID_FIELD);
    femu_inj_entry(qts, ibuf, 0x0016, 0);
    g_assert_cmphex(femu_inj(&c, true, 1, 1, ibuf, NULL), ==,
                    NVME_FID_NOT_SAVEABLE);
    g_assert_cmphex(femu_inj(&c, true, 0, 2, ibuf, NULL), ==,
                    NVME_INVALID_FIELD);
    {
        NvmeCmd cmd = { 0 };

        cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
        cmd.cdw10 = cpu_to_le32(0xc0);
        cmd.cdw11 = cpu_to_le32(1);
        cmd.cdw14 = cpu_to_le32(2);
        cmd.dptr.prp1 = cpu_to_le64(ibuf);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_INVALID_FIELD);
    }
    g_assert_cmphex(femu_inj(&c, false, 3, 0, ibuf, &res), ==, NVME_SUCCESS);
    g_assert_cmphex(res, ==, 0x4);              /* changeable only */

    if (g_str_equal(mode, "noparity")) {
        g_assert_cmphex(femu_inj(&c, true, 0, 1, ibuf, NULL), ==,
                        NVME_SUCCESS);
        for (int i = 0; i < 2; i++) {
            g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 24, buf)), ==,
                            NVME_UNRECOVERED_READ);
        }
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 56), ==, 2);

        /* a new injection waits; a failed Read counts toward NRTDE */
        femu_inj_entry(qts, ibuf, 0x0016, 2);
        g_assert_cmphex(femu_inj(&c, true, 0, 1, ibuf, NULL), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(femu_inj(&c, false, 0, 0, ibuf, &res), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(res, ==, 1);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 1ull << 40, buf)),
                        !=, NVME_SUCCESS);
        g_assert_cmphex(femu_inj(&c, false, 0, 0, ibuf, &res), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(res, ==, 0);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 24, buf)), ==,
                        NVME_UNRECOVERED_READ);
        g_assert_cmphex(femu_inj(&c, true, 0, 0, ibuf, NULL), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 24, buf)), ==,
                        NVME_SUCCESS);
        femu_disable(&c);
        guest_free(alloc, ibuf);
        guest_free(alloc, buf);
        return;
    }

    /* the event waits for two successful reads */
    femu_inj_entry(qts, ibuf, 0x0016, 2);
    g_assert_cmphex(femu_inj(&c, true, 0, 1, ibuf, NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_inj(&c, false, 0, 0, ibuf, &res), ==, NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 1);
    us = femu_timed_read(&c, 3, buf);
    g_test_message("die offline: read before the event %" PRId64 " us", us);
    g_assert_cmpint(us, <, 140000);
    femu_timed_read(&c, 0, buf);
    g_assert_cmphex(femu_inj(&c, false, 0, 0, ibuf, &res), ==, NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 0);
    qtest_memread(qts, ibuf, got, sizeof(got));
    g_assert_cmphex(got[0], ==, 0x3);
    g_assert_cmphex(lduw_le_p(got + 2), ==, 0x0016);
    g_assert_cmphex(lduw_le_p(got + 4), ==, 2);

    /* die 3 is offline: the three other dies answer, in parallel */
    us = femu_timed_read(&c, 3, buf);
    g_test_message("die offline: degraded read %" PRId64 " us", us);
    g_assert_cmpint(us, >=, 150000);
    g_assert_cmpint(us, <, 230000);
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 48), ==, 1);
    {
        uint64_t parity, nread;
        double waf;

        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(nread, ==, 1);
    }

    /* NUME 0 brings it back; default and current are empty again */
    g_assert_cmphex(femu_inj(&c, true, 0, 0, ibuf, NULL), ==, NVME_SUCCESS);
    us = femu_timed_read(&c, 3, buf);
    g_test_message("die offline: read after the clear %" PRId64 " us", us);
    g_assert_cmpint(us, <, 140000);
    g_assert_cmpuint(femu_ocp_c0h_field(&c, buf, 48), ==, 1);
    for (uint8_t sel = 0; sel < 2; sel++) {
        qtest_memset(qts, ibuf, 0xa5, 4096);
        g_assert_cmphex(femu_inj(&c, false, sel, 0, ibuf, &res), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(res, ==, 0);
        qtest_memread(qts, ibuf, got, sizeof(got));
        for (size_t i = 0; i < sizeof(got); i++) {
            g_assert_cmphex(got[i], ==, 0);
        }
    }
    femu_disable(&c);
    guest_free(alloc, ibuf);
    guest_free(alloc, buf);
}

/* the 512-byte page at @buf is OCP C0h: version 4, its GUID, OCP 2.5 */
static bool femu_is_ocp_c0(QTestState *qts, uint64_t buf)
{
    uint8_t p[512];

    qtest_memread(qts, buf, p, sizeof(p));
    return lduw_le_p(&p[494]) == 6 && !memcmp(&p[496], femu_ocp_c0_guid, 16);
}

/*
 * ocp on a bbssd controller. @data "on": the UUID List names the OCP UUID
 * (entry 1) and the FEMU one (entry 2); CTRATT bit 9 and Get Log Page USS
 * are set. C0h at index 0 and 1 is the OCP page, at index 2 the FEMU page.
 * C1h says no recovery is needed. Log 00h follows the index, and an index
 * past 2, or a page the index does not have, is an invalid field. The media
 * bytes written and read grow by whole pages with I/O. @data "off": none of
 * that, and the UUID index is ignored.
 */
/*
 * OCP PCIe extended capabilities (PCI-25, PCI-26), read through q35's
 * ECAM window at B0000000h: with ocp, AER at 100h, then the Device Serial
 * Number at 148h; off, no extended capability.
 */
void femu_test_ocp_extcaps(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    bool on = g_str_equal(data, "on");
    QTestState *qts = qtest_initf("-machine q35 -m 128M "
                                  "-device femu,addr=04.0,femu_mode=1,"
                                  "devsz_mb=64%s -device femu,addr=05.0,"
                                  "femu_mode=1,devsz_mb=64%s",
                                  on ? ",ocp=on" : "", on ? ",ocp=on" : "");
    uint64_t cfg = 0xb0000000ULL + (4 << 15);
    uint32_t hdr;

    /* turn on q35's ECAM window: PCIEXBAR (host bridge 60h), enable bit */
    qtest_outl(qts, 0xcf8, 0x80000000 | 0x60);
    qtest_outl(qts, 0xcfc, 0xb0000001);
    g_assert_cmphex(qtest_readw(qts, 0xb0000000ULL), ==, 0x8086);
    hdr = qtest_readl(qts, cfg + 0x100);
    /* the device: its class code is NVMe (010802h) */
    g_assert_cmphex(qtest_readl(qts, cfg + 8) >> 8, ==, 0x010802);
    g_assert_cmphex(hdr & 0xffff, ==, on ? 0x0001 : 0);        /* AER */
    if (on) {
        uint64_t dsn;

        g_assert_cmphex(hdr >> 20, ==, 0x148);
        g_assert_cmphex(qtest_readl(qts, cfg + 0x148) & 0xffff, ==,
                        0x0003);                               /* DSN */
        dsn = qtest_readl(qts, cfg + 0x14c) |
              (uint64_t)qtest_readl(qts, cfg + 0x150) << 32;
        g_assert_cmphex(dsn, !=, 0);
        /* a second device has its own number (PCI-25) */
        {
            uint64_t cfg2 = 0xb0000000ULL + (5 << 15);
            uint64_t dsn2 = qtest_readl(qts, cfg2 + 0x14c) |
                            (uint64_t)qtest_readl(qts, cfg2 + 0x150) << 32;

            g_assert_cmphex(qtest_readl(qts, cfg2 + 0x148) & 0xffff, ==,
                            0x0003);
            g_assert_cmphex(dsn2, !=, dsn);
        }
        /* Device Control error enables are writable with AER */
        qtest_writew(qts, cfg + 0x80 + 8,
                     qtest_readw(qts, cfg + 0x80 + 8) | 0xf);
        g_assert_cmphex(qtest_readw(qts, cfg + 0x80 + 8) & 0xf, ==, 0xf);
    }
    qtest_quit(qts);
}

/*
 * OCP Function Level Reset (PCI-6): with ocp, FLR in Device Capabilities.
 * An FLR of a running controller clears CC, CSTS and AQA, and the
 * controller enables again. Off, Device Capabilities has no FLR.
 */
void femu_test_ocp_pcie(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QPCIDevice *pdev = &femu->dev;
    bool on = g_str_equal(data, "on");
    FemuCtrlState c = { 0 };

    g_assert_cmpint(!!(qpci_config_readl(pdev, 0x80 + 4) & (1u << 28)), ==,
                    on);                                       /* FLR */
    if (!on) {
        return;
    }

    femu_enable(&c, pdev, alloc);
    g_assert_cmphex(qpci_io_readl(pdev, c.bar, 0x1c) & 1, ==, 1);
    /* Device Control bit 15: Initiate Function Level Reset */
    qpci_config_writew(pdev, 0x80 + 8,
                       qpci_config_readw(pdev, 0x80 + 8) | 0x8000);
    qpci_iounmap(pdev, c.bar);
    femu_queue_free(&c, &c.admin);
    qpci_device_enable(pdev);
    c.bar = qpci_iomap(pdev, 0, NULL);
    g_assert_cmphex(qpci_io_readl(pdev, c.bar, 0x14), ==, 0);   /* CC */
    g_assert_cmphex(qpci_io_readl(pdev, c.bar, 0x1c), ==, 0);   /* CSTS */
    g_assert_cmphex(qpci_io_readl(pdev, c.bar, 0x24), ==, 0);   /* AQA */
    qpci_iounmap(pdev, c.bar);
    femu_enable(&c, pdev, alloc);
    femu_create_io_queues(&c);
    femu_round_trip(&c, 0x2d);
    femu_disable(&c);
}

void femu_test_ocp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    bool on = g_str_equal(data, "on");
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t w0, w1, r0, r1;
    uint8_t p[512];
    NvmeIdCtrl id;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, &id, sizeof(id));
    g_assert_cmphex(le32_to_cpu(id.ctratt) & (1 << 9), ==, on ? 1 << 9 : 0);
    qtest_memset(qts, buf, 0xa5, 4096);
    g_assert_cmphex(femu_identify(&c, 0, 0x17, 0, buf), ==,
                    on ? NVME_SUCCESS : NVME_INVALID_FIELD);
    g_assert_cmphex(femu_ocp_log(&c, 0x05, 0, 0, buf, 4096), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * NVME_ADM_CMD_GET_LOG_PAGE),
                    ==, on ? 1 | 1u << 19 : 1);

    /*
     * The values OCP 2.7 fixes where base NVMe leaves a choice: CAP.CSS
     * bit 6, NSFEAT.DAE, LPA bit 0, WCTEMP and CCTEMP; then DULBE and SMART
     * per namespace refused, and the Timestamp kept over a reset.
     */
    {
        uint64_t cap = qpci_io_readq(c.pdev, c.bar, 0);
        NvmeIdNs ns;
        uint64_t ts = 0x123456789aULL;

        g_assert_cmpuint((cap >> 37) & 0x40, ==, on ? 0 : 0x40);
        g_assert_cmpuint(id.lpa & 1, ==, on ? 0 : 1);
        /* PELS in 64 KiB units: 5 MiB with ocp (STD-LOG-22) */
        g_assert_cmpuint(ldl_le_p((uint8_t *)&id + 352), ==, on ? 80 : 1);
        g_assert_cmphex(le16_to_cpu(id.wctemp), ==, on ? 0x15e : FEMU_WCTEMP);
        g_assert_cmphex(le16_to_cpu(id.cctemp), ==, on ? 0x166 : 0x175);
        g_assert_cmphex(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, &ns, sizeof(ns));
        g_assert_cmphex(ns.nsfeat & 0x4, ==, on ? 0 : 0x4);
        g_assert_cmphex(FEMU_SC(femu_set_feature(&c, NVME_ERROR_RECOVERY,
                                                 false, 1, 1 << 16, NULL)),
                        ==, on ? NVME_INVALID_FIELD : NVME_SUCCESS);
        g_assert_cmphex(femu_ocp_log_ns(&c, 0x02, 0, 1, 0, buf, 512), ==,
                        on ? NVME_INVALID_FIELD : NVME_SUCCESS);
        qtest_writeq(qts, buf, ts);
        g_assert_cmphex(femu_timestamp(&c, true, 0, 0, buf), ==,
                        NVME_SUCCESS);
        femu_disable(&c);
        femu_enable(&c, &femu->dev, alloc);
        qtest_memset(qts, buf, 0, 8);
        g_assert_cmphex(femu_timestamp(&c, false, 0, 0, buf), ==,
                        NVME_SUCCESS);
        g_assert_cmpint((qtest_readq(qts, buf) & 0xffffffffffffULL) >= ts, ==,
                        on);
    }

    /*
     * OCP feature C9h, DSSD Asynchronous Event Configuration, through the
     * UUID index (UUID-2, UUID-3): default 1 (error AENs), not saveable,
     * bits 31:2 reserved, back to the default after a reset.
     */
    {
        uint32_t r = 0xdead;

        g_assert_cmphex(femu_ocp_feat(&c, false, 0xc9, 0, 1, 0, &r), ==,
                        on ? NVME_SUCCESS : NVME_INVALID_FIELD);
        if (on) {
            g_assert_cmphex(r, ==, 1);
            g_assert_cmphex(femu_ocp_feat(&c, true, 0xc9, 0, 1, 0x2, NULL),
                            ==, NVME_SUCCESS);
            g_assert_cmphex(femu_ocp_feat(&c, false, 0xc9, 0, 0, 0, &r), ==,
                            NVME_SUCCESS);
            g_assert_cmphex(r, ==, 2);
            g_assert_cmphex(femu_ocp_feat(&c, true, 0xc9, 0, 1, 0x4, NULL),
                            ==, NVME_INVALID_FIELD);
            g_assert_cmphex(femu_ocp_feat(&c, true, 0xc9, 1, 1, 0x1, NULL),
                            ==, NVME_FID_NOT_SAVEABLE);
            g_assert_cmphex(femu_ocp_feat(&c, false, 0xc9, 1, 1, 0, &r), ==,
                            NVME_SUCCESS);
            g_assert_cmphex(r, ==, 1);
            g_assert_cmphex(femu_ocp_feat(&c, false, 0xc9, 3, 1, 0, &r), ==,
                            NVME_SUCCESS);
            g_assert_cmphex(r, ==, 0x4);            /* CHANG only */
            g_assert_cmphex(femu_ocp_feat(&c, false, 0xc9, 0, 2, 0, &r), ==,
                            NVME_INVALID_FIELD);
            g_assert_cmphex(femu_ocp_feat(&c, false, 0x06 + 1, 0, 1, 0, &r),
                            ==, NVME_INVALID_FIELD);
            femu_disable(&c);
            femu_enable(&c, &femu->dev, alloc);
            g_assert_cmphex(femu_ocp_feat(&c, false, 0xc9, 0, 1, 0, &r), ==,
                            NVME_SUCCESS);
            g_assert_cmphex(r, ==, 1);
            /*
             * SDAEC-18: enabling Media Ready AENs reports the event once
             * per reset (DSSD-AEN-2: type 7, information 01h, log 00h).
             */
            {
                uint16_t want;
                uint16_t cid;
                uint32_t res = 0;

                /* enabled before any AER: the event waits in the queue */
                g_assert_cmphex(femu_ocp_feat(&c, true, 0xc9, 0, 1, 0x3,
                                              NULL), ==, NVME_SUCCESS);
                want = femu_aer(&c);
                g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                                NVME_SUCCESS);
                g_assert_cmpint(cid, ==, want);
                g_assert_cmphex(res & 0xffffff, ==, 0x000107);
                /* a second enable reports nothing: the AER stays open */
                femu_aer(&c);
                g_assert_cmphex(femu_ocp_feat(&c, true, 0xc9, 0, 1, 0x3,
                                              NULL), ==, NVME_SUCCESS);
                g_assert_cmphex(femu_ocp_feat(&c, false, 0xc9, 0, 1, 0, &r),
                                ==, NVME_SUCCESS);
                g_assert_cmphex(r, ==, 3);
                femu_disable(&c);
                femu_enable(&c, &femu->dev, alloc);
            }
        }
        /*
         * OCP value features C6h, C8h and CAh: the factory default, a set
         * that a reset undoes unless saved, reserved bits refused. C8h is
         * saved without SV (TEL-CFG-SF-10). C3h returns zero and takes
         * only bit 31. Profile B disables C2h and prohibits CBh.
         */
        if (on) {
            static const struct {
                uint8_t fid;
                uint32_t def;
                uint32_t set;           /* Set Features CDW11 */
                uint32_t got;           /* Get Features Dword 0 after it */
                uint32_t bad;           /* a refused CDW11 */
            } v[] = {
                { 0xc6, 0, 15u << 16, 15, 1 },
                { 0xc8, 0, 0x7, 0x7, 0x100 },
                { 0xca, 0, 500, 500, 1u << 16 },
            };

            for (int i = 0; i < ARRAY_SIZE(v); i++) {
                g_test_message("OCP feature %02xh", v[i].fid);
                g_assert_cmphex(femu_ocp_feat(&c, false, v[i].fid, 1, 1, 0,
                                              &r), ==, NVME_SUCCESS);
                g_assert_cmphex(r, ==, v[i].def);
                g_assert_cmphex(femu_ocp_feat(&c, false, v[i].fid, 3, 1, 0,
                                              &r), ==, NVME_SUCCESS);
                g_assert_cmphex(r, ==, 0x5);    /* CHANG and SAVE */
                g_assert_cmphex(femu_ocp_feat(&c, true, v[i].fid, 0, 1,
                                              v[i].bad, NULL), ==,
                                NVME_INVALID_FIELD);
                g_assert_cmphex(femu_ocp_feat(&c, true, v[i].fid, 0, 1,
                                              v[i].set, NULL), ==,
                                NVME_SUCCESS);
                g_assert_cmphex(femu_ocp_feat(&c, false, v[i].fid, 0, 1, 0,
                                              &r), ==, NVME_SUCCESS);
                g_assert_cmphex(r, ==, v[i].got);
            }
            /* a reset brings back the saved value: C8h's set, others' 0 */
            femu_disable(&c);
            femu_enable(&c, &femu->dev, alloc);
            for (int i = 0; i < ARRAY_SIZE(v); i++) {
                uint32_t want = v[i].fid == 0xc8 ? v[i].got : v[i].def;

                for (uint8_t sel = 0; sel <= 2; sel += 2) {
                    g_assert_cmphex(femu_ocp_feat(&c, false, v[i].fid, sel,
                                                  1, 0, &r), ==,
                                    NVME_SUCCESS);
                    g_assert_cmphex(r, ==, want);
                }
            }
            /* profile B: C2h disabled (DP-CFG-6), CBh prohibited (DP-CFG-13) */
            g_assert_cmphex(femu_ocp_feat(&c, false, 0xc2, 0, 1, 0, &r), ==,
                            NVME_INVALID_FIELD);
            g_assert_cmphex(femu_ocp_feat(&c, true, 0xcb, 0, 1, 0x2, NULL),
                            ==, NVME_INVALID_FIELD);
            /* a saved set stays across a reset */
            g_assert_cmphex(femu_ocp_feat(&c, true, 0xc6, 1, 1, 30u << 16,
                                          NULL), ==, NVME_SUCCESS);
            femu_disable(&c);
            femu_enable(&c, &femu->dev, alloc);
            g_assert_cmphex(femu_ocp_feat(&c, false, 0xc6, 0, 1, 0, &r), ==,
                            NVME_SUCCESS);
            g_assert_cmphex(r, ==, 30);
            /* C3h: no value, bit 31 only, not saveable */
            g_assert_cmphex(femu_ocp_feat(&c, true, 0xc3, 0, 1, 1u << 31,
                                          NULL), ==, NVME_SUCCESS);
            g_assert_cmphex(femu_ocp_feat(&c, true, 0xc3, 0, 1, 1, NULL),
                            ==, NVME_INVALID_FIELD);
            g_assert_cmphex(femu_ocp_feat(&c, true, 0xc3, 1, 1, 1u << 31,
                                          NULL), ==, NVME_FID_NOT_SAVEABLE);
            r = 0xdead;
            g_assert_cmphex(femu_ocp_feat(&c, false, 0xc3, 0, 1, 0, &r), ==,
                            NVME_SUCCESS);
            g_assert_cmphex(r, ==, 0);
        }
        /* Get and Set Features have USS with ocp (log 05h, bit 19) */
        g_assert_cmphex(femu_ocp_log(&c, 0x05, 0, 0, buf, 4096), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(qtest_readl(qts, buf + 4 * 0x0a), ==,
                        on ? 1 | 1u << 19 : 1);
        g_assert_cmphex(qtest_readl(qts, buf + 4 * 0x09), ==,
                        on ? 1 | 1u << 19 : 1);
    }

    if (!on) {
        /* no UUID selection: the index is ignored, C0h is the FEMU page */
        for (uint8_t u = 0; u <= 1; u++) {
            g_assert_cmphex(femu_ocp_log(&c, 0xc0, u, 0, buf, 512), ==,
                            NVME_SUCCESS);
            g_assert_false(femu_is_ocp_c0(qts, buf));
        }
        g_assert_cmphex(femu_ocp_log(&c, 0xc1, 0, 0, buf, 512), ==,
                        NVME_INVALID_LOG_ID);
        g_assert_cmphex(femu_ocp_log(&c, 0xc3, 0, 0, buf, 512), ==,
                        NVME_INVALID_LOG_ID);
        g_assert_cmphex(femu_ocp_log(&c, 0xc4, 0, 0, buf, 512), ==,
                        NVME_INVALID_LOG_ID);
        g_assert_cmphex(femu_ocp_feat(&c, false, 0xc5, 0, 0, 0, NULL), ==,
                        NVME_INVALID_FIELD);
        g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 0, 0, 0, NULL), ==,
                        NVME_INVALID_FIELD);
        goto out;
    }

    g_assert_cmphex(femu_identify(&c, 0, 0x17, 0, buf), ==, NVME_SUCCESS);
    {
        uint8_t l[4096];

        qtest_memread(qts, buf, l, sizeof(l));
        for (int b = 0; b < 32; b++) {
            g_assert_cmpuint(l[b], ==, 0);
        }
        g_assert_cmpuint(l[32], ==, 0);
        g_assert_cmpmem(&l[48], 16, femu_ocp_uuid, 16);
        g_assert_cmpuint(l[64], ==, 0);
        g_assert_cmpmem(&l[80], 16, femu_femu_uuid, 16);
        for (int b = 96; b < sizeof(l); b++) {
            g_assert_cmpuint(l[b], ==, 0);
        }
    }

    /* log 00h per index */
    g_assert_cmphex(femu_ocp_log(&c, 0x00, 1, 0, buf, 1024), ==,
                    NVME_SUCCESS);
    for (int lid = 0; lid < 256; lid++) {
        uint32_t want = lid == 0 || lid == 0xc0 || lid == 0xc1 ||
                        lid == 0xc2 || lid == 0xc3 || lid == 0xc4 ||
                        lid == 0xc5 || lid == 0xc6 || lid == 0xc7 ||
                        lid == 0xc9;

        g_assert_cmphex(qtest_readl(qts, buf + 4 * lid), ==, want);
    }
    g_assert_cmphex(femu_ocp_log(&c, 0x00, 2, 0, buf, 1024), ==,
                    NVME_SUCCESS);
    for (int lid = 0; lid < 256; lid++) {
        uint32_t want = lid == 0 || lid == 0xc0;

        g_assert_cmphex(qtest_readl(qts, buf + 4 * lid), ==, want);
    }
    g_assert_cmphex(femu_ocp_log(&c, 0x00, 0, 0, buf, 1024), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * 0xc1), ==, 1);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * 0x02), ==, 1);

    /* pages an index does not have, and an index past the list */
    g_assert_cmphex(femu_ocp_log(&c, 0x02, 1, 0, buf, 512), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_ocp_log(&c, 0xc1, 2, 0, buf, 512), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 3, 0, buf, 512), ==,
                    NVME_INVALID_FIELD);
    /* the Persistent Event early path checks the index too */
    {
        NvmeCmd pel;

        memset(&pel, 0, sizeof(pel));
        pel.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
        pel.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
        pel.dptr.prp1 = cpu_to_le64(buf);
        pel.cdw10 = cpu_to_le32(0x0d | 2 << 8 | 127 << 16);
        pel.cdw14 = cpu_to_le32(1);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &pel)), ==, NVME_INVALID_FIELD);
    }
    /* controller and subsystem scope: a namespace NSID is refused */
    g_assert_cmphex(femu_ocp_log_ns(&c, 0xc0, 1, 1, 0, buf, 512), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_ocp_log_ns(&c, 0xc1, 0, 1, 0, buf, 512), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_ocp_log_ns(&c, 0xc0, 0, 0, 0, buf, 512), ==,
                    NVME_SUCCESS);
    g_assert_true(femu_is_ocp_c0(qts, buf));
    /* an offset reads the same bytes */
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 1, 496, buf, 16), ==,
                    NVME_SUCCESS);
    {
        uint8_t g[16];

        qtest_memread(qts, buf, g, sizeof(g));
        g_assert_cmpmem(g, 16, femu_ocp_c0_guid, 16);
    }

    /* C0h: OCP at 0 and 1, FEMU at 2 */
    for (uint8_t u = 0; u <= 2; u++) {
        g_assert_cmphex(femu_ocp_log(&c, 0xc0, u, 0, buf, 512), ==,
                        NVME_SUCCESS);
        g_assert_cmpint(femu_is_ocp_c0(qts, buf), ==, u != 2);
    }
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 1, 0, buf, 512), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    g_assert_cmpuint((uint32_t)ldl_le_p(&p[40]) |
                     (uint64_t)lduw_le_p(&p[44]) << 32,
                     ==, 0xffffffffffffULL);        /* system blocks: none */
    g_assert_cmpuint(lduw_le_p(&p[46]), ==, 0xffff);
    g_assert_cmpuint(ldq_le_p(&p[48]), ==, 0);      /* XOR recovery */
    g_assert_cmpuint(p[98], ==, 0);
    g_assert_cmpuint(lduw_le_p(&p[99]), ==, 0);
    g_assert_cmpuint(lduw_le_p(&p[101]), ==, 7);    /* DSSD 2.7 */
    g_assert_cmpuint(p[103], ==, 2);
    g_assert_cmpuint(lduw_le_p(&p[128]), ==, 0xffff);
    {
        NvmeIdNs ns;

        g_assert_cmphex(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, &ns, sizeof(ns));
        g_assert_cmpuint(ldq_le_p(&p[152]), ==, le64_to_cpu(ns.nuse));
        g_assert_cmpuint(le64_to_cpu(ns.nuse), ==, 0);  /* nothing written */
    }
    /* 2.7 fields: dies, max temperature, average erases, then reserved */
    g_assert_cmpuint(lduw_le_p(&p[216]), >, 0);
    g_assert_cmpuint(p[222], >, 0);
    g_assert_cmpuint(ldq_le_p(&p[224]), ==, 0);     /* a new device */
    /* SMART-52: 6-byte raw count 0, normalized spare 100% from the factory */
    g_assert_cmpuint(ldq_le_p(&p[358]) & 0xffffffffffffULL, ==, 0);
    g_assert_cmpuint(lduw_le_p(&p[364]), ==, 100);
    g_assert_cmpuint(ldq_le_p(&p[136]), ==, 0);     /* no unaligned write */
    for (int b = 366; b < 494; b++) {
        g_assert_cmpuint(p[b], ==, 0);
    }
    w0 = ldq_le_p(&p[0]);
    r0 = ldq_le_p(&p[16]);

    /* I/O moves the media bytes, in whole 4 KiB pages */
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);
    for (int i = 0; i < 64; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        i * (4096 / c.lba_size), buf)), ==,
                        NVME_SUCCESS);
    }
    for (int i = 0; i < 64; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ,
                                        i * (4096 / c.lba_size), buf)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 0, 0, buf, 512), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    w1 = ldq_le_p(&p[0]);
    r1 = ldq_le_p(&p[16]);
    g_test_message("media bytes written %" PRIu64 " -> %" PRIu64
                   ", read %" PRIu64 " -> %" PRIu64, w0, w1, r0, r1);
    /* one 4 KiB page per command, no buffer, no collection on a new device */
    g_assert_cmpuint(w1 - w0, ==, 64 * 4096);
    g_assert_cmpuint(r1 - r0, ==, 64 * 4096);
    g_assert_cmpuint(ldq_le_p(&p[136]), ==, 0);     /* aligned writes only */
    /* NUSE counts written blocks (NUSE-1), and C0h Total NUSE agrees */
    {
        NvmeIdNs ns;
        uint64_t total = ldq_le_p(&p[152]);

        g_assert_cmphex(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, &ns, sizeof(ns));
        g_assert_cmpuint(le64_to_cpu(ns.nuse), ==, 64 * 4096 / c.lba_size);
        g_assert_cmpuint(total, ==, 64 * 4096 / c.lba_size);
    }
    /*
     * SMART-21 counts by start address only: one write that starts one LBA
     * into a page and ends inside the next counts once.
     */
    if (c.lba_size < 4096) {
        NvmeRwCmd rw;
        uint16_t cid;

        /* one block at an aligned start ends inside the page: no count */
        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.slba = cpu_to_le64(66 * 4096 / c.lba_size);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, &cid, NULL)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(femu_ocp_log(&c, 0xc0, 0, 0, buf, 512), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, p, sizeof(p));
        g_assert_cmpuint(ldq_le_p(&p[136]), ==, 0);

        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 64 * 4096 /
                                        c.lba_size + 1, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(femu_ocp_log(&c, 0xc0, 0, 0, buf, 512), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, p, sizeof(p));
        g_assert_cmpuint(ldq_le_p(&p[136]), ==, 1);
    }
    femu_queue_free(&c, &c.io);

    /* C1h at index 0 and 1: no recovery needed, nothing else */
    for (uint8_t u = 0; u <= 1; u++) {
        g_assert_cmphex(femu_ocp_log(&c, 0xc1, u, 0, buf, 512), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, p, sizeof(p));
        for (int b = 0; b < 494; b++) {
            g_assert_cmpuint(p[b], ==, b == 3 ? 1 : 0);
        }
        g_assert_cmpuint(lduw_le_p(&p[494]), ==, 3);
        g_assert_cmpmem(&p[496], 16, femu_ocp_c1_guid, 16);
    }

out:
    guest_free(alloc, buf);
    femu_disable(&c);
}

/* Set Features C5h with the 13 payload bytes @cfg; the rest is zero */
static uint16_t femu_ocp_lat_set(FemuCtrlState *c, uint64_t buf,
                                 const uint8_t *cfg)
{
    QTestState *qts = c->pdev->bus->qts;
    NvmeCmd cmd;

    qtest_memset(qts, buf, 0, 4096);
    qtest_memwrite(qts, buf, cfg, 13);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(0xc5);
    cmd.cdw14 = cpu_to_le32(1);
    return FEMU_SC(femu_admin(c, &cmd));
}

/* x-ocp-lat-skew-ms of device lat-test */
static void femu_ocp_lat_skew(QTestState *qts, uint32_t ms)
{
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/lat-test',"
                             "'property':'x-ocp-lat-skew-ms','value':%u}}",
                             ms);
}

/*
 * The OCP 2.7 latency monitor (log C3h, feature C5h) on a device whose page
 * read takes 40 ms. Defaults: status 07h, timer threshold 07E0h, A to D
 * 05h 13h 1Eh 2Eh (30, 100, 155, 235 ms), configuration 0FFFh, window 0Ah,
 * stamps all ones. A read counts in bucket 0, a fast write nowhere. A new
 * configuration clears the counts; thresholds must rise; discard (02h)
 * changes nothing. After one 5-minute interval the active set moves to the
 * static set; after the next, empty interval the static set is empty.
 */
void femu_test_ocp_latency(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t data_buf = guest_alloc(alloc, 4096);
    static const uint8_t def[13] = {
        0x07, 0x00, 0x00, 0x00, 0xe0, 0x07, 0x05, 0x13, 0x1e, 0x2e, 0xff,
        0x0f, 0x0a,
    };
    /* timer 1 interval, A to D 5 10 15 20 ms, mode 0, no window, enabled */
    const uint8_t cfg[13] = { 0x01, 0x00, 0x00, 0x01, 0x02, 0x03, 0, 0, 0,
                              0, 0, 0, 0x01 };
    uint8_t p[4096];
    uint32_t r;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    g_assert_cmphex(femu_ocp_log(&c, 0xc3, 1, 0, buf, 4096), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    g_assert_cmpmem(p, 13, def, 13);
    for (int b = 96; b < 192; b++) {
        g_assert_cmphex(p[b], ==, 0xff);
    }
    g_assert_cmphex(lduw_le_p(&p[460]), ==, 0xca);
    g_assert_cmphex(lduw_le_p(&p[494]), ==, 5);
    g_assert_cmphex(p[496], ==, 0x92);
    g_assert_cmphex(p[511], ==, 0x85);
    for (int b = 512; b < 4096; b++) {
        g_assert_cmphex(p[b], ==, 0);
    }
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc5, 3, 1, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 0x5);                    /* CHANG and SVBL */

    /* a 40 ms read lands in bucket 0 (30 to 100 ms) */
    qtest_memset(qts, data_buf, 0x5a, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, data_buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, data_buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_log(&c, 0xc3, 0, 0, buf, 512), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, 512);
    g_assert_cmpuint(ldl_le_p(&p[44]), ==, 1);      /* bucket 0 Read */
    /* a host thread can stall a write past 30 ms, so it is only reported */
    g_test_message("bucket 0 write: count %u, latency %u ms",
                   (unsigned)ldl_le_p(&p[40]), (unsigned)lduw_le_p(&p[212]));
    g_assert_cmpuint(lduw_le_p(&p[214]), >=, 40);
    g_assert_cmpuint(lduw_le_p(&p[214]), <, 100);
    g_assert_cmphex(ldq_le_p(&p[184]), !=, UINT64_MAX);
    /* the bucket 0 Write stamp is set exactly when that count is */
    g_assert_cmpint(ldq_le_p(&p[176]) == UINT64_MAX, ==,
                    ldl_le_p(&p[40]) == 0);

    /* thresholds must rise, and the enable byte is 0 or 1 */
    {
        uint8_t bad[13];

        memcpy(bad, cfg, 13);
        bad[3] = 0x00;
        g_assert_cmphex(femu_ocp_lat_set(&c, buf, bad), ==,
                        NVME_INVALID_FIELD);
        memcpy(bad, cfg, 13);
        bad[12] = 0x02;
        g_assert_cmphex(femu_ocp_lat_set(&c, buf, bad), ==,
                        NVME_INVALID_FIELD);
    }
    /* with A at 1205 ms (F0h), a 40 ms read counts nowhere */
    {
        uint8_t hi[13];

        memcpy(hi, cfg, 13);
        hi[2] = 0xf0;
        hi[3] = 0xf1;
        hi[4] = 0xf2;
        hi[5] = 0xf3;
        g_assert_cmphex(femu_ocp_lat_set(&c, buf, hi), ==, NVME_SUCCESS);
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, data_buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(femu_ocp_log(&c, 0xc3, 1, 0, buf, 512), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, p, 512);
        for (int b = 32; b < 96; b += 4) {
            g_assert_cmpuint(ldl_le_p(&p[b]), ==, 0);
        }
    }
    /* a new configuration clears both sets; the read now hits bucket 3 */
    g_assert_cmphex(femu_ocp_lat_set(&c, buf, cfg), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, data_buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_log(&c, 0xc3, 1, 0, buf, 512), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, 512);
    g_assert_cmphex(lduw_le_p(&p[4]), ==, 1);
    g_assert_cmpuint(ldl_le_p(&p[44]), ==, 0);
    g_assert_cmpuint(ldl_le_p(&p[92]), ==, 1);      /* bucket 3 Read */
    /* discard (02h) with an otherwise empty payload changes nothing */
    {
        const uint8_t discard[13] = { [11] = 0x02 };

        g_assert_cmphex(femu_ocp_lat_set(&c, buf, discard), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(femu_ocp_log(&c, 0xc3, 1, 0, buf, 512), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, 512);
    g_assert_cmpuint(ldl_le_p(&p[92]), ==, 1);
    g_assert_cmphex(p[0], ==, 0x07);

    /* one interval later the count is static; one more, and static is empty */
    femu_ocp_lat_skew(qts, 300 * 1000);
    g_assert_cmphex(femu_ocp_log(&c, 0xc3, 1, 0, buf, 512), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, 512);
    g_assert_cmpuint(ldl_le_p(&p[92]), ==, 0);
    g_assert_cmpuint(ldl_le_p(&p[92 + 208]), ==, 1);
    femu_ocp_lat_skew(qts, 600 * 1000);
    g_assert_cmphex(femu_ocp_log(&c, 0xc3, 1, 0, buf, 512), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, 512);
    g_assert_cmpuint(ldl_le_p(&p[92 + 208]), ==, 0);
    /*
     * A count in the active set, then a jump over two intervals with no
     * read between: the last interval was empty, so both sets are empty.
     */
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, data_buf)), ==,
                    NVME_SUCCESS);
    femu_ocp_lat_skew(qts, 1200 * 1000);
    g_assert_cmphex(femu_ocp_log(&c, 0xc3, 1, 0, buf, 512), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, 512);
    g_assert_cmpuint(ldl_le_p(&p[92]), ==, 0);
    g_assert_cmpuint(ldl_le_p(&p[92 + 208]), ==, 0);
    femu_ocp_lat_skew(qts, 0);

    guest_free(alloc, data_buf);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/* CRC-32 (IEEE 802.3, as zlib computes it) for FEMU firmware images */
static uint32_t femu_fw_crc(uint32_t crc, const uint8_t *p, size_t len)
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

/* a FEMU image with revision @fr and security version @svn: 8 KiB */
static void femu_fw_image(uint8_t *img, const char *fr, uint32_t svn)
{
    uint32_t plen = 8192 - 32;
    uint32_t crc;

    memset(img, 0, 8192);
    memcpy(img, "FEMUFW01", 8);
    memset(img + 8, ' ', 8);
    memcpy(img + 8, fr, strlen(fr));
    stl_le_p(img + 16, svn);
    stl_le_p(img + 20, plen);
    for (uint32_t i = 0; i < plen; i++) {
        img[32 + i] = i * 7;
    }
    crc = femu_fw_crc(0, img, 24);
    crc = femu_fw_crc(crc, img + 32, plen);
    stl_le_p(img + 24, crc);
}

/* Firmware Image Download of @len bytes at byte @off from guest @buf */
static uint16_t femu_fw_dl(FemuCtrlState *c, uint64_t buf, uint32_t off,
                           uint32_t len)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_DOWNLOAD_FW;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.dptr.prp2 = cpu_to_le64(buf + 4096);
    cmd.cdw10 = cpu_to_le32(len / 4 - 1);
    cmd.cdw11 = cpu_to_le32(off / 4);
    return FEMU_SC(femu_admin(c, &cmd));
}

static uint16_t femu_fw_cmt(FemuCtrlState *c, uint8_t fs, uint8_t ca)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_ACTIVATE_FW;
    cmd.cdw10 = cpu_to_le32(fs | ca << 3);
    return FEMU_SC(femu_admin(c, &cmd));
}

/* download the 8 KiB image @img in two pieces, the second first */
static void femu_fw_send(FemuCtrlState *c, uint64_t buf, const uint8_t *img)
{
    QTestState *qts = c->pdev->bus->qts;

    qtest_memwrite(qts, buf, img + 4096, 4096);
    g_assert_cmphex(femu_fw_dl(c, buf, 4096, 4096), ==, NVME_SUCCESS);
    qtest_memwrite(qts, buf, img, 4096);
    g_assert_cmphex(femu_fw_dl(c, buf, 0, 4096), ==, NVME_SUCCESS);
}

/* Identify FR and log 03h: AFI and the revision in slot @slot */
static void femu_fw_state(FemuCtrlState *c, uint64_t buf, char *fr,
                          uint8_t *afi, int slot, char *frs)
{
    QTestState *qts = c->pdev->bus->qts;

    g_assert_cmphex(femu_identify(c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf + 64, fr, 8);
    g_assert_cmphex(femu_log_cmd(c, 0xffffffff, 0x03, 0, buf, 512), ==,
                    NVME_SUCCESS);
    *afi = qtest_readb(qts, buf);
    qtest_memread(qts, buf + 8 * slot, frs, 8);
}

/*
 * Firmware Image Download and Firmware Commit with fw_slots=3 (Base 2.3,
 * 5.2.8, 5.2.9): Identify FRMW 17h, FWUG 1, OACS bit 2; misaligned and
 * overlapping pieces refused; the commit action matrix with exact status;
 * activation now with the notice, and at the next reset; the security
 * version floor; Sanitize refused while an activation is pending.
 */
void femu_test_fw_update(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t raw = 0;
    uint64_t buf = femu_alloc_64k(alloc, &raw);
    g_autofree uint8_t *img = g_malloc(8192);
    char fr0[8], fr[8], frs[8];
    uint8_t afi;
    uint32_t res;
    uint16_t cid, want;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + FEMU_ID_FRMW), ==, 0x17);
    g_assert_cmphex(qtest_readw(qts, buf + 256) & (1 << 2), ==, 1 << 2);
    g_assert_cmphex(qtest_readb(qts, buf + 319), ==, 1);        /* FWUG */
    g_assert_cmphex(qtest_readw(qts, buf + 270), ==, 1);        /* MTFA */
    g_assert_cmphex(qtest_readw(qts, buf + 360), ==, 1);        /* MPTFAWR */
    femu_fw_state(&c, buf, fr0, &afi, 1, frs);
    g_assert_cmphex(afi, ==, 0x01);
    g_assert_cmpmem(frs, 8, fr0, 8);

    /* NUMD is zero-based: 4092 bytes is not a 4 KiB multiple */
    femu_fw_image(img, "FW-2", 2);
    qtest_memwrite(qts, buf, img, 8192);
    g_assert_cmphex(femu_fw_dl(&c, buf, 0, 4092), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_fw_dl(&c, buf, 4, 4096), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_fw_dl(&c, buf, 6 * 1024 * 1024, 4096), ==,
                    NVME_INVALID_FIELD);
    /* no image staged yet: CA 000b has nothing to store */
    g_assert_cmphex(femu_fw_cmt(&c, 2, 0), ==, 0x107);

    /* overlap */
    g_assert_cmphex(femu_fw_dl(&c, buf, 0, 4096), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_fw_dl(&c, buf, 0, 8192), ==, 0x114);
    g_assert_cmphex(femu_fw_cmt(&c, 2, 0), ==, 0x107);   /* unit 1 missing */
    /* a non-ASCII revision, with a CRC that matches */
    femu_fw_image(img, "F\x01", 2);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 2, 0), ==, 0x107);
    femu_fw_image(img, "FW-2", 2);
    /*
     * A hole: staging still holds every byte of a good image from the last
     * download, but only unit 0 was sent since, so the image is invalid.
     */
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 9, 0), ==, 0x106);
    qtest_memwrite(qts, buf, img, 4096);
    g_assert_cmphex(femu_fw_dl(&c, buf, 0, 4096), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_fw_cmt(&c, 2, 0), ==, 0x107);

    /* two pieces, the second first; slot 1 is read only; slot 4 is past N */
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 1, 0), ==, 0x106);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 4, 0), ==, 0x106);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 2, 0), ==, NVME_SUCCESS);
    femu_fw_state(&c, buf, fr, &afi, 2, frs);
    g_assert_cmpmem(fr, 8, fr0, 8);                 /* not activated */
    g_assert_cmphex(afi, ==, 0x01);
    g_assert_cmpmem(frs, 8, "FW-2    ", 8);
    /* CA 000b again without a new Download */
    g_assert_cmphex(femu_fw_cmt(&c, 2, 0), ==, 0x107);

    /* a bad CRC */
    img[100] ^= 1;
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 3, 0), ==, 0x107);
    img[100] ^= 1;

    /* CA 011b activates slot 2 now, with the notice when bit 9 is on */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1 << 9,
                                             NULL)), ==, NVME_SUCCESS);
    want = femu_aer(&c);
    g_assert_cmphex(femu_fw_cmt(&c, 2, 3), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x030102);
    femu_fw_state(&c, buf, fr, &afi, 2, frs);
    g_assert_cmpmem(fr, 8, "FW-2    ", 8);
    g_assert_cmphex(afi, ==, 0x02);

    /* CA 000b to the running slot is a sequence error */
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 2, 0), ==, NVME_CMD_SEQ_ERROR);
    /* security version 1 is below the floor of 2 */
    femu_fw_image(img, "FW-1", 1);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 3, 0), ==, 0x113);

    /* CA 001b to FS 0 picks slot 3; it runs only after the next reset */
    femu_fw_image(img, "FW-3", 3);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 0, 1), ==, NVME_SUCCESS);
    femu_fw_state(&c, buf, fr, &afi, 3, frs);
    g_assert_cmpmem(fr, 8, "FW-2    ", 8);
    g_assert_cmphex(afi, ==, 0x32);
    g_assert_cmpmem(frs, 8, "FW-3    ", 8);
    /* Sanitize waits for the reset; its log is untouched (SPROG 0) */
    g_assert_cmphex(femu_sanitize(&c, 0x2), ==, 0x111);
    g_assert_cmphex(femu_log_cmd(&c, 0xffffffff, FEMU_LOG_SANITIZE, 0, buf,
                                 512), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 2) & 0x7, ==, 0);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_fw_state(&c, buf, fr, &afi, 3, frs);
    g_assert_cmpmem(fr, 8, "FW-3    ", 8);
    g_assert_cmphex(afi, ==, 0x03);
    /*
     * Slot 1 can run without a new image, but its factory image (security
     * version 0) is below the floor of 3. Without ocp nothing refreshes it.
     */
    g_assert_cmphex(femu_fw_cmt(&c, 1, 3), ==, 0x113);
    femu_fw_state(&c, buf, fr, &afi, 1, frs);
    g_assert_cmpmem(fr, 8, "FW-3    ", 8);
    g_assert_cmpmem(frs, 8, fr0, 8);
    /* slot 1 takes no new image, whatever the action */
    femu_fw_image(img, "FW-4", 4);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 1, 1), ==, 0x106);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 1, 3), ==, 0x106);

    /* CA 011b with a fresh image stores and runs it at once */
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 2, 3), ==, NVME_SUCCESS);
    femu_fw_state(&c, buf, fr, &afi, 2, frs);
    g_assert_cmpmem(fr, 8, "FW-4    ", 8);
    g_assert_cmphex(afi, ==, 0x02);

    /*
     * CA 010b refuses slot 3 (FW-3, security version 3) below the floor of
     * 4; then FW-5 goes to slot 3 and is named for the next reset.
     */
    femu_fw_image(img, "FW-5", 5);
    g_assert_cmphex(femu_fw_cmt(&c, 3, 2), ==, 0x113);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 3, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_fw_cmt(&c, 3, 2), ==, NVME_SUCCESS);
    femu_fw_state(&c, buf, fr, &afi, 3, frs);
    g_assert_cmphex(afi, ==, 0x32);
    /* power loss runs the pending slot, as a reset does */
    {
        QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                               "'path':'/machine/peripheral/fw-test',"
                               "'property':'simulate-power-loss',"
                               "'value':true}}");

        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
    }
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_fw_state(&c, buf, fr, &afi, 3, frs);
    g_assert_cmpmem(fr, 8, "FW-5    ", 8);
    g_assert_cmphex(afi, ==, 0x03);

    guest_free(alloc, raw);
    femu_disable(&c);
}

/*
 * With ocp=on: three slots by default (FRMW 17h). Running a higher security
 * version refreshes slot 1 (FWUP-20); C0h reports the running security
 * version (SMART-22) and the lowest permitted revision (SMART-33).
 */
void femu_test_fw_ocp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t raw = 0;
    uint64_t buf = femu_alloc_64k(alloc, &raw);
    g_autofree uint8_t *img = g_malloc(8192);
    uint8_t p[512];
    char fr[8], frs[8];
    uint8_t afi;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + FEMU_ID_FRMW), ==, 0x17);
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 1, 0, buf, 512), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    g_assert_cmpuint(ldq_le_p(&p[144]), ==, 0);
    g_assert_cmpuint(ldq_le_p(&p[208]), ==, 0);

    femu_fw_image(img, "FW-7", 7);
    femu_fw_send(&c, buf, img);
    g_assert_cmphex(femu_fw_cmt(&c, 0, 3), ==, NVME_SUCCESS);
    femu_fw_state(&c, buf, fr, &afi, 1, frs);
    g_assert_cmpmem(fr, 8, "FW-7    ", 8);
    g_assert_cmphex(afi, ==, 0x02);
    g_assert_cmpmem(frs, 8, "FW-7    ", 8);         /* slot 1 refreshed */
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 1, 0, buf, 512), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    g_assert_cmpuint(ldq_le_p(&p[144]), ==, 7);
    g_assert_cmpmem(&p[208], 8, "FW-7    ", 8);
    /* the refreshed slot 1 now runs: its security version meets the floor */
    g_assert_cmphex(femu_fw_cmt(&c, 1, 3), ==, NVME_SUCCESS);

    guest_free(alloc, raw);
    femu_disable(&c);
}

/*
 * OCP 2.7 Device Capabilities (C4h) and DSSD power states (C7h) with
 * ocp=on and ps_max_watts=25: version 2 and the GUID; support bits agree
 * with log 05h; DSSD states below 25 invalid, the rest map to PS0 (80h);
 * C7h current, saved and default, kept over a reset; Power Management
 * saveable; CAP.CPS 11b.
 */
/*
 * OCP Hardware Component log (C6h): version 2, the GUID, the size in bytes
 * 47:32; descriptors from byte 64 with no gap up to the size; the
 * controller, NAND, DRAM, PMIC and PCB, then serial number, country of
 * origin (no text), hardware revision and an MMDDYYYY born-on date.
 */
void femu_test_ocp_hwcomp(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    static const uint8_t guid[16] = {
        0xdc, 0x57, 0x0f, 0x9f, 0xb9, 0x31, 0x6b, 0xb7,
        0xd0, 0x4e, 0xcd, 0x30, 0x1f, 0x82, 0xb6, 0xbc,
    };
    static const uint32_t want[] = { 1, 2, 3, 4, 5, 9, 10, 11, 12 };
    g_autofree uint8_t *p = g_malloc(4096);
    uint64_t size, pos = 64;
    int i = 0;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_ocp_log(&c, 0xc6, 1, 0, buf, 4096), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, p, 4096);
    g_assert_cmpuint(lduw_le_p(&p[0]), ==, 2);
    g_assert_cmpmem(&p[16], 16, guid, 16);
    size = ldq_le_p(&p[32]);
    g_assert_cmpuint(size, >, 64);
    g_assert_cmpuint(size, <=, 4096);
    while (pos < size) {
        uint64_t lot = ldq_le_p(&p[pos]);
        uint64_t add = ldq_le_p(&p[pos + 8]);
        uint32_t id = ldl_le_p(&p[pos + 16]);

        g_assert_cmpint(i, <, ARRAY_SIZE(want));
        g_assert_cmpuint(id, ==, want[i]);
        if (id == 12) {                          /* MMDDYYYY */
            g_assert_cmpuint(add, ==, 2);
            for (int k = 0; k < 8; k++) {
                g_assert_true(g_ascii_isdigit(p[pos + 44 + lot * 4 + k]));
            }
        }
        if (id == 10) {
            g_assert_cmpuint(add, ==, 0);        /* not available */
        }
        pos += 44 + lot * 4 + add * 4;
        i++;
    }
    g_assert_cmpuint(pos, ==, size);
    g_assert_cmpint(i, ==, ARRAY_SIZE(want));
    /* the OCP UUID lists it in log 00h */
    g_assert_cmphex(femu_ocp_log(&c, 0x00, 1, 0, buf, 1024), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 0xc6 * 4) & 1, ==, 1);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ocp_caps(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    static const uint8_t guid[16] = {
        0x97, 0x42, 0x05, 0x0d, 0xd1, 0xe1, 0xc9, 0x98,
        0x5d, 0x49, 0x58, 0x4b, 0x91, 0x3c, 0x05, 0xb7,
    };
    g_autofree uint8_t *p = g_malloc(4096);
    uint32_t acs[256];
    uint32_t r;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex((qpci_io_readq(c.pdev, c.bar, 0) >> 46) & 3, ==, 3);
    g_assert_cmphex(femu_log_cmd(&c, 0, FEMU_LOG_CMD_EFFECTS, 0, buf, 4096),
                    ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 1024, acs, sizeof(acs));
    for (uint8_t u = 0; u <= 1; u++) {
        g_assert_cmphex(femu_ocp_log(&c, 0xc4, u, 0, buf, 4096), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, p, 4096);
        g_assert_cmpuint(lduw_le_p(&p[0]), ==, 1);
        g_assert_cmpuint(lduw_le_p(&p[2]), ==, 0);
        g_assert_cmphex(lduw_le_p(&p[4]), ==,
                        le32_to_cpu(acs[0x08]) & 1 ? 0x17 : 0);
        g_assert_cmphex(lduw_le_p(&p[8]), ==,
                        le32_to_cpu(acs[0x09]) & 1 ? 0x03 : 0);
        g_assert_cmphex(lduw_le_p(&p[10]), ==,
                        le32_to_cpu(acs[0x04]) & 1 ? 0x0f : 0);
        g_assert_cmphex(lduw_le_p(&p[12]), ==, 0);
        g_assert_cmpuint(lduw_le_p(&p[14]), ==, 25);
        g_assert_cmphex(p[16], ==, 0);
        g_assert_cmphex(p[16 + 24], ==, 0);
        g_assert_cmphex(p[16 + 25], ==, 0x80);
        g_assert_cmphex(p[16 + 127], ==, 0x80);
        for (int b = 144; b < 4078; b++) {
            g_assert_cmphex(p[b], ==, 0);
        }
        g_assert_cmpuint(lduw_le_p(&p[4078]), ==, 2);
        g_assert_cmpmem(&p[4080], 16, guid, 16);
    }

    /* C7h: default and current 25, capabilities 5h */
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 0, 1, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(r, ==, 25);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 1, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(r, ==, 25);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 3, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 0x5);
    /* below the minimum, and a reserved bit, are refused */
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc7, 0, 1, 24, NULL), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc7, 0, 1, 0x80 | 30, NULL), ==,
                    NVME_INVALID_FIELD);
    /* saved 40, then current 30 without SV; a reset brings back 40 */
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc7, 1, 1, 40, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc7, 0, 1, 30, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 0, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(r, ==, 30);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 2, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(r, ==, 40);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 0, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(r, ==, 40);
    /* the minimum and the top state are valid */
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc7, 0, 1, 25, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc7, 0, 1, 127, NULL), ==,
                    NVME_SUCCESS);
    /* NSID 1 is an invalid field for an NVM subsystem feature (GETF-4) */
    {
        NvmeCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
        cmd.nsid = cpu_to_le32(1);
        cmd.cdw10 = cpu_to_le32(0xc7);
        cmd.cdw11 = cpu_to_le32(30);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==,
                        NVME_INVALID_FIELD);
    }
    /*
     * Power Management saves with ocp (PWR-5). PS0 with Workload Hint 1
     * (20h): C7h current becomes 25, and the C7h saved value (40) stays.
     */
    g_assert_cmphex(femu_ocp_feat(&c, false, 0x02, 3, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r & 0x1, ==, 0x1);
    g_assert_cmphex(femu_ocp_feat(&c, true, 0x02, 1, 0, 0x20, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 0, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(r, ==, 25);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 2, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(r, ==, 40);
    /* saving C7h 50 keeps the 02h saved value and its current hint */
    g_assert_cmphex(femu_ocp_feat(&c, true, 0xc7, 1, 1, 50, NULL), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0x02, 2, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 0x20);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0x02, 0, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 0x20);
    /* an unsaved 02h change, then a reset: both saved values come back */
    g_assert_cmphex(femu_ocp_feat(&c, true, 0x02, 0, 0, 0, NULL), ==,
                    NVME_SUCCESS);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0x02, 0, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 0x20);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0xc7, 0, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(r, ==, 50);
    /* Identify MP of PS0: 25 W in 0.01 W units */
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 2048), ==, 2500);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/* qom-set @prop of device @id to @v */
static void femu_qom_u32(QTestState *qts, const char *id, const char *prop,
                         uint32_t v)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);

    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':%s,'property':%s,'value':%u}}",
                             path, prop, v);
}

/* one 4 KiB read at LBA 0, in microseconds of host time */
static int64_t femu_read_us(FemuCtrlState *c, uint64_t buf)
{
    int64_t t0 = g_get_monotonic_time();

    g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    return g_get_monotonic_time() - t0;
}

/* SMART bytes 216 to 231: HCTM transitions and seconds per level */
static void femu_hctm_smart(FemuCtrlState *c, uint64_t buf, uint32_t *v)
{
    QTestState *qts = c->pdev->bus->qts;

    g_assert_cmphex(femu_log_cmd(c, 0xffffffff, 0x02, 0, buf, 512), ==,
                    NVME_SUCCESS);
    for (int i = 0; i < 4; i++) {
        v[i] = qtest_readl(qts, buf + 216 + 4 * i);
    }
}

/*
 * Thermal throttling with HCTM (feature 10h) on a bbssd device whose page
 * read takes 50 ms, ambient 300 K, thermal_r 1 mK/mW. HCTMA, MNTMT and
 * MXTMT; the 0-means-off rules; light and heavy levels from idle power;
 * a heavy read takes 3x; SMART counts and seconds; turning HCTM off
 * gives back the nominal time.
 */
void femu_test_thermal_throttle(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t r;
    uint32_t v[4];
    int64_t us;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readw(qts, buf + 322), ==, 1);       /* HCTMA */
    g_assert_cmpuint(qtest_readw(qts, buf + 324), ==, 273);     /* MNTMT */
    g_assert_cmpuint(qtest_readw(qts, buf + 326), ==,
                     qtest_readw(qts, buf + 268));              /* = CCTEMP */

    /* 0 turns a level off; both on need TMT1 < TMT2; inside MNTMT..MXTMT */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0,
                                             310u << 16, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0, 320, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0,
                                             320u << 16 | 310, NULL)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0,
                                             310u << 16 | 310, NULL)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0,
                                             272u << 16, NULL)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0x10, 0, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 320);                /* the refusals changed nothing */
    /* both halves come back; one past MXTMT is refused */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0,
                                             310u << 16 | 330, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_ocp_feat(&c, false, 0x10, 0, 0, 0, &r), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(r, ==, 310u << 16 | 330);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0,
                                             qtest_readw(qts, buf + 326) + 1,
                                             NULL)), ==, NVME_INVALID_FIELD);

    qtest_memset(qts, buf, 0x33, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    /* nominal 50 ms; the host adds polling and scheduling on top */
    us = femu_read_us(&c, buf);
    g_test_message("nominal read %" PRId64 " us", us);
    g_assert_cmpint(us, >=, 45000);
    g_assert_cmpint(us, <, 100000);
    /* the vendor command that zeroes the delays (EFh, 4) is ignored here */
    {
        NvmeCmd cmd;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = 0xef;
        cmd.cdw10 = cpu_to_le32(4);
        femu_admin(&c, &cmd);
    }
    g_assert_cmpint(femu_read_us(&c, buf), >=, 45000);

    /* 320 K: light (TMT1 310), 75 ms; then 340 K: heavy (TMT2 330), 150 ms */
    femu_qom_u32(qts, "thr", "x-idle-mw", 20000);
    qtest_clock_step(qts, 2000 * 1000 * 1000LL);
    us = femu_read_us(&c, buf);
    g_test_message("light read %" PRId64 " us", us);
    g_assert_cmpint(us, >=, 70000);
    g_assert_cmpint(us, <, 130000);
    femu_qom_u32(qts, "thr", "x-idle-mw", 40000);
    qtest_clock_step(qts, 3000 * 1000 * 1000LL);
    us = femu_read_us(&c, buf);
    g_test_message("heavy read %" PRId64 " us", us);
    g_assert_cmpint(us, >=, 145000);
    g_assert_cmpint(us, <, 260000);
    femu_hctm_smart(&c, buf, v);
    g_assert_cmpuint(v[0], ==, 1);              /* one light transition */
    g_assert_cmpuint(v[1], ==, 1);              /* one heavy transition */
    g_assert_cmpuint(v[2], >=, 1);
    g_assert_cmpuint(v[3], >=, 2);

    /* cooling to 300 K releases both levels with HCTM still set */
    femu_qom_u32(qts, "thr", "x-idle-mw", 0);
    qtest_clock_step(qts, 3000 * 1000 * 1000LL);
    us = femu_read_us(&c, buf);
    g_assert_cmpint(us, <, 100000);
    /* hot again, then HCTM off: nominal at once; the counts stay */
    femu_qom_u32(qts, "thr", "x-idle-mw", 40000);
    qtest_clock_step(qts, 2000 * 1000 * 1000LL);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x10, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    us = femu_read_us(&c, buf);
    g_assert_cmpint(us, <, 100000);
    femu_hctm_smart(&c, buf, v);
    g_assert_cmpuint(v[1], ==, 2);              /* the second heavy entry */
    femu_qom_u32(qts, "thr", "x-idle-mw", 0);

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * With ocp=on the throttle protects autonomously: heavy at 350 K, released
 * below 348 K, with the SMART temperature warning set and cleared with it;
 * C0h byte 96 counts the episode and byte 97 shows the level. HCTM is off
 * all along.
 */
void femu_test_thermal_ocp(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t p[512];

    uint32_t v[4];
    uint32_t res = 0;
    uint16_t cid, want;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /*
     * Feature 04h over threshold at 340 K, SMART temperature events on.
     * At 345 K the threshold warns first; the host reads the log.
     */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x04, false, 0, 340, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 0x2, NULL)),
                    ==, NVME_SUCCESS);
    want = femu_aer(&c);
    femu_qom_u32(qts, "thro", "x-idle-mw", 45000);
    qtest_clock_step(qts, 2000 * 1000 * 1000LL);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(femu_log_cmd(&c, 0xffffffff, 0x02, 0, buf, 512), ==,
                    NVME_SUCCESS);
    /*
     * 355 K: autonomous entry sends its own event (TTHROTTLE-2), although
     * the temperature warning was already on.
     */
    want = femu_aer(&c);
    femu_qom_u32(qts, "thro", "x-idle-mw", 55000);
    qtest_clock_step(qts, 2000 * 1000 * 1000LL);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x020101);
    g_assert_cmphex(femu_log_cmd(&c, 0xffffffff, 0x02, 0, buf, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf) & 0x2, ==, 0x2);
    /* writes go on while protected; HCTM statistics stay zero */
    qtest_memset(qts, buf, 0x44, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_hctm_smart(&c, buf, v);
    for (int i = 0; i < 4; i++) {
        g_assert_cmpuint(v[i], ==, 0);
    }
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 1, 0, buf, 512), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    g_assert_cmpuint(p[96], ==, 1);
    g_assert_cmpuint(p[97], ==, 2);
    /* 349 K: still protected (hysteresis), still warned */
    femu_qom_u32(qts, "thro", "x-idle-mw", 49000);
    qtest_clock_step(qts, 2000 * 1000 * 1000LL);
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 1, 0, buf, 512), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    g_assert_cmpuint(p[97], ==, 2);
    g_assert_cmphex(femu_log_cmd(&c, 0xffffffff, 0x02, 0, buf, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf) & 0x2, ==, 0x2);
    /* 335 K: released with an event (TTHROTTLE-7); the count stays */
    want = femu_aer(&c);
    femu_qom_u32(qts, "thro", "x-idle-mw", 35000);
    qtest_clock_step(qts, 2000 * 1000 * 1000LL);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x020101);
    g_assert_cmphex(femu_ocp_log(&c, 0xc0, 1, 0, buf, 512), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, p, sizeof(p));
    g_assert_cmpuint(p[96], ==, 1);
    g_assert_cmpuint(p[97], ==, 0);
    g_assert_cmphex(femu_log_cmd(&c, 0xffffffff, 0x02, 0, buf, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf) & 0x2, ==, 0);
    femu_qom_u32(qts, "thro", "x-idle-mw", 0);

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * plane_reads in the real bbssd FTL: one channel, one LUN, two planes, so
 * the two pages of an 8 KiB write land on planes 0 and 1 of one die. One
 * 8 KiB read then takes one tR (5 ms) with plane_reads, two without.
 */
void femu_test_plane_reads_timing(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *id = data ? "prd-on" : "prd-off";
    FemuCtrlState c = { 0 };
    uint64_t raw = 0;
    uint64_t buf = femu_alloc_64k(alloc, &raw);
    NvmeRwCmd rw;
    uint64_t before, d;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6c, 8192);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 4096 / c.lba_size,
                                    buf + 4096)), ==, NVME_SUCCESS);
    before = femu_model_ns(qts, id);
    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.dptr.prp2 = cpu_to_le64(buf + 4096);
    rw.nlb = cpu_to_le16(8192 / c.lba_size - 1);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, &cid, NULL)), ==,
                    NVME_SUCCESS);
    d = femu_model_ns(qts, id) - before;
    g_test_message("%s: 8 KiB read modelled %" PRIu64 " ns", id, d);
    if (data) {
        g_assert_cmpuint(d, >=, 5000000);
        g_assert_cmpuint(d, <, 7500000);
    } else {
        g_assert_cmpuint(d, >=, 10000000);
    }
    guest_free(alloc, raw);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/* qom-set the ANA state "g:s" of device "anac" */
static void femu_ana_set(QTestState *qts, const char *gs)
{
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/anac',"
                             "'property':'ana-state','value':%s}}", gs);
}

/*
 * ANA reporting (Base 2.3, 8.1.1): the Identify fields, log 0Ch with one
 * group per namespace, RGO, and a path change through ana-state: the ANA
 * Change notice, the Change Counts, and I/O status 302h (Inaccessible) and
 * 301h (Persistent Loss). A reset restarts the counts and keeps the state.
 */
void femu_test_ana(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t io = guest_alloc(alloc, 4096);
    uint8_t l[64];
    uint32_t res = 0;
    uint16_t cid, want;
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 76) & 8, ==, 8);         /* CMIC */
    g_assert_cmpuint(qtest_readb(qts, buf + 342), ==, 10);          /* ANATT */
    g_assert_cmphex(qtest_readb(qts, buf + 343), ==, 0x1f);
    g_assert_cmpuint(qtest_readl(qts, buf + 344), >=, 1);
    g_assert_cmpuint(qtest_readl(qts, buf + 348), ==,
                     qtest_readl(qts, buf + 344));
    g_assert_cmphex(qtest_readl(qts, buf + 92) & (1u << 11), ==, 1u << 11);
    g_assert_cmphex(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 92), ==, 1);            /* group */

    g_assert_cmphex(femu_ana_log(&c, buf, false), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, l, sizeof(l));
    g_assert_cmpuint(ldq_le_p(l), ==, 0);
    g_assert_cmpuint(lduw_le_p(l + 8), ==, 1);
    g_assert_cmpuint(ldl_le_p(l + 16), ==, 1);                      /* AGID */
    g_assert_cmpuint(ldl_le_p(l + 20), ==, 1);                      /* NNV */
    g_assert_cmpuint(ldq_le_p(l + 24), ==, 1);
    g_assert_cmpuint(l[32], ==, 1);                                 /* Opt */
    g_assert_cmpuint(ldl_le_p(l + 48), ==, 1);                      /* NSID */
    /* RGO: the reply is shorter, so clear what the last read left */
    qtest_memset(qts, buf, 0, 4096);
    g_assert_cmphex(femu_ana_log(&c, buf, true), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, l, sizeof(l));
    g_assert_cmpuint(ldl_le_p(l + 20), ==, 0);
    g_assert_cmpuint(ldl_le_p(l + 48), ==, 0);

    /* Inaccessible: the notice comes, the counts move, I/O gets 302h */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 11,
                                             NULL)), ==, NVME_SUCCESS);
    want = femu_aer(&c);
    femu_ana_set(qts, "1:3");
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x0c0302);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==, 0x302);
    g_assert_cmphex(femu_ana_log(&c, buf, false), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, l, sizeof(l));
    g_assert_cmpuint(ldq_le_p(l), ==, 1);
    g_assert_cmpuint(ldq_le_p(l + 24), ==, 2);
    g_assert_cmpuint(l[32], ==, 3);
    /* admin commands still run */
    g_assert_cmphex(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);

    /* back to Non-Optimized: reads work */
    femu_ana_set(qts, "1:2");
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==,
                    NVME_SUCCESS);
    /* a bad value is refused */
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/anac',"
                    "'property':'ana-state','value':'1:5'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);
    /*
     * Notices off, a change, notices on: the change not yet read is
     * reported then (Base 2.3, 5.2.26.1.5).
     */
    g_assert_cmphex(femu_ana_log(&c, buf, false), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    femu_ana_set(qts, "1:1");
    want = femu_aer(&c);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 11,
                                             NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x0c0302);
    /* ANA Change (0x0fh): transient state returns 303h, then returns to Opt */
    femu_ana_set(qts, "1:15");
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==, 0x303);
    /* Figure 622: Format NVM on an ANA Change group also returns 303h */
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, 0x303);
    femu_ana_set(qts, "1:1");
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==,
                    NVME_SUCCESS);

    /* Persistent Loss: 301h, and the state is final */
    femu_ana_set(qts, "1:4");
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==, 0x301);
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/anac',"
                    "'property':'ana-state','value':'1:1'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/anac',"
                    "'property':'ana-state'}}");
    g_assert_cmpstr(qdict_get_str(rsp, "return"), ==, "1:4");
    qobject_unref(rsp);

    /* a reset: Change Counts restart, the state stays */
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_ana_log(&c, buf, false), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, l, sizeof(l));
    g_assert_cmpuint(ldq_le_p(l), ==, 0);
    g_assert_cmpuint(ldq_le_p(l + 24), ==, 1);
    g_assert_cmpuint(l[32], ==, 4);
    /* the group in the command set independent structure (CNS 08h) */
    g_assert_cmphex(femu_identify(&c, 1, 0x08, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 4), ==, 1);

    femu_disable(&c);
    guest_free(alloc, io);
    guest_free(alloc, buf);
}

/* Set Features 0Ch: APSTE and a table whose entry 0 is @e0, entry @i is @ei */
static uint16_t femu_apst(FemuCtrlState *c, uint64_t buf, bool on,
                          uint64_t e0, int i, uint64_t ei)
{
    QTestState *qts = c->pdev->bus->qts;
    NvmeCmd cmd = { 0 };

    qtest_memset(qts, buf, 0, 256);
    qtest_writeq(qts, buf, cpu_to_le64(e0));
    if (i) {
        qtest_writeq(qts, buf + 8 * i, cpu_to_le64(ei));
    }
    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(0x0c);
    cmd.cdw11 = cpu_to_le32(on);
    return FEMU_SC(femu_admin(c, &cmd));
}

/* the modelled time of one 4 KiB read at LBA 0 on device "pwr" */
static uint64_t femu_pwr_read_ns(FemuCtrlState *c, uint64_t buf)
{
    QTestState *qts = c->pdev->bus->qts;
    uint64_t before = femu_model_ns(qts, "pwr");

    g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    return femu_model_ns(qts, "pwr") - before;
}

/*
 * Power states (Base 2.3, 8.1.18): four descriptors and APSTA; PS2 stretches
 * the array time by throttle_heavy_pct; APST takes an idle controller to
 * PS3 after ITPT, and the next read pays the 5 ms exit latency, as it does
 * after the host sets PS3. Feature 0Ch refuses an operational target and a
 * state past NPSS; a reset clears it.
 */
void femu_test_power_states(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t io = guest_alloc(alloc, 4096);
    const uint64_t to3 = 50u << 8 | 3u << 3;
    uint64_t d0, d;
    uint32_t res = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 263), ==, 3);       /* NPSS */
    g_assert_cmpuint(qtest_readb(qts, buf + 265) & 1, ==, 1);   /* APSTA */
    g_assert_cmpuint(qtest_readw(qts, buf + 2048 + 32), ==, 1500);
    g_assert_cmpuint(qtest_readb(qts, buf + 2048 + 96 + 3) & 2, ==, 2);
    g_assert_cmpuint(qtest_readl(qts, buf + 2048 + 96 + 8), ==, 5000);
    g_assert_cmpuint(qtest_readb(qts, buf + 2048 + 64 + 3) & 2, ==, 0);

    qtest_memset(qts, io, 0x5e, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==,
                    NVME_SUCCESS);
    d0 = femu_pwr_read_ns(&c, io);
    g_test_message("PS0 read %" PRIu64 " ns", d0);
    g_assert_cmpuint(d0, >=, 1000000);
    g_assert_cmpuint(d0, <, 1500000);

    /* PS2: the array time triples */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 2, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ps_now(&c), ==, 2);
    d = femu_pwr_read_ns(&c, io);
    g_test_message("PS2 read %" PRIu64 " ns", d);
    g_assert_cmpuint(d, >=, 3000000);
    g_assert_cmpuint(d, <, 3500000);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_pwr_read_ns(&c, io), ==, d0);

    /* bad tables change nothing */
    g_assert_cmphex(femu_apst(&c, buf, true, 50u << 8 | 1u << 3, 0, 0), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_apst(&c, buf, true, to3, 5, to3), ==,
                    NVME_INVALID_FIELD);

    /* APST: PS0 to PS3 after 50 ms idle; a read wakes it, 5 ms later */
    g_assert_cmphex(femu_apst(&c, buf, true, to3, 0, 0), ==, NVME_SUCCESS);
    {
        NvmeCmd cmd = { 0 };

        cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(0x0c);
        qtest_memset(qts, buf, 0xff, 256);
        g_assert_cmphex(FEMU_SC(femu_admin_result(&c, &cmd, &res)), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(res & 1, ==, 1);
        g_assert_cmphex(qtest_readq(qts, buf), ==, to3);
        g_assert_cmphex(qtest_readq(qts, buf + 8), ==, 0);
    }
    g_usleep(120 * 1000);
    g_assert_cmpuint(femu_ps_now(&c), ==, 3);
    d = femu_pwr_read_ns(&c, io);
    g_test_message("read after APST %" PRIu64 " ns", d);
    g_assert_cmpuint(d, ==, d0 + 5000000);
    g_assert_cmpuint(femu_ps_now(&c), ==, 0);

    /* the host sets PS3: the same wake */
    g_assert_cmphex(femu_apst(&c, buf, false, 0, 0, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 3, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ps_now(&c), ==, 3);
    g_assert_cmpuint(femu_pwr_read_ns(&c, io), ==, d0 + 5000000);
    g_assert_cmpuint(femu_ps_now(&c), ==, 0);

    /* a reset turns APST off */
    g_assert_cmphex(femu_apst(&c, buf, true, to3, 0, 0), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    {
        NvmeCmd cmd = { 0 };

        cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(0x0c);
        g_assert_cmphex(FEMU_SC(femu_admin_result(&c, &cmd, &res)), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(res, ==, 0);
        g_assert_cmphex(qtest_readq(qts, buf), ==, 0);
    }

    femu_disable(&c);
    guest_free(alloc, io);
    guest_free(alloc, buf);
}
#define FEMU_SC_POWER_LIMIT     0x13e

/*
 * The modelled time of a read of LBA 0 on "pwr": the PS0 time @d0 with
 * the 1 ms array time stretched to @pct, plus the 5 ms exit latency of
 * PS3 after a @wake.
 */
static void femu_pl_read_time(FemuCtrlState *c, uint64_t io, uint64_t d0,
                              uint32_t pct, bool wake)
{
    uint64_t d = femu_pwr_read_ns(c, io) - (wake ? 5000000 : 0);
    uint64_t want = d0 + 1000000ull * (pct - 100) / 100;

    g_test_message("read %" PRIu64 " ns, want %" PRIu64, d, want);
    g_assert_cmpuint(d, >=, want - 20000);
    g_assert_cmpuint(d, <=, want + 20000);
}

/*
 * Power Limit with ps_max_watts 15: MP 15 W, 9 W, 5.25 W and 0.05 W, and
 * array time x1, x1.5, x3 (throttle_light_pct 150, heavy 300). The state
 * the controller is in stays across a raise and a removal; a limit moves
 * it only out of a prohibited state, and a wake from PS3 goes to the last
 * operational state the limit allows.
 */
void femu_test_power_limit(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t io = guest_alloc(alloc, 4096);
    uint64_t d0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, io, 0x6e, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==,
                    NVME_SUCCESS);
    d0 = femu_pwr_read_ns(&c, io);
    g_assert_cmpuint(d0, >=, 1000000);
    g_assert_cmpuint(d0, <, 1500000);
    femu_pl_check_id(&c, buf, 3, 1500);
    g_assert_cmphex(femu_pl_read(&c, 0), ==, 0x20000);
    g_assert_cmphex(femu_pl_read(&c, 1), ==, 0x20000);
    g_assert_cmphex(femu_pl_read(&c, 2), ==, 0x20000);
    g_assert_cmphex(femu_pl_read(&c, 3), ==, 0x5);
    /* log 12h: FSUPP, CCC, controller scope */
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x12, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * FEMU_FID_POWER_LIMIT), ==,
                    0x00200011);
    /* log 05h: Set Features may change the controller's power states */
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x05, buf, 4096, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 4 * 0x09) & (1 << 4), ==, 1 << 4);

    /* reserved scales; a limit below PS2 (5.2499 W) changes nothing */
    g_assert_cmphex(femu_pl(&c, 700, false), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_pl(&c, 3u << 16 | 700, false), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_pl(&c, 1u << 16 | 52499, true), ==,
                    FEMU_SC_POWER_LIMIT);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(3), false), ==,
                    FEMU_SC_POWER_LIMIT);
    femu_pl_check_id(&c, buf, 3, 1500);
    g_assert_cmphex(femu_pl_read(&c, 0), ==, 0x20000);
    g_assert_cmphex(femu_pl_read(&c, 2), ==, 0x20000);

    /* 5.25 W exactly: PS0 and PS1 go, the controller moves to old PS2 */
    g_assert_cmphex(femu_pl(&c, 1u << 16 | 52500, false), ==, NVME_SUCCESS);
    femu_pl_check_id(&c, buf, 1, 525);
    g_assert_cmpuint(qtest_readw(qts, buf + 2048 + 32), ==, 5);
    g_assert_cmpuint(femu_ps_now(&c), ==, 0);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 2, NULL)),
                    ==, NVME_INVALID_FIELD);
    femu_pl_read_time(&c, io, d0, 300, false);

    /* 10 W, then none: the state stays old PS2, renumbered */
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), false), ==, NVME_SUCCESS);
    femu_pl_check_id(&c, buf, 2, 900);
    g_assert_cmpuint(femu_ps_now(&c), ==, 1);
    femu_pl_read_time(&c, io, d0, 300, false);
    g_assert_cmphex(femu_pl(&c, 2u << 16, false), ==, NVME_SUCCESS);
    femu_pl_check_id(&c, buf, 3, 1500);
    g_assert_cmpuint(femu_ps_now(&c), ==, 2);
    femu_pl_read_time(&c, io, d0, 300, false);

    /* asleep from PS0, a 10 W limit: the wake goes to old PS1 */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 3, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), false), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ps_now(&c), ==, 2);
    femu_pl_read_time(&c, io, d0, 150, true);
    g_assert_cmpuint(femu_ps_now(&c), ==, 0);

    /* asleep from PS0, a limit that comes and goes: the wake is to PS0 */
    g_assert_cmphex(femu_pl(&c, 2u << 16, false), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 3, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), false), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl(&c, 2u << 16, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ps_now(&c), ==, 3);
    femu_pl_read_time(&c, io, d0, 100, true);
    g_assert_cmpuint(femu_ps_now(&c), ==, 0);

    /* saved 10 W, current 11 W; a reset brings back the saved one */
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(10), true), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ps_now(&c), ==, 0);
    femu_pl_read_time(&c, io, d0, 150, false);
    g_assert_cmphex(femu_pl(&c, FEMU_PL_W(11), false), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_pl_read(&c, 0), ==, FEMU_PL_W(11));
    g_assert_cmphex(femu_pl_read(&c, 2), ==, FEMU_PL_W(10));
    g_assert_cmphex(femu_pl_read(&c, 1), ==, 0x20000);
    g_assert_cmphex(femu_pl(&c, 2u << 16, false), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_pl_read(&c, 0), ==, FEMU_PL_W(10));
    femu_pl_check_id(&c, buf, 2, 900);
    g_assert_cmpuint(femu_ps_now(&c), ==, 0);
    femu_pl_read_time(&c, io, d0, 150, false);
    /* host PS1 under the limit is old PS2 */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x02, false, 0, 1, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ps_now(&c), ==, 1);
    femu_pl_read_time(&c, io, d0, 300, false);

    /* leave nothing saved behind */
    g_assert_cmphex(femu_pl(&c, 2u << 16, true), ==, NVME_SUCCESS);
    femu_disable(&c);
    guest_free(alloc, io);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}
