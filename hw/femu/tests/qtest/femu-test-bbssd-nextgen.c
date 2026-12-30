/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"
#include "hw/femu/femu-nvme-mig.h"
#include "hw/femu/femu-stream.h"

#define FEMU_FABRIC_GEO \
    "femu_mode=1,devsz_mb=2,secsz=512,secs_per_pg=8,pgs_per_blk=16," \
    "blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2," \
    "pg_rd_lat=0,pg_wr_lat=0,blk_er_lat=0,io_stages=on"

static void femu_fabric_stage_write(FemuCtrlState *c, uint64_t slba,
                                    uint32_t pages, uint64_t buf,
                                    uint64_t list, uint16_t *cid_out)
{
    NvmeRwCmd rw = { 0 };
    uint32_t spg = FEMU_DATA_SIZE / c->lba_size;

    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.dptr.prp2 = cpu_to_le64(pages == 2 ? buf : list);
    rw.slba = cpu_to_le64(slba);
    rw.nlb = cpu_to_le16(pages * spg - 1);
    *cid_out = c->cid;
    femu_stage_cmd(c, &c->io, (NvmeCmd *)&rw);
}

static uint64_t femu_fabric_model_ns(QTestState *qts, const char *id,
                                     uint64_t *count_out)
{
    g_autofree char *qmp = g_strdup_printf(
        "{'execute':'query-femu-stages','arguments':"
        "{'path':'/machine/peripheral/%s','reset':true}}", id);
    QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(qmp, &error_abort));
    QDict *ret = qdict_get_qdict(rsp, "return");
    uint64_t total = qdict_get_int(femu_stage(ret, "total"), "sum-ns");
    uint64_t past_due = qdict_get_int(femu_stage(ret, "past-due"), "sum-ns");

    if (count_out) {
        *count_out = qdict_get_int(femu_stage(ret, "total"), "count");
    }
    qobject_unref(rsp);
    return total > past_due ? total - past_due : 0;
}

static void femu_fabric_plug_pair(QFemu *femu, QGuestAllocator *alloc,
                                  uint32_t bw_mbps, uint32_t fab_mbps,
                                  QPCIDevice *pdev[2], FemuCtrlState c[2])
{
    static const char *const ids[2] = { "fab0", "fab1" };
    QTestState *qts = femu->dev.bus->qts;

    for (int i = 0; i < 2; i++) {
        int slot = 5 + i;
        g_autofree char *out = qtest_hmp(
            qts, "device_add femu,id=%s,addr=%d,%s,pcie_fabric=7,"
            "pcie_bandwidth_mbps=%u,pcie_fabric_mbps=%u",
            ids[i], slot, FEMU_FABRIC_GEO, bw_mbps, fab_mbps);

        g_assert_cmpstr(out, ==, "");
        pdev[i] = qpci_device_find(femu->dev.bus, QPCI_DEVFN(slot, 0));
        g_assert_nonnull(pdev[i]);
        memset(&c[i], 0, sizeof(c[i]));
        femu_enable(&c[i], pdev[i], alloc);
        femu_create_io_queues(&c[i]);
    }
}

static void femu_fabric_unplug_pair(QTestState *qts, QPCIDevice *pdev[2],
                                    FemuCtrlState c[2])
{
    static const char *const ids[2] = { "fab0", "fab1" };

    for (int i = 0; i < 2; i++) {
        femu_queue_free(&c[i], &c[i].io);
        femu_disable(&c[i]);
        g_free(pdev[i]);
        qpci_unplug_acpi_device_test(qts, ids[i], 5 + i);
    }
}

/*
 * pcie_fabric_mbps: refused when pcie_fabric is zero, and models a shared
 * store-and-forward uplink in series with each controller's private
 * pcie_bandwidth_mbps endpoint link. Two 128 KiB writes across two endpoints
 * contend on a 1 MB/s uplink behind 2 MB/s endpoints (~327.7 ms), whereas a
 * 4 MB/s uplink behind 1 MB/s endpoints lets the two endpoints overlap
 * (~196.6 ms) while still capping two writes on one endpoint (~294.9 ms).
 */
void femu_test_pcie_fabric_uplink(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, FEMU_DATA_SIZE);
    QPCIDevice *pdev[2] = { NULL, NULL };
    FemuCtrlState c[2];
    g_autofree char *bad = NULL;
    g_autofree char *mismatch = NULL;
    uint64_t model[2];
    uint64_t cnt = 0;
    uint16_t cid[2];
    uint16_t got;
    int64_t shared_us;
    int64_t single_us;
    int64_t pair_us;
    int64_t ring_us;
    int64_t t0;

    bad = qtest_hmp(qts, "device_add femu,id=fab-bad,addr=5,devsz_mb=1,"
                    "femu_mode=2,pcie_fabric=0,pcie_fabric_mbps=100");
    g_assert_nonnull(strstr(bad, "pcie_fabric_mbps needs a nonzero "
                            "pcie_fabric"));

    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (int i = 0; i < 31; i++) {
        uint64_t prp = cpu_to_le64(buf);

        qtest_memwrite(qts, list + i * 8, &prp, sizeof(prp));
    }

    /* Shared uplink bottleneck: pcie_bandwidth_mbps=2, pcie_fabric_mbps=1. */
    femu_fabric_plug_pair(femu, alloc, 2, 1, pdev, c);
    mismatch = qtest_hmp(qts, "device_add femu,id=fab-mm,addr=7,%s,"
                         "pcie_fabric=7,pcie_bandwidth_mbps=2,"
                         "pcie_fabric_mbps=2", FEMU_FABRIC_GEO);
    g_assert_nonnull(strstr(mismatch, "pcie_fabric 7 already runs at 1 MB/s"));

    for (int i = 0; i < 2; i++) {
        femu_fabric_stage_write(&c[i], 0, 32, buf, list, &cid[i]);
    }
    t0 = g_get_monotonic_time();
    for (int i = 0; i < 2; i++) {
        qpci_io_writel(c[i].pdev, c[i].bar,
                       femu_sq_doorbell(&c[i], c[i].io.qid), c[i].io.sq_tail);
    }
    ring_us = g_get_monotonic_time() - t0;
    for (int i = 0; i < 2; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c[i], &c[i].io, &got, NULL)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(got, ==, cid[i]);
        model[i] = femu_fabric_model_ns(qts, i ? "fab1" : "fab0", &cnt);
        g_assert_cmpuint(cnt, ==, 1);
        g_assert_cmpuint(model[i], >=, 190000000ULL);
    }
    shared_us = g_get_monotonic_time() - t0;
    g_assert_cmpint(shared_us, >=, 310000);
    if (ring_us < 60000) {
        g_assert_cmpuint(MAX(model[0], model[1]), >=, 260000000ULL);
    }
    femu_fabric_unplug_pair(qts, pdev, c);

    /* Private endpoint cap: pcie_bandwidth_mbps=1, pcie_fabric_mbps=4. */
    femu_fabric_plug_pair(femu, alloc, 1, 4, pdev, c);
    femu_fabric_stage_write(&c[0], 0, 32, buf, list, &cid[0]);
    femu_fabric_stage_write(&c[0], 256, 32, buf, list, &cid[1]);
    t0 = g_get_monotonic_time();
    qpci_io_writel(c[0].pdev, c[0].bar,
                   femu_sq_doorbell(&c[0], c[0].io.qid), c[0].io.sq_tail);
    for (int i = 0; i < 2; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c[0], &c[0].io, &got, NULL)),
                        ==, NVME_SUCCESS);
    }
    single_us = g_get_monotonic_time() - t0;
    model[0] = femu_fabric_model_ns(qts, "fab0", &cnt);
    g_assert_cmpuint(cnt, ==, 2);
    g_assert_cmpint(single_us, >=, 280000);
    g_assert_cmpuint(model[0], >=, 440000000ULL);

    for (int i = 0; i < 2; i++) {
        femu_fabric_stage_write(&c[i], 512, 32, buf, list, &cid[i]);
    }
    t0 = g_get_monotonic_time();
    for (int i = 0; i < 2; i++) {
        qpci_io_writel(c[i].pdev, c[i].bar,
                       femu_sq_doorbell(&c[i], c[i].io.qid), c[i].io.sq_tail);
    }
    ring_us = g_get_monotonic_time() - t0;
    for (int i = 0; i < 2; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c[i], &c[i].io, &got, NULL)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(got, ==, cid[i]);
        model[i] = femu_fabric_model_ns(qts, i ? "fab1" : "fab0", &cnt);
        g_assert_cmpuint(cnt, ==, 1);
        g_assert_cmpuint(model[i], >=, 160000000ULL);
    }
    pair_us = g_get_monotonic_time() - t0;
    g_assert_cmpint(pair_us, >=, 155000);
    if (ring_us < 60000) {
        g_assert_cmpuint(MAX(model[0], model[1]), <, 240000000ULL);
    }
    if (pair_us < 260000) {
        g_assert_cmpint(pair_us, <, shared_us);
        g_assert_cmpint(pair_us, <, single_us);
    }
    femu_fabric_unplug_pair(qts, pdev, c);

    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * backend_reserve=off and memdev= HostMemoryBackend integration:
 *   - Demand-paged backend_reserve=off supports Read, Write, Compare,
 *     DSM Deallocate (deterministic 001b zeros via MADV_DONTNEED + DULBE),
 *     and Format NVM.
 *   - memdev= attaches an external memory-backend-ram (reserve=off), rejects
 *     duplicate attach, undersized backends, combination with
 *     backend_reserve=off, and shared (MAP_SHARED) backends combined with
 *     power_loss, durable_at_done, or persist_file, and releases its mapped
 *     claim on device unplug so another controller can reuse it.
 */
void femu_test_memdev_and_reserve(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t wbuf_a = guest_alloc(alloc, 4 * FEMU_DATA_SIZE);
    uint64_t wbuf_b = guest_alloc(alloc, 4 * FEMU_DATA_SIZE);
    uint64_t rbuf = guest_alloc(alloc, 4 * FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t mapped, lost, orphans;
    uint8_t expect_a[FEMU_DATA_SIZE];
    uint8_t expect_b[FEMU_DATA_SIZE];
    uint8_t expect_z[FEMU_DATA_SIZE];
    uint8_t got_page[FEMU_DATA_SIZE];
    g_autofree char *dir = NULL;
    g_autofree char *sh_path = NULL;
    g_autofree char *pf_path = NULL;
    QOSState *qs;

    memset(expect_a, 0x5a, sizeof(expect_a));
    memset(expect_b, 0xa5, sizeof(expect_b));
    memset(expect_z, 0x00, sizeof(expect_z));
    qtest_memset(qts, wbuf_a, 0x5a, 4 * FEMU_DATA_SIZE);
    qtest_memset(qts, wbuf_b, 0xa5, 4 * FEMU_DATA_SIZE);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 4, wbuf_a, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 16, 4, wbuf_b, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_COMPARE, 0, wbuf_a)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_COMPARE, 0, wbuf_b)), ==,
                    NVME_CMP_FAILURE);

    /* Deallocate pages 0..3: DULB when enabled, deterministic zeros after. */
    g_assert_cmphex(FEMU_SC(femu_dealloc_pages(&c, 0, 4, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, NVME_ERROR_RECOVERY, false, 1,
                                             1U << 16, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, rbuf)), ==,
                    NVME_DULB);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, NVME_ERROR_RECOVERY, false, 1,
                                             0, NULL)), ==, NVME_SUCCESS);

    qtest_memset(qts, rbuf, 0xff, 4 * FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 4, rbuf, list)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, rbuf, got_page, sizeof(got_page));
    g_assert_cmpmem(got_page, sizeof(got_page), expect_z, sizeof(expect_z));

    /* Untrimmed pages 16..19 keep their written bytes. */
    qtest_memset(qts, rbuf, 0x00, 4 * FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 16, 4, rbuf, list)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, rbuf, got_page, sizeof(got_page));
    g_assert_cmpmem(got_page, sizeof(got_page), expect_b, sizeof(expect_b));

    /* Format NVM clears remaining pages and mappings cleanly. */
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    qtest_memset(qts, rbuf, 0xff, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 16 * 8, rbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, rbuf, got_page, sizeof(got_page));
    g_assert_cmpmem(got_page, sizeof(got_page), expect_z, sizeof(expect_z));

    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 0);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, rbuf);
    guest_free(alloc, wbuf_b);
    guest_free(alloc, wbuf_a);

    /* External HostMemoryBackend lifecycle & durability invariant gates. */
    dir = g_dir_make_tmp("femu-memdev-XXXXXX", NULL);
    sh_path = g_build_filename(dir, "shared.img", NULL);
    pf_path = g_build_filename(dir, "persist.img", NULL);
    {
        g_autofree char *zeros = g_malloc0(12 * MiB);

        g_assert_true(g_file_set_contents(sh_path, zeros, 12 * MiB, NULL));
    }

    qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-object memory-backend-ram,id=mb0,size=4M "
        "-object memory-backend-ram,id=mb_small,size=1M "
        "-object memory-backend-file,id=mb_sh,size=12M,mem-path=%s,share=on",
        sh_path);

    {
        g_autofree char *out = qtest_hmp(
            qs->qts, "device_add femu,id=md0,addr=5,femu_mode=2,devsz_mb=4,"
            "memdev=mb0");
        QPCIDevice *pdev;
        FemuCtrlState mc = { 0 };
        uint64_t mbuf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);

        g_assert_cmpstr(out, ==, "");
        pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        g_assert_nonnull(pdev);
        femu_enable(&mc, pdev, &qs->alloc);
        femu_create_io_queues(&mc);
        qtest_memset(qs->qts, mbuf, 0x33, FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_rw(&mc, NVME_CMD_WRITE, 0, mbuf)), ==,
                        NVME_SUCCESS);
        qtest_memset(qs->qts, mbuf, 0x00, FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_rw(&mc, NVME_CMD_READ, 0, mbuf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, mbuf, got_page, sizeof(got_page));
        g_assert_cmpuint(got_page[0], ==, 0x33);

        /* Duplicate attach while md0 owns mb0 must be refused. */
        {
            g_autofree char *dup_err = qtest_hmp(
                qs->qts, "device_add femu,id=md_dup,addr=6,femu_mode=2,"
                "devsz_mb=4,memdev=mb0");

            g_assert_nonnull(strstr(dup_err, "already in use"));
        }

        /* Undersized memdev and memdev+backend_reserve=off refusals. */
        {
            g_autofree char *sz_err = qtest_hmp(
                qs->qts, "device_add femu,id=md_sz,addr=6,femu_mode=2,"
                "devsz_mb=4,memdev=mb_small");
            g_autofree char *br_err = qtest_hmp(
                qs->qts, "device_add femu,id=md_br,addr=6,femu_mode=2,"
                "devsz_mb=4,memdev=mb0,backend_reserve=off");

            g_assert_nonnull(strstr(sz_err, "need at least"));
            g_assert_nonnull(strstr(br_err, "backend_reserve=off"));
        }

        /* Shared (MAP_SHARED) memdev refused with volatile/persist modes. */
        {
            static const char *const sgeo =
                "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
                "pls_per_lun=1,luns_per_ch=2,nchs=2";
            g_autofree char *pl_err = qtest_hmp(
                qs->qts, "device_add femu,id=md_pl,addr=6,femu_mode=1,"
                "devsz_mb=4,%s,buffer_size=16,memdev=mb_sh,power_loss=on",
                sgeo);
            g_autofree char *dd_err = qtest_hmp(
                qs->qts, "device_add femu,id=md_dd,addr=6,femu_mode=1,"
                "devsz_mb=4,%s,buffer_size=16,power_loss=on,"
                "memdev=mb_sh,durable_at_done=on", sgeo);
            g_autofree char *pf_err = qtest_hmp(
                qs->qts, "device_add femu,id=md_pf,addr=6,femu_mode=2,"
                "devsz_mb=4,memdev=mb_sh,persist_file=%s", pf_path);

            g_assert_nonnull(strstr(pl_err, "shared memdev"));
            g_assert_nonnull(strstr(dd_err, "shared memdev"));
            g_assert_nonnull(strstr(pf_err, "shared memdev"));
        }

        femu_queue_free(&mc, &mc.io);
        femu_disable(&mc);
        guest_free(&qs->alloc, mbuf);
        g_free(pdev);
        qpci_unplug_acpi_device_test(qs->qts, "md0", 5);
    }

    /* After unplugging md0, mb0 is unmapped and reusable; mb_sh works plain. */
    {
        g_autofree char *out1 = qtest_hmp(
            qs->qts, "device_add femu,id=md1,addr=5,femu_mode=2,devsz_mb=4,"
            "memdev=mb0");
        g_autofree char *out2 = qtest_hmp(
            qs->qts, "device_add femu,id=md2,addr=6,femu_mode=2,devsz_mb=4,"
            "memdev=mb_sh");

        g_assert_cmpstr(out1, ==, "");
        g_assert_cmpstr(out2, ==, "");
        qpci_unplug_acpi_device_test(qs->qts, "md2", 6);
        qpci_unplug_acpi_device_test(qs->qts, "md1", 5);
    }

    qtest_pc_shutdown(qs);
    unlink(pf_path);
    unlink(sh_path);
    rmdir(dir);
}

/*
 * mapping=coarse-iu,iu_pages=4 with buffer_size=16 and perf_hints=on:
 *   - Rejects non-power-of-two iu_pages or iu_pages < 2.
 *   - Scales Identify Namespace NPWG/NPWA/NPDG/NPDA/NOWS to IU granularity.
 *   - Coalesces 4 buffered 4 KiB sub-IU writes into 1 Physical IU write
 *     (4 NAND pages, zero RMW inflation) on Flush.
 *   - Performs partial-IU RMW on FUA sub-IU overwrite (1 host page -> 4 NAND
 *     pages), preserving sibling sub-pages.
 *   - Supports Compare, Write Zeroes, Copy, partial/full-IU DSM Deallocate,
 *     and GC Physical IU relocation with 0 lost and 0 orphan pages.
 */
void femu_test_coarse_iu_ops(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf_a = guest_alloc(alloc, 4 * FEMU_DATA_SIZE);
    uint64_t buf_b = guest_alloc(alloc, 4 * FEMU_DATA_SIZE);
    uint64_t rbuf = guest_alloc(alloc, 4 * FEMU_DATA_SIZE);
    uint64_t idbuf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t mapped, lost, orphans;
    uint8_t id_ns[128];
    uint8_t pg[FEMU_DATA_SIZE];
    QDict *rsp;
    QDict *ctr;
    uint32_t seed = 0x13572468U;

    {
        g_autofree char *e1 = qtest_hmp(
            qts, "device_add femu,id=ciu-bad1,addr=6,femu_mode=1,devsz_mb=2,"
            "mapping=coarse-iu,iu_pages=3");
        g_autofree char *e2 = qtest_hmp(
            qts, "device_add femu,id=ciu-bad2,addr=6,femu_mode=1,devsz_mb=2,"
            "mapping=coarse-iu,iu_pages=1");

        g_assert_nonnull(strstr(e1, "power of two"));
        g_assert_nonnull(strstr(e2, "power of two"));
    }

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    /* 512 B LBAs * 8/page * 4 pages/IU = 32 LBAs -> 0-based hint = 31. */
    g_assert_cmphex(FEMU_SC(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, idbuf)),
                    ==, NVME_SUCCESS);
    qtest_memread(qts, idbuf, id_ns, sizeof(id_ns));
    g_assert_cmpuint(lduw_le_p(id_ns + 64), ==, 31);
    g_assert_cmpuint(lduw_le_p(id_ns + 66), ==, 31);
    g_assert_cmpuint(lduw_le_p(id_ns + 68), ==, 31);
    g_assert_cmpuint(lduw_le_p(id_ns + 70), ==, 31);
    g_assert_cmpuint(lduw_le_p(id_ns + 72), >=, 31);

    qtest_memset(qts, buf_a, 0x41, 4 * FEMU_DATA_SIZE);
    qtest_memset(qts, buf_b, 0x7e, 4 * FEMU_DATA_SIZE);

    /* Write 4 individual 4 KiB sub-pages of IU 0 into the write buffer. */
    for (uint32_t sub = 0; sub < 4; sub++) {
        g_assert_cmphex(FEMU_SC(femu_fdp_wb_write(&c, sub, 1, buf_a, list,
                                                  -1, false)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(FEMU_SC(femu_fdp_wb_flush(&c)), ==, NVME_SUCCESS);

    ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");
    g_assert_cmpuint(qdict_get_int(ctr, "host-write-pages"), ==, 4);
    g_assert_cmpuint(qdict_get_int(ctr, "nand-write-pages"), ==, 4);
    qobject_unref(rsp);

    /* FUA 1-page overwrite of sub-page 1 triggers 4-page Physical IU RMW. */
    g_assert_cmphex(FEMU_SC(femu_fdp_wb_write(&c, 1, 1, buf_b, list,
                                              -1, true)), ==, NVME_SUCCESS);
    ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");
    g_assert_cmpuint(qdict_get_int(ctr, "host-write-pages"), ==, 5);
    g_assert_cmpuint(qdict_get_int(ctr, "nand-write-pages"), ==, 8);
    qobject_unref(rsp);

    for (uint32_t sub = 0; sub < 4; sub++) {
        uint8_t want = (sub == 1) ? 0x7e : 0x41;

        qtest_memset(qts, rbuf, 0x00, FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, sub * 8, rbuf)),
                        ==, NVME_SUCCESS);
        qtest_memread(qts, rbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, want);
        g_assert_cmpuint(pg[FEMU_DATA_SIZE - 1], ==, want);
    }

    /* Compare, Write Zeroes on sub-page 2, Copy to IU 2, partial/full TRIM. */
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_COMPARE, 8, buf_b)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_write_zeroes(&c, 2 * 8, 8)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_fdp_wb_flush(&c)), ==, NVME_SUCCESS);
    qtest_memset(qts, rbuf, 0xff, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 2 * 8, rbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, rbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0x00);

    {
        uint64_t src_slba = 8;
        uint16_t src_nlb = 8;

        g_assert_cmphex(FEMU_SC(femu_copy(&c, list, 8 * 8, &src_slba,
                                          &src_nlb, 1, 1, 0)), ==,
                        NVME_SUCCESS);
    }
    qtest_memset(qts, rbuf, 0x00, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 8 * 8, rbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, rbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0x7e);

    /* Partial trim of sub-page 3 keeps sub-page 1 mapped; full trim frees. */
    g_assert_cmphex(FEMU_SC(femu_dealloc_pages(&c, 3, 1, list)), ==,
                    NVME_SUCCESS);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    g_assert_cmphex(FEMU_SC(femu_dealloc_pages(&c, 0, 4, list)), ==,
                    NVME_SUCCESS);

    /* Churn across the 512-page logical space to force GC IU cleaning. */
    for (int i = 0; i < 640; i++) {
        uint32_t npg = (i % 3 == 0) ? 4 : 1;
        uint32_t base;

        seed = seed * 1103515245U + 12345U;
        base = ((seed >> 8) % (512 - npg));
        if (npg == 4) {
            base &= ~3U;
        }
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, base, npg,
                                                 (i & 1) ? buf_b : buf_a,
                                                 list)), ==, NVME_SUCCESS);
    }
    g_assert_cmphex(FEMU_SC(femu_fdp_wb_flush(&c)), ==, NVME_SUCCESS);

    ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");
    g_assert_cmpuint(qdict_get_int(ctr, "gc-write-pages"), >, 0);
    qobject_unref(rsp);

    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, idbuf);
    guest_free(alloc, rbuf);
    guest_free(alloc, buf_b);
    guest_free(alloc, buf_a);
}

static char *femu_get_ftl_prop_str(QTestState *qts, const char *id,
                                   const char *prop)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':%s}}", path, prop);
    char *val;

    g_assert_true(qdict_haskey(rsp, "return"));
    val = g_strdup(qdict_get_str(rsp, "return"));
    qobject_unref(rsp);
    return val;
}

static uint32_t femu_persist_ftl_schema_on_disk(const char *path,
                                                uint32_t *outer_flags,
                                                gsize *file_len)
{
    g_autofree char *raw = NULL;
    gsize len = 0;

    g_assert_true(g_file_get_contents(path, &raw, &len, NULL));
    g_assert_cmpuint(len, >=, 64);
    g_assert_cmpmem(raw, 8, "FEMUDATA", 8);
    if (outer_flags) {
        *outer_flags = ldl_le_p(raw + 28);
    }
    if (file_len) {
        *file_len = len;
    }
    for (gsize i = 0; i + 16 <= len; i++) {
        if (!memcmp(raw + i, "FEMUFTL1", 8)) {
            return ldl_le_p(raw + i + 8);
        }
    }
    g_assert_not_reached();
}

/*
 * IMPLICIT_SEQ leaf sentinel + Schema 3 (PERSIST_F_SPARSE) checkpointing:
 *   - On a 512 MiB namespace (1 MiB L2P >= SSD_LAZY_MIN, 16 leaves of 64 KiB),
 *     precon_fill_pct=50,precon_pattern=seq produces bit-identical x-ftl-state
 *     with sparse_maps=on (8 IMPLICIT_SEQ leaves) and sparse_maps=off.
 *   - Overwriting and trimming pages inside an IMPLICIT_SEQ leaf materializes
 *     only that leaf while preserving 0 lost and 0 orphan pages.
 *   - Schema 3 + PERSIST_F_SPARSE (0x40) saves the 512 MiB preconditioned
 *     drive in < 512 KiB on disk and round-trips both sparse_maps=on
 *     (IMPLICIT_SEQ + mutations) and mapping=coarse-iu,iu_pages=4 checkpoints
 *     with exact x-ftl-state, x-ftl-check, and byte payloads, while rejecting
 *     mismatched iu_pages on restore.
 */
void femu_test_sparse_persist_and_implicit_seq(void *obj, void *data,
                                               QGuestAllocator *alloc)
{
    static const char *const big_geo =
        "devsz_mb=512,backend_reserve=off,femu_mode=1,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=256,blks_per_pl=160,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2";
    static const char *const ciu_geo =
        "devsz_mb=4,backend_reserve=off,femu_mode=1,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=2,"
        "luns_per_ch=2,nchs=2";
    g_autofree char *dir = g_dir_make_tmp("femu-spersist-XXXXXX", NULL);
    g_autofree char *f_sp = g_build_filename(dir, "sparse.img", NULL);
    g_autofree char *f_ciu = g_build_filename(dir, "coarse.img", NULL);
    g_autofree char *st_dense = NULL;
    g_autofree char *st_sparse = NULL;
    g_autofree char *st_saved = NULL;
    uint8_t pg[FEMU_DATA_SIZE];
    uint32_t flags = 0;
    gsize ckpt_len = 0;

    /* 1. IMPLICIT_SEQ vs dense sequential preconditioning state equivalence. */
    {
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults "
            "-device femu,id=dense,addr=5,%s,precon_fill_pct=50,"
            "precon_pattern=seq,sparse_maps=off "
            "-device femu,id=sp,addr=6,%s,precon_fill_pct=50,"
            "precon_pattern=seq,sparse_maps=on,persist_ftl=on,"
            "persist_file=%s", big_geo, big_geo, f_sp);
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(6, 0));
        FemuCtrlState c = { 0 };
        uint64_t buf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
        uint64_t list = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
        g_autofree char *chk = NULL;
        uint64_t mapped, lost, orphans;

        st_dense = femu_get_ftl_prop_str(qs->qts, "dense", "x-ftl-state");
        st_sparse = femu_get_ftl_prop_str(qs->qts, "sp", "x-ftl-state");
        g_assert_cmpstr(st_sparse, ==, st_dense);

        /* Mutate leaf 0 & leaf 1 while keeping leaves 2..7 IMPLICIT_SEQ. */
        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        qtest_memset(qs->qts, buf, 0x6d, FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                        NVME_SUCCESS);
        qtest_memset(qs->qts, buf, 0x92, FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 9000 * 8, buf)),
                        ==, NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_dealloc_pages(&c, 10, 1, list)), ==,
                        NVME_SUCCESS);

        chk = femu_get_ftl_prop_str(qs->qts, "sp", "x-ftl-check");
        g_assert_cmpint(sscanf(chk, "%" SCNu64 " %" SCNu64 " %" SCNu64,
                               &mapped, &lost, &orphans), ==, 3);
        g_assert_cmpuint(mapped, ==, 65535);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
        st_saved = femu_get_ftl_prop_str(qs->qts, "sp", "x-ftl-state");

        femu_disable(&c);
        femu_queue_free(&c, &c.io);
        qtest_qmp_send(qs->qts, "{'execute':'quit'}");
        qtest_set_expected_status(qs->qts, 0);
        qtest_wait_qemu(qs->qts);
        guest_free(&qs->alloc, list);
        guest_free(&qs->alloc, buf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }

    g_assert_cmpuint(femu_persist_ftl_schema_on_disk(f_sp, &flags, &ckpt_len),
                     ==, 3);
    g_assert_cmphex(flags & 0x40U, ==, 0x40U);
    g_assert_cmpuint(ckpt_len, <, 512 * KiB);

    /* Restore Schema 3 sparse checkpoint and verify exact FTL + byte state. */
    {
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults -device femu,id=sp2,addr=5,%s,"
            "sparse_maps=on,persist_ftl=on,persist_file=%s", big_geo, f_sp);
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        FemuCtrlState c = { 0 };
        uint64_t rbuf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
        g_autofree char *st_restored =
            femu_get_ftl_prop_str(qs->qts, "sp2", "x-ftl-state");
        g_autofree char *chk =
            femu_get_ftl_prop_str(qs->qts, "sp2", "x-ftl-check");
        uint64_t mapped, lost, orphans;

        g_assert_cmpstr(st_restored, ==, st_saved);
        g_assert_cmpint(sscanf(chk, "%" SCNu64 " %" SCNu64 " %" SCNu64,
                               &mapped, &lost, &orphans), ==, 3);
        g_assert_cmpuint(mapped, ==, 65535);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);

        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, rbuf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, rbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, 0x6d);

        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 9000 * 8, rbuf)),
                        ==, NVME_SUCCESS);
        qtest_memread(qs->qts, rbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, 0x92);

        qtest_memset(qs->qts, rbuf, 0xff, FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 10 * 8, rbuf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, rbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, 0x00);

        femu_disable(&c);
        femu_queue_free(&c, &c.io);
        guest_free(&qs->alloc, rbuf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }

    /* 2. Schema 3 save & restore for mapping=coarse-iu,iu_pages=4. */
    {
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults -device femu,id=ciu1,addr=5,%s,"
            "mapping=coarse-iu,iu_pages=4,sparse_maps=on,persist_ftl=on,"
            "persist_file=%s", ciu_geo, f_ciu);
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        FemuCtrlState c = { 0 };
        uint64_t wbuf = guest_alloc(&qs->alloc, 4 * FEMU_DATA_SIZE);
        uint64_t list = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);

        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        qtest_memset(qs->qts, wbuf, 0xc3, 4 * FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 4, wbuf, list)), ==,
                        NVME_SUCCESS);
        qtest_memset(qs->qts, wbuf, 0x3c, FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 5, 1, wbuf, list)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_dealloc_pages(&c, 2, 1, list)), ==,
                        NVME_SUCCESS);

        femu_disable(&c);
        femu_queue_free(&c, &c.io);
        qtest_qmp_send(qs->qts, "{'execute':'quit'}");
        qtest_set_expected_status(qs->qts, 0);
        qtest_wait_qemu(qs->qts);
        guest_free(&qs->alloc, list);
        guest_free(&qs->alloc, wbuf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }

    g_assert_cmpuint(femu_persist_ftl_schema_on_disk(f_ciu, &flags, NULL),
                     ==, 3);
    g_assert_cmphex(flags & 0x40U, ==, 0x40U);

    {
        QOSState *qs = qtest_pc_boot("-machine pc -nodefaults");
        g_autofree char *bad = qtest_hmp(
            qs->qts, "device_add femu,id=ciu_bad,addr=5,%s,mapping=coarse-iu,"
            "iu_pages=8,sparse_maps=on,persist_ftl=on,persist_file=%s",
            ciu_geo, f_ciu);
        g_autofree char *ok = NULL;
        QPCIDevice *pdev;
        FemuCtrlState c = { 0 };
        uint64_t rbuf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
        g_autofree char *chk = NULL;
        uint64_t mapped, lost, orphans;

        g_assert_nonnull(strstr(bad, "other FTL properties"));

        ok = qtest_hmp(
            qs->qts, "device_add femu,id=ciu2,addr=5,%s,mapping=coarse-iu,"
            "iu_pages=4,sparse_maps=on,persist_ftl=on,persist_file=%s",
            ciu_geo, f_ciu);
        g_assert_cmpstr(ok, ==, "");

        chk = femu_get_ftl_prop_str(qs->qts, "ciu2", "x-ftl-check");
        g_assert_cmpint(sscanf(chk, "%" SCNu64 " %" SCNu64 " %" SCNu64,
                               &mapped, &lost, &orphans), ==, 3);
        g_assert_cmpuint(mapped, ==, 4);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);

        pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        g_assert_nonnull(pdev);
        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);

        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, rbuf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, rbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, 0xc3);

        qtest_memset(qs->qts, rbuf, 0xff, FEMU_DATA_SIZE);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 2 * 8, rbuf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, rbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, 0x00);

        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 5 * 8, rbuf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, rbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, 0x3c);

        femu_disable(&c);
        femu_queue_free(&c, &c.io);
        guest_free(&qs->alloc, rbuf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }

    unlink(f_ciu);
    unlink(f_sp);
    rmdir(dir);
}

static void femu_get_poll_stats(QTestState *qts, const char *id,
                                uint64_t v[8])
{
    g_autofree char *s = femu_get_ftl_prop_str(qts, id, "x-poll-stats");

    g_assert_cmpint(sscanf(s,
                           "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
                           &v[0], &v[1], &v[2], &v[3],
                           &v[4], &v[5], &v[6], &v[7]), ==, 8);
}

/*
 * Race-verified opt-in adaptive polling (poll_mode=adaptive):
 *   - Enforces config refusals (invalid poll_mode, idle_backoff, events_file,
 *     sub-5 us pg_rd_lat, and x-replay-clock).
 *   - Verifies two-poller queue sharding (SQ 1 and SQ 2) and FTL
 *     thread park cleanly when idle and wake via BAR0 doorbells (R2, R4, R9)
 *     with zero stranded or duplicate CQEs.
 *   - Forces ARMING-window interleaving via x-poll-arm-hold and verifies
 *     aborted_arms > 0 with zero lost submissions.
 *   - Verifies DBBUF SQ eventidx echoes sq->tail (not ring_prev) while parked
 *     (R1), and wakes on BAR0 doorbell after shadow write (R2).
 *   - Verifies parked query-femu wakeup (R9), adm_freeze/Format NVM wakeup
 *     (R7), and disable (QUIESCED) -> re-enable round-trip.
 */
void femu_test_poll_adaptive_races(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q2 = { 0 };
    uint64_t wbuf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t rbuf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t dbs = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t eis = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint8_t pg[FEMU_DATA_SIZE];
    uint64_t st[8] = { 0 };
    uint64_t st_after[8] = { 0 };

    /* 1. Config refusals (R5, R8). */
    {
        static const char *const sgeo =
            "femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2";
        g_autofree char *e1 = qtest_hmp(
            qts, "device_add femu,id=pm-bad1,addr=6,%s,poll_mode=bogus", sgeo);
        g_autofree char *e2 = qtest_hmp(
            qts, "device_add femu,id=pm-bad2,addr=6,%s,poll_mode=adaptive,"
            "idle_backoff=on", sgeo);
        g_autofree char *e3 = qtest_hmp(
            qts, "device_add femu,id=pm-bad3,addr=6,%s,poll_mode=adaptive,"
            "pg_rd_lat=1000", sgeo);
        g_autofree char *e4 = qtest_hmp(
            qts, "device_add femu,id=pm-bad4,addr=6,%s,poll_mode=adaptive,"
            "events_file=/dev/null", sgeo);
        g_autofree char *e5 = qtest_hmp(
            qts, "device_add femu,id=pm-bad5,addr=6,%s,poll_mode=adaptive,"
            "x-replay-clock=true", sgeo);

        g_assert_nonnull(strstr(e1, "busy"));
        g_assert_nonnull(strstr(e2, "idle_backoff"));
        g_assert_nonnull(strstr(e3, "5000 ns"));
        g_assert_nonnull(strstr(e4, "events_file"));
        g_assert_nonnull(strstr(e5, "x-replay-clock"));
    }

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* Create a second I/O queue pair (qid=2) served by poller 2. */
    {
        NvmeCreateCq ccq = { 0 };
        NvmeCreateSq csq = { 0 };

        femu_queue_init(&c, &q2, 2);
        ccq.opcode = NVME_ADM_CMD_CREATE_CQ;
        ccq.prp1 = cpu_to_le64(q2.cq_addr);
        ccq.cqid = cpu_to_le16(2);
        ccq.qsize = cpu_to_le16(FEMU_QSIZE - 1);
        ccq.cq_flags = cpu_to_le16(NVME_CQ_PC);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, (NvmeCmd *)&ccq)), ==,
                        NVME_SUCCESS);

        csq.opcode = NVME_ADM_CMD_CREATE_SQ;
        csq.prp1 = cpu_to_le64(q2.sq_addr);
        csq.sqid = cpu_to_le16(2);
        csq.cqid = cpu_to_le16(2);
        csq.qsize = cpu_to_le16(FEMU_QSIZE - 1);
        csq.sq_flags = cpu_to_le16(NVME_SQ_PC);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, (NvmeCmd *)&csq)), ==,
                        NVME_SUCCESS);
    }

    /* 2. Idle park verification across pollers and FTL thread (R9). */
    g_usleep(30000);
    femu_get_poll_stats(qts, "gc-test", st);
    g_assert_cmpuint(st[0], >, 0); /* poller parks */
    g_assert_cmpuint(st[3], >, 0); /* ftl parks */

    /* 3. Non-DBBUF BAR0 wakeups on both poller 1 (SQ 1) and poller 2 (SQ 2). */
    qtest_memset(qts, wbuf, 0x5d, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, wbuf)), ==,
                    NVME_SUCCESS);
    {
        NvmeRwCmd rw = { 0 };
        uint16_t got_cid = 0;

        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(wbuf);
        rw.slba = cpu_to_le64(8);
        rw.nlb = cpu_to_le16(7);
        femu_submit(&c, &q2, (NvmeCmd *)&rw);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &q2, &got_cid, NULL)), ==,
                        NVME_SUCCESS);
    }
    qtest_memset(qts, rbuf, 0x00, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 8, rbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, rbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0x5d);

    /* 4. Forced ARMING-window race interleaving via x-poll-arm-hold. */
    {
        QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                               "'path':'/machine/peripheral/gc-test',"
                               "'property':'x-poll-arm-hold','value':true}}");

        g_assert_false(qdict_haskey(rsp, "error"));
        qobject_unref(rsp);

        /* Wait until poller 1 enters ARMING (state 1). */
        int64_t arm_deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
        do {
            femu_get_poll_stats(qts, "gc-test", st);
            if (st[6] == 1) {
                break;
            }
            g_usleep(1000);
        } while (g_get_monotonic_time() < arm_deadline);
        g_assert_cmpuint(st[6], ==, 1);
        qtest_memset(qts, wbuf, 0x77, FEMU_DATA_SIZE);
        {
            NvmeRwCmd rw = { 0 };

            rw.opcode = NVME_CMD_WRITE;
            rw.nsid = cpu_to_le32(1);
            rw.dptr.prp1 = cpu_to_le64(wbuf);
            rw.slba = cpu_to_le64(16);
            rw.nlb = cpu_to_le16(7);
            femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        }
        rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                        "'path':'/machine/peripheral/gc-test',"
                        "'property':'x-poll-arm-hold','value':false}}");
        g_assert_false(qdict_haskey(rsp, "error"));
        qobject_unref(rsp);

        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
        femu_get_poll_stats(qts, "gc-test", st_after);
        g_assert_cmpuint(st_after[2], >, 0); /* aborted_arms > 0 */
    }

    /* 5. DBBUF SQ eventidx echo == sq->tail while parked (R1, R2). */
    {
        NvmeCmd dbbuf = { 0 };
        uint32_t sq1_off = femu_sq_doorbell(&c, 1) - 0x1000;
        uint32_t ei_val = 0;

        qtest_memset(qts, dbs, 0, FEMU_DATA_SIZE);
        qtest_memset(qts, eis, 0, FEMU_DATA_SIZE);
        dbbuf.opcode = NVME_ADM_CMD_DBBUF_CONFIG;
        dbbuf.dptr.prp1 = cpu_to_le64(dbs);
        dbbuf.dptr.prp2 = cpu_to_le64(eis);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &dbbuf)), ==, NVME_SUCCESS);
        c.dbs_addr = dbs;

        /* Let poller 1 arm and park; eventidx must echo sq1->tail. */
        g_usleep(30000);
        qtest_memread(qts, eis + sq1_off, &ei_val, sizeof(ei_val));
        g_assert_cmpuint(le32_to_cpu(ei_val), ==, c.io.sq_tail);

        /* Write shadow doorbell + ring BAR0 (R2 wakeup for DBBUF). */
        qtest_memset(qts, wbuf, 0x99, FEMU_DATA_SIZE);
        {
            NvmeRwCmd rw = { 0 };

            rw.opcode = NVME_CMD_WRITE;
            rw.nsid = cpu_to_le32(1);
            rw.dptr.prp1 = cpu_to_le64(wbuf);
            rw.slba = cpu_to_le64(24);
            rw.nlb = cpu_to_le16(7);
            femu_submit(&c, &c.io, (NvmeCmd *)&rw);
            qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, 1),
                           c.io.sq_tail);
            g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                            NVME_SUCCESS);
        }
        c.dbs_addr = 0;
    }

    /* 6. Parked query-femu wakeup (R9) & adm_freeze Format NVM (R7). */
    g_usleep(20000);
    {
        QDict *rsp;
        QDict *ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");

        g_assert_cmpuint(qdict_get_int(ctr, "host-write-pages"), ==, 4);
        qobject_unref(rsp);
    }
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);

    /* 7. Controller disable (QUIESCED) -> re-enable round-trip (R7). */
    femu_queue_free(&c, &q2);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_usleep(20000);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, wbuf, 0x42, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, wbuf)), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, rbuf, 0x00, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, rbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, rbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0x42);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, eis);
    guest_free(alloc, dbs);
    guest_free(alloc, rbuf);
    guest_free(alloc, wbuf);
}

static void femu_get_power_broker(QTestState *qts, const char *id,
                                  uint64_t v[5])
{
    g_autofree char *s = femu_get_ftl_prop_str(qts, id, "x-power-broker");

    g_assert_cmpint(sscanf(s, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64,
                           &v[0], &v[1], &v[2], &v[3], &v[4]), ==, 5);
}

/*
 * Phase 5A multi-domain parallel FTL workers (ftl_workers) and device-wide
 * power budget broker (device_mw):
 *   - Enforces config refusals (ftl_workers out of range, single namespace,
 *     shared_ftl, and device_mw without energy_*_nj).
 *   - Runs identical 4-namespace concurrent bursts on ftl_workers=1 and
 *     ftl_workers=4 with device_mw=200, verifying byte isolation across all
 *     4 namespaces, power-broker throttling, and invariant total energy
 *     accounting regardless of worker count.
 */
void femu_test_ftl_workers_and_power_broker(void *obj, void *data,
                                            QGuestAllocator *alloc)
{
    static const char *const geo =
        "femu_mode=1,devsz_mb=4,namespaces=4,ns_channel_groups=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=24,"
        "pls_per_lun=1,luns_per_ch=1,nchs=4,device_mw=200,"
        "energy_read_nj=50000,energy_prog_nj=100000,energy_erase_nj=500000";
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    uint64_t pb1[5] = { 0 };
    uint64_t pb4[5] = { 0 };
    uint8_t pg[FEMU_DATA_SIZE];

    /* 1. Refusal checks. */
    {
        g_autofree char *e1 = qtest_hmp(
            qts, "device_add femu,id=fw-b1,addr=6,%s,ftl_workers=0", geo);
        g_autofree char *e2 = qtest_hmp(
            qts, "device_add femu,id=fw-b2,addr=6,%s,ftl_workers=17", geo);
        g_autofree char *e3 = qtest_hmp(
            qts, "device_add femu,id=fw-b3,addr=6,femu_mode=1,devsz_mb=4,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2,ftl_workers=2");
        g_autofree char *e4 = qtest_hmp(
            qts, "device_add femu,id=fw-b4,addr=6,femu_mode=1,devsz_mb=4,"
            "namespaces=2,shared_ftl=on,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,ftl_workers=2");
        g_autofree char *e5 = qtest_hmp(
            qts, "device_add femu,id=fw-b5,addr=6,femu_mode=1,devsz_mb=4,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2,device_mw=200");

        g_assert_nonnull(strstr(e1, "between 1 and 16"));
        g_assert_nonnull(strstr(e2, "between 1 and 16"));
        g_assert_nonnull(strstr(e3, "multi-namespace"));
        g_assert_nonnull(strstr(e4, "independent FTL domains"));
        g_assert_nonnull(strstr(e5, "energy_read_nj"));
    }

    /* 2. Run identical 4-namespace concurrent workload with 1 vs 4 workers. */
    for (int pass = 0; pass < 2; pass++) {
        uint32_t nw = pass == 0 ? 1 : 4;
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults -device femu,id=mw0,addr=5,%s,"
            "ftl_workers=%u", geo, nw);
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        FemuCtrlState c = { 0 };
        uint64_t wbuf[4];
        uint64_t rbuf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);

        g_assert_nonnull(pdev);
        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        for (int ns = 0; ns < 4; ns++) {
            wbuf[ns] = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
            qtest_memset(qs->qts, wbuf[ns], 0x20 + ns, FEMU_DATA_SIZE);
        }

        /* Stage 12 writes across NS 1..4 in one doorbell burst. */
        for (int k = 0; k < 12; k++) {
            uint32_t nsid = (uint32_t)(k % 4) + 1;
            uint64_t slba = (uint64_t)(k / 4) * 8;
            NvmeRwCmd rw = { 0 };

            rw.opcode = NVME_CMD_WRITE;
            rw.nsid = cpu_to_le32(nsid);
            rw.dptr.prp1 = cpu_to_le64(wbuf[nsid - 1]);
            rw.slba = cpu_to_le64(slba);
            rw.nlb = cpu_to_le16(7);
            femu_stage_cmd(&c, &c.io, (NvmeCmd *)&rw);
        }
        qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, c.io.qid),
                       c.io.sq_tail);
        for (int k = 0; k < 12; k++) {
            g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                            NVME_SUCCESS);
        }

        /* Verify byte isolation on all 4 namespaces. */
        for (uint32_t nsid = 1; nsid <= 4; nsid++) {
            qtest_memset(qs->qts, rbuf, 0x00, FEMU_DATA_SIZE);
            g_assert_cmphex(FEMU_SC(femu_rw_ns(&c, NVME_CMD_READ, nsid, 0,
                                               rbuf)), ==, NVME_SUCCESS);
            qtest_memread(qs->qts, rbuf, pg, sizeof(pg));
            g_assert_cmpuint(pg[0], ==, 0x20 + (nsid - 1));
        }

        femu_get_power_broker(qs->qts, "mw0", pass == 0 ? pb1 : pb4);
        femu_queue_free(&c, &c.io);
        femu_disable(&c);
        for (int ns = 0; ns < 4; ns++) {
            guest_free(&qs->alloc, wbuf[ns]);
        }
        guest_free(&qs->alloc, rbuf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }

    /* Device-wide power broker total energy and op counts stay invariant. */
    g_assert_cmpuint(pb1[0], ==, 200);
    g_assert_cmpuint(pb4[0], ==, 200);
    g_assert_cmpuint(pb1[1], ==, 16);
    g_assert_cmpuint(pb4[1], ==, 16);
    g_assert_cmpuint(pb1[2], >, 0);
    g_assert_cmpuint(pb4[2], >, 0);
    g_assert_cmpuint(pb1[4], ==, pb4[4]);
}

/*
 * ftl_inline: with ftl_workers=4 a poller times the reads of a
 * namespace no worker holds. The same mixed burst over four namespaces
 * runs with ftl_inline off and on: every byte reads back on both, each
 * command completes once, the off pass takes no inline step, the on pass
 * takes some, and the modelled latency of a lone read on an idle device
 * is the same on both, so moving the step moves no time.
 */
void femu_test_ftl_inline(void *obj, void *data, QGuestAllocator *alloc)
{
    static const char *const geo =
        "femu_mode=1,devsz_mb=4,namespaces=4,ns_channel_groups=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=24,"
        "pls_per_lun=1,luns_per_ch=1,nchs=4,ftl_workers=4,"
        "pg_rd_lat=40000,pg_wr_lat=200000";
    int64_t steps[2] = { 0, 0 };
    uint64_t lat[2] = { 0, 0 };
    uint8_t pg[FEMU_DATA_SIZE];

    /*
     * Each namespace numbers its pages from its backend offset, so the
     * last of four 2 MiB namespaces ends at 8 MiB, past the 6 MiB of raw
     * geometry its own FTL has: realize refuses it rather than failing
     * each I/O to its tail.
     */
    {
        QTestState *qts = qtest_init("-machine pc -nodefaults");
        g_autofree char *e = qtest_hmp(
            qts, "device_add femu,id=fi-big,addr=6,femu_mode=1,devsz_mb=8,"
            "namespaces=4,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=24,pls_per_lun=1,luns_per_ch=1,nchs=4");

        g_assert_nonnull(strstr(e, "past the"));
        qtest_quit(qts);
    }

    for (int pass = 0; pass < 2; pass++) {
        QOSState *qs = qtest_pc_boot(
            "-machine pc -nodefaults -device femu,id=fi0,addr=5,%s,"
            "ftl_inline=%s", geo, pass ? "on" : "off");
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
        FemuCtrlState c = { 0 };
        uint64_t wbuf[4];
        uint64_t rbuf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
        int64_t t0;

        g_assert_nonnull(pdev);
        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        for (int ns = 0; ns < 4; ns++) {
            wbuf[ns] = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
            qtest_memset(qs->qts, wbuf[ns], 0x40 + ns, FEMU_DATA_SIZE);
        }
        /* 12 writes over the four namespaces in one doorbell */
        for (int k = 0; k < 12; k++) {
            uint32_t nsid = (uint32_t)(k % 4) + 1;
            NvmeRwCmd rw = { 0 };

            rw.opcode = NVME_CMD_WRITE;
            rw.nsid = cpu_to_le32(nsid);
            rw.dptr.prp1 = cpu_to_le64(wbuf[nsid - 1]);
            rw.slba = cpu_to_le64((uint64_t)(k / 4) * 8);
            rw.nlb = cpu_to_le16(7);
            femu_stage_cmd(&c, &c.io, (NvmeCmd *)&rw);
        }
        qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, c.io.qid),
                       c.io.sq_tail);
        for (int k = 0; k < 12; k++) {
            g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                            NVME_SUCCESS);
        }
        for (uint32_t nsid = 1; nsid <= 4; nsid++) {
            for (uint64_t slba = 0; slba < 24; slba += 8) {
                qtest_memset(qs->qts, rbuf, 0, FEMU_DATA_SIZE);
                g_assert_cmphex(FEMU_SC(femu_rw_ns(&c, NVME_CMD_READ, nsid,
                                                   slba, rbuf)), ==,
                                NVME_SUCCESS);
                qtest_memread(qs->qts, rbuf, pg, sizeof(pg));
                g_assert_cmpuint(pg[0], ==, 0x40 + nsid - 1);
                g_assert_cmpuint(pg[sizeof(pg) - 1], ==, 0x40 + nsid - 1);
            }
        }
        /* a lone read on idle dies waits one page read, on both passes */
        g_usleep(2000);
        t0 = g_get_monotonic_time();
        g_assert_cmphex(FEMU_SC(femu_rw_ns(&c, NVME_CMD_READ, 2, 0, rbuf)),
                        ==, NVME_SUCCESS);
        lat[pass] = (uint64_t)(g_get_monotonic_time() - t0);
        steps[pass] = femu_g1_qom_get(qs->qts, "fi0", "x-ftl-inline-steps");

        femu_queue_free(&c, &c.io);
        femu_disable(&c);
        for (int ns = 0; ns < 4; ns++) {
            guest_free(&qs->alloc, wbuf[ns]);
        }
        guest_free(&qs->alloc, rbuf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }
    g_assert_cmpint(steps[0], ==, 0);
    g_assert_cmpint(steps[1], >, 0);
    /* the page read time is a floor the inline step keeps */
    g_assert_cmpuint(lat[0], >=, 40);
    g_assert_cmpuint(lat[1], >=, 40);
}

/*
 * Phase 6D: bounded two-pass program staging buffer backpressure and
 * coarse-pass loss on power cut.
 */
void femu_test_pass2_staging_and_cut(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-device femu,id=power,femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,"
        "pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
        "pg_wr_lat=50000,prog_pass2_ns=40000,prog_pass2_lag=2,"
        "pass2_stage_pages=4,power_loss=on,buffer_size=4096");
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
    uint8_t pg[FEMU_DATA_SIZE];
    g_autofree char *s1 = NULL;
    g_autofree char *s2 = NULL;
    uint64_t live = 0, stalls = 0, stall_ns = 0, cut_corr = 0, p2prog = 0;
    uint64_t sreads = 0;

    g_assert_nonnull(pdev);
    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    memset(pg, 0x5a, sizeof(pg));
    qtest_memwrite(qs->qts, buf, pg, sizeof(pg));

    for (uint64_t i = 0; i < 12; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    s1 = femu_get_ftl_prop_str(qs->qts, "power", "x-pass2-stats");
    g_assert_cmpint(sscanf(s1, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64, &live, &stalls, &stall_ns,
                           &cut_corr, &p2prog, &sreads), ==, 6);
    g_assert_cmpuint(stalls, >, 0);
    g_assert_cmpuint(stall_ns, >, 0);
    g_assert_cmpuint(live, >, 0);

    femu_power_cut(&c);
    s2 = femu_get_ftl_prop_str(qs->qts, "power", "x-pass2-stats");
    g_assert_cmpint(sscanf(s2, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64, &live, &stalls, &stall_ns,
                           &cut_corr, &p2prog, &sreads), ==, 6);
    g_assert_cmpuint(live, ==, 0);
    g_assert_cmpuint(cut_corr, >, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}


/*
 * Phase 6E: Vth read-retry tracker (online vs oracle) and finite shared
 * LDPC decoder contention.
 */
void femu_test_rber_vth_and_ldpc(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    const char *modes[2] = { "online", "oracle" };

    for (int m = 0; m < 2; m++) {
        g_autofree char *cmd = g_strdup_printf(
            "-device femu,id=rb,femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "rber_ppb=3000000,rber_seed=7,rr_steps=4,rr_soft_ns=20000,"
            "rber_timing_only=on,vth_tracker=%s,ldpc_decoders=2", modes[m]);
        QOSState *qs = qtest_pc_boot("%s", cmd);
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
        FemuCtrlState c = { 0 };
        uint64_t buf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
        uint8_t pg[FEMU_DATA_SIZE];
        g_autofree char *s = NULL;
        uint64_t saved = 0, cont = 0, wns = 0, retries = 0, softs = 0;

        g_assert_nonnull(pdev);
        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        memset(pg, 0x33, sizeof(pg));
        qtest_memwrite(qs->qts, buf, pg, sizeof(pg));

        for (uint64_t i = 0; i < 8; i++) {
            g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)),
                            ==, NVME_SUCCESS);
        }
        for (uint64_t i = 0; i < 16; i++) {
            g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, (i % 8) * 8,
                                            buf)), ==, NVME_SUCCESS);
        }
        s = femu_get_ftl_prop_str(qs->qts, "rb", "x-rber-research");
        g_assert_cmpint(sscanf(s, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %"
                               SCNu64 " %" SCNu64, &saved, &cont, &wns,
                               &retries, &softs), ==, 5);
        if (m == 1) {
            /* Oracle ideal tracker eliminates retry steps completely. */
            g_assert_cmpuint(retries, ==, 0);
        }
        femu_queue_free(&c, &c.io);
        femu_disable(&c);
        guest_free(&qs->alloc, buf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }
}

/* A nonzero generation identifies a single write across CID wraps. */
static void mixed_page(uint8_t *page, uint32_t generation)
{
    for (unsigned i = 0; i < FEMU_DATA_SIZE; i += sizeof(uint32_t)) {
        stl_le_p(page + i, generation);
    }
}

static void mixed_stage(FemuCtrlState *c, FemuQueue *writer, unsigned index,
                        uint32_t generation, uint64_t rd, uint64_t wr)
{
    QTestState *qts = c->pdev->bus->qts;
    NvmeRwCmd rw = {
        .opcode = NVME_CMD_READ,
        .nsid = cpu_to_le32(1),
        .dptr.prp1 = cpu_to_le64(rd),
        .nlb = cpu_to_le16(7),
        .slba = cpu_to_le64(index * 8),
    };

    qtest_memset(qts, rd, 0xff, FEMU_DATA_SIZE);
    femu_stage_cmd(c, &c->io, (NvmeCmd *)&rw);
    if (generation) {
        uint8_t page[FEMU_DATA_SIZE];

        mixed_page(page, generation);
        qtest_memwrite(qts, wr, page, sizeof(page));
        rw.opcode = NVME_CMD_WRITE;
        rw.dptr.prp1 = cpu_to_le64(wr);
        femu_stage_cmd(c, writer, (NvmeCmd *)&rw);
    } else {
        uint8_t range[16] = { 0 };
        NvmeCmd dsm = {
            .opcode = NVME_CMD_DSM,
            .nsid = cpu_to_le32(1),
            .dptr.prp1 = cpu_to_le64(wr),
            .cdw11 = cpu_to_le32(FEMU_DSM_AD),
        };

        stl_le_p(range + 4, 8);
        stq_le_p(range + 8, index * 8);
        qtest_memwrite(qts, wr, range, sizeof(range));
        femu_stage_cmd(c, writer, &dsm);
    }
}

/* Read and mutation CIDs alternate. Completions can arrive in any order. */
static void mixed_drain(FemuCtrlState *c, FemuQueue *q, uint16_t first,
                        unsigned depth)
{
    bool seen[FEMU_QSIZE] = { false };

    for (unsigned i = 0; i < depth; i++) {
        uint16_t cid, delta;

        g_assert_cmpint(femu_complete(c, q, &cid, NULL), ==, NVME_SUCCESS);
        delta = cid - first;
        g_assert_cmpuint(delta % 2, ==, 0);
        g_assert_cmpuint(delta / 2, <, depth);
        g_assert_false(seen[delta / 2]);
        seen[delta / 2] = true;
    }
}

static void mixed_verify(FemuCtrlState *c, uint64_t rd, const uint32_t *state,
                         unsigned count)
{
    QTestState *qts = c->pdev->bus->qts;
    uint8_t page[FEMU_DATA_SIZE], want[FEMU_DATA_SIZE];
    uint64_t mapped, lost, orphans, live = 0;
    g_autofree char *check = NULL;

    for (unsigned i = 0; i < count; i++) {
        g_assert_cmpint(femu_rw(c, NVME_CMD_READ, i * 8, rd), ==, NVME_SUCCESS);
        qtest_memread(qts, rd, page, sizeof(page));
        mixed_page(want, state[i]);
        g_assert_cmpmem(page, sizeof(page), want, sizeof(want));
        live += state[i] != 0;
    }
    check = femu_get_ftl_prop_str(qts, "mix", "x-ftl-check");
    g_assert_cmpint(sscanf(check, "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           &mapped, &lost, &orphans), ==, 3);
    g_assert_cmpuint(mapped, ==, live);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
}

/*
 * Each burst races reads against writes and deallocations on another
 * poller. An odd stride visits distinct pages within the burst, so each
 * read can return only its preceding generation or the new one.
 */
void femu_test_inline_mixed(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue writer = { 0 };
    uint64_t wr = guest_alloc(alloc, FEMU_QSIZE * FEMU_DATA_SIZE);
    uint64_t rd = guest_alloc(alloc, FEMU_QSIZE * FEMU_DATA_SIZE);
    uint32_t state[128] = { 0 };
    uint32_t seed = 983, serial = 0;
    bool soak = !g_strcmp0(g_getenv("FEMU_MIXED_SOAK"), "1");
    unsigned bursts = soak ? 16384 : 128;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_create_io_pair(&c, &writer, 2);
    for (unsigned i = 0; i < 2048 + bursts; i++) {
        unsigned depth = i < 2048 ? 1 : FEMU_QSIZE - 1;
        uint32_t next[FEMU_QSIZE];
        unsigned index[FEMU_QSIZE];
        uint16_t first = c.cid;

        seed = seed * 1664525 + 1013904223;
        for (unsigned j = 0; j < depth; j++) {
            unsigned offset = j * FEMU_DATA_SIZE;

            index[j] = ((seed >> 25) + j * (seed | 1)) % ARRAY_SIZE(state);
            next[j] = serial % 5 ? serial + 1 : 0;
            serial++;
            mixed_stage(&c, &writer, index[j], next[j], rd + offset,
                        wr + offset);
        }
        femu_zap_ring(&c, i & 1 ? &writer : &c.io);
        femu_zap_ring(&c, i & 1 ? &c.io : &writer);
        mixed_drain(&c, &c.io, first, depth);
        mixed_drain(&c, &writer, first + 1, depth);
        for (unsigned j = 0; j < depth; j++) {
            uint8_t page[FEMU_DATA_SIZE], want[FEMU_DATA_SIZE];
            uint32_t generation;

            qtest_memread(qts, rd + j * FEMU_DATA_SIZE, page, sizeof(page));
            generation = ldl_le_p(page);
            g_assert_true(generation == state[index[j]] ||
                          generation == next[j]);
            mixed_page(want, generation);
            g_assert_cmpmem(page, sizeof(page), want, sizeof(want));
            state[index[j]] = next[j];
        }
        if (soak && i >= 2048 && (i + 1 - 2048) % 4096 == 0) {
            mixed_verify(&c, rd, state, ARRAY_SIZE(state));
            femu_disable(&c);
            femu_queue_free(&c, &writer);
            femu_queue_free(&c, &c.io);
            memset(&c, 0, sizeof(c));
            femu_enable(&c, &femu->dev, alloc);
            femu_create_io_queues(&c);
            femu_create_io_pair(&c, &writer, 2);
            mixed_verify(&c, rd, state, ARRAY_SIZE(state));
        }
    }
    g_assert_cmpuint(femu_ftl_trace_id(qts, "mix", 5), >, 0);
    mixed_verify(&c, rd, state, ARRAY_SIZE(state));
    g_assert_cmpuint(femu_g1_qom_get(qts, "mix", "x-ftl-inline-steps"), >, 0);
    femu_disable(&c);
    femu_queue_free(&c, &writer);
    femu_queue_free(&c, &c.io);
    guest_free(alloc, rd);
    guest_free(alloc, wr);
}

/* Mapped reads pay the same NAND time and count once in either path. */
void femu_test_lun_inline(void *obj, void *data, QGuestAllocator *alloc)
{
    const char *opts[] = {
        "ftl_inline=off", "ftl_inline=on", "ftl_inline=on,ch_xfer_lat=1000",
        "ftl_inline=on,gc_thres_pcent=1,gc_thres_pcent_high=100",
        "ftl_inline=on,gc_thres_pcent=1,gc_thres_pcent_high=100,"
        "gc_policy=random",
        "ftl_inline=on,queues=2,multipoller_enabled=1,poller_ratio=1",
    };

    for (int pass = 0; pass < ARRAY_SIZE(opts); pass++) {
        QOSState *qs = qtest_pc_boot(
            "%s-device femu,id=fi,%sfemu_mode=1,devsz_mb=4,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
            "pls_per_lun=%d,luns_per_ch=2,nchs=2,pg_rd_lat=10000000,%s",
            data ? "-device femu-subsys,id=sub0,nqn=sub0,fdp=on,"
                   "fdp.nruh=4,fdp.runs=262144 " : "",
            data ? "subsys=sub0," : "", pass == 5 && !data ? 2 : 1,
            opts[pass]);
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
        FemuCtrlState c = { 0 };
        uint64_t buf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
        uint8_t want[FEMU_DATA_SIZE], got[FEMU_DATA_SIZE];
        uint64_t reads, steps;
        int64_t start;

        g_assert_nonnull(pdev);
        femu_enable(&c, pdev, &qs->alloc);
        femu_create_io_queues(&c);
        for (int gen = 0; gen < 2; gen++) {
            memset(want, 0x31 + gen, sizeof(want));
            qtest_memwrite(qs->qts, buf, want, sizeof(want));
            g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==,
                            NVME_SUCCESS);
            reads = femu_ftl_trace_id(qs->qts, "fi", 6);
            start = g_get_monotonic_time();
            for (int i = 0; i < 4; i++) {
                qtest_memset(qs->qts, buf, 0, sizeof(got));
                g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==,
                                NVME_SUCCESS);
                qtest_memread(qs->qts, buf, got, sizeof(got));
                g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
            }
            g_assert_cmpint(g_get_monotonic_time() - start, >=, 40000);
            g_assert_cmpuint(femu_ftl_trace_id(qs->qts, "fi", 6), ==,
                             reads + 4);
        }
        if (pass == 5) {
            /* Walk past the first plane and verify each page separately. */
            for (int i = 1; i <= 8; i++) {
                memset(want, 0x80 + i, sizeof(want));
                qtest_memwrite(qs->qts, buf, want, sizeof(want));
                g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 8 * i, buf),
                                ==, NVME_SUCCESS);
            }
            reads = femu_ftl_trace_id(qs->qts, "fi", 6);
            for (int i = 8; i > 0; i--) {
                memset(want, 0x80 + i, sizeof(want));
                qtest_memset(qs->qts, buf, 0, sizeof(got));
                g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 8 * i, buf),
                                ==, NVME_SUCCESS);
                qtest_memread(qs->qts, buf, got, sizeof(got));
                g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
            }
            g_assert_cmpuint(femu_ftl_trace_id(qs->qts, "fi", 6), ==,
                             reads + 8);
        }
        steps = femu_g1_qom_get(qs->qts, "fi", "x-ftl-inline-steps");
        /* Only ordinary greedy collection can skip the empty heap. */
        if (pass == 1 || pass == 3 || pass == 5) {
            g_assert_cmpuint(steps, >, 0);
        } else {
            g_assert_cmpuint(steps, ==, 0);
        }
        if (pass == 3) {
            /*
             * Close the line containing the overwrite. One invalid
             * page is below the collection policy's minimum, but the
             * victim heap is no longer empty.
             */
            for (int i = 1; i <= 64; i++) {
                g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 8 * i, buf),
                                ==, NVME_SUCCESS);
            }
            g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==,
                            NVME_SUCCESS);
            g_assert_cmpuint(femu_g1_qom_get(qs->qts, "fi",
                                             "x-ftl-inline-steps"), ==,
                             steps);
        }
        femu_queue_free(&c, &c.io);
        femu_disable(&c);
        guest_free(&qs->alloc, buf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }
}

/*
 * Phase 6A: FDP same-RUH vs cross-RUH overwrite interference counters.
 */
void femu_test_fdp_interference(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-device femu-subsys,id=sub0,nqn=sub0,fdp=on,fdp.nruh=4,fdp.nrg=1,"
        "fdp.runs=262144 "
        "-device femu,id=fdp0,subsys=sub0,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2");
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
    uint8_t pg[FEMU_DATA_SIZE];
    NvmeRwCmd rw;
    g_autofree char *s = NULL;
    uint64_t same_ruh = 0, cross_ruh = 0, mixed = 0;

    g_assert_nonnull(pdev);
    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    memset(pg, 0x77, sizeof(pg));
    qtest_memwrite(qs->qts, buf, pg, sizeof(pg));

    /* Write LBA 0 with placement handle 0, then overwrite with 0, then 1. */
    for (int step = 0; step < 3; step++) {
        uint16_t ph = step == 2 ? 1 : 0;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.slba = cpu_to_le64(0);
        rw.nlb = cpu_to_le16(7);
        rw.control = cpu_to_le16(2 << 4); /* DTYPE = 2 (Placement) */
        rw.dspec = cpu_to_le16(ph);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }

    s = femu_get_ftl_prop_str(qs->qts, "fdp0", "x-fdp-interference");
    g_assert_cmpint(sscanf(s, "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           &same_ruh, &cross_ruh, &mixed), ==, 3);
    g_assert_cmpuint(same_ruh, >=, 1);
    g_assert_cmpuint(cross_ruh, >=, 1);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}


/*
 * Phase 7A: Zero-base-edit PCIe SR-IOV (PF/VF capability, Identify CNS 14h/15h,
 * Virtualization Management 1Ch resource assign/online/offline, and VF enable).
 */
static void sriov_request(FemuCtrlState *c, uint32_t action,
                          uint16_t nr, uint16_t status)
{
    NvmeCmd cmd = { .opcode = NVME_ADM_CMD_VIRT_MNGMT };
    uint32_t result;

    cmd.cdw10 = cpu_to_le32(action);
    cmd.cdw11 = cpu_to_le32(nr);
    femu_submit(c, &c->admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(c, &c->admin, NULL, &result)),
                    ==, status);
    if (!status) {
        g_assert_cmpuint(result, ==, nr);
    }
}

static void sriov_primary_caps(FemuCtrlState *c, QTestState *qts,
                               uint64_t buf, uint16_t vq, uint16_t vi)
{
    NvmeCmd cmd = { .opcode = NVME_ADM_CMD_IDENTIFY };
    uint8_t page[4096];
    uint32_t queues;

    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_PRIMARY_CTRL_CAP);
    femu_submit(c, &c->admin, &cmd);
    g_assert_cmphex(femu_complete(c, &c->admin, NULL, NULL), ==, 0);
    qtest_memread(qts, buf, page, sizeof(page));
    g_assert_cmpuint(ldl_le_p(page + 36), ==, 0);
    g_assert_cmpuint(lduw_le_p(page + 40), ==, vq);
    g_assert_cmpuint(lduw_le_p(page + 42), ==, 9);
    g_assert_cmpuint(ldl_le_p(page + 68), ==, 0);
    g_assert_cmpuint(lduw_le_p(page + 72), ==, vi);
    g_assert_cmpuint(lduw_le_p(page + 74), ==, 9);
    g_assert_cmphex(femu_get_feature(c, NVME_NUMBER_OF_QUEUES, 0,
                                    0, 0, &queues), ==, 0);
    g_assert_cmphex(queues, ==, (7 + vq) * 0x10001u);
}

static void sriov_enable_vf(FemuCtrlState *pf, FemuCtrlState *vc,
                            QPCIDevice *vf, unsigned index)
{
    vc->pdev = vf;
    vc->alloc = pf->alloc;
    vc->bar.addr = 0xe0100000 + index * 32768;
    vc->lba_size = pf->lba_size;
    femu_queue_init(vc, &vc->admin, 0);
    qpci_io_writel(vf, vc->bar, 0x24,
                   ((FEMU_QSIZE - 1) << 16) | (FEMU_QSIZE - 1));
    qpci_io_writeq(vf, vc->bar, 0x28, vc->admin.sq_addr);
    qpci_io_writeq(vf, vc->bar, 0x30, vc->admin.cq_addr);
    qpci_io_writel(vf, vc->bar, 0x14, (6u << 16) | (4u << 20) | 1u);
    g_assert_cmpuint(qpci_io_readl(vf, vc->bar, 0x1c) & NVME_CSTS_READY,
                     !=, 0);
}

void femu_test_sriov_namespaces(void *obj, void *data, QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine q35 "
        "-device femu,id=pf0,addr=04.0,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,sriov_max_vfs=2,sriov_vq_flexible=8,"
        "sriov_vi_flexible=4,namespaces=2,sriov_vf_nsids=2:1");
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState pf = { 0 }, vc[2] = { 0 };
    QPCIDevice vf[2] = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t cap = 0xb0000000ULL + (4ULL << 15) + 0x108;
    uint8_t page[4096];

    qtest_outl(qs->qts, 0xcf8, 0x80000060);
    qtest_outl(qs->qts, 0xcfc, 0xb0000001);
    femu_enable(&pf, pdev, &qs->alloc);
    femu_create_io_queues(&pf);
    for (unsigned i = 1; i <= 2; i++) {
        sriov_request(&pf, (i << 16) | 8, 3, 0);
        sriov_request(&pf, (i << 16) | 0x108, 2, 0);
        sriov_request(&pf, (i << 16) | 9, 0, 0);
    }
    qtest_writel(qs->qts, cap + 0x24, 0xe0100000);
    qtest_writel(qs->qts, cap + 0x28, 0);
    qtest_writew(qs->qts, cap + 0x10, 2);
    qtest_writew(qs->qts, cap + 0x08, 9);
    for (unsigned i = 0; i < 2; i++) {
        FemuCtrlState *v = &vc[i];
        NvmeCmd cmd = { .opcode = NVME_ADM_CMD_IDENTIFY };
        unsigned own = 2 - i, other = i + 1;

        vf[i].bus = qs->pcibus;
        vf[i].devfn = QPCI_DEVFN(4, i + 1);
        qpci_config_writew(&vf[i], PCI_COMMAND,
                           PCI_COMMAND_MASTER | PCI_COMMAND_MEMORY);
        sriov_enable_vf(&pf, v, &vf[i], i);
        femu_create_io_queues(v);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        /* Active and allocated lists retain the original PF namespace ID. */
        for (unsigned cns = 2; cns <= 0x10; cns += 14) {
            cmd.cdw10 = cpu_to_le32(cns);
            femu_submit(v, &v->admin, &cmd);
            g_assert_cmphex(femu_complete(v, &v->admin, NULL, NULL), ==, 0);
            qtest_memread(qs->qts, buf, page, sizeof(page));
            g_assert_cmpuint(ldq_le_p(page), ==, own);
        }
        cmd.cdw10 = 0;
        cmd.nsid = cpu_to_le32(other);
        femu_submit(v, &v->admin, &cmd);
        g_assert_cmphex(femu_complete(v, &v->admin, NULL, NULL), ==, 0);
        qtest_memread(qs->qts, buf, page, sizeof(page));
        g_assert_cmpuint(ldq_le_p(page), ==, 0);
        cmd.opcode = NVME_ADM_CMD_FORMAT_NVM;
        cmd.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
        femu_submit(v, &v->admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(v, &v->admin, NULL, NULL)),
                        ==, NVME_INVALID_OPCODE);
        memset(page, 0x51 + i, sizeof(page));
        qtest_memwrite(qs->qts, buf, page, sizeof(page));
        g_assert_cmphex(FEMU_SC(femu_rw_ns(v, NVME_CMD_WRITE, own, 0, buf)),
                        ==, NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_rw_ns(v, NVME_CMD_WRITE, other, 0, buf)),
                        ==, NVME_INVALID_NSID);
        g_assert_cmphex(FEMU_SC(femu_rw_ns(v, NVME_CMD_READ, other, 0, buf)),
                        ==, NVME_INVALID_NSID);
    }
    for (unsigned i = 0; i < 2; i++) {
        sriov_request(&pf, ((i + 1) << 16) | 7, 0, 0);
        femu_queue_free(&vc[i], &vc[i].io);
        femu_queue_free(&vc[i], &vc[i].admin);
    }
    qtest_writew(qs->qts, cap + 0x08, 0);
    for (unsigned i = 0; i < 2; i++) {
        qtest_memset(qs->qts, buf, 0, sizeof(page));
        g_assert_cmphex(femu_rw_ns(&pf, NVME_CMD_READ, 2 - i, 0, buf), ==, 0);
        qtest_memread(qs->qts, buf, page, sizeof(page));
        g_assert_cmpuint(page[0], ==, 0x51 + i);
    }
    femu_queue_free(&pf, &pf.io);
    femu_disable(&pf);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}

static uint64_t sriov_stage_count(QTestState *qts, const char *path,
                                  bool reset)
{
    g_autoptr(QDict) info = qtest_qmp_assert_success_ref(qts,
        "{'execute':'query-femu-stages','arguments':"
        "{'path':%s,'reset':%i}}", path, reset);

    g_assert_true(qdict_haskey(info, "causes"));
    return qdict_get_int(femu_stage(info, "total"), "count");
}

static void sriov_check_stages(QTestState *qts)
{
    const char *pf = "/machine/peripheral/pf0";
    g_autoptr(QDict) rsp = qtest_qmp(qts, "{'execute':'qom-list',"
        "'arguments':{'path':'/machine/unattached'}}");
    QListEntry *entry;
    unsigned active = 0;

    QLIST_FOREACH_ENTRY(qdict_get_qlist(rsp, "return"), entry) {
        QDict *item = qobject_to(QDict, qlist_entry_obj(entry));
        g_autofree char *path = NULL;

        if (strcmp(qdict_get_str(item, "type"), "child<femu>")) {
            continue;
        }
        path = g_strdup_printf("/machine/unattached/%s",
                               qdict_get_str(item, "name"));
        if (sriov_stage_count(qts, path, false)) {
            active++;
            g_assert_cmpuint(sriov_stage_count(qts, path, true), ==, 1);
            g_assert_cmpuint(sriov_stage_count(qts, path, false), ==, 0);
        }
    }
    g_assert_cmpuint(active, ==, 1);
    g_assert_cmpuint(sriov_stage_count(qts, pf, false), ==, 1);
}

void femu_test_sriov_pf_vf(void *obj, void *data, QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine q35 "
        "-device femu,id=pf0,addr=04.0,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,sriov_max_vfs=2,sriov_vq_flexible=8,"
        "sriov_vi_flexible=4,sriov_vf_bw_mbps=500,mdts=7,"
        "wrr=on,multipoller_enabled=1,poller_ratio=8,"
        "poll_mode=adaptive,io_stages=on,stage_ns=on,io_causes=on");
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4096);
    uint64_t cfg = 0xb0000000ULL + (4ULL << 15);
    uint8_t page[4096];
    uint8_t pf_id[4096];
    NvmeCmd cmd;
    g_autofree char *s = NULL;
    uint32_t max_v = 0, num_v = 0, on_v = 0, vq_a = 0, vi_a = 0;
    uint64_t flr = 0;

    g_assert_nonnull(pdev);
    /* Enable Q35 PCIEXBAR ECAM window at 0xb0000000 for extended config. */
    qtest_outl(qs->qts, 0xcf8, 0x80000000 | 0x60);
    qtest_outl(qs->qts, 0xcfc, 0xb0000001);
    femu_enable(&c, pdev, &qs->alloc);
    /* Pending increases reserve capacity. Only PF FLR changes limits. */
    sriov_request(&c, 0x10001, 1, NVME_INVALID_CTRL_ID);
    sriov_request(&c, 0x201, 1, NVME_INVALID_FIELD);
    sriov_request(&c, 1, 9, NVME_INVALID_NUM_RESOURCES);
    sriov_request(&c, 1, 8, 0);
    sriov_request(&c, 1, 8, 0);
    sriov_request(&c, 0x101, 3, 0);
    sriov_request(&c, 0x10008, 1, NVME_INVALID_FIELD);
    sriov_request(&c, 0x10108, 2, NVME_INVALID_FIELD);
    sriov_primary_caps(&c, qs->qts, buf, 0, 0);
    femu_flr_reenable(&c, true);
    sriov_primary_caps(&c, qs->qts, buf, 8, 3);
    sriov_request(&c, 1, 0, 0);
    sriov_request(&c, 0x101, 0, 0);
    sriov_request(&c, 0x10008, 1, NVME_INVALID_FIELD);
    femu_flr_reenable(&c, true);
    sriov_primary_caps(&c, qs->qts, buf, 0, 0);
    sriov_request(&c, 0x10008, 2, 0);
    sriov_request(&c, 1, 7, NVME_INVALID_RESOURCE_ID);
    sriov_request(&c, 0x10008, 0, 0);
    femu_create_io_queues(&c);

    /* Identify Controller (CNS 01h): NVME_OACS_VIRT_MGMT must be set. */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_CTRL);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                    NVME_SUCCESS);
    qtest_memread(qs->qts, buf, page, sizeof(page));
    g_assert_true((lduw_le_p(page + 256) & (1 << 7)) != 0);

    /* Identify Primary Controller Capabilities (CNS 14h). */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_PRIMARY_CTRL_CAP);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                    NVME_SUCCESS);
    qtest_memread(qs->qts, buf, page, sizeof(page));
    g_assert_cmpuint(page[4], ==, 0x3);           /* CRT = VQ | VI */
    g_assert_cmpuint(ldl_le_p(page + 32), ==, 8); /* VQFRT = 8 */
    g_assert_cmpuint(ldl_le_p(page + 64), ==, 4); /* VIFRT = 4 */

    /* Secondary Online needs nvq >= 2. */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_VIRT_MNGMT;
    cmd.cdw10 = cpu_to_le32((1u << 16) | (0u << 8) | 0x8); /* Assign 1 VQ */
    cmd.cdw11 = cpu_to_le32(1);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                    NVME_SUCCESS);

    cmd.cdw10 = cpu_to_le32((1u << 16) | (1u << 8) | 0x8); /* Assign 2 VI */
    cmd.cdw11 = cpu_to_le32(2);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                    NVME_SUCCESS);

    cmd.cdw10 = cpu_to_le32((1u << 16) | 0x9);             /* Online SC 1 */
    cmd.cdw11 = 0;
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                    NVME_INVALID_FIELD);

    /* Assign 3 VQ (Admin + 2 I/O queues) to SC 1 and Online. */
    cmd.cdw10 = cpu_to_le32((1u << 16) | (0u << 8) | 0x8);
    cmd.cdw11 = cpu_to_le32(3);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                    NVME_SUCCESS);

    cmd.cdw10 = cpu_to_le32((1u << 16) | 0x9);             /* Online SC 1 */
    cmd.cdw11 = 0;
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                    NVME_SUCCESS);

    /* Identify Secondary Controller List (CNS 15h): SC 1 online, 3 VQ, 2 VI. */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_SECONDARY_CTRL_LIST);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                    NVME_SUCCESS);
    qtest_memread(qs->qts, buf, page, sizeof(page));
    g_assert_cmpuint(page[0], ==, 2);
    g_assert_cmpuint(lduw_le_p(page + 32), ==, 1);     /* SCID 1 */
    g_assert_cmpuint(page[32 + 4], ==, 1);             /* SCS online */
    g_assert_cmpuint(lduw_le_p(page + 32 + 10), ==, 3);/* NVQ = 3 */
    g_assert_cmpuint(lduw_le_p(page + 32 + 12), ==, 2);/* NVI = 2 */

    /* Program SR-IOV VF BAR0 and enable 2 VFs via Q35 ECAM. */
    qtest_writel(qs->qts, cfg + 0x108 + 0x24, 0xe0100000);
    qtest_writel(qs->qts, cfg + 0x108 + 0x28, 0);
    qtest_writew(qs->qts, cfg + 0x108 + 0x10, 2);
    qtest_writew(qs->qts, cfg + 0x108 + 0x08, 0x0009);

    s = femu_get_ftl_prop_str(qs->qts, "pf0", "x-sriov-stats");
    g_assert_cmpint(sscanf(s, "%u %u %u %u %u %" SCNu64, &max_v, &num_v, &on_v,
                           &vq_a, &vi_a, &flr), ==, 6);
    g_assert_cmpuint(max_v, ==, 2);
    g_assert_cmpuint(num_v, ==, 2);
    g_assert_cmpuint(on_v, ==, 1);
    g_assert_cmpuint(vq_a, ==, 5);
    g_assert_cmpuint(vi_a, ==, 2);

    /* PF writes LBA 0 with 0x99. */
    memset(page, 0x99, sizeof(page));
    qtest_memwrite(qs->qts, buf, page, sizeof(page));
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);

    /*
     * Real VF 0 (SCID 1, ONLINE) & VF 1 (SCID 2, OFFLINE) end-to-end test:
     * VF 0 is at devfn (4, 1) with BAR0 at 0xe0100000; VF 1 is at (4, 2)
     * with BAR0 at 0xe0100000 + vf_bar_sz (32 KiB for nr_q=4, nr_v=2).
     */
    {
        QPCIDevice vf0_dev = { .bus = qs->pcibus, .devfn = QPCI_DEVFN(4, 1) };
        QPCIDevice vf1_dev = { .bus = qs->pcibus, .devfn = QPCI_DEVFN(4, 2) };
        QPCIDevice *vf0 = &vf0_dev;
        QPCIDevice *vf1 = &vf1_dev;
        FemuCtrlState vc = { 0 };
        QPCIBar vf1_bar = { .addr = 0xe0100000 + 32768 };
        uint64_t vf_asq = guest_alloc(&qs->alloc, 4096);
        uint64_t vf_acq = guest_alloc(&qs->alloc, 4096);
        NvmeCreateCq ccq = { 0 };
        uint32_t csts;

        qpci_config_writew(vf0, PCI_COMMAND,
                           PCI_COMMAND_MASTER | PCI_COMMAND_MEMORY);
        qpci_config_writew(vf1, PCI_COMMAND,
                           PCI_COMMAND_MASTER | PCI_COMMAND_MEMORY);

        /* Offline VF 1 must fail CC.EN with CSTS.CFS set. */
        qpci_io_writel(vf1, vf1_bar, 0x24, (15u << 16) | 15u);
        qpci_io_writeq(vf1, vf1_bar, 0x28, vf_asq);
        qpci_io_writeq(vf1, vf1_bar, 0x30, vf_acq);
        qpci_io_writel(vf1, vf1_bar, 0x14, (6u << 16) | (4u << 20) | 1u);
        csts = qpci_io_readl(vf1, vf1_bar, 0x1c);
        g_assert_cmpuint(csts & NVME_CSTS_READY, ==, 0);
        g_assert_cmpuint(csts & NVME_CSTS_FAILED, !=, 0);
        guest_free(&qs->alloc, vf_asq);
        guest_free(&qs->alloc, vf_acq);

        /* Online VF 0: bring up Admin + I/O queues on its real BAR0. */
        sriov_enable_vf(&c, &vc, vf0, 0);

        /* VF 0 Identify Controller reports cntlid == 1. */
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_IDENTIFY;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_CTRL);
        femu_submit(&c, &c.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, buf, pf_id, sizeof(pf_id));
        femu_submit(&vc, &vc.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&vc, &vc.admin, NULL, NULL)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, buf, page, sizeof(page));
        g_assert_cmpuint(lduw_le_p(page + 78), ==, 1);
        /* SN, MN and FR name the subsystem: the same on PF and VF */
        g_assert_cmpuint(page[4], !=, 0);
        g_assert_cmpmem(page + 4, 60, pf_id + 4, 60);
        g_assert_cmpmem(page + 64, 8, pf_id + 64, 8);
        /* CMIC: multi-controller subsystem; the VF is an SR-IOV VF */
        g_assert_cmphex(pf_id[76] & 0x6, ==, 0x2);
        g_assert_cmphex(page[76] & 0x6, ==, 0x6);
        /* the VF takes the PF's MDTS, not the property default */
        g_assert_cmpuint(pf_id[77], ==, 7);
        g_assert_cmpuint(page[77], ==, 7);

        /* NMIC: namespace 1 is shared by the PF and VF controllers */
        cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_NS);
        cmd.nsid = cpu_to_le32(1);
        femu_submit(&vc, &vc.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&vc, &vc.admin, NULL, NULL)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, buf, page, sizeof(page));
        g_assert_cmphex(page[30] & 0x1, ==, 0x1);
        cmd.nsid = 0;

        /* VF 0 must reject CQ creation beyond assigned nvq (2) or nvi (2). */
        ccq.opcode = NVME_ADM_CMD_CREATE_CQ;
        ccq.prp1 = cpu_to_le64(buf);
        ccq.cqid = cpu_to_le16(3);
        ccq.qsize = cpu_to_le16(FEMU_QSIZE - 1);
        ccq.cq_flags = cpu_to_le16(NVME_CQ_PC);
        femu_submit(&vc, &vc.admin, (NvmeCmd *)&ccq);
        g_assert_cmphex(FEMU_SC(femu_complete(&vc, &vc.admin, NULL, NULL)), ==,
                        NVME_INVALID_QID);

        ccq.cqid = cpu_to_le16(1);
        ccq.irq_vector = cpu_to_le16(2);
        femu_submit(&vc, &vc.admin, (NvmeCmd *)&ccq);
        g_assert_cmphex(FEMU_SC(femu_complete(&vc, &vc.admin, NULL, NULL)), ==,
                        NVME_INVALID_IRQ_VECTOR);

        /* Create VF 0 I/O queue 1 and verify PF <-> VF shared-media I/O. */
        femu_create_io_queues(&vc);
        memset(page, 0, sizeof(page));
        qtest_memwrite(qs->qts, buf, page, sizeof(page));
        g_assert_cmphex(FEMU_SC(femu_rw(&vc, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, buf, page, sizeof(page));
        g_assert_cmpuint(page[0], ==, 0x99);
        sriov_check_stages(qs->qts);

        memset(page, 0x77, sizeof(page));
        qtest_memwrite(qs->qts, buf, page, sizeof(page));
        g_assert_cmphex(FEMU_SC(femu_rw(&vc, NVME_CMD_WRITE, 8, buf)), ==,
                        NVME_SUCCESS);

        /* PF reads back what VF 0 wrote to LBA 8. */
        memset(page, 0, sizeof(page));
        qtest_memwrite(qs->qts, buf, page, sizeof(page));
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 8, buf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qs->qts, buf, page, sizeof(page));
        g_assert_cmpuint(page[0], ==, 0x77);

        /* Bring SC 1 offline via PF: VF 0 must reset (CSTS.RDY == 0). */
        cmd.opcode = NVME_ADM_CMD_VIRT_MNGMT;
        cmd.cdw10 = cpu_to_le32((1u << 16) | 0x7);
        cmd.cdw11 = 0;
        femu_submit(&c, &c.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, NULL, NULL)), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(qpci_io_readl(vf0, vc.bar, 0x1c) & NVME_CSTS_READY,
                         ==, 0);

        femu_queue_free(&vc, &vc.io);
        femu_queue_free(&vc, &vc.admin);
    }

    /* Taking a VF offline must leave the primary queues running. */
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 8, buf), ==, 0);
    qtest_memread(qs->qts, buf, page, sizeof(page));
    g_assert_cmpuint(page[0], ==, 0x77);

    /* Disable VFs cleanly. */
    qtest_writew(qs->qts, cfg + 0x108 + 0x08, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}

/* The migration status of @qts and, when asked, its bitmap sync count. */
static char *femu_mig_query(QTestState *qts, int64_t *syncs)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'query-migrate'}");
    QDict *ret = qdict_get_qdict(rsp, "return");
    char *status = g_strdup(qdict_haskey(ret, "status") ?
                            qdict_get_str(ret, "status") : "none");

    if (syncs) {
        QDict *ram = qdict_haskey(ret, "ram") ?
                     qdict_get_qdict(ret, "ram") : NULL;

        *syncs = ram && qdict_haskey(ram, "dirty-sync-count") ?
                 qdict_get_int(ram, "dirty-sync-count") : 0;
    }
    qobject_unref(rsp);
    return status;
}

static void femu_mig_wait(QTestState *qts, const char *want, int sec)
{
    int64_t deadline = g_get_monotonic_time() + sec * G_USEC_PER_SEC;

    for (;;) {
        g_autofree char *st = femu_mig_query(qts, NULL);

        if (!strcmp(st, want)) {
            return;
        }
        if (strcmp(want, "failed")) {
            g_assert_cmpstr(st, !=, "failed");
        }
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        g_usleep(10 * 1000);
    }
}

/* Cancel after VM stop, when the pollers have already been quiesced. */
static void vmstate_cancel(QTestState *qts, const char *dir)
{
    g_autofree char *file = g_build_filename(dir, "cancel.mig", NULL);
    g_autofree char *uri = g_strdup_printf("file:%s", file);
    QDict *rsp;

    qtest_qmp_assert_success(qts, "{'execute':'migrate-set-capabilities',"
                             "'arguments':{'capabilities':[{'capability':"
                             "'pause-before-switchover','state':true}]}}");
    qtest_qmp_assert_success(qts, "{'execute':'migrate',"
                             "'arguments':{'uri':%s}}", uri);
    femu_mig_wait(qts, "pre-switchover", 30);
    rsp = qtest_qmp(qts, "{'execute':'query-status'}");
    g_assert_false(qdict_get_bool(qdict_get_qdict(rsp, "return"), "running"));
    qobject_unref(rsp);
    qtest_qmp_assert_success(qts, "{'execute':'migrate_cancel'}");
    femu_mig_wait(qts, "cancelled", 30);
    rsp = qtest_qmp(qts, "{'execute':'query-status'}");
    g_assert_true(qdict_get_bool(qdict_get_qdict(rsp, "return"), "running"));
    qobject_unref(rsp);
    qtest_qmp_assert_success(qts, "{'execute':'migrate-set-capabilities',"
                             "'arguments':{'capabilities':[{'capability':"
                             "'pause-before-switchover','state':false}]}}");
    unlink(file);
}

/*
 * Phase 7B: QEMU VMState live migration (M0-M2) of an enabled BBSSD
 * controller over a UNIX socket, preserving payload bytes, FTL mapping,
 * BAR0 state, and active I/O queues on the destination.
 */
static void vmstate_ack_temperature(FemuCtrlState *c, uint64_t sbuf)
{
    /*
     * Acknowledge a temperature alert without clearing its cause. The
     * source has no held request, log mask or queued event left to send.
     */
    uint16_t request, completed;
    uint32_t event;
    uint8_t warning;

    g_assert_cmpint(FEMU_SC(femu_set_feature(c, NVME_ASYNCHRONOUS_EVENT_CONF,
                    false, 0, NVME_SMART_TEMPERATURE, NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(c, NVME_TEMPERATURE_THRESHOLD,
                    false, 0, 1, NULL)), ==, NVME_SUCCESS);
    request = femu_aer(c);
    g_assert_cmpint(FEMU_SC(femu_complete(c, &c->admin, &completed, &event)),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(completed, ==, request);
    g_assert_cmphex(event, ==, 0x20101);
    femu_smart_temp(c, sbuf, &warning);
    g_assert_true(warning & NVME_SMART_TEMPERATURE);
}

static void vmstate_reselect_peer(QTestState *src, QTestState *dst,
                                  FemuCtrlState *c, uint64_t buf)
{
    static const char query[] = "{'execute':'query-femu-migration'}";
    static const char select_peer[] = "{'execute':'femu-set-migration-peer',"
                                     "'arguments':{'peer':%p}}";
    g_autoptr(QDict) info = qtest_qmp_assert_success_ref(dst, query);
    QDict *caps = qdict_get_qdict(info, "receive");
    g_autoptr(QDict) legacy = qdict_clone_shallow(caps);
    g_autoptr(QDict) err = NULL;
    g_autoptr(QDict) current = NULL;

    g_assert_true(qdict_get_bool(caps, "temperature-latch"));
    qdict_del(legacy, "temperature-latch");
    qtest_qmp_assert_success(src, select_peer, qobject_ref(legacy));
    vmstate_ack_temperature(c, buf);
    err = qtest_qmp_assert_failure_ref(src, select_peer, qobject_ref(legacy));
    g_assert_nonnull(strstr(qdict_get_str(err, "desc"), "temperature"));
    current = qtest_qmp_assert_success_ref(src, query);
    g_assert_true(qobject_is_equal(QOBJECT(qdict_get_qdict(current, "peer")),
                                   QOBJECT(legacy)));
    qtest_qmp_assert_success(src, select_peer, qobject_ref(caps));
}

static void vmstate_check_temperature(FemuCtrlState *c)
{
    uint16_t request, completed;
    uint32_t event;

    /* Only a fresh crossing may complete the next request. */
    g_assert_cmpint(FEMU_SC(femu_set_feature(c, NVME_TEMPERATURE_THRESHOLD,
                    false, 0, 1, NULL)), ==, NVME_SUCCESS);
    request = femu_aer(c);
    g_assert_cmpint(FEMU_SC(femu_set_feature(c, NVME_TEMPERATURE_THRESHOLD,
                    false, 0, UINT16_MAX, NULL)), ==, NVME_SUCCESS);
    g_assert_false(femu_cq_ready(c, &c->admin));
    g_assert_cmpint(FEMU_SC(femu_set_feature(c, NVME_TEMPERATURE_THRESHOLD,
                    false, 0, 1, NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_complete(c, &c->admin, &completed, &event)),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(completed, ==, request);
    g_assert_cmphex(event, ==, 0x20101);
}

static void vmstate_roundtrip(bool multi, bool sparse, bool cancel, bool v3)
{
    g_autofree char *dir = g_dir_make_tmp("femu-vmstate-mig-XXXXXX", NULL);
    g_autofree char *sock = g_build_filename(dir, "mig.sock", NULL);
    g_autofree char *uri = g_strdup_printf("unix:%s", sock);
#ifdef CONFIG_LINUX
    bool staged = multi || v3;
#else
    bool staged = false;
#endif
    g_autofree char *dev = g_strdup_printf(
        "-device femu,id=mig0,addr=04.0,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,oncs=0x1f,migratable=on,namespaces=%u,sparse_maps=%s,"
        "mig_file_staging=%s,mig_stream_v3=%s,mig_async_events=%s",
        multi ? 2 : 1, sparse ? "on" : "off", staged ? "on" : "off",
        v3 ? "on" : "off", multi ? "on" : "off");
    QOSState *src = qtest_pc_boot("%s", dev);
    QOSState *dst = qtest_pc_boot("%s -incoming %s", dev, uri);
    QPCIDevice *spdev = qpci_device_find(src->pcibus, QPCI_DEVFN(4, 0));
    QPCIDevice *dpdev = qpci_device_find(dst->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState sc = { 0 };
    FemuCtrlState dc = { 0 };
    uint64_t sbuf = guest_alloc(&src->alloc, FEMU_DATA_SIZE);
    uint8_t pg[FEMU_DATA_SIZE];
    g_autofree char *st = NULL;
    uint32_t mig_on = 0, ftl_b = 0;
    uint64_t data_b = 0;
    uint64_t epoch = 0, saves = 0, loads = 0;
    int64_t deadline;

    g_assert_nonnull(spdev);
    g_assert_nonnull(dpdev);
    if (staged && !cancel) {
        qtest_qmp_assert_success(dst->qts,
            "{'execute':'qom-set','arguments':{'path':'/machine/peripheral/"
            "mig0','property':'x-mig-measure','value':1}}");
    }
    femu_enable(&sc, spdev, &src->alloc);
    femu_create_io_queues(&sc);

    /* Write distinct patterns on source before live migration. */
    memset(pg, 0xab, sizeof(pg));
    qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_WRITE, 0, sbuf)), ==,
                    NVME_SUCCESS);
    if (cancel) {
        uint8_t expected[FEMU_DATA_SIZE];

        g_autofree char *file = g_build_filename(dir, "held.mig", NULL);
        g_autofree char *held = g_strdup_printf("file:%s", file);

        vmstate_cancel(src->qts, dir);
        g_assert_cmpint(femu_lsi_gen(&sc, sbuf, 16, true), ==, 0);
        qtest_qmp_assert_success(src->qts, "{'execute':'migrate',"
                                 "'arguments':{'uri':%s}}", held);
        femu_mig_wait(src->qts, "failed", 30);
        QDict *reply = qtest_qmp(src->qts, "{'execute':'query-migrate'}");
        QDict *ret = qdict_get_qdict(reply, "return");
        g_assert_nonnull(strstr(qdict_get_str(ret, "error-desc"), "RAE=0"));
        qobject_unref(reply);
        unlink(file);
        g_assert_cmpint(femu_lsi_gen(&sc, sbuf, 16, false), ==, 0);
        memset(expected, 0xab, sizeof(expected));
        qtest_memset(src->qts, sbuf, 0, sizeof(pg));
        g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_READ, 0, sbuf)), ==,
                        NVME_SUCCESS);
        qtest_memread(src->qts, sbuf, pg, sizeof(pg));
        g_assert_cmpmem(pg, sizeof(pg), expected, sizeof(expected));
    }
    memset(pg, 0xcd, sizeof(pg));
    qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw_ns(&sc, NVME_CMD_WRITE,
                                      multi ? 2 : 1, 8, sbuf)), ==,
                    NVME_SUCCESS);

    /*
     * Force different semantics for written, unwritten and poisoned
     * LBAs even if RAM migration preserved every payload byte.
     */
    uint32_t vector;
    g_assert_cmphex(FEMU_SC(femu_set_feature(&sc, NVME_ERROR_RECOVERY,
                    false, 1, 0x10005, NULL)), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_WRITE_UNCOR, 32, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&sc, NVME_INTERRUPT_VECTOR_CONF,
                    NVME_GETFEAT_SELECT_CURRENT, 0, 0, &vector)), ==,
                    NVME_SUCCESS);
    vector ^= 1U << 16;
    g_assert_cmphex(FEMU_SC(femu_set_feature(&sc, NVME_INTERRUPT_VECTOR_CONF,
                    false, 0, vector, NULL)), ==, NVME_SUCCESS);

    if (!multi && !sparse) {
        if (v3) {
            vmstate_reselect_peer(src->qts, dst->qts, &sc, sbuf);
        } else {
            vmstate_ack_temperature(&sc, sbuf);
        }
    }

    /*
     * Mask an admin MSI and consume its CQE before switchover. Only
     * the pending interrupt latch can cause delivery after unmask.
     */
    uint64_t msi_addr = guest_alloc(&src->alloc, 4096);
    uint8_t msi = qpci_find_capability(spdev, PCI_CAP_ID_MSI, 0);
    g_assert_cmpint(msi, !=, 0);
    qtest_writel(src->qts, msi_addr, 0);
    qpci_config_writel(spdev, msi + PCI_MSI_ADDRESS_LO, msi_addr);
    qpci_config_writel(spdev, msi + PCI_MSI_ADDRESS_HI, msi_addr >> 32);
    qpci_config_writew(spdev, msi + PCI_MSI_DATA_64, 0x4321);
    uint16_t flags = qpci_config_readw(spdev, msi + PCI_MSI_FLAGS);
    qpci_config_writew(spdev, msi + PCI_MSI_FLAGS,
                       (flags & ~PCI_MSI_FLAGS_QSIZE) | PCI_MSI_FLAGS_ENABLE);
    qpci_io_writel(spdev, sc.bar, 0xc, 1);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&sc, 0x15,
                    false, 0, 30, NULL)), ==, NVME_SUCCESS);

    /* Live migrate from src to dst over UNIX socket. */
    qtest_qmp_assert_success(src->qts,
                             "{'execute':'migrate','arguments':{'uri':%s}}",
                             uri);
    deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
    for (;;) {
        QDict *rsp = qtest_qmp(src->qts, "{'execute':'query-migrate'}");
        QDict *ret = qdict_get_qdict(rsp, "return");
        const char *status = qdict_get_str(ret, "status");
        bool done = !strcmp(status, "completed");

        g_assert_cmpstr(status, !=, "failed");
        qobject_unref(rsp);
        if (done) {
            break;
        }
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        g_usleep(10 * 1000);
    }

    /* Verify destination VMState load metrics. */
    st = femu_get_ftl_prop_str(dst->qts, "mig0", "x-mig-stats");
    g_assert_cmpint(sscanf(st, "%u %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %u %" SCNu64,
                           &mig_on, &epoch, &saves, &loads, &ftl_b,
                           &data_b), ==, 6);
    g_assert_cmpuint(mig_on, ==, 1);
    g_assert_cmpuint(epoch, ==, 1);
    g_assert_cmpuint(loads, ==, 1);
    g_assert_cmpuint(ftl_b, >, 0);
    g_assert_cmpuint(data_b, ==, 4 * 1024 * 1024);

    g_autofree char *stage = femu_get_ftl_prop_str(dst->qts, "mig0",
                                                  "x-mig-stage");
    if (staged && !cancel) {
        int64_t allocated, received, restored;
        int64_t page = qemu_real_host_page_size();
        int64_t bound = ROUND_UP(ftl_b, page);

        g_assert_cmpint(sscanf(stage, "%" SCNd64 " %" SCNd64 " %" SCNd64,
                              &allocated, &received, &restored), ==, 3);
        g_assert_cmpint(allocated, >=, 0);
        g_assert_cmpint(allocated % 512, ==, 0);
        g_assert_cmpint(received, >=, 0);
        g_assert_cmpint(received, <=, bound);
        g_assert_cmpint(received % page, ==, 0);
        g_assert_cmpint(restored, >=, 0);
        g_assert_cmpint(restored, <=, bound);
        g_assert_cmpint(restored % page, ==, 0);
    } else {
        g_assert_cmpstr(stage, ==, "-1 -1 -1");
    }

    /* Resume destination and verify migrated data + post-migration writes. */
    qtest_qmp_assert_success(dst->qts, "{'execute':'cont'}");
    dc = sc;
    dc.pdev = dpdev;
    dc.alloc = &dst->alloc;
    dc.bar = qpci_iomap(dpdev, 0, NULL);
    qpci_device_enable(dpdev);
    g_assert_cmphex(qtest_readl(dst->qts, msi_addr), ==, 0);
    qpci_io_writel(dpdev, dc.bar, 0x10, 1);
    g_assert_cmphex(qtest_readl(dst->qts, msi_addr), ==, 0x4321);

    if (!multi && !sparse) {
        vmstate_check_temperature(&dc);
    }

    memset(pg, 0, sizeof(pg));
    qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ, 0, sbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0xab);

    g_assert_cmphex(FEMU_SC(femu_rw_ns(&dc, NVME_CMD_READ,
                                      multi ? 2 : 1, 8, sbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0xcd);

    /* RAM readback alone cannot establish that the FTL was restored. */
    {
        QDict *rsp = qtest_qmp(dst->qts, "{'execute':'query-femu',"
                               "'arguments':{'path':'/machine/peripheral/mig0'}}");
        QDict *ret = qdict_get_qdict(rsp, "return");
        QList *nss = qdict_get_qlist(ret, "namespaces");
        QListEntry *entry;

        g_assert_cmpuint(qlist_size(nss), ==, multi ? 2 : 1);
        QLIST_FOREACH_ENTRY(nss, entry) {
            QDict *ns = qobject_to(QDict, qlist_entry_obj(entry));
            QDict *ctr = qdict_get_qdict(ns, "counters");

            g_assert_cmpint(qdict_get_int(ctr, "host-write-pages"), ==,
                            multi ? 1 : 2);
        }
        qobject_unref(rsp);
    }

    uint32_t result;
    g_assert_cmphex(FEMU_SC(femu_get_feature(&dc, NVME_INTERRUPT_VECTOR_CONF,
                    NVME_GETFEAT_SELECT_CURRENT, 0, 0, &result)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(result, ==, vector);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&dc, 0x15,
                    NVME_GETFEAT_SELECT_CURRENT, 0, 0, &result)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(result, ==, (10U << 16) | 30);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&dc, NVME_ERROR_RECOVERY,
                    NVME_GETFEAT_SELECT_CURRENT, 1, 0, &result)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0x10005);
    g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ, 24, sbuf)), ==,
                    NVME_DULB);
    g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ, 32, sbuf)), ==,
                    NVME_UNRECOVERED_READ);

    /* Issue a new write on destination after migration and read it back. */
    memset(pg, 0xef, sizeof(pg));
    qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_WRITE, 16, sbuf)), ==,
                    NVME_SUCCESS);
    memset(pg, 0, sizeof(pg));
    qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ, 16, sbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0xef);

    qpci_iounmap(dpdev, dc.bar);
    g_free(dpdev);
    qtest_pc_shutdown(dst);

    femu_queue_free(&sc, &sc.io);
    femu_disable(&sc);
    guest_free(&src->alloc, sbuf);
    g_free(spdev);
    qtest_pc_shutdown(src);
    unlink(sock);
    rmdir(dir);
}

void femu_test_vmstate_live_migrate(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    vmstate_roundtrip(false, false, false, false);
    vmstate_roundtrip(true, false, false, false);
    vmstate_roundtrip(false, true, false, false);
    vmstate_roundtrip(true, true, false, false);
#ifdef CONFIG_LINUX
    vmstate_roundtrip(false, false, false, true);
    vmstate_roundtrip(true, false, false, true);
    vmstate_roundtrip(true, true, false, true);
#endif
}

void femu_test_vmstate_cancel_retry(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    vmstate_roundtrip(true, true, true, false);
#ifdef CONFIG_LINUX
    vmstate_roundtrip(true, false, true, true);
#endif
}

/*
 * Milestone A safety regressions:
 *  - P0-1/P0-6: Refuse unsupported migratable=on and ftl_workers>1 configs.
 *  - P0-4: PF teardown (device_del) while SR-IOV VFs are active must uninit
 *          VF MSI-X inside bar0 without crashing or leaking.
 *  - P0-7: Cross-poller IC wakeup under poll_mode=adaptive when SQ 1 (poller 1)
 *          posts to a CQ whose vector is owned by parked poller 2.
 */
void femu_test_milestone_a_safety(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;

    /* 1. Config refusals (P0-1 containment, P0-6). */
    {
        static const char *const sgeo =
            "femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2";
        g_autofree char *e1 = qtest_hmp(
            qts,
            "device_add femu,id=ma-m1,addr=6,femu_mode=2,devsz_mb=4,"
            "migratable=on");
        g_autofree char *e2 = qtest_hmp(
            qts,
            "device_add femu,id=ma-m2,addr=6,%s,migratable=on,vwc=1", sgeo);
        g_autofree char *e3 = qtest_hmp(
            qts,
            "device_add femu,id=ma-w1,addr=6,%s,namespaces=2,"
            "ftl_workers=2,gc_idle_ms=100", sgeo);
        g_autofree char *e4 = qtest_hmp(
            qts,
            "device_add femu,id=ma-w2,addr=6,%s,namespaces=2,"
            "ftl_workers=2,plm=on", sgeo);
        g_autofree char *e5 = qtest_hmp(
            qts,
            "device_add femu,id=ma-w3,addr=6,%s,namespaces=2,"
            "ftl_workers=2,x-opal=on", sgeo);
        g_autofree char *e6 = qtest_hmp(
            qts,
            "device_add femu,id=ma-m3,addr=6,%s,namespaces=2,"
            "migratable=on,shared_ftl=on",
            sgeo);
        g_autofree char *e7 = qtest_hmp(
            qts,
            "device_add femu,id=ma-m4,addr=6,%s,meta=8,mc=3,migratable=on",
            sgeo);

        static const char *const invalid[] = {
            "1", "1:1", "1:0", "1:3", "1:2:3", "1:2x", "1:2,ns_mgmt=on",
        };

        for (size_t i = 0; i < ARRAY_SIZE(invalid); i++) {
            g_autofree char *err = qtest_hmp(
                qts, "device_add femu,id=bad-vf,addr=6,%s,namespaces=2,"
                "sriov_max_vfs=2,sriov_vf_nsids=%s", sgeo, invalid[i]);

            g_assert_nonnull(strstr(err, "sriov_vf_nsids"));
        }
        g_assert_nonnull(strstr(e1, "bbssd mode"));
        g_assert_nonnull(strstr(e2, "volatile write cache"));
        g_assert_nonnull(strstr(e3, "ftl_workers > 1"));
        g_assert_nonnull(strstr(e4, "ftl_workers > 1"));
        g_assert_nonnull(strstr(e5, "ftl_workers > 1"));
        g_assert_nonnull(strstr(e6, "independent bbssd"));
        g_assert_nonnull(strstr(e7, "metadata/PI"));
    }

    /* 2. SR-IOV PF teardown with active VFs (P0-4). */
    {
        QOSState *qs = qtest_pc_boot(
            "-machine q35 "
            "-device femu,id=ma-pf,addr=04.0,femu_mode=1,devsz_mb=4,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2,sriov_max_vfs=2,"
            "sriov_vq_flexible=8,sriov_vi_flexible=4");
        uint64_t cfg = 0xb0000000ULL + (4ULL << 15);

        qtest_outl(qs->qts, 0xcf8, 0x80000000 | 0x60);
        qtest_outl(qs->qts, 0xcfc, 0xb0000001);
        qtest_writew(qs->qts, cfg + 0x108 + 0x10, 2);
        qtest_writew(qs->qts, cfg + 0x108 + 0x08, 0x0009);
        /* Shut down while VFs are active: exercises VF msix_uninit(bar0). */
        qtest_pc_shutdown(qs);
    }

    /* 2. Cross-poller IC wakeup under poll_mode=adaptive (P0-7). */
    {
        QOSState *qs = qtest_pc_boot(
            "-device femu,id=ma-ic,addr=04.0,femu_mode=1,devsz_mb=4,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2,poll_mode=adaptive,"
            "multipoller_enabled=1,poller_ratio=2,queues=4,"
            "pg_rd_lat=50000,pg_wr_lat=200000,blk_er_lat=2000000");
        QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
        FemuCtrlState c = { 0 };
        FemuQueue q1 = { 0 };
        NvmeCreateCq ccq = { 0 };
        NvmeCreateSq csq = { 0 };
        NvmeCmd sf = { 0 };
        uint64_t buf = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
        NvmeRwCmd rw = { 0 };
        uint16_t got_cid = 0;

        g_assert_nonnull(pdev);
        femu_enable(&c, pdev, &qs->alloc);
        qpci_msix_enable(pdev);

        /* Enable Interrupt Coalescing: thr=8 (cdw11[7:0]=7), time=1 (100us). */
        sf.opcode = NVME_ADM_CMD_SET_FEATURES;
        sf.cdw10 = cpu_to_le32(NVME_INTERRUPT_COALESCING);
        sf.cdw11 = cpu_to_le32((1u << 8) | 7u);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &sf)), ==, NVME_SUCCESS);

        /*
         * Create CQ 1 with IRQ enabled on vector=2 (owned by poller 2) and
         * SQ 1 (poller 1) targeting CQ 1. Let poller 2 park first.
         */
        femu_queue_init(&c, &q1, 1);
        ccq.opcode = NVME_ADM_CMD_CREATE_CQ;
        ccq.prp1 = cpu_to_le64(q1.cq_addr);
        ccq.cqid = cpu_to_le16(1);
        ccq.qsize = cpu_to_le16(FEMU_QSIZE - 1);
        ccq.cq_flags = cpu_to_le16(NVME_CQ_PC | NVME_CQ_IEN);
        ccq.irq_vector = cpu_to_le16(2);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, (NvmeCmd *)&ccq)), ==,
                        NVME_SUCCESS);

        csq.opcode = NVME_ADM_CMD_CREATE_SQ;
        csq.prp1 = cpu_to_le64(q1.sq_addr);
        csq.sqid = cpu_to_le16(1);
        csq.cqid = cpu_to_le16(1);
        csq.qsize = cpu_to_le16(FEMU_QSIZE - 1);
        csq.sq_flags = cpu_to_le16(NVME_SQ_PC);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, (NvmeCmd *)&csq)), ==,
                        NVME_SUCCESS);

        /* Let both pollers park. */
        g_usleep(30000);

        /* Submit a single write on SQ 1 (below thr=8 -> held on vector 2). */
        qtest_memset(qs->qts, buf, 0x3c, FEMU_DATA_SIZE);
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.slba = cpu_to_le64(0);
        rw.nlb = cpu_to_le16(7);
        femu_submit(&c, &q1, (NvmeCmd *)&rw);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &q1, &got_cid, NULL)), ==,
                        NVME_SUCCESS);

        /* Poller 2 must wake up and fire the coalesced MSI-X vector 2. */
        {
            int64_t dl = g_get_monotonic_time() + 2 * G_USEC_PER_SEC;
            bool fired = false;

            while (g_get_monotonic_time() < dl) {
                if (qpci_msix_pending(pdev, 2)) {
                    fired = true;
                    break;
                }
                g_usleep(1000);
            }
            g_assert_true(fired);
        }

        femu_queue_free(&c, &q1);
        femu_disable(&c);
        guest_free(&qs->alloc, buf);
        g_free(pdev);
        qtest_pc_shutdown(qs);
    }
}

/*
 * Milestone B: Production-grade VMState live migration of a 128 MiB BBSSD
 * via QEMU dirty-tracked RAMBlock, preserving MSI-X, NVMe features, and
 * data beyond the old 64 MiB cap.
 */
void femu_test_vmstate_migrate_128mb(void *obj, void *data,
                                     QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-vmstate-128m-XXXXXX", NULL);
    g_autofree char *sock = g_build_filename(dir, "mig.sock", NULL);
    g_autofree char *uri = g_strdup_printf("unix:%s", sock);
    const char *dev =
        "-device femu,id=mig128,addr=04.0,femu_mode=1,devsz_mb=128,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=64,blks_per_pl=160,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,migratable=on,"
        "backend_reserve=off";
    QOSState *src = qtest_pc_boot("%s", dev);
    QOSState *dst = qtest_pc_boot("%s -incoming %s", dev, uri);
    QPCIDevice *spdev = qpci_device_find(src->pcibus, QPCI_DEVFN(4, 0));
    QPCIDevice *dpdev = qpci_device_find(dst->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState sc = { 0 };
    FemuCtrlState dc = { 0 };
    uint64_t sbuf = guest_alloc(&src->alloc, FEMU_DATA_SIZE);
    uint8_t pg[FEMU_DATA_SIZE];
    NvmeCmd sf = { 0 };
    NvmeCmd gf = { 0 };
    uint32_t res = 0;
    int64_t deadline;

    g_assert_nonnull(spdev);
    g_assert_nonnull(dpdev);
    femu_enable(&sc, spdev, &src->alloc);
    qpci_msix_enable(spdev);
    femu_create_io_queues(&sc);

    /* Configure Interrupt Coalescing feature on source. */
    sf.opcode = NVME_ADM_CMD_SET_FEATURES;
    sf.cdw10 = cpu_to_le32(NVME_INTERRUPT_COALESCING);
    sf.cdw11 = cpu_to_le32((2u << 8) | 3u);
    g_assert_cmphex(FEMU_SC(femu_admin(&sc, &sf)), ==, NVME_SUCCESS);

    /* Write at LBA 0 and at 72 MiB offset (LBA 147456 > 64 MiB). */
    memset(pg, 0x42, sizeof(pg));
    qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_WRITE, 0, sbuf)), ==,
                    NVME_SUCCESS);
    memset(pg, 0x9e, sizeof(pg));
    qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_WRITE, 147456, sbuf)), ==,
                    NVME_SUCCESS);

    /* Live migrate from src to dst over UNIX socket. */
    qtest_qmp_assert_success(src->qts,
                             "{'execute':'migrate','arguments':{'uri':%s}}",
                             uri);
    deadline = g_get_monotonic_time() + 60 * G_USEC_PER_SEC;
    for (;;) {
        QDict *rsp = qtest_qmp(src->qts, "{'execute':'query-migrate'}");
        QDict *ret = qdict_get_qdict(rsp, "return");
        const char *status = qdict_get_str(ret, "status");
        bool done = !strcmp(status, "completed");

        g_assert_cmpstr(status, !=, "failed");
        qobject_unref(rsp);
        if (done) {
            break;
        }
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        g_usleep(10 * 1000);
    }

    /* Resume destination and verify features + 72 MiB data + new write. */
    qtest_qmp_assert_success(dst->qts, "{'execute':'cont'}");
    dc = sc;
    dc.pdev = dpdev;
    dc.alloc = &dst->alloc;
    dc.bar = qpci_iomap(dpdev, 0, NULL);
    qpci_device_enable(dpdev);

    gf.opcode = NVME_ADM_CMD_GET_FEATURES;
    gf.cdw10 = cpu_to_le32(NVME_INTERRUPT_COALESCING);
    femu_submit(&dc, &dc.admin, &gf);
    g_assert_cmphex(FEMU_SC(femu_complete(&dc, &dc.admin, NULL, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, (2u << 8) | 3u);

    memset(pg, 0, sizeof(pg));
    qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ, 0, sbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0x42);

    memset(pg, 0, sizeof(pg));
    qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ, 147456, sbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(dst->qts, sbuf, pg, sizeof(pg));
    g_assert_cmpuint(pg[0], ==, 0x9e);

    qpci_iounmap(dpdev, dc.bar);
    g_free(dpdev);
    qtest_pc_shutdown(dst);

    femu_queue_free(&sc, &sc.io);
    femu_disable(&sc);
    guest_free(&src->alloc, sbuf);
    g_free(spdev);
    qtest_pc_shutdown(src);
    unlink(sock);
    rmdir(dir);
}


/* A page that names its generation, so a torn or stale copy shows. */
static void femu_mig_pattern(uint8_t *pg, uint32_t gen)
{
    for (int k = 0; k < FEMU_DATA_SIZE; k++) {
        pg[k] = (gen * 31 + k) & 0xff;
    }
    stl_le_p(pg, gen);
    stl_le_p(pg + FEMU_DATA_SIZE - 4, gen);
}

static uint64_t femu_mig_prop(QTestState *qts, const char *id,
                              const char *prop)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':%s,'property':%s}}", path, prop);
    uint64_t v = qdict_get_int(rsp, "return");

    qobject_unref(rsp);
    return v;
}

static void femu_mig_hold(QTestState *qts, const char *id, uint32_t on)
{
    g_autofree char *path = g_strdup_printf("/machine/peripheral/%s", id);

    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':%s,'property':'x-copy-hold',"
                             "'value':%u}}", path, on);
}

/*
 * Round-2 R2-P0-1: a write that overlaps precopy must reach the destination.
 *
 * Phase 1 overwrites a set of slots with increasing generations while
 * precopy iterates. Phase 2 makes the race certain: x-copy-hold stops one
 * write halfway through its copy, and at least two dirty-bitmap syncs pass
 * before it is let go. 2 MiB of scratch guest RAM is rewritten with non-zero
 * bytes on every loop pass, with a zero downtime limit and 1 MiB/s of
 * bandwidth, so zero-page compression cannot collapse the buffer and precopy
 * cannot switch over (and stop the VM) while the write is held. A
 * migration dirty mark published before the copy is consumed by those
 * syncs, the torn page is sent, and nothing sends it again. Each slot on
 * the destination must hold the last acknowledged generation, whole.
 */
void femu_test_vmstate_migrate_dirty_precopy(void *obj, void *data,
                                             QGuestAllocator *alloc)
{
    enum { SLOTS = 16, HELD_SLOT = 3, SCRATCH = 2 * 1024 * 1024 };
    g_autofree char *dir = g_dir_make_tmp("femu-mig-dirty-XXXXXX", NULL);
    g_autofree char *sock = g_build_filename(dir, "mig.sock", NULL);
    g_autofree char *uri = g_strdup_printf("unix:%s", sock);
    const char *dev =
        "-m 32M -device femu,id=migd,addr=04.0,femu_mode=1,devsz_mb=16,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=64,blks_per_pl=20,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,migratable=on";
    QOSState *src = qtest_pc_boot("%s", dev);
    QOSState *dst = qtest_pc_boot("%s -incoming %s", dev, uri);
    QPCIDevice *spdev = qpci_device_find(src->pcibus, QPCI_DEVFN(4, 0));
    QPCIDevice *dpdev = qpci_device_find(dst->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState sc = { 0 };
    FemuCtrlState dc;
    uint64_t sbuf = guest_alloc(&src->alloc, FEMU_DATA_SIZE);
    uint64_t scratch = guest_alloc(&src->alloc, SCRATCH);
    uint8_t pg[FEMU_DATA_SIZE];
    uint8_t want[FEMU_DATA_SIZE];
    uint32_t gen[SLOTS];
    uint32_t g = 1;
    int64_t syncs = 0;
    int64_t syncs0;
    unsigned writes = 0;
    int64_t deadline = g_get_monotonic_time() + 90 * G_USEC_PER_SEC;
    NvmeRwCmd rw = { 0 };
    uint16_t want_cid;
    uint16_t got = 0;

    g_assert_nonnull(spdev);
    g_assert_nonnull(dpdev);
    femu_enable(&sc, spdev, &src->alloc);
    femu_create_io_queues(&sc);

    for (unsigned s = 0; s < SLOTS; s++) {
        gen[s] = g;
        femu_mig_pattern(pg, g++);
        qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
        g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_WRITE, s * 8, sbuf)),
                        ==, NVME_SUCCESS);
    }

    /*
     * Dirty scratch before starting precopy with a tight bandwidth cap and
     * zero downtime limit so migration cannot finish before Phase 1 queries.
     * Keep scratch bytes non-zero (1..255) so QEMU zero-page detection never
     * collapses the buffer and triggers premature switchover.
     */
    qtest_memset(src->qts, scratch, 0xaa, SCRATCH);
    qtest_qmp_assert_success(src->qts,
                             "{'execute':'migrate-set-parameters','arguments':"
                             "{'max-bandwidth':1048576,'downtime-limit':0}}");
    qtest_qmp_assert_success(src->qts,
                             "{'execute':'migrate','arguments':{'uri':%s}}",
                             uri);

    /* Phase 1: overwrite while precopy iterates, through three syncs. */
    for (;;) {
        g_autofree char *st = femu_mig_query(src->qts, &syncs);
        unsigned s;

        g_assert_cmpstr(st, !=, "failed");
        g_assert_cmpstr(st, !=, "completed");
        if (syncs >= 3) {
            break;
        }
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        qtest_memset(src->qts, scratch, 1 + (writes % 255), SCRATCH);
        s = g % SLOTS;
        femu_mig_pattern(pg, g);
        qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
        g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_WRITE, s * 8, sbuf)),
                        ==, NVME_SUCCESS);
        gen[s] = g++;
        writes++;
    }
    g_assert_cmpuint(writes, >, 0);

    /* Phase 2: hold one write halfway through its copy across two syncs. */
    qtest_memset(src->qts, scratch, 0x55, SCRATCH);
    femu_mig_hold(src->qts, "migd", 1);
    femu_mig_pattern(pg, g);
    qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(sbuf);
    rw.slba = cpu_to_le64(HELD_SLOT * 8);
    rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / sc.lba_size - 1);
    want_cid = sc.cid;
    femu_submit(&sc, &sc.io, (NvmeCmd *)&rw);
    while (!femu_mig_prop(src->qts, "migd", "x-copy-held")) {
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        qtest_memset(src->qts, scratch, 0x5a, SCRATCH);
        g_usleep(1000);
    }
    g_free(femu_mig_query(src->qts, &syncs0));
    for (unsigned i = 0; ; i++) {
        g_autofree char *st = femu_mig_query(src->qts, &syncs);

        g_assert_cmpstr(st, ==, "active");
        if (syncs >= syncs0 + 2) {
            break;
        }
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        qtest_memset(src->qts, scratch, 1 + (i % 255), SCRATCH);
        g_usleep(1000);
    }
    femu_mig_hold(src->qts, "migd", 0);
    g_assert_cmphex(FEMU_SC(femu_complete(&sc, &sc.io, &got, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(got, ==, want_cid);
    gen[HELD_SLOT] = g++;

    /* The source itself must hold the held write whole before switchover. */
    memset(pg, 0, sizeof(pg));
    qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
    g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_READ, HELD_SLOT * 8, sbuf)),
                    ==, NVME_SUCCESS);
    qtest_memread(src->qts, sbuf, pg, sizeof(pg));
    femu_mig_pattern(want, gen[HELD_SLOT]);
    if (memcmp(pg, want, sizeof(pg))) {
        g_test_message("source slot %u: want gen %u, got head %u tail %u",
                       HELD_SLOT, gen[HELD_SLOT], ldl_le_p(pg),
                       ldl_le_p(pg + FEMU_DATA_SIZE - 4));
    }
    g_assert_true(memcmp(pg, want, sizeof(pg)) == 0);

    /* Phase 3: let precopy converge and switch over. */
    qtest_qmp_assert_success(src->qts,
                             "{'execute':'migrate-set-parameters','arguments':"
                             "{'max-bandwidth':17179869184,"
                             "'downtime-limit':500}}");
    femu_mig_wait(src->qts, "completed", 60);

    qtest_qmp_assert_success(dst->qts, "{'execute':'cont'}");
    dc = sc;
    dc.pdev = dpdev;
    dc.alloc = &dst->alloc;
    dc.bar = qpci_iomap(dpdev, 0, NULL);
    qpci_device_enable(dpdev);
    for (unsigned s = 0; s < SLOTS; s++) {
        memset(pg, 0, sizeof(pg));
        qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
        g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ, s * 8, sbuf)),
                        ==, NVME_SUCCESS);
        qtest_memread(dst->qts, sbuf, pg, sizeof(pg));
        femu_mig_pattern(want, gen[s]);
        if (memcmp(pg, want, sizeof(pg))) {
            g_test_message("slot %u: want gen %u, got head %u tail %u", s,
                           gen[s], ldl_le_p(pg),
                           ldl_le_p(pg + FEMU_DATA_SIZE - 4));
        }
        g_assert_true(memcmp(pg, want, sizeof(pg)) == 0);
    }
    g_test_message("dirty-precopy: %u overlapping writes, %" PRId64
                   " bitmap syncs", writes + 1, syncs);

    qpci_iounmap(dpdev, dc.bar);
    g_free(dpdev);
    qtest_pc_shutdown(dst);
    femu_queue_free(&sc, &sc.io);
    femu_disable(&sc);
    guest_free(&src->alloc, scratch);
    guest_free(&src->alloc, sbuf);
    g_free(spdev);
    qtest_pc_shutdown(src);
    unlink(sock);
    rmdir(dir);
}

/*
 * Round-2 R2-P0-2: completions parked for CQ space at the stop.
 *
 * Two SQs share one 16-entry CQ, and 30 writes are queued with no CQ entry
 * consumed, so at most 15 completions fit and the rest wait in the
 * controller. The guest stops for migration and cannot free a slot. The
 * migration must either fail and leave the source running with every
 * command still to be completed, or complete with the destination
 * delivering every command. Each command must complete exactly once.
 */
void femu_test_vmstate_migrate_cq_backlog(void *obj, void *data,
                                          QGuestAllocator *alloc)
{
    enum { PER_SQ = FEMU_QSIZE - 1, TOTAL = 2 * PER_SQ };
    g_autofree char *dir = g_dir_make_tmp("femu-mig-cqbl-XXXXXX", NULL);
    g_autofree char *sock = g_build_filename(dir, "mig.sock", NULL);
    g_autofree char *uri = g_strdup_printf("unix:%s", sock);
    const char *dev =
        "-device femu,id=migb,addr=04.0,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,migratable=on";
    QOSState *src = qtest_pc_boot("%s", dev);
    QOSState *dst = qtest_pc_boot("%s -incoming %s", dev, uri);
    QPCIDevice *spdev = qpci_device_find(src->pcibus, QPCI_DEVFN(4, 0));
    QPCIDevice *dpdev = qpci_device_find(dst->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState sc = { 0 };
    FemuCtrlState dc;
    FemuCtrlState *done_on;
    FemuQueue sq2 = { 0 };
    uint64_t sbuf = guest_alloc(&src->alloc, FEMU_DATA_SIZE);
    uint16_t first_cid;
    uint8_t seen[TOTAL] = { 0 };
    int64_t deadline;
    bool completed;
    NvmeCqe cqe;

    g_assert_nonnull(spdev);
    g_assert_nonnull(dpdev);
    femu_enable(&sc, spdev, &src->alloc);
    femu_create_io_queues(&sc);
    femu_share_cq(&sc, &sq2);
    qtest_memset(src->qts, sbuf, 0x5a, FEMU_DATA_SIZE);

    first_cid = sc.cid;
    for (unsigned i = 0; i < TOTAL; i++) {
        NvmeRwCmd rw = { 0 };

        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(sbuf);
        rw.slba = cpu_to_le64(i * 8);
        rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / sc.lba_size - 1);
        femu_submit(&sc, i < PER_SQ ? &sc.io : &sq2, (NvmeCmd *)&rw);
    }

    /* Wait until the CQ is full: its 15th slot carries the phase. */
    deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
    for (;;) {
        qtest_memread(src->qts, sc.io.cq_addr + (PER_SQ - 1) * sizeof(cqe),
                      &cqe, sizeof(cqe));
        if ((le16_to_cpu(cqe.status) & 1) == sc.io.phase) {
            break;
        }
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        g_usleep(1000);
    }
    g_usleep(100 * 1000);

    qtest_qmp_assert_success(src->qts,
                             "{'execute':'migrate','arguments':{'uri':%s}}",
                             uri);
    deadline = g_get_monotonic_time() + 60 * G_USEC_PER_SEC;
    for (;;) {
        g_autofree char *st = femu_mig_query(src->qts, NULL);

        if (!strcmp(st, "completed") || !strcmp(st, "failed")) {
            completed = !strcmp(st, "completed");
            break;
        }
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        g_usleep(10 * 1000);
    }
    g_test_message("cq-backlog: migration %s",
                   completed ? "completed" : "failed (refused)");

    if (completed) {
        qtest_qmp_assert_success(dst->qts, "{'execute':'cont'}");
        dc = sc;
        dc.pdev = dpdev;
        dc.alloc = &dst->alloc;
        dc.bar = qpci_iomap(dpdev, 0, NULL);
        qpci_device_enable(dpdev);
        done_on = &dc;
    } else {
        /* the source runs on, with every command still owed */
        QDict *rsp = qtest_qmp(src->qts, "{'execute':'query-status'}");

        g_assert_true(qdict_get_bool(qdict_get_qdict(rsp, "return"),
                                     "running"));
        qobject_unref(rsp);
        qtest_set_expected_status(dst->qts, 1);
        done_on = &sc;
    }

    for (unsigned i = 0; i < TOTAL; i++) {
        uint16_t got = 0;
        unsigned idx;

        g_assert_cmphex(FEMU_SC(femu_complete(done_on, &done_on->io, &got,
                                              NULL)), ==, NVME_SUCCESS);
        idx = (uint16_t)(got - first_cid);
        g_assert_cmpuint(idx, <, TOTAL);
        g_assert_cmpuint(seen[idx], ==, 0);
        seen[idx] = 1;
    }

    /* and the controller still serves new commands */
    g_assert_cmphex(FEMU_SC(femu_rw(done_on, NVME_CMD_READ, 0, sbuf)), ==,
                    NVME_SUCCESS);

    if (completed) {
        qpci_iounmap(dpdev, dc.bar);
    }
    g_free(dpdev);
    qtest_pc_shutdown(dst);
    femu_queue_free(&sc, &sq2);
    femu_queue_free(&sc, &sc.io);
    if (!completed) {
        femu_disable(&sc);
    }
    guest_free(&src->alloc, sbuf);
    g_free(spdev);
    qtest_pc_shutdown(src);
    unlink(sock);
    rmdir(dir);
}

/*
 * hiops_dsa=on with dsa_min_copy=4096: when no Intel DSA work queue is
 * present (the default in CI/qtest), the controller falls back cleanly to
 * CPU memcpy and serves 4 KiB writes and reads with full data integrity.
 */
void femu_test_dsa_fallback(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t wbuf, rbuf;
    uint8_t wr[4096], rd[4096];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    wbuf = guest_alloc(alloc, sizeof(wr));
    rbuf = guest_alloc(alloc, sizeof(rd));
    memset(wr, 0x5a, sizeof(wr));
    memset(rd, 0x00, sizeof(rd));
    qtest_memwrite(femu->dev.bus->qts, wbuf, wr, sizeof(wr));
    qtest_memwrite(femu->dev.bus->qts, rbuf, rd, sizeof(rd));

    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, wbuf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, rbuf)), ==,
                    NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, rbuf, rd, sizeof(rd));
    g_assert_cmpint(memcmp(wr, rd, sizeof(wr)), ==, 0);

    guest_free(alloc, rbuf);
    guest_free(alloc, wbuf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

static void femu_fw_fab_refuse(QTestState *qts, const char *args,
                               const char *want)
{
    g_autofree char *json = g_strdup_printf(
        "{'driver':'femu','id':'fwb','addr':'8','devsz_mb':16,%s}", args);
    QObject *obj = qobject_from_json(json, &error_abort);
    QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':%p}",
                           obj);
    const char *desc;

    g_assert_true(qdict_haskey(rsp, "error"));
    desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
    g_test_message("fw/fabric refused {%s}: %s", args, desc);
    g_assert_nonnull(strstr(desc, want));
    qobject_unref(rsp);
}

/*
 * Phase 1 WS-1: causal submission/split firmware CPU model (fw_stage,
 * fw_submit_ns, fw_complete_ns, fw_page_ns, fw_desc_ns, fw_range_ns,
 * fw_gc_mode=shared) and packetized/DPU FemuFabric (fabric_mtu_bytes,
 * fabric_hdr_bytes, fabric_cmd_framing, fabric_dpu_cores,
 * fabric_dpu_page_ns).
 */
void femu_test_causal_fw_fabric(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-device femu,id=f0,addr=5,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,buffer_size=8,vwc=1,"
        "fw_stage=split,fw_submit_ns=2000000,fw_complete_ns=1000000,"
        "fw_page_ns=3000000,fw_desc_ns=500000,fw_range_ns=1000000,"
        "fw_gc_page_ns=1000,fw_gc_mode=shared,fw_cores=1,"
        "pcie_fabric=9,pcie_bandwidth_mbps=100,pcie_fabric_mbps=100,"
        "fabric_mtu_bytes=256,fabric_hdr_bytes=32,fabric_cmd_framing=on,"
        "fabric_dpu_cores=1,fabric_dpu_page_ns=2000000 "
        "-device femu,id=f1,addr=6,femu_mode=2,devsz_mb=4,"
        "fw_stage=submit,fw_submit_ns=2000000,fw_cores=1,"
        "pcie_fabric=9,pcie_bandwidth_mbps=100,pcie_fabric_mbps=100,"
        "fabric_mtu_bytes=256,fabric_hdr_bytes=32,fabric_cmd_framing=on,"
        "fabric_dpu_cores=1,fabric_dpu_page_ns=2000000");
    QTestState *qts = qs->qts;
    QPCIDevice *dev0 = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    QPCIDevice *dev1 = qpci_device_find(qs->pcibus, QPCI_DEVFN(6, 0));
    FemuCtrlState c0 = { 0 };
    FemuCtrlState c1 = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 4 * 4096);
    uint64_t list = guest_alloc(&qs->alloc, 4096);
    gint64 t0, elapsed_us;

    femu_fw_fab_refuse(qts, "'femu_mode':1,'fw_stage':'bogus'",
                       "complete, submit or split");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'fw_submit_ns':1000",
                       "fw_stage=submit or split");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'fw_gc_mode':'shared'",
                       "fw_gc_page_ns");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'fw_gc_mode':'bogus'",
                       "dedicated or shared");
    femu_fw_fab_refuse(qts, "'femu_mode':2,'fabric_mtu_bytes':32",
                       "at least 64");
    femu_fw_fab_refuse(qts, "'femu_mode':2,'fabric_hdr_bytes':16",
                       "nonzero fabric_mtu_bytes");
    femu_fw_fab_refuse(qts, "'femu_mode':2,'fabric_cmd_framing':true",
                       "pcie_bandwidth_mbps");
    femu_fw_fab_refuse(qts, "'femu_mode':2,'fabric_dpu_page_ns':1000",
                       "nonzero fabric_dpu_cores");
    femu_fw_fab_refuse(qts, "'femu_mode':2,'fabric_dpu_cores':2",
                       "nonzero pcie_fabric");
    femu_fw_fab_refuse(qts,
                       "'femu_mode':2,'pcie_fabric':9,"
                       "'pcie_bandwidth_mbps':100,'pcie_fabric_mbps':100,"
                       "'fabric_mtu_bytes':512",
                       "do not match");

    femu_enable(&c0, dev0, &qs->alloc);
    femu_create_io_queues(&c0);
    femu_enable(&c1, dev1, &qs->alloc);
    femu_create_io_queues(&c1);
    qtest_memset(qts, buf, 0x7e, 4 * 4096);

    /*
     * A 4-page (16 KiB) write on c0 pays:
     *   submit_fw = 2 ms + 4 * 3 ms (fw_page_ns) + 4 * 0.5 ms (fw_desc_ns)
     *             = 16 ms
     *   shared DPU = 4 * 2 ms = 8 ms
     *   complete_fw = 1 ms
     * Total >= 25 ms of modelled firmware + DPU time.
     */
    t0 = g_get_monotonic_time();
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c0, 0, 4, buf, list)), ==,
                    NVME_SUCCESS);
    elapsed_us = g_get_monotonic_time() - t0;
    g_test_message("4-page split-fw + DPU write took %" PRId64 " us",
                   elapsed_us);
    g_assert_cmpint(elapsed_us, >=, 20000);

    /* Flush buffered pages (exercising buffer_entry->data_ready_ns) & DSM. */
    g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_FLUSH, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_dealloc_pages(&c0, 0, 2, list), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c1, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);

    guest_free(&qs->alloc, list);
    guest_free(&qs->alloc, buf);
    femu_queue_free(&c1, &c1.io);
    femu_disable(&c1);
    femu_queue_free(&c0, &c0.io);
    femu_disable(&c0);
    g_free(dev1);
    g_free(dev0);
    qtest_pc_shutdown(qs);
}

/*
 * Phase 2 WS-2b + WS-4b: explicit one-shot program frontiers (prog_mode,
 * oneshot_prog_ns, oneshot_flush_ms), staged SRAM read interception,
 * empty-WB NVMe Flush & FUA allocator-aware sealing, truncated terminal WL,
 * GC victim-erase durability fence, WAF_data / WAF_capacity / WAF_bus
 * reporting, pairwise preemption policies & bounds (nand_preempt_policy,
 * suspend_max_shift_ns, read_bypass_max), ONFI target turnaround / decoupled
 * SCA (onfi_bus_guards), and clean persist_ftl save/reload parity.
 */
void femu_test_oneshot_and_preempt(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-device femu,id=f0,addr=5,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=10,blks_per_pl=20,pls_per_lun=2,"
        "luns_per_ch=2,nchs=2,nand_cell_type=3,mp_program=1,vwc=0,"
        "prog_mode=oneshot-buffered,oneshot_prog_ns=90000,"
        "oneshot_flush_ms=5000,gc_frontier=on "
        "-device femu,id=f1,addr=6,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,wrr=on,pe_suspend=1,read_prio=1,"
        "nand_preempt_policy=sq-priority,suspend_max_shift_ns=500000,"
        "read_bypass_max=4 "
        "-device femu,id=f2,addr=7,femu_mode=1,devsz_mb=2,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=1,onfi_mode=26,onfi_sca=1,onfi_bus_guards=on");
    QTestState *qts = qs->qts;
    QPCIDevice *dev0 = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    QPCIDevice *dev1 = qpci_device_find(qs->pcibus, QPCI_DEVFN(6, 0));
    QPCIDevice *dev2 = qpci_device_find(qs->pcibus, QPCI_DEVFN(7, 0));
    FemuCtrlState c0 = { 0 };
    FemuCtrlState c1 = { 0 };
    FemuCtrlState c2 = { 0 };
    uint64_t wbuf = guest_alloc(&qs->alloc, 4096);
    uint64_t rbuf = guest_alloc(&qs->alloc, 4096);
    uint64_t mapped = 0, lost = 0, orphans = 0;
    QDict *rsp, *ns, *ctr;

    /* Refusal matrix for all 7 Phase 2 properties */
    femu_fw_fab_refuse(qts, "'femu_mode':1,'prog_mode':'bogus'",
                       "page, two-pass, oneshot-buffered or oneshot-latched");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'prog_mode':'two-pass'",
                       "prog_pass2_ns > 0");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'oneshot_prog_ns':50000",
                       "prog_mode=oneshot-buffered");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'oneshot_flush_ms':10",
                       "prog_mode=oneshot-buffered");
    femu_fw_fab_refuse(qts,
                       "'femu_mode':1,'prog_mode':'oneshot-buffered',"
                       "'gc_copyback':true",
                       "gc_copyback");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'nand_preempt_policy':'bogus'",
                       "legacy, host or sq-priority");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'nand_preempt_policy':'host'",
                       "pe_suspend or read_prio");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'suspend_max_shift_ns':10000",
                       "pe_suspend");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'read_bypass_max':2",
                       "read_prio");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'onfi_bus_guards':true",
                       "onfi_mode or onfi_param_page");

    femu_enable(&c0, dev0, &qs->alloc);
    femu_create_io_queues(&c0);
    c1.pdev = dev1;
    c1.alloc = &qs->alloc;
    femu_queue_init(&c1, &c1.admin, 0);
    femu_enable_cc(&c1, dev1, &qs->alloc, FEMU_CC_ENABLE | (1u << 11));
    femu_create_io_queues(&c1);
    femu_enable(&c2, dev2, &qs->alloc);
    femu_create_io_queues(&c2);

    /*
     * 1. Write 8 pages across the 2x2x2 stripe (1 component of K=3 on each
     *    of the 8 blocks). All 8 sit staged in controller SRAM (0 NAND
     *    programs), must read back bit-exact from SRAM, and must seal on an
     *    empty-WB NVMe Flush (vwc=0) with 16 pad pages and 8 bus pages:
     *    waf-data = 1.0, waf-capacity = 3.0, waf-bus = 1.0.
     */
    for (int i = 0; i < 8; i++) {
        qtest_memset(qts, wbuf, 0x30 + i, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_WRITE, i * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/f0'", &rsp);
    ctr = qdict_get_qdict(ns, "counters");
    g_assert_cmpint(qdict_get_int(ctr, "host-write-pages"), ==, 8);
    g_assert_cmpint(qdict_get_int(ctr, "bus-write-pages"), ==, 0);
    g_assert_false(qdict_haskey(ctr, "pad-write-pages"));
    g_assert_cmpfloat(qdict_get_double(ctr, "waf-bus"), ==, 0.0);
    qobject_unref(rsp);

    for (int i = 0; i < 8; i++) {
        qtest_memset(qts, rbuf, 0, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_READ, i * 8, rbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x30 + i);
    }

    g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_FLUSH, 0, wbuf)), ==,
                    NVME_SUCCESS);
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/f0'", &rsp);
    ctr = qdict_get_qdict(ns, "counters");
    g_assert_cmpint(qdict_get_int(ctr, "host-write-pages"), ==, 8);
    g_assert_cmpint(qdict_get_int(ctr, "nand-write-pages"), ==, 8);
    g_assert_cmpint(qdict_get_int(ctr, "pad-write-pages"), ==, 16);
    g_assert_cmpint(qdict_get_int(ctr, "bus-write-pages"), ==, 8);
    g_assert_cmpfloat(qdict_get_double(ctr, "waf-data"), ==, 1.0);
    g_assert_cmpfloat(qdict_get_double(ctr, "waf-capacity"), ==, 3.0);
    g_assert_cmpfloat(qdict_get_double(ctr, "waf-bus"), ==, 1.0);
    qobject_unref(rsp);

    /*
     * 2. FUA write (1 page) seals its wordline immediately (+1 nand page,
     *    +2 pad pages, +1 bus page).
     */
    {
        NvmeRwCmd rw = {
            .opcode = NVME_CMD_WRITE,
            .nsid = cpu_to_le32(1),
            .dptr.prp1 = cpu_to_le64(wbuf),
            .slba = cpu_to_le64(8 * 8),
            .nlb = cpu_to_le16(7),
            .control = cpu_to_le16(NVME_RW_FUA),
        };

        qtest_memset(qts, wbuf, 0xa5, 4096);
        g_assert_cmphex(FEMU_SC(femu_io(&c0, (NvmeCmd *)&rw)), ==,
                        NVME_SUCCESS);
    }
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/f0'", &rsp);
    ctr = qdict_get_qdict(ns, "counters");
    g_assert_cmpint(qdict_get_int(ctr, "nand-write-pages"), ==, 9);
    g_assert_cmpint(qdict_get_int(ctr, "pad-write-pages"), ==, 18);
    g_assert_cmpint(qdict_get_int(ctr, "bus-write-pages"), ==, 9);
    qobject_unref(rsp);

    /*
     * 3. Fill & overwrite across truncated terminal wordlines (pgs_per_blk=10,
     *    10 % 3 == 1) to force GC and exercise ssd_oneshot_seal_for_victim().
     */
    for (int i = 0; i < 1600; i++) {
        uint64_t lpn = i < 960 ? (uint64_t)i :
                       (uint64_t)((i - 960) * 37) % 960;

        qtest_memset(qts, wbuf, (lpn ^ 0x5c) & 0xff, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_WRITE, lpn * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_FLUSH, 0, wbuf)), ==,
                    NVME_SUCCESS);
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/f0'", &rsp);
    ctr = qdict_get_qdict(ns, "counters");
    g_assert_cmpint(qdict_get_int(ctr, "block-erases"), >, 0);
    g_assert_cmpint(qdict_get_int(ctr, "gc-write-pages"), >, 0);
    qobject_unref(rsp);
    for (int i = 0; i < 960; i += 53) {
        qtest_memset(qts, rbuf, 0, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_READ, i * 8, rbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, rbuf), ==, (i ^ 0x5c) & 0xff);
    }

    /*
     * 4. Exercise WRR sq-priority preemption (f1) and onfi_bus_guards +
     *    decoupled SCA (f2).
     */
    for (int i = 0; i < 16; i++) {
        qtest_memset(qts, wbuf, 0x10 + i, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c1, NVME_CMD_WRITE, i * 8, wbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_rw(&c2, NVME_CMD_WRITE, i * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    for (int i = 0; i < 16; i++) {
        qtest_memset(qts, rbuf, 0, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c1, NVME_CMD_READ, i * 8, rbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x10 + i);
        qtest_memset(qts, rbuf, 0, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c2, NVME_CMD_READ, i * 8, rbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x10 + i);
    }

    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    femu_queue_free(&c2, &c2.io);
    femu_disable(&c2);
    femu_queue_free(&c1, &c1.io);
    femu_disable(&c1);
    femu_queue_free(&c0, &c0.io);
    femu_disable(&c0);
    g_free(dev2);
    g_free(dev1);
    g_free(dev0);
    qtest_pc_shutdown(qs);

    /*
     * 5. Clean persist_ftl save/reload parity when shutting down with an
     *    open partial one-shot wordline staged in SRAM.
     */
    {
        g_autofree char *dir = g_dir_make_tmp("femu-os-pftl-XXXXXX", NULL);
        g_autofree char *path = g_build_filename(dir, "data", NULL);
        g_autofree char *lock = g_strconcat(path, ".lock", NULL);

        for (int run = 1; run <= 2; run++) {
            QOSState *pqs = qtest_pc_boot(
                "-machine pc -nodefaults -device femu,id=gc-test,addr=5,"
                "femu_mode=1,devsz_mb=2,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=12,blks_per_pl=24,pls_per_lun=1,"
                "luns_per_ch=1,nchs=2,nand_cell_type=3,vwc=0,"
                "prog_mode=oneshot-buffered,persist_ftl=on,"
                "persist_file=%s", path);
            QTestState *pqts = pqs->qts;
            QPCIDevice *pdev = qpci_device_find(pqs->pcibus,
                                                QPCI_DEVFN(5, 0));
            FemuCtrlState pc = { 0 };
            uint64_t pbuf = guest_alloc(&pqs->alloc, 4096);

            femu_enable(&pc, pdev, &pqs->alloc);
            femu_create_io_queues(&pc);
            if (run == 1) {
                /* 5 pages across 2 TLC blocks leaves partial open WLs */
                for (int i = 0; i < 5; i++) {
                    qtest_memset(pqts, pbuf, 0x80 + i, 4096);
                    g_assert_cmphex(FEMU_SC(femu_rw(&pc, NVME_CMD_WRITE,
                                                    i * 8, pbuf)),
                                    ==, NVME_SUCCESS);
                }
                femu_disable(&pc);
                femu_queue_free(&pc, &pc.io);
                qtest_qmp_send(pqts, "{'execute':'quit'}");
                qtest_set_expected_status(pqts, 0);
                qtest_wait_qemu(pqts);
            } else {
                femu_ftl_check(pqts, &mapped, &lost, &orphans);
                g_assert_cmpuint(mapped, ==, 5);
                g_assert_cmpuint(lost, ==, 0);
                g_assert_cmpuint(orphans, ==, 0);
                for (int i = 0; i < 5; i++) {
                    qtest_memset(pqts, pbuf, 0, 4096);
                    g_assert_cmphex(FEMU_SC(femu_rw(&pc, NVME_CMD_READ,
                                                    i * 8, pbuf)),
                                    ==, NVME_SUCCESS);
                    g_assert_cmpuint(qtest_readb(pqts, pbuf), ==, 0x80 + i);
                }
                for (int i = 5; i < 11; i++) {
                    qtest_memset(pqts, pbuf, 0x80 + i, 4096);
                    g_assert_cmphex(FEMU_SC(femu_rw(&pc, NVME_CMD_WRITE,
                                                    i * 8, pbuf)),
                                    ==, NVME_SUCCESS);
                }
                g_assert_cmphex(FEMU_SC(femu_rw(&pc, NVME_CMD_FLUSH, 0,
                                                pbuf)), ==, NVME_SUCCESS);
                femu_ftl_check(pqts, &mapped, &lost, &orphans);
                g_assert_cmpuint(mapped, ==, 11);
                g_assert_cmpuint(lost, ==, 0);
                g_assert_cmpuint(orphans, ==, 0);
                femu_queue_free(&pc, &pc.io);
                femu_disable(&pc);
            }
            guest_free(&pqs->alloc, pbuf);
            g_free(pdev);
            qtest_pc_shutdown(pqs);
        }
        unlink(lock);
        unlink(path);
        rmdir(dir);
    }
}

/*
 * Phase 3 WS-2c + WS-5: prog_mode=oneshot-latched (oneshot_latch_ns),
 * unprotected power-loss rollback vs PLP drain durability, pSLC tier_mode
 * K=1 composition + fold durability fence, multi-RG FDP + pSLC + one-shot
 * wordline seal padding, and bank-level controller DRAM contention
 * (dram_banks, dram_row_bytes, dram_trp_ns, dram_trcd_ns, dram_tcl_ns).
 */
void femu_test_oneshot_tier_fdp_cut_dram(void *obj, void *data,
                                         QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults "
        "-device femu,id=f0,addr=5,femu_mode=1,devsz_mb=2,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=12,blks_per_pl=24,pls_per_lun=1,"
        "luns_per_ch=1,nchs=2,nand_cell_type=3,buffer_size=4,vwc=0,"
        "power_loss=on,pg_xfer_lat=2000,prog_mode=oneshot-latched,"
        "oneshot_latch_ns=500,oneshot_prog_ns=80000 "
        "-device femu,id=f1,addr=6,femu_mode=1,devsz_mb=2,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=12,blks_per_pl=24,pls_per_lun=1,"
        "luns_per_ch=1,nchs=2,nand_cell_type=3,buffer_size=1,"
        "buffer_thres_pcent=100,vwc=1,power_loss=on,"
        "plp=on,plp_health=100,prog_mode=oneshot-latched,"
        "oneshot_latch_ns=200 "
        "-device femu,id=gc-test,addr=7,femu_mode=1,devsz_mb=2,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=24,blks_per_pl=64,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,nand_cell_type=3,vwc=0,"
        "prog_mode=oneshot-buffered,tier_mode=static,tier_static_mb=1,"
        "tier_full_policy=through "
        "-device femu-subsys,id=fsub,fdp=on,fdp.nrg=2,fdp.nruh=2,fdp.nru=40 "
        "-device femu,id=f3,addr=9,subsys=fsub,femu_mode=1,devsz_mb=2,"
        "secsz=512,secs_per_pg=8,lba_index=3,pgs_per_blk=24,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,nand_cell_type=3,vwc=0,"
        "prog_mode=oneshot-latched,oneshot_latch_ns=250,"
        "tier_mode=static,tier_static_mb=1,buffer_size=16,read_cache_mb=1,"
        "mapping=dftl,mapping_cache_mb=1,dram_banks=4,dram_row_bytes=4096,"
        "dram_trp_ns=18,dram_trcd_ns=18,dram_tcl_ns=14");
    QTestState *qts = qs->qts;
    QPCIDevice *dev0 = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    QPCIDevice *dev1 = qpci_device_find(qs->pcibus, QPCI_DEVFN(6, 0));
    QPCIDevice *dev2 = qpci_device_find(qs->pcibus, QPCI_DEVFN(7, 0));
    QPCIDevice *dev3 = qpci_device_find(qs->pcibus, QPCI_DEVFN(9, 0));
    FemuCtrlState c0 = { 0 };
    FemuCtrlState c1 = { 0 };
    FemuCtrlState c2 = { 0 };
    FemuCtrlState c3 = { 0 };
    uint64_t wbuf = guest_alloc(&qs->alloc, 4 * 4096);
    uint64_t rbuf = guest_alloc(&qs->alloc, 4 * 4096);
    uint64_t mapped = 0, lost = 0, orphans = 0;
    uint64_t tv[TIER_FIELDS];
    QDict *rsp, *ns, *ctr;

    /* Refusal matrix for Phase 3 BBSSD & DRAM bank properties */
    femu_fw_fab_refuse(qts, "'femu_mode':1,'oneshot_latch_ns':500",
                       "prog_mode=oneshot-latched");
    femu_fw_fab_refuse(qts,
                       "'femu_mode':1,'prog_mode':'oneshot-buffered',"
                       "'oneshot_latch_ns':500",
                       "prog_mode=oneshot-latched");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'dram_row_bytes':8192",
                       "dram_banks > 0");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'dram_trp_ns':20",
                       "dram_banks > 0");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'dram_trcd_ns':20",
                       "dram_banks > 0");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'dram_tcl_ns':20",
                       "dram_banks > 0");
    femu_fw_fab_refuse(qts, "'femu_mode':1,'dram_banks':3",
                       "power of two");
    femu_fw_fab_refuse(qts,
                       "'femu_mode':1,'dram_banks':4,'dram_row_bytes':256",
                       "512 to 65536");

    femu_enable(&c0, dev0, &qs->alloc);
    femu_create_io_queues(&c0);
    femu_enable(&c1, dev1, &qs->alloc);
    femu_create_io_queues(&c1);
    femu_enable(&c2, dev2, &qs->alloc);
    femu_create_io_queues(&c2);
    femu_enable(&c3, dev3, &qs->alloc);
    femu_create_io_queues(&c3);
    {
        uint64_t nsze3 = 0;
        uint32_t lbasz3 = 0;

        femu_identify_ns(&c3, &nsze3, &lbasz3);
        g_assert_cmpuint(lbasz3, ==, 4096);
        c3.lba_size = lbasz3;
    }

    /*
     * 1. f0 (oneshot-latched, vwc=1, power_loss=on, plp=off):
     *    Write 4 pages across 2 TLC blocks (2 of 3 components latched per
     *    block). Unlike oneshot-buffered, bus-write-pages is immediately 4.
     *    Complete both wordlines with 2 more writes (6 durable pages), then
     *    stage 2 more unconfirmed pages (LPN 6..7) and cut power without
     *    Flush: LPN 0..5 must survive and LPN 6..7 must roll back cleanly.
     */
    for (int i = 0; i < 4; i++) {
        qtest_memset(qts, wbuf, 0x40 + i, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_WRITE, i * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/f0'", &rsp);
    ctr = qdict_get_qdict(ns, "counters");
    g_assert_cmpint(qdict_get_int(ctr, "host-write-pages"), ==, 4);
    g_assert_cmpint(qdict_get_int(ctr, "bus-write-pages"), ==, 4);
    g_assert_false(qdict_haskey(ctr, "pad-write-pages"));
    qobject_unref(rsp);

    for (int i = 4; i < 8; i++) {
        qtest_memset(qts, wbuf, 0x40 + i, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_WRITE, i * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    femu_cut_power(qts, "f0");
    femu_queue_free(&c0, &c0.io);
    femu_disable(&c0);
    femu_enable(&c0, dev0, &qs->alloc);
    femu_create_io_queues(&c0);

    ns = femu_query_ns(qts, "'path':'/machine/peripheral/f0'", &rsp);
    ctr = qdict_get_qdict(ns, "counters");
    g_assert_cmpint(qdict_get_int(ctr, "oneshot-cut-lost-pages"), ==, 2);
    qobject_unref(rsp);

    for (int i = 0; i < 6; i++) {
        qtest_memset(qts, rbuf, 0, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_READ, i * 8, rbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x40 + i);
    }
    for (int i = 6; i < 8; i++) {
        qtest_memset(qts, rbuf, 0xff, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c0, NVME_CMD_READ, i * 8, rbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x00);
    }
    {
        QDict *chk = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                               "'path':'/machine/peripheral/f0',"
                               "'property':'x-ftl-check'}}");
        const char *s = qdict_get_str(chk, "return");

        g_assert_cmpint(sscanf(s, "%" SCNu64 " %" SCNu64 " %" SCNu64,
                               &mapped, &lost, &orphans), ==, 3);
        g_assert_cmpuint(mapped, ==, 6);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
        qobject_unref(chk);
    }

    /*
     * 2. f1 (oneshot-latched + plp=on, plp_health=100): partial wordlines
     *    are sealed and committed by PLP drain on power cut (0 lost pages).
     */
    for (int i = 0; i < 2; i++) {
        qtest_memset(qts, wbuf, 0x90 + i, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c1, NVME_CMD_WRITE, i * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    femu_cut_power(qts, "f1");
    femu_queue_free(&c1, &c1.io);
    femu_disable(&c1);
    femu_enable(&c1, dev1, &qs->alloc);
    femu_create_io_queues(&c1);

    ns = femu_query_ns(qts, "'path':'/machine/peripheral/f1'", &rsp);
    ctr = qdict_get_qdict(ns, "counters");
    g_assert_false(qdict_haskey(ctr, "oneshot-cut-lost-pages"));
    g_assert_cmpint(qdict_get_int(ctr, "pad-write-pages"), ==, 4);
    qobject_unref(rsp);
    for (int i = 0; i < 2; i++) {
        qtest_memset(qts, rbuf, 0, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c1, NVME_CMD_READ, i * 8, rbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x90 + i);
    }

    /*
     * 3. gc-test (oneshot-buffered + tier_mode=static): pSLC writes resolve
     *    to K=1 (0 pad pages on Flush), and writing past the 1 MiB static
     *    pool folds pSLC lines into dense TLC one-shot wordlines cleanly.
     */
    for (int i = 0; i < 8; i++) {
        qtest_memset(qts, wbuf, 0x20 + i, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c2, NVME_CMD_WRITE, i * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    g_assert_cmphex(FEMU_SC(femu_rw(&c2, NVME_CMD_FLUSH, 0, wbuf)), ==,
                    NVME_SUCCESS);
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/gc-test'", &rsp);
    ctr = qdict_get_qdict(ns, "counters");
    g_assert_false(qdict_haskey(ctr, "pad-write-pages"));
    qobject_unref(rsp);

    for (int i = 8; i < 340; i++) {
        uint64_t lpn = (uint64_t)(i % 300);

        qtest_memset(qts, wbuf, (0x20 + lpn) & 0xff, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c2, NVME_CMD_WRITE, lpn * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    g_assert_cmphex(FEMU_SC(femu_rw(&c2, NVME_CMD_FLUSH, 0, wbuf)), ==,
                    NVME_SUCCESS);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 300);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    {
        QDict *tr = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                              "'path':'/machine/peripheral/gc-test',"
                              "'property':'x-tier-check'}}");
        g_auto(GStrv) tf = g_strsplit(qdict_get_str(tr, "return"), " ", -1);

        for (int k = 0; k < TIER_FIELDS; k++) {
            tv[k] = g_ascii_strtoull(tf[k], NULL, 10);
        }
        g_assert_cmpuint(tv[TIER_FOLDS], >, 0);
        g_assert_cmpuint(tv[TIER_BAD_RANGE] + tv[TIER_BAD_QUEUE] +
                         tv[TIER_BAD_COUNT] + tv[TIER_BAD_MAP] +
                         tv[TIER_BAD_RESERVE] + tv[TIER_BAD_PLACE], ==, 0);
        qobject_unref(tr);
    }

    /*
     * 4. f3 (multi-RG FDP + pSLC + oneshot-latched + dram_banks=4 + WB +
     *    read_cache + DFTL CMT): write to PI handle 0 (pSLC) and II handle 1
     *    (dense TLC), flush partial wordlines, read back across banks, and
     *    verify x-fdp-check == 0.
     */
    for (int i = 0; i < 48; i++) {
        uint16_t pid = (uint16_t)((i & 1) ? ((1u << 8) | 1u) : 0u);
        NvmeRwCmd rw = {
            .opcode = NVME_CMD_WRITE,
            .nsid = cpu_to_le32(1),
            .dptr.prp1 = cpu_to_le64(wbuf),
            .slba = cpu_to_le64((uint64_t)i),
            .nlb = cpu_to_le16(0),
            .control = cpu_to_le16(2 << 4),
            .dspec = cpu_to_le16(pid),
        };

        qtest_memset(qts, wbuf, (0xa0 + i) & 0xff, 4096);
        g_assert_cmphex(FEMU_SC(femu_io(&c3, (NvmeCmd *)&rw)), ==,
                        NVME_SUCCESS);
        if ((i % 7) == 6) {
            g_assert_cmphex(FEMU_SC(femu_rw(&c3, NVME_CMD_FLUSH, 0, wbuf)),
                            ==, NVME_SUCCESS);
        }
    }
    g_assert_cmphex(FEMU_SC(femu_rw(&c3, NVME_CMD_FLUSH, 0, wbuf)), ==,
                    NVME_SUCCESS);
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < 48; i++) {
            qtest_memset(qts, rbuf, 0, 4096);
            g_assert_cmphex(FEMU_SC(femu_rw(&c3, NVME_CMD_READ,
                                            (uint64_t)i, rbuf)),
                            ==, NVME_SUCCESS);
            g_assert_cmpuint(qtest_readb(qts, rbuf), ==, (0xa0 + i) & 0xff);
        }
    }
    {
        QDict *fc = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                              "'path':'/machine/peripheral/f3',"
                              "'property':'x-fdp-check'}}");

        g_assert_cmpuint(g_ascii_strtoull(qdict_get_str(fc, "return"),
                                          NULL, 10), ==, 0);
        qobject_unref(fc);
    }

    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    femu_queue_free(&c3, &c3.io);
    femu_disable(&c3);
    femu_queue_free(&c2, &c2.io);
    femu_disable(&c2);
    femu_queue_free(&c1, &c1.io);
    femu_disable(&c1);
    femu_queue_free(&c0, &c0.io);
    femu_disable(&c0);
    g_free(dev3);
    g_free(dev2);
    g_free(dev1);
    g_free(dev0);
    qtest_pc_shutdown(qs);
}

void femu_test_policy_plugin_live(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    const char *so_cands[] = {
        "hw/femu/tests/example-policy-plugin.so",
        "./example-policy-plugin.so",
    };
    const char *so_path = NULL;
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *dev0;
    QPCIDevice *dev1;
    FemuCtrlState c0 = { 0 };
    FemuCtrlState c1 = { 0 };
    uint64_t wbuf;
    uint64_t rbuf;
    uint64_t list;
    QDict *rsp;
    g_autofree char *d0 = NULL;
    g_autofree char *d1 = NULL;
    g_autofree char *cmdline = NULL;

    for (size_t i = 0; i < ARRAY_SIZE(so_cands); i++) {
        if (g_file_test(so_cands[i], G_FILE_TEST_EXISTS)) {
            so_path = so_cands[i];
            break;
        }
    }
    g_assert_nonnull(so_path);

    cmdline = g_strdup_printf(
        "-M q35 -device femu,id=p0,addr=4,femu_mode=1,devsz_mb=3,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=20,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,gc_thres_pcent=70,"
        "gc_thres_pcent_high=85,hot_cold_sep=on,read_cache_mb=1,"
        "pg_rd_lat=1000,pg_wr_lat=2000,blk_er_lat=5000 "
        "-device femu,id=p1,addr=5,femu_mode=1,devsz_mb=3,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=20,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,gc_thres_pcent=70,"
        "gc_thres_pcent_high=85,hot_cold_sep=on,read_cache_mb=1,"
        "pg_rd_lat=1000,pg_wr_lat=2000,blk_er_lat=5000,"
        "policy_plugin=%s,policy_plugin_arg=mode=cb:skip_even",
        so_path);

    qs = qtest_pc_boot("%s", cmdline);
    qts = qs->qts;

    /* Refusal check: policy_plugin_arg without policy_plugin fails realize. */
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'badplug','addr':'8','devsz_mb':2,"
                    "'femu_mode':1,'policy_plugin_arg':'mode=cb'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);

    dev0 = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    dev1 = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    g_assert_nonnull(dev0);
    g_assert_nonnull(dev1);
    femu_enable(&c0, dev0, &qs->alloc);
    femu_create_io_queues(&c0);
    femu_enable(&c1, dev1, &qs->alloc);
    femu_create_io_queues(&c1);

    /* Provenance physical-digest must differ when policy_plugin is loaded. */
    rsp = qtest_qmp(qts, "{'execute':'query-femu','arguments':{"
                    "'path':'/machine/peripheral/p0'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    d0 = g_strdup(qdict_get_str(qdict_get_qdict(qdict_get_qdict(rsp, "return"),
                                                "provenance"),
                                "physical-digest"));
    qobject_unref(rsp);

    rsp = qtest_qmp(qts, "{'execute':'query-femu','arguments':{"
                    "'path':'/machine/peripheral/p1'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    d1 = g_strdup(qdict_get_str(qdict_get_qdict(qdict_get_qdict(rsp, "return"),
                                                "provenance"),
                                "physical-digest"));
    qobject_unref(rsp);
    g_assert_cmpstr(d0, !=, d1);

    wbuf = guest_alloc(&qs->alloc, 32 * 4096);
    rbuf = guest_alloc(&qs->alloc, 4096);
    list = guest_alloc(&qs->alloc, 4096);
    qtest_memset(qts, wbuf, 0x3b, 32 * 4096);

    /* Drive overwrites to trigger plugin classify_write & select_victim. */
    for (int iter = 0; iter < 40; iter++) {
        uint64_t pg = ((uint64_t)iter * 19ULL) % 512ULL;

        g_assert_cmphex(FEMU_SC(femu_write_pages(&c1, pg, 32, wbuf, list)),
                        ==, NVME_SUCCESS);
    }
    /* Drive even + odd reads to exercise plugin admit_cache (skip_even). */
    for (uint64_t pg = 0; pg < 16; pg++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c1, NVME_CMD_READ, pg * 8ULL, rbuf)),
                        ==, NVME_SUCCESS);
    }

    /* Issue custom vendor I/O opcode 0xc2 (read telemetry struct via DMA). */
    {
        NvmeCmd vcmd;
        uint32_t out[8] = { 0 };
        uint32_t dw0 = 0;
        uint16_t cid = 0;
        uint16_t st;

        qtest_memset(qts, rbuf, 0, 4096);
        memset(&vcmd, 0, sizeof(vcmd));
        vcmd.opcode = 0xc2;
        vcmd.nsid = cpu_to_le32(1);
        vcmd.dptr.prp1 = cpu_to_le64(rbuf);
        vcmd.cdw10 = cpu_to_le32(32);
        vcmd.cdw11 = cpu_to_le32(0x55aa1234U);
        femu_submit(&c1, &c1.io, &vcmd);
        st = femu_complete(&c1, &c1.io, &cid, &dw0);
        g_assert_cmphex(FEMU_SC(st), ==, NVME_SUCCESS);
        qtest_memread(qts, rbuf, out, sizeof(out));
        g_assert_cmphex(out[0], ==, 0xfe40c201U);
        g_assert_cmpuint(out[1], >, 0);
        g_assert_cmpuint(dw0, ==, out[1]);
        g_assert_cmpuint(out[2] + out[3], >, 0);
        g_assert_cmpuint(out[4], >, 0);
        g_assert_cmpuint(out[5], >, 0);
        g_assert_cmpuint(out[6], ==, 1);
        g_assert_cmphex(out[7], ==, 0x55aa1234U ^ 0xfe40c201U);
    }

    /* Verify FTL invariants after plugin-driven GC and classification. */
    {
        uint64_t mapped = 0;
        uint64_t lost = 1;
        uint64_t orphans = 1;

        rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                        "'path':'/machine/peripheral/p1',"
                        "'property':'x-ftl-check'}}");
        g_assert_true(qdict_haskey(rsp, "return"));
        g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                               "%" SCNu64 " %" SCNu64 " %" SCNu64,
                               &mapped, &lost, &orphans), ==, 3);
        g_assert_cmpuint(mapped, >, 0);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
        qobject_unref(rsp);
    }

    guest_free(&qs->alloc, list);
    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    femu_queue_free(&c1, &c1.io);
    femu_disable(&c1);
    femu_queue_free(&c0, &c0.io);
    femu_disable(&c0);
    g_free(dev1);
    g_free(dev0);
    qtest_pc_shutdown(qs);
}

static void check_shard_geometry(QTestState *qts, int channels, int luns)
{
    g_autoptr(QDict) ret = qtest_qmp_assert_success_ref(qts,
        "{'execute':'query-femu'}");
    QList *nss = qdict_get_qlist(ret, "namespaces");
    QDict *ns = qobject_to(QDict, qlist_peek(nss));
    QDict *geo = qdict_get_qdict(ns, "geometry");
    QDict *lines = qdict_get_qdict(ns, "line-counts");
    QDict *cap = qdict_get_qdict(ns, "capacity");
    QDict *rsp;
    QListEntry *entry;
    uint32_t i;

    g_assert_cmpint(qdict_get_int(geo, "channels"), ==, channels);
    g_assert_cmpint(qdict_get_int(geo, "luns-per-channel"), ==, luns);
    g_assert_cmpint(qdict_get_int(geo, "total-pages"), ==, 8 * 16 * 24);
    g_assert_cmpint(qdict_get_int(geo, "pages-per-line"), ==, 2 * 16);
    g_assert_cmpint(qdict_get_int(lines, "total"), ==, 4 * 24);
    g_assert_cmpint(qdict_get_int(cap, "raw-native-bytes"), ==, 12 << 20);
    g_assert_cmpint(qdict_get_int(cap, "host-addressable-bytes"), ==, 4 << 20);
    g_assert_cmpint(qdict_get_int(cap, "reserved-native-bytes"), ==, 8 << 20);

    /* Cross the first shard boundary, then start inside the last shard. */
    ns = femu_query_ns(qts, "'kind':'lines','offset':23,'limit':3", &rsp);
    i = 23;
    QLIST_FOREACH_ENTRY(qdict_get_qlist(ns, "lines"), entry) {
        QDict *line = qobject_to(QDict, qlist_entry_obj(entry));

        g_assert_cmpuint(qdict_get_int(line, "id"), ==, i);
        i++;
    }
    g_assert_cmpuint(i, ==, 26);
    g_assert_cmpuint(qdict_get_int(ns, "next-offset"), ==, i);
    qobject_unref(rsp);
    ns = femu_query_ns(qts, "'kind':'lines','offset':95,'limit':3", &rsp);
    g_assert_cmpuint(qlist_size(qdict_get_qlist(ns, "lines")), ==, 1);
    g_assert_false(qdict_haskey(ns, "next-offset"));
    qobject_unref(rsp);

    ns = femu_query_ns(qts, "'kind':'blocks','offset':47,'limit':150", &rsp);
    i = 47;
    QLIST_FOREACH_ENTRY(qdict_get_qlist(ns, "blocks"), entry) {
        QDict *block = qobject_to(QDict, qlist_entry_obj(entry));

        g_assert_cmpuint(qdict_get_int(block, "channel"), ==, i / 24 / luns);
        g_assert_cmpuint(qdict_get_int(block, "lun"), ==, i / 24 % luns);
        g_assert_cmpuint(qdict_get_int(block, "block"), ==, i % 24);
        i++;
    }
    g_assert_cmpuint(i, ==, 192);
    g_assert_false(qdict_haskey(ns, "next-offset"));
    qobject_unref(rsp);
    ns = femu_query_ns(qts, "'kind':'blocks','offset':191,'limit':2", &rsp);
    g_assert_cmpuint(qlist_size(qdict_get_qlist(ns, "blocks")), ==, 1);
    qobject_unref(rsp);
    femu_query_fails(qts, "'kind':'lines','offset':96", "past its last line");
    femu_query_fails(qts, "'kind':'blocks','offset':192",
                     "past its last block");
}

void femu_test_bbssd_ftl_shards(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *dev;
    FemuCtrlState c = { 0 };
    uint64_t wbuf;
    uint64_t rbuf;
    uint64_t list;
    QDict *rsp;
    uint64_t mapped = 0;
    uint64_t lost = 1;
    uint64_t orphans = 1;

    qs = qtest_pc_boot(
        "-M q35 -device femu,id=sh0,addr=4,femu_mode=1,devsz_mb=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=24,"
        "pls_per_lun=1,luns_per_ch=2,nchs=4,gc_thres_pcent=70,"
        "gc_thres_pcent_high=85,ftl_shards=4,ftl_shard_stripe_kb=16,"
        "queues=4,multipoller_enabled=1,poller_ratio=1,"
        "pg_rd_lat=500,pg_wr_lat=1000,blk_er_lat=2000");
    qts = qs->qts;

    /* Invalid ftl_shards / stripe configurations must fail realize cleanly. */
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'badsh1','addr':'8','devsz_mb':4,"
                    "'femu_mode':1,'ftl_shards':3}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'badsh2','addr':'8','devsz_mb':4,"
                    "'femu_mode':1,'nchs':2,'luns_per_ch':2,'ftl_shards':4}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);

    dev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    g_assert_nonnull(dev);
    femu_enable(&c, dev, &qs->alloc);
    femu_create_io_queues(&c);
    check_shard_geometry(qts, 4, 2);

    wbuf = guest_alloc(&qs->alloc, 16 * 4096);
    rbuf = guest_alloc(&qs->alloc, 16 * 4096);
    list = guest_alloc(&qs->alloc, 4096);

    /* Single-shard 4 KiB writes across all 4 stripes. */
    for (int iter = 0; iter < 600; iter++) {
        uint64_t pg = ((uint64_t)iter * 5ULL) % 512ULL;
        uint8_t pat = (uint8_t)(0x20 + (pg & 0x7f));

        qtest_memset(qts, wbuf, pat, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, pg * 8ULL, wbuf)),
                        ==, NVME_SUCCESS);
    }

    /* Multi-shard 64 KiB write spanning all 4 shards simultaneously. */
    {
        NvmeRwCmd rw;
        uint16_t got = 0;

        for (int p = 0; p < 16; p++) {
            qtest_memset(qts, wbuf + (uint64_t)p * 4096ULL,
                         (uint8_t)(0x80 + p), 4096);
            if (p > 0) {
                qtest_writeq(qts, list + (uint64_t)(p - 1) * 8ULL,
                             wbuf + (uint64_t)p * 4096ULL);
            }
        }
        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(wbuf);
        rw.dptr.prp2 = cpu_to_le64(list);
        rw.slba = 0;
        rw.nlb = cpu_to_le16(16 * 8 - 1);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_FLUSH, 0, wbuf)), ==,
                        NVME_SUCCESS);

        /* Multi-shard 64 KiB read verifying exact byte integrity across shards. */
        qtest_memset(qts, rbuf, 0, 16 * 4096);
        for (int p = 1; p < 16; p++) {
            qtest_writeq(qts, list + (uint64_t)(p - 1) * 8ULL,
                         rbuf + (uint64_t)p * 4096ULL);
        }
        rw.opcode = NVME_CMD_READ;
        rw.dptr.prp1 = cpu_to_le64(rbuf);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                        NVME_SUCCESS);
        for (int p = 0; p < 16; p++) {
            g_assert_cmpuint(qtest_readb(qts, rbuf + (uint64_t)p * 4096ULL),
                             ==, (uint8_t)(0x80 + p));
        }
    }

    /* Every poller sends one read to each shard before we drain any CQ. */
    {
        FemuQueue extra[3] = { 0 };
        FemuQueue *queues[] = { &c.io, &extra[0], &extra[1], &extra[2] };

        for (int i = 1; i < 4; i++) {
            femu_burst_queue(&c, queues[i], i + 1);
        }
        qtest_memset(qts, rbuf, 0, 16 * 4096);
        for (int i = 0; i < 4; i++) {
            for (int sh = 0; sh < 4; sh++) {
                unsigned pg = 4 * sh + i;
                NvmeRwCmd rw = { 0 };

                rw.opcode = NVME_CMD_READ;
                rw.nsid = cpu_to_le32(1);
                rw.dptr.prp1 = cpu_to_le64(rbuf + pg * 4096);
                rw.slba = cpu_to_le64(pg * 8);
                rw.nlb = cpu_to_le16(7);
                femu_submit(&c, queues[i], (NvmeCmd *)&rw);
            }
        }
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                uint16_t sc = femu_complete(&c, queues[i], NULL, NULL);

                g_assert_cmphex(FEMU_SC(sc), ==, NVME_SUCCESS);
            }
        }
        for (int pg = 0; pg < 16; pg++) {
            g_assert_cmpuint(qtest_readb(qts, rbuf + pg * 4096), ==, 0x80 + pg);
        }
        for (int i = 1; i < 4; i++) {
            femu_queue_free(&c, queues[i]);
        }
    }

    /* Multi-shard DSM Deallocate covering 2 stripes (8 pages = 64 LBAs). */
    {
        NvmeDsmRange rng = {
            .cattr = 0,
            .nlb = cpu_to_le32(64),
            .slba = cpu_to_le64(0),
        };
        NvmeDsmCmd dsm;
        uint16_t cid = 0;

        qtest_memwrite(qts, list, &rng, sizeof(rng));
        memset(&dsm, 0, sizeof(dsm));
        dsm.opcode = NVME_CMD_DSM;
        dsm.nsid = cpu_to_le32(1);
        dsm.dptr.prp1 = cpu_to_le64(list);
        dsm.nr = 0;
        dsm.attributes = cpu_to_le32(NVME_DSMGMT_AD);
        femu_submit(&c, &c.io, (NvmeCmd *)&dsm);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &cid, NULL)), ==,
                        NVME_SUCCESS);
    }

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/sh0',"
                    "'property':'x-ftl-check'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           &mapped, &lost, &orphans), ==, 3);
    g_assert_cmpuint(mapped, >, 0);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    qobject_unref(rsp);

    guest_free(&qs->alloc, list);
    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(dev);
    qtest_pc_shutdown(qs);
}

/*
 * Verify ftl_shards=4 live VMState migration via FemuStateStream v2 and
 * multi-shard aggregation in query-femu + SMART log across all 4 shards.
 */
void femu_test_bbssd_ftl_shards_migrate(void *obj, void *data,
                                        QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-shards-mig-XXXXXX", NULL);
    g_autofree char *sock = g_build_filename(dir, "mig.sock", NULL);
    g_autofree char *uri = g_strdup_printf("unix:%s", sock);
    const char *dev =
        "-device femu,id=shm0,addr=04.0,femu_mode=1,devsz_mb=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=24,"
        "pls_per_lun=1,luns_per_ch=4,nchs=2,ftl_shards=4,"
        "ftl_shard_stripe_kb=16,queues=4,multipoller_enabled=1,"
        "poller_ratio=1,migratable=on";
    QOSState *src = qtest_pc_boot("%s", dev);
    QOSState *dst = qtest_pc_boot("%s -incoming %s", dev, uri);
    QPCIDevice *spdev = qpci_device_find(src->pcibus, QPCI_DEVFN(4, 0));
    QPCIDevice *dpdev = qpci_device_find(dst->pcibus, QPCI_DEVFN(4, 0));
    FemuCtrlState sc = { 0 };
    FemuCtrlState dc = { 0 };
    uint64_t sbuf = guest_alloc(&src->alloc, FEMU_DATA_SIZE);
    uint8_t pg[FEMU_DATA_SIZE];
    g_autofree char *st = NULL;
    uint32_t mig_on = 0, ftl_b = 0;
    uint64_t data_b = 0;
    uint64_t epoch = 0, saves = 0, loads = 0;
    uint64_t mapped = 0, lost = 1, orphans = 1;
    QDict *rsp;
    int64_t deadline;

    g_assert_nonnull(spdev);
    g_assert_nonnull(dpdev);
    femu_enable(&sc, spdev, &src->alloc);
    femu_create_io_queues(&sc);

    /* Write distinct patterns into all 4 shards (stripe = 16 KiB = 32 LBAs). */
    for (uint64_t sh = 0; sh < 4; sh++) {
        memset(pg, (uint8_t)(0x30 + sh * 0x11), sizeof(pg));
        qtest_memwrite(src->qts, sbuf, pg, sizeof(pg));
        g_assert_cmphex(FEMU_SC(femu_rw(&sc, NVME_CMD_WRITE, sh * 32ULL, sbuf)),
                        ==, NVME_SUCCESS);
    }

    check_shard_geometry(src->qts, 2, 4);

    /* Verify query-femu aggregates written pages across all 4 shards. */
    rsp = qtest_qmp(src->qts, "{'execute':'query-femu','arguments':{"
                    "'path':'/machine/peripheral/shm0'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    {
        QDict *ret = qdict_get_qdict(rsp, "return");
        QList *nss = qdict_get_qlist(ret, "namespaces");
        QDict *ns0 = qobject_to(QDict, qlist_peek(nss));
        QDict *ctrs = qdict_get_qdict(ns0, "counters");
        int64_t host_wr = qdict_get_int(ctrs, "host-write-pages");

        g_assert_cmpint(host_wr, ==, 4);
    }
    qobject_unref(rsp);

    /* Live migrate all 4 shards over UNIX socket via FemuStateStream v2. */
    qtest_qmp_assert_success(src->qts,
                             "{'execute':'migrate','arguments':{'uri':%s}}",
                             uri);
    deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
    for (;;) {
        QDict *mrsp = qtest_qmp(src->qts, "{'execute':'query-migrate'}");
        QDict *mret = qdict_get_qdict(mrsp, "return");
        const char *status = qdict_get_str(mret, "status");
        bool done = !strcmp(status, "completed");

        g_assert_cmpstr(status, !=, "failed");
        qobject_unref(mrsp);
        if (done) {
            break;
        }
        g_assert_cmpint(g_get_monotonic_time(), <, deadline);
        g_usleep(10 * 1000);
    }

    st = femu_get_ftl_prop_str(dst->qts, "shm0", "x-mig-stats");
    g_assert_cmpint(sscanf(st, "%u %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %u %" SCNu64,
                           &mig_on, &epoch, &saves, &loads, &ftl_b,
                           &data_b), ==, 6);
    g_assert_cmpuint(mig_on, ==, 1);
    g_assert_cmpuint(loads, ==, 1);
    g_assert_cmpuint(ftl_b, >, 0);

    qtest_qmp_assert_success(dst->qts, "{'execute':'cont'}");
    dc = sc;
    dc.pdev = dpdev;
    dc.alloc = &dst->alloc;
    dc.bar = qpci_iomap(dpdev, 0, NULL);
    qpci_device_enable(dpdev);

    /* Read back all 4 shards on destination and verify byte integrity. */
    for (uint64_t sh = 0; sh < 4; sh++) {
        memset(pg, 0, sizeof(pg));
        qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
        g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ, sh * 32ULL, sbuf)),
                        ==, NVME_SUCCESS);
        qtest_memread(dst->qts, sbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, (uint8_t)(0x30 + sh * 0x11));
    }

    /* Write new pages to all 4 shards post-migration and verify invariants. */
    for (uint64_t sh = 0; sh < 4; sh++) {
        memset(pg, (uint8_t)(0xa0 + sh), sizeof(pg));
        qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
        g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_WRITE,
                                        sh * 32ULL + 8ULL, sbuf)),
                        ==, NVME_SUCCESS);
        memset(pg, 0, sizeof(pg));
        qtest_memwrite(dst->qts, sbuf, pg, sizeof(pg));
        g_assert_cmphex(FEMU_SC(femu_rw(&dc, NVME_CMD_READ,
                                        sh * 32ULL + 8ULL, sbuf)),
                        ==, NVME_SUCCESS);
        qtest_memread(dst->qts, sbuf, pg, sizeof(pg));
        g_assert_cmpuint(pg[0], ==, (uint8_t)(0xa0 + sh));
    }

    rsp = qtest_qmp(dst->qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/shm0',"
                    "'property':'x-ftl-check'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           &mapped, &lost, &orphans), ==, 3);
    g_assert_cmpuint(mapped, >=, 8);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    qobject_unref(rsp);

    qpci_iounmap(dpdev, dc.bar);
    g_free(dpdev);
    qtest_pc_shutdown(dst);

    femu_queue_free(&sc, &sc.io);
    femu_disable(&sc);
    guest_free(&src->alloc, sbuf);
    g_free(spdev);
    qtest_pc_shutdown(src);
    unlink(sock);
    rmdir(dir);
}

void femu_test_backend_sparse_and_metaonly(void *obj, void *data,
                                           QGuestAllocator *alloc)
{
    char tmpl[] = "/tmp/femu-sparse-XXXXXX";
    int fd;
    g_autofree char *cmdline = NULL;
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *dev_sp;
    QPCIDevice *dev_mo;
    FemuCtrlState csp = { 0 };
    FemuCtrlState cmo = { 0 };
    uint64_t wbuf;
    uint64_t rbuf;
    uint64_t list;
    QDict *rsp;

    fd = mkstemp(tmpl);
    g_assert_cmpint(fd, >=, 0);
    close(fd);

    cmdline = g_strdup_printf(
        "-M q35 "
        "-device femu,id=sp0,addr=4,femu_mode=1,devsz_mb=8,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,pg_rd_lat=500,pg_wr_lat=1000,"
        "blk_er_lat=2000,backend_mode=sparse-file,backend_file=%s "
        "-device femu,id=mo0,addr=5,femu_mode=1,devsz_mb=65536,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=4096,blks_per_pl=64,"
        "pls_per_lun=2,luns_per_ch=8,nchs=8,sparse_maps=on,"
        "pg_rd_lat=500,pg_wr_lat=1000,blk_er_lat=2000,backend_mode=metaonly",
        tmpl);

    qs = qtest_pc_boot("%s", cmdline);
    qts = qs->qts;

    /* Refusal checks for backend_mode / backend_file combinations. */
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'badbm1','addr':'8','devsz_mb':4,"
                    "'femu_mode':1,'backend_mode':'sparse-file'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'badbm2','addr':'8','devsz_mb':4,"
                    "'femu_mode':1,'backend_mode':'metaonly',"
                    "'power_loss':true}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);

    dev_sp = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    dev_mo = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    g_assert_nonnull(dev_sp);
    g_assert_nonnull(dev_mo);
    femu_enable(&csp, dev_sp, &qs->alloc);
    femu_create_io_queues(&csp);
    femu_enable(&cmo, dev_mo, &qs->alloc);
    femu_create_io_queues(&cmo);

    wbuf = guest_alloc(&qs->alloc, 4096);
    rbuf = guest_alloc(&qs->alloc, 4096);
    list = guest_alloc(&qs->alloc, 4096);

    /* Sparse-file: write, verify readback + Compare + DSM hole punch. */
    qtest_memset(qts, wbuf, 0x6d, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&csp, NVME_CMD_WRITE, 16, wbuf)), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, rbuf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&csp, NVME_CMD_READ, 16, rbuf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x6d);
    g_assert_cmpuint(qtest_readb(qts, rbuf + 4095), ==, 0x6d);

    g_assert_cmphex(FEMU_SC(femu_rw(&csp, NVME_CMD_COMPARE, 16, wbuf)), ==,
                    NVME_SUCCESS);
    qtest_writeb(qts, wbuf, 0x7e);
    g_assert_cmphex(FEMU_SC(femu_rw(&csp, NVME_CMD_COMPARE, 16, wbuf)), ==,
                    NVME_CMP_FAILURE);

    {
        NvmeDsmRange rng = {
            .cattr = 0,
            .nlb = cpu_to_le32(8),
            .slba = cpu_to_le64(16),
        };
        NvmeDsmCmd dsm;
        uint16_t cid = 0;

        qtest_memwrite(qts, list, &rng, sizeof(rng));
        memset(&dsm, 0, sizeof(dsm));
        dsm.opcode = NVME_CMD_DSM;
        dsm.nsid = cpu_to_le32(1);
        dsm.dptr.prp1 = cpu_to_le64(list);
        dsm.nr = 0;
        dsm.attributes = cpu_to_le32(NVME_DSMGMT_AD);
        femu_submit(&csp, &csp.io, (NvmeCmd *)&dsm);
        g_assert_cmphex(FEMU_SC(femu_complete(&csp, &csp.io, &cid, NULL)), ==,
                        NVME_SUCCESS);
    }
    qtest_memset(qts, rbuf, 0xff, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&csp, NVME_CMD_READ, 16, rbuf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0);

    /* Metaonly 64 GiB device: writes map FTL with 0 payload RAM, reads zero. */
    qtest_memset(qts, wbuf, 0xaa, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&cmo, NVME_CMD_WRITE, 0, wbuf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&cmo, NVME_CMD_WRITE, 1000000, wbuf)), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, rbuf, 0x55, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&cmo, NVME_CMD_READ, 1000000, rbuf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0);
    g_assert_cmphex(FEMU_SC(femu_rw(&cmo, NVME_CMD_COMPARE, 0, wbuf)), ==,
                    NVME_INVALID_OPCODE);

    guest_free(&qs->alloc, list);
    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    femu_queue_free(&cmo, &cmo.io);
    femu_disable(&cmo);
    femu_queue_free(&csp, &csp.io);
    femu_disable(&csp);
    g_free(dev_mo);
    g_free(dev_sp);
    qtest_pc_shutdown(qs);
    unlink(tmpl);
}

void femu_test_bbssd_compress_impr_rber(void *obj, void *data,
                                        QGuestAllocator *alloc)
{
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *d_fix, *d_lz4, *d_rber;
    FemuCtrlState c_fix = { 0 }, c_lz4 = { 0 }, c_rber = { 0 };
    uint64_t wbuf, rbuf;
    QDict *rsp;
    const char *st;
    uint64_t ch = 0, cp = 0, cs = 0, dh = 0, is = 0, ss = 0;
    uint64_t mapped = 0, lost = 0, orphans = 0, tp = 0, tp_bad = 0;
    uint64_t moves = 0, pending = 0;
    uint8_t rnd[4096];
    uint32_t seed = 0x12345678U;

    qs = qtest_pc_boot(
        "-M q35 "
        "-device femu,id=cfix,addr=4,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,pg_rd_lat=500,pg_wr_lat=1000,blk_er_lat=2000,"
        "inline_compress=fixed,compress_ratio_pct=50 "
        "-device femu,id=clz4,addr=5,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,"
        "luns_per_ch=2,nchs=2,pg_rd_lat=500,pg_wr_lat=1000,blk_er_lat=2000,"
        "inline_compress=lz4,inline_dedup=on "
        "-device femu,id=crber,addr=6,femu_mode=1,devsz_mb=4,secsz=512,"
        "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,pls_per_lun=4,"
        "luns_per_ch=1,nchs=1,pg_rd_lat=500,pg_wr_lat=1000,blk_er_lat=2000,"
        "plane_reads=on,impr_max_planes=2,impr_same_pgtype=on,"
        "die_icc_max_ma=100,plane_read_ma=40,"
        "rber_ppb=2000000,rber_write_temp_c=85,rber_read_temp_c=25,"
        "ldpc_soft_steps=2,ldpc_soft_step_ns=200,rber_timing_only=on,"
        "rr_steps=2,ecc_hard_bits=10,ecc_soft_bits=64");
    qts = qs->qts;

    d_fix = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    d_lz4 = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    d_rber = qpci_device_find(qs->pcibus, QPCI_DEVFN(6, 0));
    g_assert_nonnull(d_fix);
    g_assert_nonnull(d_lz4);
    g_assert_nonnull(d_rber);
    femu_enable(&c_fix, d_fix, &qs->alloc);
    femu_create_io_queues(&c_fix);
    femu_enable(&c_lz4, d_lz4, &qs->alloc);
    femu_create_io_queues(&c_lz4);
    femu_enable(&c_rber, d_rber, &qs->alloc);
    femu_create_io_queues(&c_rber);

    wbuf = guest_alloc(&qs->alloc, 4096);
    rbuf = guest_alloc(&qs->alloc, 4096);

    /* Part A: Fixed 2:1 compression saves 16 of 32 physical NAND pages. */
    for (uint64_t p = 0; p < 32; p++) {
        qtest_memset(qts, wbuf, (uint8_t)(0x20 + p), 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c_fix, NVME_CMD_WRITE, p * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    for (uint64_t p = 0; p < 32; p++) {
        qtest_memset(qts, rbuf, 0, 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c_fix, NVME_CMD_READ, p * 8, rbuf)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readb(qts, rbuf), ==, (uint8_t)(0x20 + p));
    }
    rsp = qtest_qmp(qts, "{ 'execute': 'qom-get', 'arguments': "
                    "{ 'path': '/machine/peripheral/cfix', "
                    "'property': 'x-comp-stats' } }");
    st = qdict_get_str(rsp, "return");
    g_assert_cmpint(sscanf(st, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64,
                           &ch, &cp, &cs, &dh, &is, &ss), ==, 6);
    g_assert_cmpuint(ch, ==, 32);
    g_assert_cmpuint(cp, ==, 16);
    g_assert_cmpuint(cs, ==, 16);
    qobject_unref(rsp);

    rsp = qtest_qmp(qts, "{ 'execute': 'qom-get', 'arguments': "
                    "{ 'path': '/machine/peripheral/cfix', "
                    "'property': 'x-ftl-check' } }");
    st = qdict_get_str(rsp, "return");
    g_assert_cmpint(sscanf(st, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64 " %" SCNu64,
                           &mapped, &lost, &orphans, &tp, &tp_bad,
                           &moves, &pending), ==, 7);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    qobject_unref(rsp);

    /* Part B: Inline LZ4 + Dedup absorbs identical + compressible pages. */
    qtest_memset(qts, wbuf, 0x5a, 4096);
    for (uint64_t p = 0; p < 16; p++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c_lz4, NVME_CMD_WRITE, p * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    for (uint64_t p = 16; p < 24; p++) {
        for (size_t i = 0; i < sizeof(rnd); i++) {
            seed = seed * 1664525U + 1013904223U;
            rnd[i] = (uint8_t)(seed >> 24);
        }
        qtest_memwrite(qts, wbuf, rnd, sizeof(rnd));
        g_assert_cmphex(FEMU_SC(femu_rw(&c_lz4, NVME_CMD_WRITE, p * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    /* Verify refcounted dedup owner overwrite keeps all aliases intact. */
    qtest_memset(qts, wbuf, 0xee, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_lz4, NVME_CMD_WRITE, 0, wbuf)), ==,
                    NVME_SUCCESS);
    qtest_memset(qts, rbuf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_lz4, NVME_CMD_READ, 0, rbuf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0xee);
    qtest_memset(qts, rbuf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_lz4, NVME_CMD_READ, 15 * 8, rbuf)),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x5a);
    qtest_memset(qts, rbuf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_lz4, NVME_CMD_READ, 1 * 8, rbuf)),
                    ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x5a);

    rsp = qtest_qmp(qts, "{ 'execute': 'qom-get', 'arguments': "
                    "{ 'path': '/machine/peripheral/clz4', "
                    "'property': 'x-comp-stats' } }");
    st = qdict_get_str(rsp, "return");
    g_assert_cmpint(sscanf(st, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64,
                           &ch, &cp, &cs, &dh, &is, &ss), ==, 6);
    g_assert_cmpuint(dh, >=, 1);
    g_assert_cmpuint(cs + dh, >=, 14);
    qobject_unref(rsp);

    rsp = qtest_qmp(qts, "{ 'execute': 'qom-get', 'arguments': "
                    "{ 'path': '/machine/peripheral/clz4', "
                    "'property': 'x-ftl-check' } }");
    st = qdict_get_str(rsp, "return");
    g_assert_cmpint(sscanf(st, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64 " %" SCNu64,
                           &mapped, &lost, &orphans, &tp, &tp_bad,
                           &moves, &pending), ==, 7);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    qobject_unref(rsp);

    /* Part C: Cross-temp RBER + soft RVC steps + IMPR/Icc configuration. */
    qtest_memset(qts, wbuf, 0xa5, 4096);
    for (uint64_t p = 0; p < 8; p++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c_rber, NVME_CMD_WRITE, p * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    for (uint64_t p = 0; p < 8; p++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c_rber, NVME_CMD_READ, p * 8, rbuf)),
                        ==, NVME_SUCCESS);
    }
    rsp = qtest_qmp(qts, "{ 'execute': 'qom-get', 'arguments': "
                    "{ 'path': '/machine/peripheral/crber', "
                    "'property': 'x-comp-stats' } }");
    st = qdict_get_str(rsp, "return");
    g_assert_cmpint(sscanf(st, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64,
                           &ch, &cp, &cs, &dh, &is, &ss), ==, 6);
    g_assert_cmpuint(ss, >=, 1);
    qobject_unref(rsp);

    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    femu_queue_free(&c_rber, &c_rber.io);
    femu_disable(&c_rber);
    femu_queue_free(&c_lz4, &c_lz4.io);
    femu_disable(&c_lz4);
    femu_queue_free(&c_fix, &c_fix.io);
    femu_disable(&c_fix);
    g_free(d_rber);
    g_free(d_lz4);
    g_free(d_fix);
    qtest_pc_shutdown(qs);
}

void femu_test_nvme_tp4159_cdq_migration(void *obj, void *data,
                                         QGuestAllocator *alloc)
{
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *pdev;
    FemuCtrlState c = { 0 };
    uint64_t cdq_buf, state_buf, qst_buf, wbuf, rbuf;
    NvmeCmd cmd;
    uint16_t cid = 0;
    uint32_t res = 0;
    uint16_t cdqid;
    FemuUdmqEntry ents[4];
    FemuNvmeMigBlob blob;
    FemuNvmeMigQueueState mqs;
    const uint64_t slbas[4] = { 0, 8, 24, 40 };

    qs = qtest_pc_boot(
        "-M q35 -device femu,id=mig0,addr=4,femu_mode=1,devsz_mb=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,pg_rd_lat=500,pg_wr_lat=1000,"
        "blk_er_lat=2000,nvme_live_mig=on,namespaces=2");
    qts = qs->qts;
    pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    g_assert_nonnull(pdev);
    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);

    cdq_buf = guest_alloc(&qs->alloc, 4096);
    state_buf = guest_alloc(&qs->alloc, 4096);
    qst_buf = guest_alloc(&qs->alloc, 4096);
    wbuf = guest_alloc(&qs->alloc, 4096);
    rbuf = guest_alloc(&qs->alloc, 4096);
    qtest_memset(qts, cdq_buf, 0, 4096);

    /* Create Controller Data Queue (UDMQ, Admin opcode 45h SEL=0). */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CDQ;
    cmd.dptr.prp1 = cpu_to_le64(cdq_buf);
    cmd.cdw10 = cpu_to_le32(NVME_CDQ_SEL_CREATE);
    cmd.cdw11 = cpu_to_le32(1024); /* 4096 bytes */
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);
    cdqid = (uint16_t)(res & 0xffffU);
    g_assert_cmpuint(cdqid, >=, 1);

    /* Start UDMQ dirty-LBA tracking (Admin opcode 41h SEL=3, EN=1). */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_MIG_SEND;
    cmd.cdw10 = cpu_to_le32(NVME_MIG_SEND_TRACK_UDMQ | (1U << 8));
    cmd.cdw11 = cpu_to_le32(cdqid);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);

    /* Perform 4 host writes; verify all 4 appear in guest UDMQ DMA ring. */
    for (int i = 0; i < 4; i++) {
        qtest_memset(qts, wbuf, (uint8_t)(0x41 + i), 4096);
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, slbas[i], wbuf)),
                        ==, NVME_SUCCESS);
    }
    qtest_memread(qts, cdq_buf, ents, sizeof(ents));
    for (int i = 0; i < 4; i++) {
        g_assert_cmpuint(le32_to_cpu(ents[i].nsid), ==, 1);
        g_assert_cmpuint(le32_to_cpu(ents[i].nlb), ==, 8);
        g_assert_cmpuint(le64_to_cpu(ents[i].slba), ==, slbas[i]);
        g_assert_cmpuint(le64_to_cpu(ents[i].seq), ==, (uint64_t)(i + 1));
    }

    /* Exercise Track Send (3Dh: update CDQ head) & Track Receive (3Eh). */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_TRACK_SEND;
    cmd.cdw10 = cpu_to_le32(NVME_TRACK_SEND_HEAD);
    cmd.cdw11 = cpu_to_le32(cdqid);
    cmd.cdw12 = cpu_to_le32(2); /* consumer advanced head to 2 */
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 4);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_TRACK_RECV;
    cmd.dptr.prp1 = cpu_to_le64(qst_buf);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, qst_buf, &mqs, sizeof(mqs));
    g_assert_cmpuint(le32_to_cpu(mqs.udmq_head), ==, 2);
    g_assert_cmpuint(le32_to_cpu(mqs.udmq_tail), ==, 4);

    /* Suspend Controller (41h SEL=0) and Get Controller State (42h SEL=0). */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_MIG_SEND;
    cmd.cdw10 = cpu_to_le32(NVME_MIG_SEND_SUSPEND);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_MIG_RECV;
    cmd.dptr.prp1 = cpu_to_le64(state_buf);
    cmd.cdw10 = cpu_to_le32(NVME_MIG_RECV_GET_STATE);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, sizeof(FemuNvmeMigBlob));
    qtest_memread(qts, state_buf, &blob, sizeof(blob));
    g_assert_cmphex(le32_to_cpu(blob.magic), ==, FEMU_NVME_MIG_MAGIC);
    g_assert_cmpuint(le32_to_cpu(blob.flags) & 1U, ==, 1);
    g_assert_cmpuint(le64_to_cpu(blob.udmq_posted), ==, 4);
    g_assert_cmpuint(le32_to_cpu(blob.active_cdqs), ==, 1);

    /* Get Controller Queue State (42h SEL=1). */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_MIG_RECV;
    cmd.dptr.prp1 = cpu_to_le64(qst_buf);
    cmd.cdw10 = cpu_to_le32(NVME_MIG_RECV_GET_QUEUES);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, qst_buf, &mqs, sizeof(mqs));
    g_assert_cmpuint(le16_to_cpu(mqs.active_udmq_id), ==, cdqid);
    g_assert_cmpuint(le16_to_cpu(mqs.suspended), ==, 1);
    g_assert_cmpuint(le64_to_cpu(mqs.udmq_posted), ==, 4);

    /* Exercise a full stream across a PRP list, including a failed retry. */
    {
        const uint32_t capacity = 128 * 1024;
        uint64_t stream = guest_alloc(&qs->alloc, capacity);
        uint64_t list = guest_alloc(&qs->alloc, 4096);
        uint32_t bytes;
        uint8_t last;

        for (int i = 1; i < capacity / 4096; i++) {
            qtest_writeq(qts, list + (i - 1) * 8, stream + i * 4096);
        }
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_MIG_RECV;
        cmd.dptr.prp1 = cpu_to_le64(stream);
        cmd.dptr.prp2 = cpu_to_le64(list);
        cmd.cdw10 = cpu_to_le32(NVME_MIG_RECV_GET_STATE);
        cmd.cdw11 = cpu_to_le32(capacity / 4 - 1);
        femu_submit(&c, &c.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                        NVME_SUCCESS);
        bytes = res;
        g_assert_cmpuint(bytes, >, 8192);
        g_assert_cmpuint(bytes, <=, capacity);
        g_assert_cmpuint(bytes % 4, ==, 0);
        /* Source clock followed by both independent FTLs. */
        g_assert_cmpuint(qtest_readl(qts, stream + sizeof(blob) +
                                     offsetof(FemuStreamHdr, nr_chunks)),
                         ==, 3);

        cmd.opcode = NVME_ADM_CMD_MIG_SEND;
        cmd.cdw10 = cpu_to_le32(NVME_MIG_SEND_SET_STATE);
        cmd.cdw11 = cpu_to_le32(sizeof(blob) / 4 - 1);
        femu_submit(&c, &c.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                        NVME_INVALID_FIELD);
        cmd.cdw11 = cpu_to_le32(bytes / 4 - 1);
        last = qtest_readb(qts, stream + bytes - 1);
        qtest_writeb(qts, stream + bytes - 1, last ^ 1);
        femu_submit(&c, &c.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                        NVME_INVALID_FIELD);
        qtest_writeb(qts, stream + bytes - 1, last);
        femu_submit(&c, &c.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                        NVME_SUCCESS);
        guest_free(&qs->alloc, list);
        guest_free(&qs->alloc, stream);
    }

    /* Set Controller State (41h SEL=2) + Resume (41h SEL=1). */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_MIG_SEND;
    cmd.dptr.prp1 = cpu_to_le64(state_buf);
    cmd.cdw10 = cpu_to_le32(NVME_MIG_SEND_SET_STATE);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_MIG_SEND;
    cmd.cdw10 = cpu_to_le32(NVME_MIG_SEND_RESUME);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);

    /* Verify payload survives suspend/state-load/resume, then Delete CDQ. */
    qtest_memset(qts, rbuf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, slbas[3], rbuf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, rbuf), ==, 0x44);

    /* Verify 9th CDQ creation fails cleanly without hanging the Admin SQ. */
    {
        uint16_t extra[FEMU_NVME_MAX_CDQ - 1];

        for (int i = 0; i < FEMU_NVME_MAX_CDQ - 1; i++) {
            memset(&cmd, 0, sizeof(cmd));
            cmd.opcode = NVME_ADM_CMD_CDQ;
            cmd.dptr.prp1 = cpu_to_le64(cdq_buf);
            cmd.cdw10 = cpu_to_le32(NVME_CDQ_SEL_CREATE);
            cmd.cdw11 = cpu_to_le32(1024);
            femu_submit(&c, &c.admin, &cmd);
            g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)),
                            ==, NVME_SUCCESS);
            extra[i] = (uint16_t)(res & 0xffffU);
        }
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_CDQ;
        cmd.dptr.prp1 = cpu_to_le64(cdq_buf);
        cmd.cdw10 = cpu_to_le32(NVME_CDQ_SEL_CREATE);
        cmd.cdw11 = cpu_to_le32(1024);
        femu_submit(&c, &c.admin, &cmd);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                        NVME_INTERNAL_DEV_ERROR);
        for (int i = 0; i < FEMU_NVME_MAX_CDQ - 1; i++) {
            memset(&cmd, 0, sizeof(cmd));
            cmd.opcode = NVME_ADM_CMD_CDQ;
            cmd.cdw10 = cpu_to_le32(NVME_CDQ_SEL_DELETE);
            cmd.cdw11 = cpu_to_le32(extra[i]);
            femu_submit(&c, &c.admin, &cmd);
            g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)),
                            ==, NVME_SUCCESS);
        }
    }

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_CDQ;
    cmd.cdw10 = cpu_to_le32(NVME_CDQ_SEL_DELETE);
    cmd.cdw11 = cpu_to_le32(cdqid);
    femu_submit(&c, &c.admin, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &cid, &res)), ==,
                    NVME_SUCCESS);

    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    guest_free(&qs->alloc, qst_buf);
    guest_free(&qs->alloc, state_buf);
    guest_free(&qs->alloc, cdq_buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}
