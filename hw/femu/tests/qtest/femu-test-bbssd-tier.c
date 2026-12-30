/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

static uint64_t femu_tier_check_lines(QTestState *qts, uint64_t *v,
                                      uint64_t lines)
{
    return femu_tier_check_geo(qts, v, lines, 64);
}

/* femu_tier_check_lines() for the 4-line static pool of the S1 tests */
static uint64_t femu_tier_check(QTestState *qts, uint64_t *v)
{
    return femu_tier_check_lines(qts, v, 4);
}

/*
 * Wait until no free pool line still erases, so the next host page finds
 * the pool by state and not by host timing. Returns the mapped pages.
 */
static uint64_t femu_tier_settle(QTestState *qts, uint64_t *v)
{
    uint64_t mapped = femu_tier_check(qts, v);

    for (int i = 0; v[TIER_BUSY] && i < 500; i++) {
        g_usleep(10000);
        mapped = femu_tier_check(qts, v);
    }
    g_assert_cmpuint(v[TIER_BUSY], ==, 0);
    return mapped;
}

/* write pages @first to @first + @n - 1, at most @step to a command */
static void femu_tier_write(FemuCtrlState *c, uint64_t first, uint32_t n,
                            uint32_t step, uint64_t buf, uint64_t list)
{
    for (uint32_t i = 0; i < n; i += step) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(c, first + i,
                                                 MIN(step, n - i), buf,
                                                 list)), ==, NVME_SUCCESS);
    }
}

/*
 * The pSLC tier with mapping=dftl and a 2-entry mapping cache, so writes
 * spread over the device evict dirty translation pages to flash. The
 * translation pages count apart from host pages: the live count matches
 * the mapping table (x-tier-check), the translation pages are right
 * (x-ftl-check), and folds keep both right.
 *
 * @data NULL: a static pool and 600 random writes, which fold.
 * @data set: a dynamic pool with tier_shrink_pct=99 and 1408 sequential
 * pages. The dense room for host pages is (23 - borrowed) lines of 192
 * pages: 32 lines less 4 static, 2 forced-GC, 2 translation-page lines and
 * the frontier. The pool grows until Rule B gives lines back; the mapped
 * pages must fit that room, computed here and not by the device.
 */
void femu_test_tier_dftl(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    uint64_t tv[7];
    uint64_t mapped;
    uint32_t seed = 7;
    QDict *rsp;
    QDict *ns;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x74, 8 * 4096);
    if (data) {
        femu_tier_write(&c, 0, 1408, 8, buf, list);
    } else {
        for (int i = 0; i < 600; i++) {
            seed = seed * 1103515245 + 12345;
            femu_tier_write(&c, (seed >> 8) % 4096, 1, 1, buf, list);
        }
    }
    mapped = femu_tier_check(qts, v);
    g_assert_cmpuint(v[TIER_FOLDS], >=, 1);
    if (data) {
        g_assert_cmpuint(mapped, ==, 1408);
        g_assert_cmpuint(v[TIER_RULE_B], >, 0);
        g_assert_cmpuint(mapped, <=, (23 - v[TIER_DYN]) * 192);
    }
    femu_tp_check(qts, "/machine/peripheral/gc-test", tv);
    g_assert_cmpuint(tv[1] + tv[2] + tv[4], ==, 0);
    ns = femu_query_ns(qts, "", &rsp);
    g_assert_cmpint(qdict_get_int(qdict_get_qdict(ns, "counters"),
                                  "map-write-pages"), >, 0);
    qobject_unref(rsp);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * Idle folds with mapping=dftl (tier_idle_ms=2000, eager, a 2-entry
 * mapping cache). 220 random writes close three pool lines. Right after
 * the last write no fold has run, so every fold below runs with no host
 * request after it. The folds move mappings of translation pages that are
 * not cached, so those go pending. The idle steps write them out, so none
 * waits at the end and the translation pages are right.
 */
void femu_test_tier_dftl_idle(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    uint64_t tv[7];
    uint32_t seed = 11;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x75, 4096);
    for (i = 0; i < 220; i++) {
        seed = seed * 1103515245 + 12345;
        femu_tier_write(&c, (seed >> 8) % 4096, 1, 1, buf, list);
    }
    femu_tier_check(qts, v);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    for (i = 0; i < 1000; i++) {
        femu_tier_check(qts, v);
        femu_tp_check(qts, "/machine/peripheral/gc-test", tv);
        if (v[TIER_CLOSED] == 0 && !v[TIER_FOLD_OPEN] && tv[6] == 0) {
            break;
        }
        g_usleep(10000);
    }
    g_test_message("idle folds %" PRIu64 ", pending TPs %" PRIu64,
                   v[TIER_IDLE_FOLDS], tv[6]);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], >=, 3);
    g_assert_cmpuint(tv[6], ==, 0);
    g_assert_cmpuint(tv[1] + tv[2] + tv[4], ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * The pSLC tier with mp_program on 2 planes (TLC blocks of 96 pages, so a
 * pool line holds 4 LUNs x 2 planes x 32 = 256 pages, and tier_static_mb=1
 * is that one line). Three-page commands fill the line, and the command
 * that crosses its end holds programs in the per-LUN batches when the
 * next page folds the line (through). The fold charges them first, so it
 * never reads a page that is not programmed yet.
 */
void femu_test_tier_mp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 3 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x73, 3 * 4096);
    femu_tier_write(&c, 0, 255, 3, buf, list);
    femu_tier_check_geo(qts, v, 1, 256);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 255);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    femu_tier_write(&c, 255, 9, 3, buf, list);
    g_assert_cmpuint(femu_tier_check_geo(qts, v, 1, 256), ==, 264);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 256);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 264);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * The pSLC tier behind a write buffer (64 pages, write-back at 57). 32
 * buffered pages reach no media and no pool page. A Flush places all 32 in
 * the pool, none dense.
 */
void femu_test_tier_buffer_flush(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x71, 4096);
    femu_tier_write(&c, 0, 32, 8, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 0);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 0);
    g_assert_cmpuint(v[TIER_VALID], ==, 0);
    g_assert_cmpint(femu_nand_pages(qts), ==, 0);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 32);
    g_assert_cmpint(femu_nand_pages(qts), ==, 32);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 32);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    g_assert_cmpuint(v[TIER_VALID], ==, 32);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * tier_full_policy=through with the idle write-back (low mark 0). Eight
 * rounds of 32 pages and a Flush fill the 256-page pool. 16 more pages
 * wait in DRAM: the idle write-back finds that the next page needs a fold,
 * so it stops and the pool owes upkeep. Upkeep folds a line one bounded
 * step at a time, with idle folds off, and the write-back then places all
 * 16 pages in the pool.
 */
void femu_test_tier_buffer_upkeep(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x72, 4096);
    for (i = 0; i < 8; i++) {
        femu_tier_write(&c, i * 32, 32, 8, buf, list);
        g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    }
    femu_tier_check(qts, v);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 256);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 4);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    /* a full through pool folds only once a write-back asks for room */
    g_usleep(50000);
    femu_tier_check(qts, v);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_UPKEEP_STEPS], ==, 0);
    femu_tier_write(&c, 256, 16, 8, buf, list);
    for (i = 0; i < 500; i++) {
        femu_tier_check(qts, v);
        if (v[TIER_HOST_PSLC] == 272) {
            break;
        }
        g_usleep(10000);
    }
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 272);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 272);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    g_assert_cmpint(femu_nand_pages(qts), ==, 272);
    /* one fold of a full line: 16 steps of one page on each of 4 LUNs */
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 64);
    g_assert_cmpuint(v[TIER_UPKEEP_STEPS], ==, 16);
    g_assert_cmpuint(v[TIER_BG_DEFERS], >=, 1);
    g_assert_cmpuint(v[TIER_VALID], ==, 208);
    g_assert_cmpuint(v[TIER_IDLE_STEPS], ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * tier_full_policy=direct. Writes fill the pool, the page after the last
 * pool page goes dense, and the end of that request folds the oldest pool
 * line. A trim and an overwrite of the next victim leave the fold less to
 * move, and every fold moves each valid page once.
 */
void femu_test_tier_direct(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t v[TIER_FIELDS];
    uint64_t nsze;
    uint32_t lba_size;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    /* the pool comes out of the over-provisioning, not the namespace */
    femu_identify_ns(&c, &nsze, &lba_size);
    g_assert_cmpuint(nsze * lba_size, ==, 16ULL << 20);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 0);
    g_assert_cmpuint(v[TIER_FREE], ==, 4);
    g_assert_cmpuint(v[TIER_VALID], ==, 0);

    /* 240 pages: three full pool lines and part of the fourth */
    femu_tier_write(&c, 0, 240, 16, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 240);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 240);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    g_assert_cmpuint(v[TIER_OPEN], ==, 1);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);

    /* 16 pages fill the pool, 16 go dense, then line 1 folds */
    femu_tier_write(&c, 240, 32, 32, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 272);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 256);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 16);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 64);
    g_assert_cmpuint(v[TIER_ERASES], ==, 4);
    g_assert_cmpuint(v[TIER_VALID], ==, 192);
    g_assert_cmpuint(v[TIER_FREE], ==, 1);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    /* fold pages are the relocations; host programs do not count them */
    g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, 64);
    g_assert_cmpuint(femu_c0h_field(&c, log, 24), ==, 272);

    /*
     * Trim half of line 2 and overwrite 8 more of its pages. The overwrite
     * waits for the erase of line 1: until it ends, direct writes go dense.
     */
    g_assert_cmphex(femu_dealloc_pages(&c, 64, 32, list), ==, NVME_SUCCESS);
    femu_tier_settle(qts, v);
    femu_tier_write(&c, 96, 8, 8, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 240);
    g_assert_cmpuint(v[TIER_VALID], ==, 160);
    g_assert_cmpuint(v[TIER_OPEN], ==, 1);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);

    /* filling the open line folds line 2: only its 24 live pages move */
    femu_tier_write(&c, 300, 56, 16, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 296);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 2);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 88);
    g_assert_cmpuint(v[TIER_ERASES], ==, 8);
    g_assert_cmpuint(v[TIER_VALID], ==, 192);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 320);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 16);
    g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, 88);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * tier_full_policy=through, with tier_pslc_read_ns=5 ms. Line 1 keeps one live
 * page, on channel 1, LUN 1. The next write finds no pool page and folds
 * line 1 first: a pSLC read on that die, then a TLC lower page program on
 * channel 0, LUN 0, which may start only when the read data is ready, then
 * the erase of the pool blocks after the program. So the fold takes at
 * least 5 + 0.8205 + 3.5 ms. A program that does not wait for its read
 * ends sooner. An erase that does not wait for the program starts before
 * the program ends on the idle dies. Only LUN 0/0 waits for the program.
 */
void femu_test_tier_through(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    int64_t t0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x2d, 4096);

    /* the whole pool; the through policy never folds at request end */
    femu_tier_write(&c, 0, 256, 16, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 256);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 4);
    g_assert_cmpuint(v[TIER_FREE], ==, 0);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_DAMAGE], ==, 0);

    /* line 1 keeps page 3 only: the fourth die of the line */
    g_assert_cmphex(femu_dealloc_pages(&c, 0, 3, list), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_dealloc_pages(&c, 4, 60, list), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 193);
    g_assert_cmpuint(v[TIER_VALID], ==, 193);

    t0 = g_get_monotonic_time();
    femu_tier_write(&c, 400, 1, 1, buf, list);
    g_test_message("write through a fold: %" PRId64 " us",
                   g_get_monotonic_time() - t0);
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, 9000);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 194);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 1);
    g_assert_cmpuint(v[TIER_ERASES], ==, 4);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 257);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    g_assert_cmpuint(v[TIER_OPEN], ==, 1);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    g_assert_cmpuint(v[TIER_VALID], ==, 193);
    g_assert_cmpuint(v[TIER_FOLD_NS], >=, 5000000 + 820500 + 3500000);
    g_assert_cmpuint(v[TIER_FOLD_PROG_NS], >=, 5000000 + 820500);
    g_assert_cmpuint(v[TIER_FOLD_ERASE_NS], >=, v[TIER_FOLD_PROG_NS]);
    g_assert_cmpuint(v[TIER_FOLD_NS], >=, v[TIER_FOLD_ERASE_NS] + 3500000);
    /* One erase costs 33 ppm at 30000 cycles or 125 ppm at 8000. */
    g_assert_cmpuint(v[TIER_DAMAGE], ==, data ? 125 : 33);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * One doorbell ring on @q: a write of @wpages pages (1 or 2) from page
 * @wpage, then a read of page @rpage. Returns the identifier of the write;
 * the read has the next one. @cid gets the two in the order they
 * completed, and @read_us how long the read took.
 */
static uint16_t femu_tier_write_read(FemuCtrlState *c, FemuQueue *q,
                                     uint64_t buf, uint64_t wpage,
                                     uint32_t wpages, uint64_t rpage,
                                     uint16_t cid[2], int64_t *read_us)
{
    QTestState *qts = c->pdev->bus->qts;
    NvmeRwCmd rw;
    uint16_t first = c->cid;
    int64_t t0;
    int i;

    g_assert_cmpuint(wpages, >=, 1);
    g_assert_cmpuint(wpages, <=, 2);
    memset(&rw, 0, sizeof(rw));
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    /* every page of the write comes from the one buffer page */
    rw.dptr.prp2 = cpu_to_le64(wpages == 2 ? buf : 0);
    rw.nlb = cpu_to_le16(wpages * (FEMU_DATA_SIZE / c->lba_size) - 1);
    femu_pe_suspend_rw(c, q, &rw, false, NVME_CMD_WRITE, wpage);
    rw.dptr.prp2 = 0;
    rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c->lba_size - 1);
    femu_pe_suspend_rw(c, q, &rw, false, NVME_CMD_READ, rpage);
    t0 = g_get_monotonic_time();
    femu_zap_ring(c, q);
    for (i = 0; i < 2; i++) {
        uint64_t slot = q->cq_addr + q->cq_head * sizeof(NvmeCqe);
        NvmeCqe cqe;

        g_assert_cmpint(femu_zap_complete(c, q, NULL), ==, NVME_SUCCESS);
        qtest_memread(qts, slot, &cqe, sizeof(cqe));
        cid[i] = le16_to_cpu(cqe.cid);
        if (cid[i] == (uint16_t)(first + 1)) {
            *read_us = g_get_monotonic_time() - t0;
        }
    }
    return first;
}

/* the tries of tier-suspend-host, each on a new page of the die of page 0 */
#define TIER_SUSP_TRIES 3

/*
 * The pSLC tier with pe_suspend: a host program to the pool is suspended
 * as any program is. A pSLC program takes 200 ms and a pSLC read 25 us.
 * Pages 0 to 3 go to the four dies, one each. Page 4 then programs on the
 * die of page 0. A read of page 0 in the same doorbell ring suspends that
 * program and completes first. No fold ran, so the tier sealed nothing
 * and no read waited for a seal.
 *
 * The poller stamps the two commands one after the other. A host that
 * stalls it for 200 ms between them makes the read arrive after the
 * program, and then the write completes first. So a try that ends in
 * that order runs again, on the next page of that die. A device that
 * does not suspend fails every try.
 */
void femu_test_tier_suspend_host(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    uint64_t pages = 4;
    int64_t read_us = 0;
    uint16_t cid[2];
    uint16_t first;
    bool read_first = false;
    int tries;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_zap_create_queue(&c, &q, 2);
    qtest_memset(qts, buf, 0x5a, 4096);
    femu_tier_write(&c, 0, 4, 1, buf, list);

    for (tries = 0; tries < TIER_SUSP_TRIES && !read_first; tries++) {
        /* three more pages bring the pool pointer back to the die */
        if (tries) {
            femu_tier_write(&c, pages, 3, 1, buf, list);
            pages += 3;
        }
        first = femu_tier_write_read(&c, &q, buf, pages++, 1, 0, cid,
                                     &read_us);
        g_test_message("tier host suspend: cid %u completed before cid %u, "
                       "read %" PRId64 " us", cid[0], cid[1], read_us);
        read_first = cid[0] == (uint16_t)(first + 1) && cid[1] == first;
    }
    g_assert_true(read_first);

    g_assert_cmpuint(femu_tier_check(qts, v), ==, pages);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, pages);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_SEALS], ==, 0);
    g_assert_cmpuint(v[TIER_SEAL_WAITS], ==, 0);

    femu_queue_free(&c, &q);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A fold with pe_suspend: no read moves its work. tier_full_policy=through
 * with a 20 ms pSLC program and a 2 s pSLC erase. The pool holds 255
 * pages, and line 1 keeps pages 0 to 3, one on each die. One doorbell ring
 * sends a write of pages 400 and 401, then a read of page 0. Page 400
 * takes the last pool page, on ch1 lun1. Page 401 finds the pool full and
 * folds line 1, while the program of page 400 runs.
 *
 *   fold order  source     destination
 *   page 0      ch0 lun0   ch0 lun0
 *   page 2      ch0 lun1   ch1 lun0
 *   page 1      ch1 lun0   ch0 lun1   the source runs the copy of page 2
 *   page 3      ch1 lun1   ch1 lun1   the source runs the program of 400
 *   then the erase of line 1 on the four LUNs, 2 s
 *
 * The fold seals 4 source LUNs, 4 destination LUNs and 4 erases. Its read
 * of page 3 meets a host program that no earlier seal holds. The seal
 * before the read makes it wait. Without that seal the read suspends the
 * program, which x-tier-check counts and femu_tier_check() holds at 0.
 *
 * The host read of page 0 arrives while the erase runs on its die. The
 * erase is sealed, so the read waits for it and takes the erase time at
 * least. A read that suspended the erase would take under 1 ms. Three
 * reads wait for a seal: the fold reads of pages 1 and 3, and the host
 * read. That count is model time, so a slow host does not change it.
 */
void femu_test_tier_suspend_fold(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    int64_t read_us = 0;
    uint16_t cid[2];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_zap_create_queue(&c, &q, 2);
    qtest_memset(qts, buf, 0x4e, 4096);

    /* all but one pool page; the through policy never folds at request end */
    femu_tier_write(&c, 0, 255, 16, buf, list);
    g_assert_cmphex(femu_dealloc_pages(&c, 4, 60, list), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 195);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    g_assert_cmpuint(v[TIER_OPEN], ==, 1);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_SEALS], ==, 0);
    g_assert_cmpuint(v[TIER_SEAL_WAITS], ==, 0);

    femu_tier_write_read(&c, &q, buf, 400, 2, 0, cid, &read_us);
    g_test_message("tier fold suspend: cid %u completed before cid %u, "
                   "read %" PRId64 " us", cid[0], cid[1], read_us);
    g_assert_cmpint(read_us * 1000, >=, TIER_SUSP_ERASE_NS);

    g_assert_cmpuint(femu_tier_check(qts, v), ==, 197);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 4);
    g_assert_cmpuint(v[TIER_ERASES], ==, 4);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 257);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    /* 4 source LUNs, 4 destination LUNs and 4 erases */
    g_assert_cmpuint(v[TIER_SEALS], ==, 12);
    /* the fold reads of pages 1 and 3, and the host read of page 0 */
    g_assert_cmpuint(v[TIER_SEAL_WAITS], ==, 3);

    femu_queue_free(&c, &q);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * tier_full_policy=direct, with a 2 s pSLC erase. The write that fills the
 * pool folds line 0 at its end, and the erase of line 0 then runs for 2 s.
 * The next host page finds only that line free, so it goes dense. Once the
 * erase ends, the pool takes host pages again. The erase runs on the host
 * clock, so a host that stalls for half the erase time skips the test.
 */
void femu_test_tier_busy(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    int64_t t0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);

    /*
     * The erase starts after t0, so it ends after t0 + TIER_BUSY_ERASE_NS.
     * Page 256 must reach the FTL before then. Its dense program waits for
     * the erase on its die, so take the time before its submission, and
     * keep half the erase as margin for the FTL poller.
     */
    t0 = g_get_monotonic_time();
    femu_tier_write(&c, 0, 256, 16, buf, list);
    if ((g_get_monotonic_time() - t0) * 1000 >= TIER_BUSY_ERASE_NS / 2) {
        g_test_skip("host too slow: the erase may end before page 256");
        goto out;
    }
    femu_tier_write(&c, 256, 1, 1, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 257);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 256);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 1);
    g_assert_cmpuint(v[TIER_FREE], ==, 1);

    femu_tier_settle(qts, v);
    femu_tier_write(&c, 257, 1, 1, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 258);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 257);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 1);
    g_assert_cmpuint(v[TIER_OPEN], ==, 1);
    g_assert_cmpuint(v[TIER_FREE], ==, 0);

out:
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * tier_mode=dynamic with no static floor. The pool borrows free dense
 * lines: 512 host pages fill 8 borrowed lines and none goes dense. A trim
 * leaves the lines in the pool, and their fold later moves nothing.
 */
void femu_test_tier_dyn_borrow(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 0);
    g_assert_cmpuint(v[TIER_DYN], ==, 0);
    g_assert_cmpuint(v[TIER_ALLOWED], ==, 32);

    femu_tier_write(&c, 0, 512, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 512);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 512);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    g_assert_cmpuint(v[TIER_DYN], ==, 8);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 8);
    g_assert_cmpuint(v[TIER_OPEN], ==, 0);
    g_assert_cmpuint(v[TIER_VALID], ==, 512);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);

    g_assert_cmphex(femu_dealloc_pages(&c, 0, 512, list), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 0);
    g_assert_cmpuint(v[TIER_VALID], ==, 0);
    g_assert_cmpuint(v[TIER_DYN], ==, 8);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * tier_max_mb=1 caps the borrowed part at 4 lines. The request that fills
 * the fourth line folds the oldest, which goes back to the dense free list.
 * The next request borrows a line again, so with the cap no page goes
 * dense: each 64 pages fill a line and fold one.
 */
void femu_test_tier_dyn_cap(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_check_lines(qts, v, 0);
    if (data) {
        g_assert_cmpuint(v[TIER_ALLOWED], ==, 1);
        for (int i = 0; i < 5; i++) {
            femu_tier_write(&c, 0, 64, 16, buf, list);
            femu_tier_check_lines(qts, v, 0);
            g_assert_cmpuint(v[TIER_ALLOWED], ==, MIN(i + 1, 4));
        }
        femu_tier_write(&c, 64, 128, 16, buf, list);
        femu_tier_check_lines(qts, v, 0);
        g_assert_cmpuint(v[TIER_ALLOWED], ==, 2);
        guest_free(alloc, list);
        guest_free(alloc, buf);
        femu_queue_free(&c, &c.io);
        femu_disable(&c);
        qos_invalidate_command_line();
        return;
    }
    g_assert_cmpuint(v[TIER_ALLOWED], ==, 4);

    femu_tier_write(&c, 0, 256, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 256);
    g_assert_cmpuint(v[TIER_DYN], ==, 3);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 64);
    g_assert_cmpuint(v[TIER_VALID], ==, 192);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);

    femu_tier_write(&c, 256, 256, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 512);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 512);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 5);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 320);
    g_assert_cmpuint(v[TIER_DYN], ==, 3);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    g_assert_cmpuint(v[TIER_OPEN], ==, 0);
    g_assert_cmpuint(v[TIER_VALID], ==, 192);
    g_assert_cmpuint(v[TIER_RULE_C], ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * tier_shrink_pct=10: past 10% fill the allowance falls, and after each
 * request the pool holds no more closed borrowed lines than it allows. A
 * trim back to an empty device lets it borrow again.
 */
void femu_test_tier_dyn_shrink(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    uint64_t most = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    for (uint64_t lpn = 0; lpn < 3072; lpn += 256) {
        femu_tier_write(&c, lpn, 256, 16, buf, list);
        g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, lpn + 256);
        /* only the open borrowed line may be over the allowance */
        g_assert_cmpuint(v[TIER_DYN], <=, v[TIER_ALLOWED] + v[TIER_OPEN]);
        most = MAX(most, v[TIER_DYN]);
    }
    /* at 75% fill: 32 x 1024 / 3687 lines */
    g_assert_cmpuint(v[TIER_ALLOWED], ==, 8);
    g_assert_cmpuint(v[TIER_RULE_C], >, 0);
    g_assert_cmpuint(most, >, v[TIER_DYN]);

    g_assert_cmphex(femu_dealloc_pages(&c, 0, 3072, list), ==, NVME_SUCCESS);
    femu_tier_check_lines(qts, v, 0);
    g_assert_cmpuint(v[TIER_ALLOWED], ==, 32);
    most = v[TIER_DYN];
    femu_tier_write(&c, 0, 512, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 512);
    g_assert_cmpuint(v[TIER_DYN], >, most);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * A static floor of 4 lines with borrowed lines on top, and a shrink point
 * of 99%. Folds give static lines back, and their host pages add valid
 * pages that no borrow check saw. Rule B then folds a borrowed line first,
 * so at each check the dense lines still hold every mapped page.
 */
void femu_test_tier_dyn_floor(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    for (int pass = 0; pass < 2; pass++) {
        for (uint64_t lpn = 0; lpn < 4096; lpn += 512) {
            femu_tier_write(&c, lpn, 512, 32, buf, list);
            femu_tier_check_lines(qts, v, 4);
        }
    }
    g_assert_cmpuint(v[TIER_RULE_B], >, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * tier_full_policy=through over a static floor of 4 lines with borrowed
 * lines on top. Requests of 31 pages do not line up with the 64-page pool
 * lines. A fold of a borrowed line frees no pool line, so the write folds
 * again until a static line is free: no host page goes dense.
 */
void femu_test_tier_dyn_through(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    for (uint64_t lpn = 0; lpn < 4096; lpn += 512) {
        femu_tier_write(&c, lpn, 512, 31, buf, list);
        femu_tier_check_lines(qts, v, 4);
        g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);
    }
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 4096);
    g_assert_cmpuint(v[TIER_FOLDS], >, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * A full device: every exported page written twice, then Format, then new
 * writes. No host page lacks a place, the dense lines always hold every
 * valid page, and the dense valid count follows each step.
 */
void femu_test_tier_dyn_full(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    for (int pass = 0; pass < 2; pass++) {
        femu_tier_write(&c, 0, 4096, 32, buf, list);
        g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 4096);
        /* a full device allows no borrowed line; only an open one stays */
        g_assert_cmpuint(v[TIER_ALLOWED], ==, 0);
        g_assert_cmpuint(v[TIER_DYN], <=, v[TIER_OPEN]);
    }
    g_assert_cmpuint(v[TIER_FOLDS], >, 0);

    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 0);
    g_assert_cmpuint(v[TIER_ALLOWED], ==, 32);

    femu_tier_write(&c, 0, 256, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 256);
    g_assert_cmpuint(v[TIER_HOST_DENSE] + v[TIER_HOST_PSLC], >=, 256);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/* stop the next fold of device gc-test after @pages moved pages */
static void femu_tier_fold_stop(QTestState *qts, uint32_t pages)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-tier-fold-stop','value':%u}}",
                           pages);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/* the stop is spent: a fold reached it */
static void femu_tier_fold_stopped(QTestState *qts)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-tier-fold-stop'}}");

    g_assert_cmpint(qdict_get_int(rsp, "return"), ==, 0);
    qobject_unref(rsp);
}

/*
 * A fold that stops part way, as if the dense lines had no page left. The
 * line stays closed with the pages moved so far, and every rule holds. The
 * next fold takes the same line and moves only the rest, so no page moves
 * twice and the line erases once.
 */
void femu_test_tier_fold_stop(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 240);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);

    /* the pool fills, 16 pages go dense, and the fold of line 1 stops */
    femu_tier_fold_stop(qts, 20);
    femu_tier_write(&c, 240, 32, 32, buf, list);
    femu_tier_fold_stopped(qts);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 272);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 20);
    g_assert_cmpuint(v[TIER_ERASES], ==, 0);
    g_assert_cmpuint(v[TIER_VALID], ==, 236);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 4);
    g_assert_cmpuint(v[TIER_FREE], ==, 0);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 16);

    /* the pool has no page, so 16 more go dense; then the fold ends */
    femu_tier_write(&c, 400, 16, 16, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 288);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 64);
    g_assert_cmpuint(v[TIER_ERASES], ==, 4);
    g_assert_cmpuint(v[TIER_VALID], ==, 192);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    g_assert_cmpuint(v[TIER_FREE], ==, 1);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 32);
    g_assert_cmpuint(femu_c0h_field(&c, log, FEMU_C0H_GC), ==, 64);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* set the u32 test property @prop of device gc-fw to @val */
static void femu_gc_fw_set(QTestState *qts, const char *prop, uint32_t val)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/gc-fw',"
                           "'property':%s,'value':%u}}", prop, val);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/* x-tier-check of device gc-fw into @v, with no rule check */
static void femu_gc_fw_tier(QTestState *qts, uint64_t v[TIER_FIELDS])
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-fw',"
                           "'property':'x-tier-check'}}");
    g_auto(GStrv) f = NULL;

    g_assert_true(qdict_haskey(rsp, "return"));
    g_test_message("x-tier-check %s", qdict_get_str(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    qobject_unref(rsp);
    g_assert_cmpuint(g_strv_length(f), ==, TIER_FIELDS);
    for (int i = 0; i < TIER_FIELDS; i++) {
        v[i] = g_ascii_strtoull(f[i], NULL, 10);
    }
}

/* the pSLC read time and the TLC program times the tier tests use */
#define FEMU_GC_FW_TIER_RS      25000ULL
#define FEMU_GC_FW_TIER_TP_LO   820500ULL
#define FEMU_GC_FW_TIER_TP_HI   5734000ULL
/* the slot of the tier tests, 10 ms: far above the TLC program times */
#define FEMU_GC_FW_TIER_NS      10000000ULL

/*
 * fw_gc_page_ns on the pSLC tier fold, on one LUN of TLC. @data names the
 * case:
 *
 *   static   folds of a static pool
 *   dyn      folds of a dynamic pool capped at 1 MiB
 *   idle     idle folds (tier_idle_ms)
 *   stop     a fold stopped after 5 pages and retried (x-tier-fold-stop)
 *   hold     a 20 ms host stall after each fold read (x-gc-hold-us); a
 *            slot on host time would end far after F + tP
 *   off      the control: no slot
 *
 * Each fold moves k pages, read, slot, program, on one LUN, so the last
 * fold programs for at least k (tRs + F + tP):
 *
 *   LUN    [Rs][ F idle ][ P   ][Rs][ F idle ][ P   ] ... [erase]
 *   GC fw      [ slot   ]           [ slot   ]
 *
 * The TLC program time depends on the page, so the gap of each move is
 * F plus a program time from the lowest to the highest TLC one.
 */
void femu_test_gc_fw_tier(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    bool on = strcmp(mode, "off") != 0;
    bool idle = !strcmp(mode, "idle");
    bool hold = !strcmp(mode, "hold");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t f = femu_gc_fw_ns(qts, "gc-fw");
    uint32_t pages = hold ? 320 : idle ? 240 : 512;
    uint64_t v[TIER_FIELDS];
    uint64_t move;
    int i;

    g_assert_cmpuint(f, ==, on ? FEMU_GC_FW_TIER_NS : 0);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6c, 16 * 4096);
    if (hold) {
        femu_gc_fw_set(qts, "x-gc-hold-us", 20000);
    }
    if (!strcmp(mode, "stop")) {
        femu_gc_fw_set(qts, "x-tier-fold-stop", 5);
    }
    /* distinct pages, so each fold moves the k pages of its pool line */
    femu_tier_write(&c, 0, pages, 16, buf, list);
    if (idle) {
        uint64_t last = UINT64_MAX;

        /*
         * Idle folds run until the pool is empty, at F + tP or more a page.
         * Wait until no idle page moved for 100 ms, so the counters are
         * quiet when they are read.
         */
        for (i = 0; i < 300; i++) {
            femu_gc_fw_tier(qts, v);
            if (v[TIER_IDLE_PAGES] > 0 && v[TIER_IDLE_PAGES] == last) {
                break;
            }
            last = v[TIER_IDLE_PAGES];
            g_usleep(100000);
        }
        g_assert_cmpuint(v[TIER_IDLE_PAGES], >, 0);
    }
    if (hold) {
        femu_gc_fw_set(qts, "x-gc-hold-us", 0);
    }
    femu_gc_fw_tier(qts, v);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], >, 0);
    if (!idle) {
        g_assert_cmpuint(v[TIER_FOLDS], >, 0);
    }
    femu_gc_fw_assert(&c, log, "gc-fw", f,
                      FEMU_GC_FW_TIER_TP_LO, FEMU_GC_FW_TIER_TP_HI);
    move = FEMU_GC_FW_TIER_RS + FEMU_GC_FW_TIER_NS + FEMU_GC_FW_TIER_TP_LO;
    g_test_message("tier %s: k %" PRIu64 ", last fold programs %" PRIu64
                   " ns", mode, v[TIER_LINE_PGS], v[TIER_FOLD_PROG_NS]);
    if (!strcmp(mode, "static")) {
        g_assert_cmpuint(v[TIER_FOLD_PROG_NS], >=, v[TIER_LINE_PGS] * move);
    } else if (!on) {
        g_assert_cmpuint(v[TIER_FOLD_PROG_NS], <,
                         v[TIER_LINE_PGS] * move / 2);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * The same stop in a dynamic pool capped at 4 borrowed lines. The stopped
 * line stays borrowed, so the pool can borrow no line and a write goes
 * dense. The fold then ends and gives the line back, and the pool borrows
 * again.
 */
void femu_test_tier_dyn_fold_stop(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 192, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 192);
    g_assert_cmpuint(v[TIER_DYN], ==, 3);
    g_assert_cmpuint(v[TIER_ALLOWED], ==, 4);

    femu_tier_fold_stop(qts, 10);
    femu_tier_write(&c, 192, 64, 16, buf, list);
    femu_tier_fold_stopped(qts);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 256);
    g_assert_cmpuint(v[TIER_DYN], ==, 4);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 4);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 10);
    g_assert_cmpuint(v[TIER_VALID], ==, 246);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);

    femu_tier_write(&c, 256, 16, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 272);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 16);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 1);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 64);
    g_assert_cmpuint(v[TIER_DYN], ==, 3);
    g_assert_cmpuint(v[TIER_VALID], ==, 192);

    femu_tier_write(&c, 272, 64, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 336);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 320);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 16);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 2);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 128);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Poll x-tier-check until field @f reads @want, for up to 5 s, so a slow
 * host only waits longer. Returns the mapped pages.
 */
static uint64_t femu_tier_wait(QTestState *qts, uint64_t *v, uint64_t lines,
                               int f, uint64_t want)
{
    uint64_t mapped = femu_tier_check_lines(qts, v, lines);

    for (int i = 0; v[f] != want && i < 500; i++) {
        g_usleep(10000);
        mapped = femu_tier_check_lines(qts, v, lines);
    }
    g_assert_cmpuint(v[f], ==, want);
    return mapped;
}

/*
 * tier_idle_ms=20, eager. Three closed lines fold in the idle time, one
 * step of 4 pages at a time, so each line takes 16 steps. The next burst
 * finds the pool lines free and no page goes dense.
 */
void femu_test_tier_idle_eager(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    g_assert_cmpuint(femu_tier_wait(qts, v, 4, TIER_CLOSED, 0), ==, 240);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 3);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 3);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 192);
    g_assert_cmpuint(v[TIER_IDLE_PAGES], ==, 192);
    g_assert_cmpuint(v[TIER_IDLE_STEPS], ==, 48);
    g_assert_cmpuint(v[TIER_ERASES], ==, 12);
    g_assert_cmpuint(v[TIER_VALID], ==, 48);
    g_assert_cmpuint(v[TIER_FREE], ==, 3);
    g_assert_cmpuint(v[TIER_OPEN], ==, 1);

    /* the open line and the three folded lines take the whole burst */
    femu_tier_settle(qts, v);
    femu_tier_write(&c, 400, 192, 16, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 432);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 432);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * tier_idle_ms=1000: the idle time counts from the end of the last host
 * request, so no step runs right after the writes. The folds come later.
 */
void femu_test_tier_idle_wait(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 240);
    g_assert_cmpuint(v[TIER_IDLE_STEPS], ==, 0);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    femu_tier_wait(qts, v, 4, TIER_CLOSED, 0);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 3);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* the same writes with tier_idle_ms=0: nothing folds in the idle time */
void femu_test_tier_idle_off(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    g_usleep(200000);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 240);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_ERASES], ==, 0);
    g_assert_cmpuint(v[TIER_IDLE_STEPS], ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * tier_lazy_pct=50 on 4 static lines: idle folds stop once the closed and
 * open lines are at most 2. Of three closed lines, two fold.
 */
void femu_test_tier_idle_lazy(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    femu_tier_wait(qts, v, 4, TIER_IDLE_FOLDS, 2);
    g_usleep(200000);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 240);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 2);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 2);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 1);
    g_assert_cmpuint(v[TIER_OPEN], ==, 1);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A dynamic pool with no floor: idle folds give all 8 borrowed lines back
 * to the dense free list, and the next burst borrows again.
 */
void femu_test_tier_idle_dyn(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 512, 16, buf, list);
    g_assert_cmpuint(femu_tier_wait(qts, v, 0, TIER_DYN, 0), ==, 512);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 0);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 8);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 8);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 512);
    g_assert_cmpuint(v[TIER_VALID], ==, 0);

    femu_tier_write(&c, 512, 64, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 576);
    g_assert_cmpuint(v[TIER_HOST_PSLC], ==, 576);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * pSLC reads of 5 ms: a step ends at least 5 ms after it starts, and the
 * next one waits for it. x-tier-check counts a step that started early,
 * and femu_tier_check() wants none. Two lines take 32 steps.
 */
void femu_test_tier_idle_steps(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 128, 16, buf, list);
    g_assert_cmpuint(femu_tier_wait(qts, v, 4, TIER_CLOSED, 0), ==, 128);
    g_assert_cmpuint(v[TIER_IDLE_STEPS], ==, 32);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 2);
    g_assert_cmpuint(v[TIER_IDLE_EARLY], ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Host writes and a trim while an idle fold is part way through line 1,
 * with pSLC reads of 20 ms.
 * The writes fill the pool, so the end of a request folds in the
 * foreground: it takes line 1 first. No page moves twice, and every rule
 * holds.
 */
void femu_test_tier_idle_write(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    /* a line takes at least 16 steps of 20 ms, so this sees it part way */
    femu_tier_wait(qts, v, 4, TIER_FOLD_OPEN, 1);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 0);

    femu_tier_write(&c, 0, 16, 16, buf, list);
    g_assert_cmphex(femu_dealloc_pages(&c, 64, 32, list), ==, NVME_SUCCESS);
    femu_tier_write(&c, 300, 40, 8, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 248);

    g_assert_cmpuint(femu_tier_wait(qts, v, 4, TIER_CLOSED, 0), ==, 248);
    /* each pool page was programmed once, so it moves at most once */
    g_assert_cmpuint(v[TIER_FOLD_PAGES], <=, v[TIER_HOST_PSLC]);
    /* the full pool made a request fold in the foreground */
    g_assert_cmpuint(v[TIER_FOLDS], >, v[TIER_IDLE_FOLDS]);
    g_assert_cmpuint(v[TIER_IDLE_PAGES], <=, v[TIER_FOLD_PAGES]);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A Format while an idle fold is part way through a line. The Format waits
 * for the step, unmaps every page, and the idle folds then erase the lines
 * with nothing to move. The idle folds can go on as soon as the Format
 * ends, so the check after it counts each folded line as a closed one,
 * as in femu_test_tier_idle_sanitize().
 */
void femu_test_tier_idle_format(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    uint64_t folds0;
    uint64_t idle0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    /* a line takes at least 16 steps of 20 ms, so this sees it part way */
    femu_tier_wait(qts, v, 4, TIER_FOLD_OPEN, 1);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    folds0 = v[TIER_FOLDS];
    idle0 = v[TIER_IDLE_FOLDS];

    g_assert_cmpint(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 0);
    g_assert_cmpuint(v[TIER_VALID], ==, 0);
    /* Format unmaps; the pool lines and the stopped fold stay until folded */
    g_assert_cmpuint(v[TIER_CLOSED] + v[TIER_FOLDS] - folds0, ==, 3);
    g_assert_cmpuint(v[TIER_FOLDS] - folds0, ==, v[TIER_IDLE_FOLDS] - idle0);
    femu_tier_wait(qts, v, 4, TIER_CLOSED, 0);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 3);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A Sanitize block erase while an idle fold is part way through a line. It
 * takes the same pause as Format: it waits for the step and unmaps every
 * page, and the idle folds then erase the lines with nothing to move.
 *
 * The idle folds can go on as soon as the Sanitize ends, and a fold of an
 * empty line is quick. So the check after the Sanitize may already see
 * some lines folded. A pool line leaves the closed list only by a fold,
 * and only an idle fold runs here:
 *
 *   closed now + folds since the snapshot == 3 closed at the snapshot
 *   folds since the snapshot == idle folds since the snapshot
 */
void femu_test_tier_idle_sanitize(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];
    uint64_t folds0;
    uint64_t idle0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    /* a line takes at least 16 steps of 20 ms, so this sees it part way */
    femu_tier_wait(qts, v, 4, TIER_FOLD_OPEN, 1);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 0);
    g_assert_cmpuint(v[TIER_CLOSED], ==, 3);
    folds0 = v[TIER_FOLDS];
    idle0 = v[TIER_IDLE_FOLDS];

    g_assert_cmpint(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 0);
    g_assert_cmpuint(v[TIER_VALID], ==, 0);
    g_assert_cmpuint(v[TIER_CLOSED] + v[TIER_FOLDS] - folds0, ==, 3);
    g_assert_cmpuint(v[TIER_FOLDS] - folds0, ==, v[TIER_IDLE_FOLDS] - idle0);
    femu_tier_wait(qts, v, 4, TIER_CLOSED, 0);
    g_assert_cmpuint(v[TIER_FOLDS], ==, 3);

    /* the pool takes the next burst again */
    femu_tier_write(&c, 0, 64, 16, buf, list);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 64);
    g_assert_cmpuint(v[TIER_HOST_DENSE], ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A controller reset while an idle fold is part way through a line. The
 * reset waits for the step. After the reset, the stopped fold continues on
 * the same line: every page moves once and no data is lost.
 */
void femu_test_tier_idle_reset(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[TIER_FIELDS];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 240, 16, buf, list);
    /* a line takes at least 16 steps of 20 ms, so this sees it part way */
    femu_tier_wait(qts, v, 4, TIER_FOLD_OPEN, 1);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_assert_cmpuint(femu_tier_check(qts, v), ==, 240);
    g_assert_cmpuint(v[TIER_FOLD_OPEN], ==, 1);

    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpuint(femu_tier_wait(qts, v, 4, TIER_CLOSED, 0), ==, 240);
    g_assert_cmpuint(v[TIER_IDLE_FOLDS], ==, 3);
    g_assert_cmpuint(v[TIER_FOLD_PAGES], ==, 192);
    g_assert_cmpuint(v[TIER_FOLD_OPEN], ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A dynamic pool under dense GC, once for each gc_policy. The device fills
 * to 75%, then random overwrites leave the dense lines fragmented. GC and
 * the shrink folds run in the same writes, and every rule holds after
 * each 250 commands.
 */
void femu_test_tier_dyn_gc(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t v[TIER_FIELDS];
    uint32_t seed = 0x74696572;

    g_test_message("gc_policy %s", (const char *)data);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);

    femu_tier_write(&c, 0, 3072, 16, buf, list);
    g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 3072);
    for (int i = 1; i <= 1000; i++) {
        seed = seed * 1103515245 + 12345;
        femu_tier_write(&c, ((seed >> 8) % 768) * 4, 4, 4, buf, list);
        if (i % 250 == 0) {
            g_assert_cmpuint(femu_tier_check_lines(qts, v, 0), ==, 3072);
            g_assert_cmpuint(v[TIER_DYN], <=,
                             v[TIER_ALLOWED] + v[TIER_OPEN]);
        }
    }
    g_assert_cmpuint(v[TIER_FOLDS], >, 0);
    /* dense GC moved pages too, not only the folds */
    g_assert_cmpuint(femu_c0h_field(&c, log, FEMU_C0H_GC), >,
                     v[TIER_FOLD_PAGES]);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* most femu results one device gives in a test: controller + namespaces */
#define FEMU_QSTATS_MAX     8

/*
 * query-stats, provider femu, on @target. @names is a JSON list for the
 * names filter, or NULL for every stat. *rsp holds the "return" list.
 */
static QList *femu_qstats(QTestState *qts, const char *target,
                          const char *names, QDict **rsp)
{
    g_autofree char *json = g_strdup_printf(
        "{'target':'%s','providers':[{'provider':'femu'%s%s}]}", target,
        names ? ",'names':" : "", names ? names : "");
    QObject *obj = qobject_from_json(json, &error_abort);
    QList *ret;

    *rsp = qtest_qmp(qts, "{'execute':'query-stats','arguments':%p}", obj);
    ret = qdict_get_qlist(*rsp, "return");
    g_assert_nonnull(ret);
    return ret;
}

/* the value of stat @name in the stats list @stats, or NULL */
static QObject *femu_qstat_obj(QList *stats, const char *name)
{
    QListEntry *e;

    QLIST_FOREACH_ENTRY(stats, e) {
        QDict *st = qobject_to(QDict, qlist_entry_obj(e));

        if (!strcmp(qdict_get_str(st, "name"), name)) {
            return qdict_get(st, "value");
        }
    }
    return NULL;
}

static bool femu_qstat(QList *stats, const char *name, uint64_t *v)
{
    QObject *o = femu_qstat_obj(stats, name);

    /* a caller may read *v after a failed non-fatal assertion */
    *v = 0;
    if (!o) {
        return false;
    }
    *v = qnum_get_uint(qobject_to(QNum, o));
    return true;
}

/* the femu results of device @path, in reply order, into @out */
static int femu_qstats_results(QList *results, const char *path, QList **out,
                               int max)
{
    QListEntry *e;
    int n = 0;

    QLIST_FOREACH_ENTRY(results, e) {
        QDict *r = qobject_to(QDict, qlist_entry_obj(e));

        if (strcmp(qdict_get_str(r, "provider"), "femu") ||
            strcmp(qdict_get_str(r, "qom-path"), path)) {
            continue;
        }
        g_assert_cmpint(n, <, max);
        out[n++] = qdict_get_qlist(r, "stats");
    }
    return n;
}

/* the stats of the one result of device @path whose nsid is @nsid */
static QList *femu_qstats_of(QList *results, const char *path, uint64_t nsid)
{
    QList *all[FEMU_QSTATS_MAX];
    QList *found = NULL;
    int n = femu_qstats_results(results, path, all, FEMU_QSTATS_MAX);
    uint64_t id;

    for (int i = 0; i < n; i++) {
        if (femu_qstat(all[i], "nsid", &id) && id == nsid) {
            g_assert_null(found);
            found = all[i];
        }
    }
    g_assert_nonnull(found);
    return found;
}

/* the stats of the result of @path for @nsid, or NULL when there is none */
static QList *femu_qstats_find(QList *results, const char *path,
                               uint64_t nsid)
{
    QList *all[FEMU_QSTATS_MAX];
    int n = femu_qstats_results(results, path, all, FEMU_QSTATS_MAX);
    uint64_t id;

    for (int i = 0; i < n; i++) {
        if (femu_qstat(all[i], "nsid", &id) && id == nsid) {
            return all[i];
        }
    }
    return NULL;
}

/* how long a test waits for the FTL thread to publish, in microseconds */
#define FEMU_QSTATS_WAIT_US     (10 * G_USEC_PER_SEC)

/*
 * Wait until query-stats shows what query-femu shows for @nsid: the FTL's
 * host pages, or the namespace's own host pages when the result names
 * another namespace in ftl-nsid. query-femu runs on the FTL thread after
 * every request sent, so its values are final. query-stats reads the
 * copy that the FTL thread publishes on its next quiet pass.
 */
static void femu_qstats_settle(QTestState *qts, const char *path,
                               uint32_t nsid)
{
    g_autofree char *args = g_strdup_printf("'path':'%s','nsid':%u", path,
                                            nsid);
    gint64 end = g_get_monotonic_time() + FEMU_QSTATS_WAIT_US;
    QDict *qrsp;
    QDict *ns = femu_query_ns(qts, args, &qrsp);
    QDict *nc = qdict_get_qdict(ns, "namespace-counters");
    uint64_t host = qdict_get_uint(qdict_get_qdict(ns, "counters"),
                                   "host-write-pages");
    uint64_t ns_host = nc ? qdict_get_uint(nc, "host-write-pages") : 0;

    qobject_unref(qrsp);
    for (;;) {
        QDict *rsp;
        QList *stats = femu_qstats_find(femu_qstats(qts, "femu", NULL, &rsp),
                                        path, nsid);
        uint64_t v;
        bool done = stats != NULL;

        if (done && femu_qstat(stats, "host-write-pages", &v)) {
            done = v == host;
        }
        if (done && nc) {
            done = femu_qstat(stats, "ns-host-write-pages", &v) &&
                   v == ns_host;
        }
        qobject_unref(rsp);
        if (done) {
            return;
        }
        g_assert_cmpint(g_get_monotonic_time(), <, end);
        g_usleep(5 * 1000);
    }
}

uint64_t femu_qstats_ctrl_value(QTestState *qts, const char *path,
                                const char *name)
{
    QDict *rsp;
    QList *results = femu_qstats(qts, "femu", NULL, &rsp);
    QList *stats = femu_qstats_of(results, path, 0);
    uint64_t value = 0;

    g_assert_true(femu_qstat(stats, name, &value));
    qobject_unref(rsp);
    return value;
}

/* wait until the controller result of @path has @name equal to @want */
void femu_qstats_wait_ctrl(QTestState *qts, const char *path,
                           const char *name, uint64_t want)
{
    gint64 end = g_get_monotonic_time() + FEMU_QSTATS_WAIT_US;
    uint64_t v = 0;
    bool has = false;

    for (;;) {
        QDict *rsp;
        QList *stats = femu_qstats_find(femu_qstats(qts, "femu", NULL, &rsp),
                                        path, 0);

        has = stats && femu_qstat(stats, name, &v);
        qobject_unref(rsp);
        if (has && v == want) {
            return;
        }
        if (g_get_monotonic_time() > end) {
            g_test_message("%s: want %" PRIu64 ", have %s %" PRIu64, name,
                           want, has ? "value" : "no value", v);
            g_assert_not_reached();
        }
        g_usleep(5 * 1000);
    }
}

/* @key of @d, or 0 when @d does not hold it */
static uint64_t femu_qdict_uint0(QDict *d, const char *key)
{
    return d && qdict_haskey(d, key) ? qdict_get_uint(d, key) : 0;
}

/*
 * The namespace result @stats must hold what query-femu reports for
 * @nsid: page size and namespace counters always; the FTL counters and
 * line counts unless the result names another namespace in ftl-nsid
 * (@ftl_nsid, 0 for none). Each is present exactly when query-femu has
 * it. waf is 1000 times the WAF.
 */
static void femu_qstats_match_query(QTestState *qts, QList *stats,
                                    const char *path, uint32_t nsid,
                                    uint32_t ftl_nsid)
{
    static const char *const ctr_keys[] = {
        "host-write-pages", "nand-write-pages", "gc-write-pages",
        "block-erases", "pad-write-pages", "map-write-pages",
        "map-read-pages", "parity-write-pages", "degraded-reads",
        "lost-pages", "lost-blocks", "idle-reclaims", "idle-refreshes",
    };
    static const char *const line_keys[] = {
        "free", "victim", "full", "retired", "spare", "total",
    };
    static const char *const ns_keys[] = {
        "host-write-pages", "nand-write-pages", "gc-write-pages",
    };
    g_autofree char *args = g_strdup_printf("'path':'%s','nsid':%u", path,
                                            nsid);
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, args, &rsp);
    QDict *ctr = qdict_get_qdict(ns, "counters");
    QDict *lc = qdict_get_qdict(ns, "line-counts");
    QDict *nc = qdict_get_qdict(ns, "namespace-counters");
    uint64_t host = qdict_get_uint(ctr, "host-write-pages");
    uint64_t v;

    /* 0 for a namespace from the command line; Namespace Management adds */
    g_assert_true(femu_qstat(stats, "generation", &v));
    g_assert_true(femu_qstat(stats, "page-size", &v));
    g_assert_cmpuint(v, ==, qdict_get_uint(qdict_get_qdict(ns, "geometry"),
                                           "page-size"));
    for (int i = 0; i < ARRAY_SIZE(ns_keys); i++) {
        g_autofree char *name = g_strdup_printf("ns-%s", ns_keys[i]);
        bool has = femu_qstat(stats, name, &v);

        g_assert_cmpint(has, ==, nc != NULL);
        if (has) {
            g_assert_cmpuint(v, ==, qdict_get_uint(nc, ns_keys[i]));
        }
    }
    g_assert_cmpint(femu_qstat(stats, "ns-waf", &v), ==,
                    nc && qdict_haskey(nc, "waf"));
    if (nc && qdict_haskey(nc, "waf")) {
        g_assert_cmpuint(v, ==, (qdict_get_uint(nc, "nand-write-pages") +
                                 qdict_get_uint(nc, "gc-write-pages")) *
                                1000 / qdict_get_uint(nc, "host-write-pages"));
    }
    g_assert_cmpint(femu_qstat(stats, "ftl-nsid", &v), ==, ftl_nsid != 0);
    if (ftl_nsid) {
        g_assert_cmpuint(v, ==, ftl_nsid);
        g_assert_null(femu_qstat_obj(stats, "host-write-pages"));
        g_assert_null(femu_qstat_obj(stats, "free-lines"));
        qobject_unref(rsp);
        return;
    }
    for (int i = 0; i < ARRAY_SIZE(ctr_keys); i++) {
        bool has = femu_qstat(stats, ctr_keys[i], &v);

        g_test_message("nsid %u %s: query-stats %s %" PRIu64, nsid,
                       ctr_keys[i], has ? "has" : "lacks", has ? v : 0);
        g_assert_cmpint(has, ==, qdict_haskey(ctr, ctr_keys[i]));
        if (has) {
            g_assert_cmpuint(v, ==, qdict_get_uint(ctr, ctr_keys[i]));
        }
    }
    g_assert_cmpint(femu_qstat(stats, "waf", &v), ==,
                    qdict_haskey(ctr, "waf"));
    if (host) {
        uint64_t want = (qdict_get_uint(ctr, "nand-write-pages") +
                         qdict_get_uint(ctr, "gc-write-pages") +
                         femu_qdict_uint0(ctr, "map-write-pages") +
                         femu_qdict_uint0(ctr, "pad-write-pages") +
                         femu_qdict_uint0(ctr, "parity-write-pages")) *
                        1000 / host;

        g_assert_cmpuint(v, ==, want);
    }
    for (int i = 0; i < ARRAY_SIZE(line_keys); i++) {
        g_autofree char *name = g_strdup_printf("%s-lines", line_keys[i]);
        bool has = femu_qstat(stats, name, &v);

        g_assert_cmpint(has, ==, lc != NULL);
        if (has) {
            g_assert_cmpuint(v, ==, qdict_get_uint(lc, line_keys[i]));
        }
    }
    qobject_unref(rsp);
}

/* one entry of the femu schema */
static QDict *femu_qstats_schema_entry(QList *stats, const char *name)
{
    QListEntry *e;

    QLIST_FOREACH_ENTRY(stats, e) {
        QDict *v = qobject_to(QDict, qlist_entry_obj(e));

        if (!strcmp(qdict_get_str(v, "name"), name)) {
            return v;
        }
    }
    g_assert_not_reached();
}

static void femu_qstats_check_entry(QList *stats, const char *name,
                                    const char *type, const char *unit,
                                    int exponent)
{
    QDict *v = femu_qstats_schema_entry(stats, name);

    g_assert_cmpstr(qdict_get_str(v, "type"), ==, type);
    if (unit) {
        g_assert_cmpstr(qdict_get_try_str(v, "unit"), ==, unit);
    } else {
        g_assert_false(qdict_haskey(v, "unit"));
    }
    g_assert_cmpint(qdict_get_int(v, "exponent"), ==, exponent);
    if (exponent) {
        g_assert_cmpint(qdict_get_int(v, "base"), ==, 10);
    } else {
        g_assert_false(qdict_haskey(v, "base"));
    }
}

/*
 * query-stats-schemas, provider femu: one schema for target femu, each
 * name once, with the types, units and scales of the reference page.
 * @order gets the schema position of each name, for the order check.
 */
static void femu_qstats_check_schema(QTestState *qts, GHashTable *order)
{
    static const char *const stages[] = {
        "submit", "ftl", "hold", "post-delay", "total", "past-due",
    };
    QDict *rsp = qtest_qmp(qts, "{'execute':'query-stats-schemas',"
                           "'arguments':{'provider':'femu'}}");
    QList *ret = qdict_get_qlist(rsp, "return");
    QDict *sch;
    QList *stats;
    QListEntry *e;
    guint pos = 0;

    g_assert_nonnull(ret);
    g_assert_cmpuint(qlist_size(ret), ==, 1);
    sch = qobject_to(QDict, qlist_peek(ret));
    g_assert_cmpstr(qdict_get_str(sch, "provider"), ==, "femu");
    g_assert_cmpstr(qdict_get_str(sch, "target"), ==, "femu");
    stats = qdict_get_qlist(sch, "stats");
    QLIST_FOREACH_ENTRY(stats, e) {
        const char *name = qdict_get_str(qobject_to(QDict, qlist_entry_obj(e)),
                                         "name");

        g_assert_true(g_hash_table_insert(order, g_strdup(name),
                                          GUINT_TO_POINTER(++pos)));
    }
    /* nsid, 6 controller, 6 stages of 4, returned-after-due, 27 namespace */
    g_assert_cmpuint(qlist_size(stats), ==, 59);
    femu_qstats_check_entry(stats, "cq-full-completions", "cumulative",
                            NULL, 0);
    femu_qstats_check_entry(stats, "backend-range-waits", "cumulative",
                            NULL, 0);
    femu_qstats_check_entry(stats, "nsid", "instant", NULL, 0);
    femu_qstats_check_entry(stats, "generation", "instant", NULL, 0);
    femu_qstats_check_entry(stats, "host-write-bytes", "cumulative", "bytes",
                            0);
    femu_qstats_check_entry(stats, "host-write-pages", "cumulative", NULL, 0);
    femu_qstats_check_entry(stats, "waf", "instant", NULL, -3);
    femu_qstats_check_entry(stats, "ns-waf", "instant", NULL, -3);
    femu_qstats_check_entry(stats, "free-lines", "instant", NULL, 0);
    for (int i = 0; i < ARRAY_SIZE(stages); i++) {
        g_autofree char *cmds = g_strdup_printf("%s-commands", stages[i]);
        g_autofree char *time = g_strdup_printf("%s-time", stages[i]);
        g_autofree char *sum = g_strdup_printf("%s-time-sum", stages[i]);
        g_autofree char *max = g_strdup_printf("%s-time-max", stages[i]);

        femu_qstats_check_entry(stats, cmds, "cumulative", NULL, 0);
        femu_qstats_check_entry(stats, time, "log2-histogram", "seconds", -9);
        femu_qstats_check_entry(stats, sum, "cumulative", "seconds", -9);
        femu_qstats_check_entry(stats, max, "peak", "seconds", -9);
    }
    femu_qstats_check_entry(stats, "returned-after-due", "cumulative", NULL,
                            0);
    femu_qstats_check_entry(stats, "page-size", "instant", "bytes", 0);
    qobject_unref(rsp);
}

/* every result lists its stats in schema order, each name once */
static void femu_qstats_check_order(QList *results, GHashTable *order)
{
    QListEntry *e;
    QListEntry *f;

    QLIST_FOREACH_ENTRY(results, e) {
        QDict *r = qobject_to(QDict, qlist_entry_obj(e));
        guint last = 0;

        QLIST_FOREACH_ENTRY(qdict_get_qlist(r, "stats"), f) {
            const char *name = qdict_get_str(
                qobject_to(QDict, qlist_entry_obj(f)), "name");
            guint pos = GPOINTER_TO_UINT(g_hash_table_lookup(order, name));

            g_assert_cmpuint(pos, >, last);
            last = pos;
        }
    }
}

/* the controller result: every stage equals query-femu-stages */
static void femu_qstats_match_stages(QTestState *qts, QList *stats)
{
    const char *names[] = { "submit", "ftl", "hold", "post-delay", "total",
                            "past-due" };
    QDict *rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
    QDict *ret = qdict_get_qdict(rsp, "return");
    uint64_t v;

    g_assert_nonnull(ret);
    for (int i = 0; i < ARRAY_SIZE(names); i++) {
        QDict *st = femu_stage(ret, names[i]);
        g_autofree char *cmds = g_strdup_printf("%s-commands", names[i]);
        g_autofree char *time = g_strdup_printf("%s-time", names[i]);
        g_autofree char *sum = g_strdup_printf("%s-time-sum", names[i]);
        g_autofree char *max = g_strdup_printf("%s-time-max", names[i]);
        QList *buckets = qobject_to(QList, femu_qstat_obj(stats, time));
        QListEntry *e;
        int b = 0;

        g_assert_true(femu_qstat(stats, cmds, &v));
        g_assert_cmpuint(v, ==, qdict_get_uint(st, "count"));
        g_assert_true(femu_qstat(stats, sum, &v));
        g_assert_cmpuint(v, ==, qdict_get_uint(st, "sum-ns"));
        g_assert_true(femu_qstat(stats, max, &v));
        g_assert_cmpuint(v, ==, qdict_get_uint(st, "max-ns"));
        g_assert_nonnull(buckets);
        g_assert_cmpuint(qlist_size(buckets), ==, 40);
        QLIST_FOREACH_ENTRY(buckets, e) {
            g_assert_cmpuint(qnum_get_uint(qobject_to(QNum,
                                                      qlist_entry_obj(e))),
                             ==, femu_stage_bucket(st, b));
            b++;
        }
    }
    g_assert_true(femu_qstat(stats, "returned-after-due", &v));
    g_assert_cmpuint(v, ==, qdict_get_uint(ret, "returned-after-due"));
    qobject_unref(rsp);
}

/* the 40 total-time buckets differ from their reverse */
static void femu_qstats_check_asymmetric(QList *stats)
{
    QList *buckets = qobject_to(QList, femu_qstat_obj(stats, "total-time"));
    uint64_t b[40];
    QListEntry *e;
    bool differ = false;
    int i = 0;

    g_assert_nonnull(buckets);
    QLIST_FOREACH_ENTRY(buckets, e) {
        g_assert_cmpint(i, <, 40);
        b[i++] = qnum_get_uint(qobject_to(QNum, qlist_entry_obj(e)));
    }
    g_assert_cmpint(i, ==, 40);
    for (i = 0; i < 40; i++) {
        differ |= b[i] != b[39 - i];
    }
    g_assert_true(differ);
}

/*
 * query-stats on a bbssd device of 19 lines of 16 pages, io_stages=on.
 * Before the first enable, the namespace reports its empty FTL. After
 * writes that make GC run and 8 reads, the namespace result equals
 * query-femu, the controller result counts the commands sent and equals
 * query-femu-stages, and the stages keep their lifetime values across
 * reset=true. The names filter applies to every stat, other targets give
 * no femu result, and HMP prints the device and every name.
 */
void femu_test_query_stats(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    const char *path = "/machine/peripheral/qs";
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint32_t pages = 256;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    g_autoptr(GHashTable) order = g_hash_table_new_full(g_str_hash,
                                                        g_str_equal, g_free,
                                                        NULL);
    QList *res[FEMU_QSTATS_MAX];
    uint64_t wr_cmds = 0;
    uint64_t wr_pages = 0;
    uint64_t total_before;
    uint64_t sum_before;
    uint64_t max_before;
    uint32_t seed = 7;
    g_autofree char *hmp = NULL;
    QList *results;
    QList *stats;
    QDict *rsp;
    uint64_t v;
    int i;

    femu_qstats_check_schema(qts, order);

    /* realize published the empty FTL */
    results = femu_qstats(qts, "femu", NULL, &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 2);
    stats = femu_qstats_of(results, path, 1);
    g_assert_true(femu_qstat(stats, "host-write-pages", &v));
    g_assert_cmpuint(v, ==, 0);
    g_assert_true(femu_qstat(stats, "total-lines", &v));
    g_assert_cmpuint(v, ==, 19);
    g_assert_false(femu_qstat(stats, "waf", &v));
    qobject_unref(rsp);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);
    /* before GC: NAND pages but no GC pages */
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 64, buf, list)), ==,
                    NVME_SUCCESS);
    wr_cmds++;
    wr_pages += 64;
    femu_qstats_settle(qts, path, 1);
    results = femu_qstats(qts, "femu", NULL, &rsp);
    stats = femu_qstats_of(results, path, 1);
    g_assert_true(femu_qstat(stats, "nand-write-pages", &v));
    g_assert_cmpuint(v, ==, 64);
    g_assert_true(femu_qstat(stats, "gc-write-pages", &v));
    g_assert_cmpuint(v, ==, 0);
    qobject_unref(rsp);

    for (i = 64; i < pages; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 64, buf, list)), ==,
                        NVME_SUCCESS);
        wr_cmds++;
        wr_pages += 64;
    }
    for (i = 0; i < 600; i++) {
        uint32_t npages = i % 4 == 3 ? 64 : 1;
        uint64_t page;

        seed = seed * 1103515245 + 12345;
        page = (seed >> 8) % (pages - npages + 1);
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, page, npages, buf, list)),
                        ==, NVME_SUCCESS);
        wr_cmds++;
        wr_pages += npages;
    }
    for (i = 0; i < 8; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ,
                                        i * (4096 / c.lba_size), buf)), ==,
                        NVME_SUCCESS);
    }
    /* the FTL thread publishes on its first quiet pass */
    femu_qstats_settle(qts, path, 1);
    /* a poller adds the stages of a command after its completion entry */
    femu_qstats_wait_ctrl(qts, path, "total-commands", wr_cmds + 8);

    results = femu_qstats(qts, "femu", NULL, &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 2);
    g_assert_true(femu_qstat(res[0], "nsid", &v));
    g_assert_cmpuint(v, ==, 0);
    g_assert_true(femu_qstat(res[1], "nsid", &v));
    g_assert_cmpuint(v, ==, 1);
    femu_qstats_check_order(results, order);

    stats = femu_qstats_of(results, path, 1);
    g_assert_true(femu_qstat(stats, "gc-write-pages", &v));
    g_assert_cmpuint(v, >, 0);
    g_assert_true(femu_qstat(stats, "block-erases", &v));
    g_assert_cmpuint(v, >, 0);
    femu_qstats_match_query(qts, stats, path, 1, 0);

    stats = femu_qstats_of(results, path, 0);
    g_assert_true(femu_qstat(stats, "host-write-commands", &v));
    g_assert_cmpuint(v, ==, wr_cmds);
    g_assert_true(femu_qstat(stats, "host-write-bytes", &v));
    g_assert_cmpuint(v, ==, wr_pages * 4096);
    g_assert_true(femu_qstat(stats, "host-read-commands", &v));
    g_assert_cmpuint(v, ==, 8);
    g_assert_true(femu_qstat(stats, "host-read-bytes", &v));
    g_assert_cmpuint(v, ==, 8 * 4096);
    g_assert_true(femu_qstat(stats, "cq-full-completions", &v));
    g_assert_cmpuint(v, ==, 0);
    g_assert_true(femu_qstat(stats, "backend-range-waits", &v));
    g_assert_true(femu_qstat(stats, "total-commands", &v));
    g_assert_cmpuint(v, ==, wr_cmds + 8);
    total_before = v;
    g_assert_true(femu_qstat(stats, "total-time-sum", &sum_before));
    g_assert_true(femu_qstat(stats, "total-time-max", &max_before));
    femu_qstats_check_asymmetric(stats);
    femu_qstats_match_stages(qts, stats);
    qobject_unref(rsp);

    /* reset=true restarts query-femu-stages, not the lifetime values */
    rsp = qtest_qmp(qts, "{'execute':'query-femu-stages',"
                    "'arguments':{'reset':true}}");
    qobject_unref(rsp);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_qstats_wait_ctrl(qts, path, "total-commands", total_before + 1);
    results = femu_qstats(qts, "femu",
                          "['total-commands','total-time-sum',"
                          "'total-time-max']", &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 1);
    g_assert_cmpuint(qlist_size(res[0]), ==, 3);
    g_assert_true(femu_qstat(res[0], "total-commands", &v));
    g_assert_cmpuint(v, ==, total_before + 1);
    g_assert_true(femu_qstat(res[0], "total-time-sum", &v));
    g_assert_cmpuint(v, >, sum_before);
    g_assert_true(femu_qstat(res[0], "total-time-max", &v));
    g_assert_cmpuint(v, >=, max_before);
    qobject_unref(rsp);

    /* the names filter applies to nsid too */
    results = femu_qstats(qts, "femu", "['waf']", &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 1);
    g_assert_cmpuint(qlist_size(res[0]), ==, 1);
    g_assert_nonnull(femu_qstat_obj(res[0], "waf"));
    qobject_unref(rsp);
    results = femu_qstats(qts, "femu", "['waf','nsid']", &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 2);
    g_assert_cmpuint(qlist_size(res[0]), ==, 1);
    g_assert_cmpuint(qlist_size(res[1]), ==, 2);
    femu_qstats_check_order(results, order);
    qobject_unref(rsp);
    results = femu_qstats(qts, "femu", "['nsid']", &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 2);
    qobject_unref(rsp);
    results = femu_qstats(qts, "femu", "['no-such-stat']", &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 0);
    qobject_unref(rsp);

    results = femu_qstats(qts, "vm", NULL, &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 0);
    qobject_unref(rsp);
    results = femu_qstats(qts, "vcpu", NULL, &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 0);
    qobject_unref(rsp);

    hmp = qtest_hmp(qts, "info stats femu * femu");
    g_test_message("%s", hmp);
    g_assert_null(strstr(hmp, "failed to find"));
    g_assert_nonnull(strstr(hmp, "/machine/peripheral/qs\r\n"));
    g_assert_nonnull(strstr(hmp, "host-write-bytes (cumulative, B): "));
    g_assert_nonnull(strstr(hmp, "waf (instant, * 10^-3): "));
    g_assert_nonnull(strstr(hmp, "total-time (log2-histogram, ns): "));
    g_assert_nonnull(strstr(hmp, "free-lines (instant): "));

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * A poller stops inside the stage update of one read, for 2 s
 * (x-stage-hold-ms). The poller posts the completion entry first, then
 * updates the stages, so the hold begins soon after the entry; the test
 * waits 100 ms more. A
 * query-stats call during the hold must not wait for the poller under the
 * BQL: it returns without the stage stats, and with the rest. A filter
 * with no stage stat leaves the stage sets alone. After the hold, the
 * stage stats come back with the read in them.
 */
void femu_test_query_stats_stage_hold(void *obj, void *data,
                                      QGuestAllocator *alloc)
{
    const char *path = "/machine/peripheral/stage-test";
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    QList *res[FEMU_QSTATS_MAX];
    QList *results;
    QList *stats;
    NvmeRwCmd rw;
    QDict *rsp;
    gint64 t0;
    gint64 took;
    uint64_t v;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    femu_stage_hold(qts, 2000);
    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(4096 / c.lba_size - 1);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    NVME_SUCCESS);
    g_usleep(100 * 1000);

    t0 = g_get_monotonic_time();
    results = femu_qstats(qts, "femu", NULL, &rsp);
    took = g_get_monotonic_time() - t0;
    g_test_message("query-stats during the hold took %" PRId64 " us", took);
    /* a wait for the poller would take the rest of the 2 s hold */
    g_assert_cmpint(took, <, 1000 * 1000);
    stats = femu_qstats_of(results, path, 0);
    g_assert_true(femu_qstat(stats, "host-read-commands", &v));
    g_assert_cmpuint(v, ==, 1);
    g_assert_null(femu_qstat_obj(stats, "total-time"));
    g_assert_null(femu_qstat_obj(stats, "total-commands"));
    femu_qstats_of(results, path, 1);
    qobject_unref(rsp);

    results = femu_qstats(qts, "femu", "['nsid','host-read-commands']", &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 2);
    g_assert_cmpuint(qlist_size(femu_qstats_of(results, path, 0)), ==, 2);
    qobject_unref(rsp);

    /* the read in progress keeps the hold it began with */
    femu_stage_hold(qts, 0);
    femu_qstats_wait_ctrl(qts, path, "total-commands", 1);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Two namespaces, each with its own FTL (@data NULL) or one shared FTL
 * (@data "shared"). Namespace 1 gets 6 page writes and namespace 2 gets 2,
 * so the two results differ. The device lists the controller, then
 * namespace 1, then namespace 2, and each namespace result equals the
 * query-femu reply for its own NSID. A shared FTL reports its counters
 * once, in the result of namespace 1; namespace 2 names it in ftl-nsid.
 */
void femu_test_query_stats_two_ns(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    const char *path = "/machine/peripheral/qs2";
    bool shared = data && g_str_equal(data, "shared");
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    QList *res[FEMU_QSTATS_MAX];
    QList *results;
    QDict *rsp;
    uint64_t v;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (uint32_t p = 0; p < 6; p++) {
        femu_power_write(&c, buf, 1, p * 8, 8, 0x21, false);
    }
    for (uint32_t p = 0; p < 2; p++) {
        femu_power_write(&c, buf, 2, p * 8, 8, 0x22, false);
    }
    femu_qstats_settle(qts, path, 1);
    femu_qstats_settle(qts, path, 2);

    results = femu_qstats(qts, "femu", NULL, &rsp);
    g_assert_cmpint(femu_qstats_results(results, path, res, FEMU_QSTATS_MAX),
                    ==, 3);
    for (int i = 0; i < 3; i++) {
        g_assert_true(femu_qstat(res[i], "nsid", &v));
        g_assert_cmpuint(v, ==, i);
    }
    for (uint32_t id = 1; id <= 2; id++) {
        QList *stats = femu_qstats_of(results, path, id);
        uint64_t mine = id == 1 ? 6 : 2;

        femu_qstats_match_query(qts, stats, path, id,
                                shared && id == 2 ? 1 : 0);
        if (shared) {
            g_assert_true(femu_qstat(stats, "ns-host-write-pages", &v));
            g_assert_cmpuint(v, ==, mine);
            if (id == 1) {
                g_assert_true(femu_qstat(stats, "host-write-pages", &v));
                g_assert_cmpuint(v, ==, 8);
            }
        } else {
            g_assert_true(femu_qstat(stats, "host-write-pages", &v));
            g_assert_cmpuint(v, ==, mine);
        }
    }
    qobject_unref(rsp);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

#define FEMU_G1_EOL_QUEUES  32

/*
 * Read-only end of life with 32 queues of 2048 entries: 65536 requests,
 * which realize refused while the rings held 65535. Number of Queues and
 * MQES report the configuration, ONCS shows end-of-life admission (Write
 * Zeroes bit clear, oncs=0x8 asks for it), and the last queue moves data.
 */
void femu_test_g1_eol_queues(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q;
    uint64_t id = guest_alloc(alloc, FEMU_G1_PAGE);
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t nsze;
    uint32_t result = 0;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FEAT_NUM_QUEUES, 0, 0,
                                             0, &result)), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, (FEMU_G1_EOL_QUEUES - 1) |
                    ((FEMU_G1_EOL_QUEUES - 1) << 16));
    g_assert_cmpuint(qpci_io_readq(c.pdev, c.bar, 0x0) & 0xffff, ==, 2047);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, id), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, id + 520) & 0x8, ==, 0);
    femu_identify_ns(&c, &nsze, &c.lba_size);

    femu_burst_queue(&c, &q, FEMU_G1_EOL_QUEUES);
    qtest_memset(qts, buf, 0x6c, FEMU_DATA_SIZE);
    cid = femu_g1_queue_submit(&c, &q, NVME_CMD_WRITE, 0, buf);
    g_assert_cmphex(femu_g1_queue_reap(&c, &q, cid), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0, FEMU_DATA_SIZE);
    cid = femu_g1_queue_submit(&c, &q, NVME_CMD_READ, 0, buf);
    g_assert_cmphex(femu_g1_queue_reap(&c, &q, cid), ==, NVME_SUCCESS);
    femu_g1_all(qts, buf, FEMU_DATA_SIZE, 0x6c);

    femu_queue_free(&c, &q);
    guest_free(alloc, buf);
    guest_free(alloc, id);
    femu_disable(&c);
    qos_invalidate_command_line();
}

#define FEMU_G1_SMALL_RING   64      /* x-ring-slots: holds 63 requests */
#define FEMU_G1_SMALL_Q      128     /* entries of the SQ and the CQ */
#define FEMU_G1_SMALL_MORE   10      /* Reads sent while the ring is full */

/*
 * The ring from the FTL thread is full. x-ring-slots 64 makes each ring
 * hold 63 requests, and x-cpl-hold 1 keeps them on the ring to the
 * poller. 63 Reads fill it; 10 more wait in the ring to the FTL thread,
 * which must take none of them (x-ftl-ring-full counts its passes). A
 * pause then still returns, and x-cpl-count finds 63: a thread that took
 * one more request and held it, or waited with it, fails here. After the
 * release each of the 73 commands completes one time.
 */
void femu_test_g1_ring_full(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q = { .qid = 1, .phase = 1 };
    const uint32_t full = FEMU_G1_SMALL_RING - 1;
    const uint32_t count = full + FEMU_G1_SMALL_MORE;
    uint64_t buf = guest_alloc(alloc, FEMU_G1_PAGE);
    bool seen[FEMU_G1_SMALL_Q] = { false };
    NvmeCqe cqe;
    uint16_t first;
    uint16_t cid;
    uint32_t e;
    int waited;

    femu_cancel_hook(qts, "g1-small", "x-ring-slots", FEMU_G1_SMALL_RING);
    femu_enable(&c, &femu->dev, alloc);
    q.sq_addr = guest_alloc(alloc, FEMU_G1_SMALL_Q * sizeof(NvmeCmd));
    q.cq_addr = guest_alloc(alloc, FEMU_G1_SMALL_Q * sizeof(NvmeCqe));
    qtest_memset(qts, q.cq_addr, 0, FEMU_G1_SMALL_Q * sizeof(NvmeCqe));
    g_assert_cmphex(femu_g1_create(&c, NVME_ADM_CMD_CREATE_CQ, 1, q.cq_addr,
                                   FEMU_G1_SMALL_Q - 1, NVME_CQ_PC), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_g1_create(&c, NVME_ADM_CMD_CREATE_SQ, 1, q.sq_addr,
                                   FEMU_G1_SMALL_Q - 1,
                                   (1 << 16) | NVME_SQ_PC), ==,
                    NVME_SUCCESS);

    femu_cancel_hook(qts, "g1-small", "x-cpl-hold", 1);
    first = c.cid;
    femu_g1_sized_submit(&c, &q, buf, full, FEMU_G1_SMALL_Q);
    femu_cancel_wait_cpl(qts, "g1-small", full);
    g_assert_cmpint(femu_g1_qom_get(qts, "g1-small", "x-ftl-ring-full"),
                    ==, 0);

    femu_g1_sized_submit(&c, &q, buf, FEMU_G1_SMALL_MORE, FEMU_G1_SMALL_Q);
    for (waited = 0;
         !femu_g1_qom_get(qts, "g1-small", "x-ftl-ring-full"); waited++) {
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }
    /* the pause returns, and no request moved past the full ring */
    g_assert_cmpint(femu_g1_qom_get(qts, "g1-small", "x-cpl-count"), ==,
                    full);
    qtest_memread(qts, q.cq_addr, &cqe, sizeof(cqe));
    g_assert_cmpuint(le16_to_cpu(cqe.status), ==, 0);

    femu_cancel_hook(qts, "g1-small", "x-cpl-hold", 0);
    for (e = 0; e < count; e++) {
        femu_g1_cqe_wait(qts, &q, e, 1, &cqe);
        g_assert_cmphex(le16_to_cpu(cqe.status) >> 1, ==, NVME_SUCCESS);
        g_assert_cmpuint(le16_to_cpu(cqe.sq_id), ==, q.qid);
        cid = le16_to_cpu(cqe.cid) - first;
        g_assert_cmpuint(cid, <, count);
        g_assert_false(seen[cid]);
        seen[cid] = true;
    }
    qpci_io_writel(c.pdev, c.bar, femu_cq_doorbell(&c, q.qid), count);
    g_usleep(10 * 1000);
    qtest_memread(qts, q.cq_addr + count * sizeof(cqe), &cqe, sizeof(cqe));
    g_assert_cmpuint(le16_to_cpu(cqe.status), ==, 0);

    guest_free(alloc, q.cq_addr);
    guest_free(alloc, q.sq_addr);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * io_causes: the commands of one class of a query-femu-stages reply, as
 * the wins and waits of @cause, and the uncovered ones.
 */
static void femu_cause_sum(QDict *ret, const char *cls, const char *cause,
                           uint64_t *wins, uint64_t *ns, uint64_t *uncovered)
{
    QListEntry *e;
    QListEntry *f;

    *wins = 0;
    *ns = 0;
    *uncovered = 0;
    QLIST_FOREACH_ENTRY(qdict_get_qlist(qdict_get_qdict(ret, "causes"), cls),
                        e) {
        QDict *bd = qobject_to(QDict, qlist_entry_obj(e));

        *uncovered += qdict_get_int(bd, "uncovered");
        QLIST_FOREACH_ENTRY(qdict_get_qlist(bd, "causes"), f) {
            QDict *cc = qobject_to(QDict, qlist_entry_obj(f));

            if (!strcmp(qdict_get_str(cc, "cause"), cause)) {
                *wins += qdict_get_int(cc, "count");
                *ns += qdict_get_int(cc, "sum-ns");
            }
        }
    }
}

/* all commands of a class, so a test can wait for the poller to count them */
static uint64_t femu_cause_total(QDict *ret, const char *cls)
{
    const char *all[] = { "erase", "gc", "host-program", "host-read",
                          "other", "ecc", "buffer", "map", "retry",
                          "none" };
    uint64_t total = 0;
    uint64_t w;
    uint64_t ns;
    uint64_t u;

    for (int i = 0; i < ARRAY_SIZE(all); i++) {
        femu_cause_sum(ret, cls, all[i], &w, &ns, &u);
        total += w;
    }
    return total + u;
}

/*
 * io_causes with 200 ms programs. A read sent with the write of its page
 * waits for the rest of that program: one host-program win. A read
 * past the end fails: uncovered. Later clean reads have no cause, and a
 * Write Zeroes in the slot of the caused read is uncovered.
 */
void femu_test_io_causes(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    NvmeRwCmd rw = { 0 };
    uint64_t nsze;
    uint32_t lba_size;
    uint64_t w;
    uint64_t ns;
    uint64_t u;
    QDict *rsp = NULL;
    QDict *ret = NULL;
    int waited;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_identify_ns(&c, &nsze, &lba_size);
    qtest_memset(qts, buf, 0x6b, 8192);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));

    /* the write of page 1 and its read, both in flight */
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(4096 / lba_size);
    rw.nlb = cpu_to_le16(4096 / lba_size - 1);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    rw.opcode = NVME_CMD_READ;
    rw.dptr.prp1 = cpu_to_le64(buf + 4096);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_assert_cmphex(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);

    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, nsze, buf), !=, NVME_SUCCESS);
    for (int i = 0; i < FEMU_QSIZE - 2; i++) {
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    }
    /*
     * The SQ has FEMU_QSIZE request slots, taken in turn, so this Write
     * Zeroes takes the slot of the caused read. It must not count that
     * read's waits.
     */
    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE_ZEROES;
    rw.nsid = cpu_to_le32(1);
    rw.slba = cpu_to_le64(2 * 4096 / lba_size);
    rw.nlb = cpu_to_le16(4096 / lba_size - 1);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_assert_cmphex(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);

    for (waited = 0; ; waited++) {
        qobject_unref(rsp);
        rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
        ret = qdict_get_qdict(rsp, "return");
        g_assert_true(qdict_haskey(ret, "causes"));
        if (femu_cause_total(ret, "read") >= FEMU_QSIZE &&
            femu_cause_total(ret, "write") >= 2) {
            break;
        }
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }

    femu_cause_sum(ret, "read", "host-program", &w, &ns, &u);
    g_test_message("read: host-program %" PRIu64 " / %" PRIu64
                   " ns, uncovered %" PRIu64, w, ns, u);
    g_assert_cmpuint(w, ==, 1);
    g_assert_cmpuint(ns, >, 1000);
    g_assert_cmpuint(ns, <=, 200000000);
    g_assert_cmpuint(u, ==, 1);
    femu_cause_sum(ret, "read", "none", &w, &ns, &u);
    g_assert_cmpuint(w, ==, FEMU_QSIZE - 2);
    g_assert_cmpuint(femu_cause_total(ret, "read"), ==, FEMU_QSIZE);
    femu_cause_sum(ret, "write", "none", &w, &ns, &u);
    g_assert_cmpuint(w, ==, 1);
    g_assert_cmpuint(u, ==, 1);
    femu_cause_sum(ret, "write", "host-program", &w, &ns, &u);
    g_assert_cmpuint(w, ==, 0);
    g_assert_cmpuint(femu_cause_total(ret, "write"), ==, 2);
    qobject_unref(rsp);

    /* a reset clears the cause tables with the stages */
    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
    ret = qdict_get_qdict(rsp, "return");
    g_assert_cmpuint(femu_cause_total(ret, "read"), ==, 0);
    g_assert_cmpuint(femu_cause_total(ret, "write"), ==, 0);
    qobject_unref(rsp);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* the read causes after @n more reads than @before were counted */
static QDict *femu_map_wait(QTestState *qts, uint64_t before, uint64_t n,
                            QDict **rsp)
{
    QDict *ret;

    for (int waited = 0; ; waited++) {
        *rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
        ret = qdict_get_qdict(*rsp, "return");
        if (femu_cause_total(ret, "read") >= before + n) {
            return ret;
        }
        qobject_unref(*rsp);
        g_assert_cmpint(waited, <, 10 * FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }
}

/* the TP reads of the namespace so far (query-femu counters) */
static uint64_t femu_map_reads(QTestState *qts)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "", &rsp);
    uint64_t v = qdict_get_int(qdict_get_qdict(ns, "counters"),
                               "map-read-pages");

    qobject_unref(rsp);
    return v;
}

/*
 * io_causes with mapping=dftl on one LUN, a CMT of one translation page
 * (TP), 50 ms reads and 20 ms programs. LPNs 0 and 512 are in TP 0 and
 * TP 1. Each step resets the tables and checks the read causes:
 *  1. Read LPN 0: the dirty TP 1 goes to flash (20 ms), then TP 0 reads
 *     (50 ms) behind it. The translation is 70 ms of map, none other.
 *  2. Read LPNs 514 and 515 at once, never written: the first reads TP 1,
 *     the second waits for that read in flight. One TP read, two map
 *     wins, up to 100 ms of map. With no data read, no other part wins.
 *  3. Read LPN 2, never written: only its TP 0 is read. The map wins.
 */
void femu_test_io_causes_map(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    const uint64_t rd = 50000000;
    const uint64_t wr = 20000000;
    NvmeRwCmd rw = { 0 };
    uint64_t nsze;
    uint32_t lba_size;
    uint32_t lpp;
    uint64_t w, ns, u, ow, ons;
    uint64_t mr;
    QDict *rsp;
    QDict *ret;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_identify_ns(&c, &nsze, &lba_size);
    lpp = 4096 / lba_size;
    qtest_memset(qts, buf, 0x5a, 8192);
    /* TP 0 dirty, then TP 1 evicts it to flash and stays dirty */
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 512 * lpp, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_WRITE, 513 * lpp, buf), ==,
                    NVME_SUCCESS);

    /* 1: a translation behind a TP program, then the TP read */
    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    ret = femu_map_wait(qts, 0, 1, &rsp);
    femu_cause_sum(ret, "read", "map", &w, &ns, &u);
    femu_cause_sum(ret, "read", "other", &ow, &ons, &u);
    g_test_message("1: map %" PRIu64 " / %" PRIu64 " ns, other %" PRIu64
                   " ns", w, ns, ons);
    g_assert_cmpuint(w, ==, 1);
    g_assert_cmpuint(ns, >=, rd + wr);
    g_assert_cmpuint(ns, <=, rd + wr + 1000000);
    g_assert_cmpuint(ons, ==, 0);
    qobject_unref(rsp);

    /* 2: two reads of TP 1, the second while its read is in flight */
    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    mr = femu_map_reads(qts);
    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.nlb = cpu_to_le16(lpp - 1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(514 * lpp);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    rw.dptr.prp1 = cpu_to_le64(buf + 4096);
    rw.slba = cpu_to_le64(515 * lpp);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_assert_cmphex(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_complete(&c, &c.io, NULL, NULL), ==, NVME_SUCCESS);
    ret = femu_map_wait(qts, 0, 2, &rsp);
    femu_cause_sum(ret, "read", "map", &w, &ns, &u);
    g_test_message("2: map %" PRIu64 " / %" PRIu64 " ns, TP reads +%"
                   PRIu64, w, ns, femu_map_reads(qts) - mr);
    g_assert_cmpuint(femu_map_reads(qts) - mr, ==, 1);
    /*
     * The second read starts a host delay after the first, so its part
     * is rd minus that delay. Without the in-flight part it has no cause.
     */
    g_assert_cmpuint(w, ==, 2);
    g_assert_cmpuint(ns, >, rd + 1000);
    qobject_unref(rsp);

    /* 3: an LPN with no data: the translation alone ends the read */
    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 2 * lpp, buf), ==,
                    NVME_SUCCESS);
    ret = femu_map_wait(qts, 0, 1, &rsp);
    femu_cause_sum(ret, "read", "map", &w, &ns, &u);
    g_test_message("3: map %" PRIu64 " / %" PRIu64 " ns", w, ns);
    g_assert_cmpuint(w, ==, 1);
    g_assert_cmpuint(ns, >=, rd);
    qobject_unref(rsp);
    femu_disable(&c);
}

/* the write and read map parts of one class since the last reset */
static void femu_hmb_cause(QTestState *qts, const char *cls, uint64_t n,
                           uint64_t *w, uint64_t *ns, uint64_t *none)
{
    QDict *rsp;
    QDict *ret = NULL;
    uint64_t u;
    uint64_t ns0;

    for (int waited = 0; ; waited++) {
        rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
        ret = qdict_get_qdict(rsp, "return");
        if (femu_cause_total(ret, cls) >= n) {
            break;
        }
        qobject_unref(rsp);
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }
    femu_cause_sum(ret, cls, "map", w, ns, &u);
    femu_cause_sum(ret, cls, "none", none, &ns0, &u);
    qobject_unref(rsp);
}

/*
 * io_causes with the HMB on (mapping=dftl, 20 ms programs): each
 * translation is the HMB access, hmb_ns (@data: "5000", "1000", "1001",
 * "serial": 5000 with hot_cold_sep, "buffer": "serial" with a write
 * buffer of 2 pages that writes back at 1).
 *  - A write runs its translation beside the program. The program ends
 *    the page, so the write has no map part. With hot_cold_sep the
 *    program follows the translation: the map part is hmb_ns.
 *  - A read follows its translation: the map part is hmb_ns. It wins
 *    above 1000 ns; at 1000 ns the read has no cause.
 *  - With the buffer, the second write waits for the write-back of the
 *    first page. That wait is all buffer: the map part of the program
 *    inside it does not count again.
 */
void femu_test_io_causes_hmb(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool buffer = g_str_equal(data, "buffer");
    bool serial = buffer || g_str_equal(data, "serial");
    uint64_t hmb = serial ? 5000 : g_ascii_strtoull(data, NULL, 10);
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t mem = guest_alloc(alloc, 2u << 20);
    uint64_t w, ns, none;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, list, 0, 16);
    qtest_writeq(qts, list, QEMU_ALIGN_UP(mem, 4096));
    qtest_writel(qts, list + 8, 256);
    g_assert_cmphex(femu_hmb_set(&c, true, 256, list, 1), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0x2e, 4096);

    if (buffer) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                        NVME_SUCCESS);
        qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                                "'arguments':{'reset':true}}"));
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 8, buf)), ==,
                        NVME_SUCCESS);
        femu_hmb_cause(qts, "write", 1, &w, &ns, &none);
        g_test_message("buffer write: map %" PRIu64 " / %" PRIu64 " ns", w,
                       ns);
        g_assert_cmpuint(ns, ==, 0);
        {
            QDict *rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
            uint64_t bw, bns, u;

            femu_cause_sum(qdict_get_qdict(rsp, "return"), "write", "buffer",
                           &bw, &bns, &u);
            g_test_message("buffer write: buffer %" PRIu64 " / %" PRIu64
                           " ns", bw, bns);
            g_assert_cmpuint(bw, ==, 1);
            g_assert_cmpuint(bns, >=, 20000000 + hmb);
            qobject_unref(rsp);
        }
        g_assert_cmphex(femu_hmb_set(&c, false, 0, 0, 0), ==, NVME_SUCCESS);
        femu_disable(&c);
        return;
    }

    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_hmb_cause(qts, "write", 1, &w, &ns, &none);
    g_test_message("write: map %" PRIu64 " / %" PRIu64 " ns", w, ns);
    g_assert_cmpuint(ns, ==, serial ? hmb : 0);
    g_assert_cmpuint(w, ==, serial ? 1 : 0);

    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_hmb_cause(qts, "read", 1, &w, &ns, &none);
    g_test_message("read: map %" PRIu64 " / %" PRIu64 " ns, none %" PRIu64,
                   w, ns, none);
    g_assert_cmpuint(ns, ==, hmb);
    g_assert_cmpuint(w, ==, hmb > 1000 ? 1 : 0);
    g_assert_cmpuint(none, ==, hmb > 1000 ? 0 : 1);
    g_assert_cmphex(femu_hmb_set(&c, false, 0, 0, 0), ==, NVME_SUCCESS);
    femu_disable(&c);
}

/*
 * The flush causes after a reset and one Flush: wait for the Flush,
 * check it is the only command, and that buffer is its only part.
 */
static uint64_t femu_flush_buffer(QTestState *qts, bool want_buffer)
{
    const char *all[] = { "erase", "gc", "host-program", "host-read",
                          "other", "ecc", "map", "retry" };
    QDict *rsp = NULL;
    QDict *ret = NULL;
    uint64_t w, ns, u;
    uint64_t bns;

    for (int waited = 0; ; waited++) {
        qobject_unref(rsp);
        rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
        ret = qdict_get_qdict(rsp, "return");
        if (femu_cause_total(ret, "flush") >= 1) {
            break;
        }
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }
    g_assert_cmpuint(femu_cause_total(ret, "flush"), ==, 1);
    g_assert_cmpuint(femu_cause_total(ret, "read"), ==, 0);
    g_assert_cmpuint(femu_cause_total(ret, "write"), ==, 0);
    for (int i = 0; i < ARRAY_SIZE(all); i++) {
        femu_cause_sum(ret, "flush", all[i], &w, &ns, &u);
        g_assert_cmpuint(w, ==, 0);
        g_assert_cmpuint(ns, ==, 0);
    }
    g_assert_cmpuint(u, ==, 0);
    femu_cause_sum(ret, "flush", "buffer", &w, &bns, &u);
    g_assert_cmpuint(w, ==, want_buffer ? 1 : 0);
    if (!want_buffer) {
        g_assert_cmpuint(bns, ==, 0);
    }
    femu_cause_sum(ret, "flush", "none", &w, &ns, &u);
    g_assert_cmpuint(w, ==, want_buffer ? 0 : 1);
    qobject_unref(rsp);
    return bns;
}

/* reset the controller tables and those of both namespaces */
static void femu_flush_reset(QTestState *qts)
{
    QDict *rsp;

    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    for (uint32_t id = 1; id <= 2; id++) {
        femu_stages_ns(qts, id, true, &rsp);
        qobject_unref(rsp);
    }
}

/*
 * io_causes for Flush (one LUN, 1 s programs, a write buffer of 8 pages
 * that writes back only on Flush, two namespaces with stage_ns).
 * Each step resets the tables and sends one Flush to namespace 1:
 *  1. Empty buffer: no cause.
 *  2. Two buffered pages: buffer, at least 2 programs (2 s).
 *  3. A cache disable wrote a page back: the Flush waits for that program
 *     (the fence), and the wait is buffer. The test has 1 s to send it.
 *  4. Namespace 1 write protected: the Flush returns at once, no cause.
 * A Flush is in no namespace class, so the stage sets of both namespaces
 * stay empty.
 */
void femu_test_io_causes_flush(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t ns;
    QDict *rsp;
    QDict *ret;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3f, 4096);

    femu_flush_reset(qts);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    femu_flush_buffer(qts, false);

    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 8, buf)), ==,
                    NVME_SUCCESS);
    femu_flush_reset(qts);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    ns = femu_flush_buffer(qts, true);
    g_test_message("2: buffer %" PRIu64 " ns", ns);
    g_assert_cmpuint(ns, >=, 2000000000);
    for (uint32_t id = 1; id <= 2; id++) {
        ret = femu_stages_ns(qts, id, false, &rsp);
        g_assert_cmpint(femu_stage_count(qdict_get_qdict(ret, "read")), ==,
                        0);
        g_assert_cmpint(femu_stage_count(qdict_get_qdict(ret, "write")), ==,
                        0);
        qobject_unref(rsp);
    }

    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 16, buf)), ==,
                    NVME_SUCCESS);
    /* Volatile Write Cache off: the buffer drains, no command waits */
    g_assert_cmphex(femu_set_feature(&c, 0x06, false, 0, 0, NULL), ==,
                    NVME_SUCCESS);
    femu_flush_reset(qts);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    ns = femu_flush_buffer(qts, true);
    g_test_message("3: buffer %" PRIu64 " ns", ns);
    g_assert_cmpuint(ns, <=, 1000000000);
    g_assert_cmphex(femu_set_feature(&c, 0x06, false, 0, 1, NULL), ==,
                    NVME_SUCCESS);

    g_assert_cmphex(femu_wp_set(&c, 1, 1), ==, NVME_SUCCESS);
    femu_flush_reset(qts);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    femu_flush_buffer(qts, false);
    g_assert_cmphex(femu_wp_set(&c, 1, 0), ==, NVME_SUCCESS);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* host, NAND and GC write pages of namespace 1 so far */
static void femu_merge_ctr(QTestState *qts, uint64_t v[3])
{
    QDict *rsp;
    QDict *ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");

    v[0] = qdict_get_int(ctr, "host-write-pages");
    v[1] = qdict_get_int(ctr, "nand-write-pages");
    v[2] = qdict_get_int(ctr, "gc-write-pages");
    qobject_unref(rsp);
}

/* the write causes once @n writes are counted */
static QDict *femu_merge_wait(QTestState *qts, uint64_t n, QDict **rsp)
{
    QDict *ret;

    for (int waited = 0; ; waited++) {
        *rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
        ret = qdict_get_qdict(*rsp, "return");
        if (femu_cause_total(ret, "write") >= n) {
            return ret;
        }
        qobject_unref(*rsp);
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }
}

/*
 * io_causes with a log-block mapping (one LUN, 4-page blocks, 20 ms
 * programs). Warm-up writes fill the logs; then one write runs a merge,
 * and its whole merge time is gc. @data names the case:
 *  - "hybrid": 3 writes of LPN 1, then a 4th: a full merge copies the
 *    one live page.
 *  - "fast": 63 writes of LPN 1 fill the 64 random-log slots; the 64th
 *    write merges and copies one page.
 *  - "switch": hybrid, LPNs 0 to 2 then 3 fill one block in order. The
 *    switch merge copies nothing and books a 100 ms erase.
 */
void femu_test_io_causes_merge(void *obj, void *data, QGuestAllocator *alloc)
{
    const char *mode = data;
    bool sw = g_str_equal(mode, "switch");
    int warm = g_str_equal(mode, "fast") ? 63 : 3;
    const char *other[] = { "erase", "host-program", "host-read", "other",
                            "ecc", "buffer", "map", "retry" };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t v0[3];
    uint64_t v1[3];
    uint64_t w, ns, u;
    QDict *rsp;
    QDict *ret;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x51, 4096);
    for (int i = 0; i < warm; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (sw ? i : 1) * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_merge_wait(qts, warm, &rsp);
    qobject_unref(rsp);
    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    femu_merge_ctr(qts, v0);

    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, (sw ? 3 : 1) * 8,
                                    buf)), ==, NVME_SUCCESS);
    ret = femu_merge_wait(qts, 1, &rsp);
    femu_merge_ctr(qts, v1);
    femu_cause_sum(ret, "write", "gc", &w, &ns, &u);
    g_test_message("%s: gc %" PRIu64 " / %" PRIu64 " ns; pages host +%"
                   PRIu64 " nand +%" PRIu64 " gc +%" PRIu64, mode, w, ns,
                   v1[0] - v0[0], v1[1] - v0[1], v1[2] - v0[2]);
    g_assert_cmpuint(v1[0] - v0[0], ==, 1);
    g_assert_cmpuint(v1[1] - v0[1], ==, 1);
    g_assert_cmpuint(v1[2] - v0[2], ==, sw ? 0 : 1);
    g_assert_cmpuint(femu_cause_total(ret, "write"), ==, 1);
    g_assert_cmpuint(u, ==, 0);
    g_assert_cmpuint(w, ==, 1);
    g_assert_cmpuint(ns, >=, sw ? 100000000 : 20000000);
    for (int i = 0; i < ARRAY_SIZE(other); i++) {
        femu_cause_sum(ret, "write", other[i], &w, &ns, &u);
        g_assert_cmpuint(w, ==, 0);
        g_assert_cmpuint(ns, ==, 0);
    }
    qobject_unref(rsp);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * io_causes with scripted decode (rber-test: one LUN, 100 ms reads, 4
 * codewords, rr_steps=2, 3 soft senses, 10 ms soft decode). Each case
 * resets the tables and reads LPN 0 once:
 *   clean: none
 *   retry: codeword 2 fails twice, 2 more reads: retry 200 ms
 *   soft:  3 hard fails, soft decode passes: 5 reads + 10 ms = 510 ms
 *   limit: soft decode fails too: the read fails, uncovered
 */
void femu_test_io_causes_retry(void *obj, void *data, QGuestAllocator *alloc)
{
    static const struct {
        const char *u;
        uint16_t status;
        uint64_t retry_ns;
    } cases[] = {
        { "0 0 0 0", NVME_SUCCESS, 0 },
        { "0 0 1 1 0 0", NVME_SUCCESS, 200000000 },
        { "1 1 1 0 0 0 0", NVME_SUCCESS, 510000000 },
        { "1 1 1 1 0 0 0", NVME_UNRECOVERED_READ, 0 },
    };
    const char *other[] = { "erase", "gc", "host-program", "host-read",
                            "other", "ecc", "buffer", "map" };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t w, ns, u, nw, nns;
    QDict *rsp = NULL;
    QDict *ret = NULL;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    for (size_t k = 0; k < G_N_ELEMENTS(cases); k++) {
        qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                                "'arguments':{'reset':true}}"));
        femu_rber_script(qts, cases[k].u);
        femu_rber_read_st(&c, buf, 0, cases[k].status);
        for (int waited = 0; ; waited++) {
            qobject_unref(rsp);
            rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
            ret = qdict_get_qdict(rsp, "return");
            if (femu_cause_total(ret, "read") >= 1) {
                break;
            }
            g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
            g_usleep(1000);
        }
        femu_cause_sum(ret, "read", "retry", &w, &ns, &u);
        femu_cause_sum(ret, "read", "none", &nw, &nns, &u);
        g_test_message("%s: retry %" PRIu64 " / %" PRIu64 " ns, none %"
                       PRIu64 ", uncovered %" PRIu64, cases[k].u, w, ns, nw,
                       u);
        g_assert_cmpuint(femu_cause_total(ret, "read"), ==, 1);
        g_assert_cmpuint(ns, ==, cases[k].retry_ns);
        if (cases[k].status != NVME_SUCCESS) {
            g_assert_cmpuint(u, ==, 1);
        } else {
            g_assert_cmpuint(u, ==, 0);
            g_assert_cmpuint(w, ==, !!cases[k].retry_ns);
            g_assert_cmpuint(nw, ==, !cases[k].retry_ns);
        }
        for (int i = 0; i < ARRAY_SIZE(other); i++) {
            femu_cause_sum(ret, "read", other[i], &w, &ns, &u);
            g_assert_cmpuint(w, ==, 0);
            g_assert_cmpuint(ns, ==, 0);
        }
    }
    qobject_unref(rsp);
    femu_rber_script(qts, "off");
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* io_causes outside the scope of the cause rules fails at realize */
void femu_test_io_causes_refused(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QTestState *qts = ((QFemu *)obj)->dev.bus->qts;
    const char *cases[][2] = {
        { "'femu_mode':1", "io_causes needs io_stages=on" },
        { "'femu_mode':2,'io_stages':true", "femu_mode=1" },
        { "'femu_mode':1,'io_stages':true,'namespace_modes':'bbssd,bbssd'",
          "namespace_modes" },
        { "'femu_mode':1,'io_stages':true,'ch_xfer_lat':1000",
          "channel bus phases" },
        { "'femu_mode':1,'io_stages':true,'pe_suspend':1",
          "pe_suspend or read_prio" },
        { "'femu_mode':1,'io_stages':true,'tplpbsy':1000", "tplpbsy" },
        { "'femu_mode':1,'io_stages':true,'pls_per_lun':2,'mp_program':1",
          "mp_program" },
        { "'femu_mode':1,'io_stages':true,'iu_pages':2", "iu_pages" },
        { "'femu_mode':1,'io_stages':true,'shared_ftl':true", "shared_ftl" },
    };
    QDict *rsp;

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'wcr','addr':'5','devsz_mb':16,"
            "'io_causes':true,%s}}", cases[i][0]);
        const char *desc;

        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i][0], desc);
        g_assert_nonnull(strstr(desc, cases[i][1]));
        qobject_unref(rsp);
    }
    /* io_causes_detail without io_causes fails at realize */
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'wcrd','addr':'5','devsz_mb':16,"
                    "'femu_mode':1,'io_stages':true,"
                    "'io_causes_detail':true}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"),
                            "io_causes_detail needs io_causes=on"));
    qobject_unref(rsp);
    qos_invalidate_command_line();
}

/*
 * io_causes_detail on 2 channels (LUN 0 and LUN 1): a 2-page read where
 * page 0 waits behind one program on LUN 0 (non-critical branch) and page 1
 * waits behind two queued programs on LUN 1 (critical branch). Verifies:
 *  - overlap-ns > 0 and not double-counted into sum-ns,
 *  - sum-ns + residual-ns == model-ns conservation on the band,
 *  - dependencies ring contains both critical and non-critical edges, and
 *    reset=true clears the ring.
 */
void femu_test_io_causes_detail(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16384);
    NvmeRwCmd rw = { 0 };
    uint64_t nsze;
    uint32_t lba_size;
    uint32_t lpp;
    QDict *rsp = NULL;
    QDict *ret = NULL;
    QListEntry *e;
    QListEntry *f;
    uint64_t crit_ns = 0;
    uint64_t over_ns = 0;
    uint64_t resid_ns = 0;
    uint64_t model_ns = 0;
    bool saw_crit_edge = false;
    bool saw_over_edge = false;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_identify_ns(&c, &nsze, &lba_size);
    lpp = 4096 / lba_size;
    qtest_memset(qts, buf, 0x3c, 16384);
    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));

    /*
     * Queue 3 single-page writes and 1 two-page read together:
     *  - LPN 0 -> ch 0 (1 program = 80 ms)
     *  - LPN 1 -> ch 1 (program 1 = 80 ms)
     *  - LPN 3 -> ch 1 (program 2 = 160 ms total on ch 1)
     *  - Read LPN 0..1 (2 pages): ch 0 waits ~80 ms (overlap), ch 1 waits
     *    ~160 ms (critical) + 10 ms read array service (residual).
     */
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(lpp - 1);
    rw.slba = cpu_to_le64(0 * lpp);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    rw.slba = cpu_to_le64(1 * lpp);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    rw.slba = cpu_to_le64(3 * lpp);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);

    rw.opcode = NVME_CMD_READ;
    rw.dptr.prp1 = cpu_to_le64(buf + 4096);
    rw.dptr.prp2 = cpu_to_le64(buf + 8192);
    rw.slba = cpu_to_le64(0);
    rw.nlb = cpu_to_le16(2 * lpp - 1);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);

    for (int i = 0; i < 4; i++) {
        g_assert_cmphex(femu_complete(&c, &c.io, NULL, NULL), ==,
                        NVME_SUCCESS);
    }

    for (int waited = 0; ; waited++) {
        qobject_unref(rsp);
        rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
        ret = qdict_get_qdict(rsp, "return");
        if (femu_cause_total(ret, "read") >= 1 &&
            femu_cause_total(ret, "write") >= 3) {
            break;
        }
        g_assert_cmpint(waited, <, FEMU_POLL_LIMIT_MS);
        g_usleep(1000);
    }

    QLIST_FOREACH_ENTRY(qdict_get_qlist(qdict_get_qdict(ret, "causes"),
                                        "read"), e) {
        QDict *bd = qobject_to(QDict, qlist_entry_obj(e));
        uint64_t band_sum = 0;

        resid_ns += qdict_get_int(bd, "residual-ns");
        model_ns += qdict_get_int(bd, "model-ns");
        QLIST_FOREACH_ENTRY(qdict_get_qlist(bd, "causes"), f) {
            QDict *cc = qobject_to(QDict, qlist_entry_obj(f));

            band_sum += qdict_get_int(cc, "sum-ns");
            if (!strcmp(qdict_get_str(cc, "cause"), "host-program")) {
                crit_ns += qdict_get_int(cc, "sum-ns");
                over_ns += qdict_get_int(cc, "overlap-ns");
            }
        }
        g_assert_cmpuint(band_sum + qdict_get_int(bd, "residual-ns"), ==,
                         qdict_get_int(bd, "model-ns"));
    }
    g_assert_cmpuint(crit_ns, >, 80000000);
    g_assert_cmpuint(over_ns, >, 10000000);
    g_assert_cmpuint(resid_ns, >=, 10000000);
    g_assert_cmpuint(crit_ns + resid_ns, ==, model_ns);

    g_assert_true(qdict_haskey(ret, "dependencies"));
    QLIST_FOREACH_ENTRY(qdict_get_qlist(ret, "dependencies"), e) {
        QDict *dep = qobject_to(QDict, qlist_entry_obj(e));

        if (qdict_get_bool(dep, "critical")) {
            saw_crit_edge = true;
        } else {
            saw_over_edge = true;
        }
    }
    g_assert_true(saw_crit_edge);
    g_assert_true(saw_over_edge);
    qobject_unref(rsp);

    /* reset=true clears the dependency ring as well */
    qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                            "'arguments':{'reset':true}}"));
    rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
    ret = qdict_get_qdict(rsp, "return");
    g_assert_true(qdict_haskey(ret, "dependencies"));
    g_assert_true(qlist_empty(qdict_get_qlist(ret, "dependencies")));
    qobject_unref(rsp);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * gc_thres_base. The devices have 64 lines of 32 pages (2 x 2 LUNs, 8 pages
 * a block). op_pcent=7 exposes 1914 pages, which fill 60 lines and leave 4
 * spare. x-gc-lines gives "base hi bg avail open": the forced and the
 * background levels the FTL applies, in free lines, the spare lines and the
 * open write pointers.
 *
 *   device                       expect           why
 *   op_pcent=7                   spare 1 2 4 1    5 % and 25 % of 4 lines
 *                                                 round to 0 and 1; the
 *                                                 floors are 1 and hi + 1
 *   op_pcent=7, raw              raw 3 16 4 1     5 % and 25 % of 64 lines
 *   devsz_mb=4                   raw 3 16 32 1    auto without op_pcent
 *   devsz_mb=4, spare            spare 1 8 32 1   25 % of 32 lines is 8
 *   op_pcent=11, hot_cold_sep    spare 2 3 6 2    two open pointers: hi 2
 *   op_pcent=10, hot_cold_sep    raw 3 16 5 2     5 spare lines, the spare
 *                                                 levels need 2 + 2 + 2:
 *                                                 auto keeps raw
 *   CSD, devsz_mb=4, op_pcent=7  spare 1 8 32 1   auto covers CSD; op_pcent
 *                                                 does not size a CSD
 *   CSD, devsz_mb=4              raw 3 16 32 1    auto without op_pcent
 */
void femu_test_gc_lines(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-gc-lines'}}");

    g_assert_true(qdict_haskey(rsp, "return"));
    g_test_message("x-gc-lines: %s", qdict_get_str(rsp, "return"));
    g_assert_cmpstr(qdict_get_str(rsp, "return"), ==, data);
    qobject_unref(rsp);
    qos_invalidate_command_line();
}

/*
 * auto with too little spare keeps the raw levels and says so once at
 * realize. @data is the x-gc-lines report; QEMU's stderr goes to
 * femu_csd_warn_log.
 */
void femu_test_gc_lines_warned(void *obj, void *data, QGuestAllocator *alloc)
{
    const char *needle = "gc_thres_base=auto kept the raw levels";
    g_autofree char *text = NULL;
    const char *p;
    int count = 0;

    femu_test_gc_lines(obj, data, alloc);
    g_assert_true(g_file_get_contents(femu_csd_warn_log, &text, NULL, NULL));
    for (p = strstr(text, needle); p; p = strstr(p + 1, needle)) {
        count++;
    }
    g_assert_cmpint(count, ==, 1);
    unlink(femu_csd_warn_log);
}

/*
 * gc_thres_base=spare keeps two spare lines for invalid pages beyond the
 * forced level and the open pointers. auto keeps the raw levels instead,
 * so the old rule decides. On the geometry above:
 *
 *   op_pcent  hot_cold_sep  base   avail  hi + open + 2  result
 *   6         off           spare  3      4              refused
 *   7         off           spare  4      4              accepted
 *   10        on            spare  5      6              refused
 *   11        on            spare  6      6              accepted
 *   10        on            raw    5      -              accepted (old rule)
 *   7         on            raw    4      -              refused (old rule)
 *   10        on            auto   5      6              accepted (old rule)
 *   6         off           auto   3      4              refused (old rule)
 *
 * The old rule accepts op_pcent=10 with hot_cold_sep: its forced level of
 * 3 lines and the two pointers leave no line for invalid pages. At
 * op_pcent=7 they take 5 lines and the namespace needs 60 of 64. At
 * op_pcent=6 the namespace needs 61 lines and the old rule keeps 4.
 */
void femu_test_gc_lines_refused(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        int op;
        const char *extra;
        const char *want;
    } cases[] = {
        { 6, ",'gc_thres_base':'spare'",
          "leaves 3 spare lines, and gc_thres_base=spare needs 4" },
        { 7, ",'gc_thres_base':'spare'", NULL },
        { 10, ",'hot_cold_sep':true,'gc_thres_base':'spare'",
          "leaves 5 spare lines, and gc_thres_base=spare needs 6" },
        { 11, ",'hot_cold_sep':true,'gc_thres_base':'spare'", NULL },
        { 10, ",'hot_cold_sep':true,'gc_thres_base':'raw'", NULL },
        { 7, ",'hot_cold_sep':true,'gc_thres_base':'raw'",
          "leaving garbage collection no room" },
        { 10, ",'hot_cold_sep':true", NULL },
        { 6, "", "leaving garbage collection no room" },
        { 7, ",'gc_thres_base':'free'",
          "gc_thres_base must be auto, raw or spare, got free" },
    };

    for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{'driver':'femu',"
            "'id':'gclr','addr':'5','femu_mode':1,'secsz':512,"
            "'secs_per_pg':8,'pgs_per_blk':8,'blks_per_pl':64,"
            "'pls_per_lun':1,'luns_per_ch':2,'nchs':2,'op_pcent':%d%s}}",
            cases[i].op, cases[i].extra);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

        if (cases[i].want) {
            const char *desc;

            g_assert_true(qdict_haskey(rsp, "error"));
            desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
            g_test_message("op_pcent=%d%s: %s", cases[i].op, cases[i].extra,
                           desc);
            g_assert_nonnull(strstr(desc, cases[i].want));
            qobject_unref(rsp);
            continue;
        }
        g_assert_true(qdict_haskey(rsp, "return"));
        qobject_unref(rsp);
        qpci_unplug_acpi_device_test(qts, "gclr", 5);
    }
}

/* host pages and GC copies so far, from C0h */
static void femu_gc_counts(FemuCtrlState *c, uint64_t log, uint64_t *host,
                           uint64_t *gc)
{
    QTestState *qts = c->pdev->bus->qts;

    g_assert_cmpint(FEMU_SC(femu_get_log(c, FEMU_LOG_FEMU_STATS, log, 512, 0)),
                    ==, NVME_SUCCESS);
    *host = qtest_readq(qts, log + 8);
    *gc = qtest_readq(qts, log + 16);
}

/*
 * The WAF of uniform random 4 KiB writes on op_pcent=7 (1914 pages, 60 of
 * the 64 lines). One sequential pass fills the namespace, 1914 random
 * writes age it, and C0h counts the next 1914. A line-level model of the
 * greedy FTL gives a WAF of 9.9 to 10.5 with the spare levels (hi 1, bg 2)
 * and 29.1 to 29.7 with the raw ones (hi 3, bg 16), over six seeds.
 *
 * @data: "spare" (expect 7 to 14) or "raw", the control (expect 22 or more)
 */
void femu_test_gc_spare_waf(void *obj, void *data, QGuestAllocator *alloc)
{
    const uint32_t pages = 1914;
    bool spare = !strcmp(data, "spare");
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 32 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t host0, gc0, host1, gc1;
    uint64_t mapped, lost, orphans;
    uint32_t seed = 11;
    double waf;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x47, 32 * 4096);
    for (uint32_t p = 0; p < pages; p += 32) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, p, MIN(32, pages - p),
                                                 buf, list)), ==,
                        NVME_SUCCESS);
    }
    for (int round = 0; round < 2; round++) {
        if (round) {
            femu_gc_counts(&c, log, &host0, &gc0);
        }
        for (uint32_t i = 0; i < pages; i++) {
            seed = seed * 1103515245 + 12345;
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (seed >> 8) % pages,
                                                     1, buf, list)), ==,
                            NVME_SUCCESS);
        }
    }
    femu_gc_counts(&c, log, &host1, &gc1);
    g_assert_cmpuint(host1 - host0, ==, pages);
    waf = (double)(host1 - host0 + gc1 - gc0) / (host1 - host0);
    g_test_message("gc-spare-waf %s: %" PRIu64 " host pages, %" PRIu64
                   " copies, WAF %.2f", (const char *)data, host1 - host0,
                   gc1 - gc0, waf);
    if (spare) {
        g_assert_cmpfloat(waf, >=, 7.0);
        g_assert_cmpfloat(waf, <=, 14.0);
    } else {
        g_assert_cmpfloat(waf, >=, 22.0);
    }
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, pages);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * hot_cold_sep at the smallest spare the spare levels accept: op_pcent=11
 * exposes 1845 pages and leaves 6 lines, with hi 2 for the data and the hot
 * pointer. A first write goes to the data pointer and an overwrite to the
 * hot one, and GC copies go to the data pointer. Half the writes go to the
 * first quarter of the namespace, half anywhere, so both classes take
 * overwrites and both pointers roll over many times. No write may fail for
 * want of a line, and every page must stay mapped.
 */
void femu_test_gc_spare_hotcold(void *obj, void *data, QGuestAllocator *alloc)
{
    const uint32_t pages = 1845;
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 32 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans, host, gc;
    uint32_t seed = 5;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3d, 32 * 4096);
    for (uint32_t p = 0; p < pages; p += 32) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, p, MIN(32, pages - p),
                                                 buf, list)), ==,
                        NVME_SUCCESS);
    }
    for (uint32_t i = 0; i < 3 * pages; i++) {
        uint32_t span = i & 1 ? pages : pages / 4;

        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (seed >> 8) % span, 1,
                                                 buf, list)), ==,
                        NVME_SUCCESS);
    }
    femu_gc_counts(&c, log, &host, &gc);
    g_test_message("gc-spare-hotcold: %" PRIu64 " host pages, %" PRIu64
                   " copies", host, gc);
    g_assert_cmpuint(gc, >, 0);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, pages);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * flush-lie. Pages 0 to 3 hold version 0 (0xa0 + page) on the media and
 * page 8 holds 0xc8. Pages 0, 2 and 3 get version 1 (0xb0 + page) in the
 * buffer, and the 2nd Flush lies on device lf: B3 in its apply record.
 * Page 1 gets version 1 after the lie. The cut rolls back all four
 * pages, and x-fault-lie-lost counts only the three the lie covered.
 * Device lc runs the same commands with a line that never selects: its
 * Flush keeps pages 0, 2 and 3. Then on lf a 3rd Flush lies over one
 * page and a 4th writes it back, so the next cut loses nothing; a 5th
 * Flush finds the buffer empty and has no effect, reason durable.
 *
 * Planted defects and the check that fails:
 *   the lie marks only some buffered pages   B3; x-fault-lie-lost 3
 *   a page written after the lie is marked   x-fault-lie-lost 3, not 4
 *   the lie still writes the buffer back     the reads after the cut
 *   a write-back keeps the page marked       x-fault-lie-lost stays 3
 */
void femu_test_fsched_flush_lie(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-lie-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "lf", 5, FEMU_LIE_PL,
          "@flush#2 flush-lie\n@flush#3 flush-lie\n@flush#5 flush-lie\n" },
        { "lc", 6, FEMU_LIE_PL, "@flush#9 flush-lie\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool lie = i == 0;
        uint16_t cid[3];

        for (int p = 0; p < 4; p++) {
            femu_lie_page(c, buf, p, 0xa0 + p, false);
        }
        femu_lie_page(c, buf, 8, 0xc8, false);
        femu_power_flush(c, 1);
        femu_lie_page(c, buf, 0, 0xb0, false);
        femu_lie_page(c, buf, 2, 0xb2, false);
        femu_lie_page(c, buf, 3, 0xb3, false);
        cid[0] = c->cid;
        femu_power_flush(c, 1);
        femu_lie_page(c, buf, 1, 0xb1, false);
        if (lie) {
            g_autofree char *want = g_strdup_printf(
                "1<0 l1 m2 flush-lie select selected c%u o0 f0 0+0; "
                "2<1 l1 m2 flush-lie apply done c%u o0 f0 0+0 B3",
                cid[0], cid[0]);

            femu_lie_want(qts, d[i].id, want);
        } else {
            femu_lie_want(qts, d[i].id, "");
        }
        /* the lie marks; only a cut that rolls a page back counts it */
        g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-lie-lost"),
                        ==, 0);
        femu_lie_cut(&d[i]);
        for (int p = 0; p < 4; p++) {
            femu_lie_page_is(c, buf, p,
                             lie || p == 1 ? 0xa0 + p : 0xb0 + p);
        }
        femu_lie_page_is(c, buf, 8, 0xc8);
        g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-lie-lost"),
                        ==, lie ? 3 : 0);

        /* a lie, then a real Flush: the page reaches the media */
        femu_lie_page(c, buf, 0, 0xd0, false);
        cid[1] = c->cid;
        femu_power_flush(c, 1);
        femu_power_flush(c, 1);
        cid[2] = c->cid;
        femu_power_flush(c, 1);
        if (lie) {
            g_autofree char *want = g_strdup_printf(
                "1<0 l1 m2 flush-lie select selected c%u o0 f0 0+0; "
                "2<1 l1 m2 flush-lie apply done c%u o0 f0 0+0 B3; "
                "3<0 l0 m0 power-loss apply done c0 o0 f0 0+0 @qmp; "
                "4<3 l0 m0 power-loss evidence done c0 o0 f0 0+0 @qmp; "
                "5<0 l2 m3 flush-lie select selected c%u o0 f0 0+0; "
                "6<5 l2 m3 flush-lie apply done c%u o0 f0 0+0 B1; "
                "7<0 l3 m5 flush-lie select selected c%u o0 f0 0+0; "
                "8<7 l3 m5 flush-lie apply no-effect/durable c%u o0 f0 0+0",
                cid[0], cid[0], cid[1], cid[1], cid[2], cid[2]);

            femu_lie_want(qts, d[i].id, want);
        }
        femu_lie_cut(&d[i]);
        femu_lie_page_is(c, buf, 0, 0xd0);
        g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-lie-lost"),
                        ==, lie ? 3 : 0);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}

/*
 * fua-lie. Pages 0 to 3 hold version 0 (0xa0 + page) on the media.
 * Pages 0 and 2 get version 1 (0xb0 + page) in the buffer, then a FUA
 * Write of version 1 to page 1 lies on device uf, and page 3 gets
 * version 1 after it. The lie takes the buffered path, so the cut gives
 * page 1 its version 0 back, and x-fault-lie-lost counts that page
 * only. Device uc matches no FUA Write of these blocks and keeps page 1.
 * Eligibility uses the original command: on the same FUA Write, wb-fail
 * loses its group to the lie, and a later @fua line still matches. A
 * FUA Write whose data transfer fails gets the reason cmd-failed.
 *
 * Planted defects and the check that fails:
 *   the lie marks every buffered page        L1; x-fault-lie-lost 1, not 3
 *   end_lpn one past the write (page 2)      x-fault-lie-lost 1, not 2
 *   start_lpn one before the write (page 0)  x-fault-lie-lost 1, not 2
 *   a page written after the lie is marked   x-fault-lie-lost 1, not 2
 *   the write still goes to the media        page 1 reads 0xb1 on uf
 */
void femu_test_fsched_fua_lie(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-lie-XXXXXX", NULL);
    FemuLieDev d[] = {
        { "uf", 5, FEMU_LIE_PL,
          "@fua,lba=8-15#1 fua-lie\n@write,lba=8-15#2 wb-fail\n"
          "@fua#1 delay ms=1\n@fua,lba=32-39#1 fua-lie\n" },
        { "uc", 6, FEMU_LIE_PL, "@fua,lba=64-71#1 fua-lie\n" },
    };
    QOSState *qs = femu_lie_boot(dir, d, ARRAY_SIZE(d));
    QTestState *qts = qs->qts;
    uint64_t buf = guest_alloc(&qs->alloc, 4096);

    for (int i = 0; i < ARRAY_SIZE(d); i++) {
        FemuCtrlState *c = &d[i].c;
        bool lie = i == 0;
        NvmeRwCmd rw = { .opcode = NVME_CMD_WRITE, .nsid = cpu_to_le32(1),
                         .slba = cpu_to_le64(32), .nlb = cpu_to_le16(7),
                         .control = cpu_to_le16(NVME_RW_FUA),
                         .dptr.prp1 = cpu_to_le64(0xfed00000) };
        uint16_t cid[2];

        for (int p = 0; p < 4; p++) {
            femu_lie_page(c, buf, p, 0xa0 + p, false);
        }
        femu_power_flush(c, 1);
        femu_lie_page(c, buf, 0, 0xb0, false);
        femu_lie_page(c, buf, 2, 0xb2, false);
        cid[0] = c->cid;
        femu_lie_page(c, buf, 1, 0xb1, true);
        femu_lie_page(c, buf, 3, 0xb3, false);
        cid[1] = c->cid;
        g_assert_cmphex(femu_io(c, (NvmeCmd *)&rw), ==,
                        NVME_DATA_TRAS_ERROR);
        if (lie) {
            g_autofree char *want = g_strdup_printf(
                "1<0 l1 m1 fua-lie select selected c%u o1 f1 8+8; "
                "2<0 l2 m2 wb-fail select superseded c%u o1 f1 8+8; "
                "3<0 l3 m1 delay select selected c%u o1 f1 8+8; "
                "4<3 l3 m1 delay apply done c%u o1 f1 8+8; "
                "5<1 l1 m1 fua-lie apply done c%u o1 f1 8+8 L1; "
                "6<0 l4 m1 fua-lie select selected c%u o1 f1 32+8; "
                "7<6 l4 m1 fua-lie apply no-effect/cmd-failed c%u o1 f1 "
                "32+8", cid[0], cid[0], cid[0], cid[0], cid[0], cid[1],
                cid[1]);

            femu_lie_want(qts, d[i].id, want);
        } else {
            femu_lie_want(qts, d[i].id, "");
        }
        g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-lie-lost"),
                        ==, 0);
        femu_lie_cut(&d[i]);
        for (int p = 0; p < 4; p++) {
            femu_lie_page_is(c, buf, p,
                             p == 1 && !lie ? 0xb1 : 0xa0 + p);
        }
        g_assert_cmpint(femu_g1_qom_get(qts, d[i].id, "x-fault-lie-lost"),
                        ==, lie);
    }
    femu_lie_end(qs, dir, d, ARRAY_SIZE(d));
}
