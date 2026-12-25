/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

/*
 * Die parity, one plane. On two dies ("waf") every stripe is two pages and
 * takes one parity program: a fill of distinct pages reads WAF 1.5 in log
 * C0h and in query-femu, with 32 parity programs for 64 pages. On three
 * dies with die 1 failed ("degraded"), 100 ms reads and a 50 ms XOR time,
 * a read on die 1 reads dies 0 and 2 at once: 150 ms, below the 250 ms a
 * serial pair would take, and one degraded read. A read on die 0 is not.
 */
void femu_test_die_parity(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool degraded = g_str_equal(data, "degraded");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t parity, nread;
    double waf;
    int64_t t0, us;
    int pages = degraded ? 3 : 64;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 4096);
    for (int i = 0; i < pages; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    if (!degraded) {
        g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                             512, 0)), ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readl(qts, buf), ==, 1500);
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(parity, ==, 32);
        g_assert_cmpuint(nread, ==, 0);
        g_assert_cmpfloat(waf, ==, 1.5);
    } else {
        /* LBA page 1 went to channel 1, die 1 */
        t0 = g_get_monotonic_time();
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 8, buf)), ==,
                        NVME_SUCCESS);
        us = g_get_monotonic_time() - t0;
        g_test_message("die_parity: failed-die read %" PRId64 " us", us);
        g_assert_cmpint(us, >=, 150000);
        g_assert_cmpint(us, <, 230000);
        t0 = g_get_monotonic_time();
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
        us = g_get_monotonic_time() - t0;
        g_test_message("die_parity: healthy read %" PRId64 " us", us);
        g_assert_cmpint(us, <, 140000);
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(parity, ==, 1);
        g_assert_cmpuint(nread, ==, 1);
    }
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* exactly @nfull lines are full: @vpc valid pages, no invalid one */
static void femu_rain_full_lines(QTestState *qts, uint64_t vpc, int nfull)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "'kind':'lines','limit':4096", &rsp);
    QDict *cnt = qdict_get_qdict(ns, "line-counts");
    QList *lines = qdict_get_qlist(ns, "lines");
    QListEntry *e;
    int full = 0;

    g_assert_cmpuint(qdict_get_int(cnt, "full"), ==, nfull);
    QLIST_FOREACH_ENTRY(lines, e) {
        QDict *l = qobject_to(QDict, qlist_entry_obj(e));

        if (!strcmp(qdict_get_str(l, "state"), "full")) {
            g_assert_cmpuint(qdict_get_int(l, "vpc"), ==, vpc);
            g_assert_cmpuint(qdict_get_int(l, "ipc"), ==, 0);
            full++;
        }
    }
    g_assert_cmpint(full, ==, nfull);
    qobject_unref(rsp);
}

/*
 * rain_parity on 4 dies (2 channels, 2 LUNs), 8-page blocks. @data names
 * the case:
 *   "line":  one plane. One line holds 24 data pages: 32 pages less one
 *            parity page per row. 24 writes fill it with no write left
 *            over, map no page on a parity member (x-ftl-check counts that
 *            as lost), and book 8 parity programs: WAF 32 / 24.
 *   "pf":    the same with two planes and plane_first: 48 data pages,
 *            16 parity programs.
 *   "gc":    one plane, 16 lines: 2048 random writes over 256 pages make
 *            collection move pages; the mapping stays clean and every
 *            page reads its last pattern.
 *   "seal":  pd_open_read_limit=4. Two pages in row 0, four reads of
 *            page 0, then one write: the FTL seals the open line, which
 *            books the parity of row 0 (two of three data pages), and
 *            rewrites the two pages with the new one into a fresh row 0,
 *            which books it again: 2 parity programs.
 *   "seal2": the same on two planes with plane_first: the two pages
 *            open rows 0 and 1, the seal books both (2), and the three
 *            rewritten pages fill no row: 2 in all.
 *   "seal5": five pages fill row 0 (1) and leave row 1 with two; the seal
 *            books row 1 only (2), and the six rewritten pages fill both
 *            rows of the fresh line (4).
 *
 *          t0  t1  t2  t3          t = lun * nchs + ch
 *   row 0:  D   D   D   P
 *   row 1:  D   D   P   D
 */
void femu_test_rain(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans;
    uint64_t parity, nread;
    double waf;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    if (g_str_equal(mode, "line") || g_str_equal(mode, "pf")) {
        int pages = g_str_equal(mode, "pf") ? 48 : 24;

        qtest_memset(qts, buf, 0x3c, 4096);
        for (int i = 0; i < pages; i++) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)),
                            ==, NVME_SUCCESS);
        }
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, pages);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(parity, ==, pages / 3);
        g_assert_cmpfloat(waf, >, 1.32);
        g_assert_cmpfloat(waf, <, 1.34);
        /* the last data page closed the line: full, and no longer open */
        femu_rain_full_lines(qts, pages, 1);
    } else if (g_str_equal(mode, "gc")) {
        uint8_t last[256] = { 0 };
        uint32_t x = 12345;

        for (int i = 0; i < 2048; i++) {
            int lba;

            x = x * 1103515245u + 12345u;
            lba = (x >> 8) % 256;
            last[lba] = (uint8_t)(i | 1);
            qtest_memset(qts, buf, last[lba], 4096);
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lba * 8,
                                            buf)), ==, NVME_SUCCESS);
        }
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, 256);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
        for (int lba = 0; lba < 256; lba++) {
            if (!last[lba]) {
                continue;
            }
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, lba * 8,
                                            buf)), ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, buf), ==, last[lba]);
        }
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_test_message("rain gc: %" PRIu64 " parity programs, WAF %.3f",
                       parity, waf);
        g_assert_cmpfloat(waf, >, 4.0 / 3.0);
    } else {
        /* seal: 2 pages, 1 plane; seal2: 2 pages, seal5: 5, two planes */
        int n = g_str_equal(mode, "seal5") ? 5 : 2;
        uint64_t want = g_str_equal(mode, "seal5") ? 4 : 2;
        uint64_t before = g_str_equal(mode, "seal5") ? 1 : 0;

        qtest_memset(qts, buf, 0x7e, 4096);
        for (int i = 0; i < n; i++) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)),
                            ==, NVME_SUCCESS);
        }
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(parity, ==, before);
        for (int i = 0; i < 4; i++) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                            NVME_SUCCESS);
        }
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, n * 8, buf)), ==,
                        NVME_SUCCESS);
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(parity, ==, want);
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, n + 1);
        g_assert_cmpuint(lost, ==, 0);
    }
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* SMART Critical Warning bit 2 (reliability degraded) */
static bool femu_rain_degraded(FemuCtrlState *c, uint64_t buf)
{
    g_assert_cmpint(FEMU_SC(femu_get_log(c, NVME_LOG_SMART_INFO, buf, 512,
                                         0)), ==, NVME_SUCCESS);
    return qtest_readb(c->pdev->bus->qts, buf) & 0x04;
}

/*
 * rain_parity with one failed die, 4 dies (2 channels, 2 LUNs), one
 * plane, 8-page blocks. Die numbers are ch * luns_per_ch + lun; in
 * pointer order t = lun * 2 + ch, die 0 is t0, die 1 is t2, die 3 is t3.
 *   "start":   failed_die=1. Every line leaves t2 out: 3 members, 16 data
 *              pages a line. 16 writes fill one line, none on t2
 *              (x-ftl-check counts data there as lost), 8 parity programs.
 *   "first":   failed_die=0 (t0): each line starts on t1. 32 writes fill
 *              two lines across the rollover: 16 parity programs.
 *   "run":     12 writes fill rows 0 to 3 (4 parity); die 1 fails, which
 *              sets SMART Critical Warning bit 2; a read
 *              of LBA page 2 (on t2) is one degraded read; 16 writes fill
 *              a line without t2 (8 more). A second die cannot fail, and
 *              the refusal changes nothing; the same die is a no-op.
 *   "partial": 13 writes: rows 0 to 3, and t0 of row 4. Die 0 fails; the
 *              close books row 4's parity on t3 (5 in all). A read of page
 *              12 (t0, row 4) reads only that parity page; a read of page
 *              0 (t0, row 0) reads t1, t2 and t3.
 *   "refuse":  gc_thres_pcent_high=100 keeps no lines for forced GC, so
 *              a failure could stall it: x-rain-fail fails, and 24 writes
 *              still fill one line of all four dies.
 *
 *            t0 t1 t2 t3              t0 t1 t2 t3
 *   row 0:    D  D  D  P   -->        D  D  x  P     (die 1 failed)
 *   row 1:    D  D  P  D              D  P  x  D
 */
void femu_test_rain_fail(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans;
    uint64_t parity, nread, r0;
    uint32_t result = 0;
    uint16_t want = 0;
    uint16_t cid = 0;
    int pages = 16;
    int nfull = 1;
    int vpc = 16;
    double waf;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x4d, 4096);
    /*
     * A die failed from the start: enabling the reliability event later
     * sends it at once (Base 2.3, 5.2.26.1.5). With "run" the event is on
     * before the failure, and the failure completes the request.
     */
    if (g_str_equal(mode, "start") || g_str_equal(mode, "run")) {
        want = femu_aer(&c);
        g_assert_cmpint(FEMU_SC(femu_set_feature(&c,
                                                 NVME_ASYNCHRONOUS_EVENT_CONF,
                                                 false, 0, 0x04, NULL)), ==,
                        NVME_SUCCESS);
    }
    if (g_str_equal(mode, "start")) {
        g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &result), ==,
                        NVME_SUCCESS);
        g_assert_cmpint(cid, ==, want);
        g_assert_cmphex(result & 0xffffff, ==, 0x020001);
    }
    if (g_str_equal(mode, "first")) {
        pages = 32;
        nfull = 2;
    } else if (g_str_equal(mode, "run")) {
        pages = 12;
    } else if (g_str_equal(mode, "partial")) {
        pages = 13;
    } else if (g_str_equal(mode, "refuse")) {
        g_assert_false(femu_rain_fail(qts, 1));
        pages = 24;
        vpc = 24;
    }
    for (int i = 0; i < pages; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_parity_counters(qts, &parity, &nread, &waf);
    if (g_str_equal(mode, "run")) {
        g_assert_cmpuint(parity, ==, 4);
        g_assert_false(femu_rain_degraded(&c, buf));
        g_assert_true(femu_rain_fail(qts, 1));
        g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &result), ==,
                        NVME_SUCCESS);
        g_assert_cmpint(cid, ==, want);
        g_assert_cmphex(result & 0xffffff, ==, 0x020001);
        g_assert_true(femu_rain_degraded(&c, buf));
        g_assert_true(femu_rain_fail(qts, 1));
        g_assert_false(femu_rain_fail(qts, 3));
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(parity, ==, 4);
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 2 * 8, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, buf), ==, 0x4d);
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(nread, ==, 1);
        for (int i = 0; i < 16; i++) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                            (pages + i) * 8, buf)), ==,
                            NVME_SUCCESS);
        }
        pages += 16;
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(parity, ==, 12);
    } else if (g_str_equal(mode, "partial")) {
        g_assert_true(femu_rain_fail(qts, 0));
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(parity, ==, 5);
        r0 = femu_rain_trace(qts, 6);
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 12 * 8, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(femu_rain_trace(qts, 6) - r0, ==, 1);
        r0 = femu_rain_trace(qts, 6);
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(femu_rain_trace(qts, 6) - r0, ==, 3);
        femu_parity_counters(qts, &parity, &nread, &waf);
        g_assert_cmpuint(nread, ==, 2);
        nfull = 0;
    } else {
        g_assert_cmpuint(parity, ==, pages / (vpc == 24 ? 3 : 2));
        /* a die failed from the start reads as degraded at once */
        g_assert_true(femu_rain_degraded(&c, buf) == (vpc == 16));
    }
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, pages);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_rain_full_lines(qts, vpc, nfull);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* the erase counts of die @die (ch * luns_per_ch + lun), summed */
static uint64_t femu_die_erases(QTestState *qts, int die, int luns_per_ch)
{
    uint64_t sum = 0;
    uint32_t offset = 0;
    bool more = true;

    while (more) {
        g_autofree char *args = g_strdup_printf(
            "'kind':'blocks','offset':%u,'limit':4096", offset);
        QDict *rsp;
        QDict *ns = femu_query_ns(qts, args, &rsp);
        QListEntry *e;

        QLIST_FOREACH_ENTRY(qdict_get_qlist(ns, "blocks"), e) {
            QDict *b = qobject_to(QDict, qlist_entry_obj(e));

            if (qdict_get_int(b, "channel") * luns_per_ch +
                qdict_get_int(b, "lun") == die) {
                sum += qdict_get_int(b, "erase-count");
            }
        }
        more = qdict_haskey(ns, "next-offset");
        if (more) {
            offset = qdict_get_int(ns, "next-offset");
        }
        qobject_unref(rsp);
    }
    return sum;
}

/*
 * rain_parity with or without the wear model: die 1 of 2 x 2 fails after
 * the fill. A failed die takes no erase, so its erase counts stay; the
 * live dies erase. With wear (blk_pe_limit), blocks wear out on the live
 * dies only, and no data is lost. The C0h counters and the spare are
 * printed for the record.
 */
void femu_test_rain_wear(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t mapped, lost, orphans;
    uint64_t d1, e0, e2, e3;
    uint32_t seed = 1;
    uint8_t page[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);
    for (int i = 0; i < 256; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, i, 64, buf, list,
                                                        -1)), ==,
                        NVME_SUCCESS);
    }
    g_assert_true(femu_rain_fail(qts, 1));
    d1 = femu_die_erases(qts, 1, 2);
    e0 = femu_die_erases(qts, 0, 2);
    e2 = femu_die_erases(qts, 2, 2);
    e3 = femu_die_erases(qts, 3, 2);
    for (int i = 0; i < 600; i++) {
        uint32_t npages = i % 4 == 3 ? 64 : 1;

        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, (seed >> 8) %
                                                        (256 - npages + 1),
                                                        npages, buf, list,
                                                        -1)), ==,
                        NVME_SUCCESS);
    }

    g_assert_cmpuint(femu_die_erases(qts, 1, 2), ==, d1);
    g_assert_cmpuint(femu_die_erases(qts, 0, 2), >, e0);
    g_assert_cmpuint(femu_die_erases(qts, 2, 2), >, e2);
    g_assert_cmpuint(femu_die_erases(qts, 3, 2), >, e3);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_test_message("overworn %" PRIu64 " grown bad %" PRIu64 " retired lines %"
                   PRIu64, ldq_le_p(page + 112), ldq_le_p(page + 120),
                   ldq_le_p(page + 128));
    if (data) {
        g_assert_cmpuint(ldq_le_p(page + 120), >, 0);
    }
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_test_message("available spare %u percentage used %u", page[3], page[5]);
    g_assert_cmpuint(page[3], <=, 100);

    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 256);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Fixture W: 2 x 2 dies, 64 lines, a 1 MiB namespace, wear EOL. One die
 * failure and no retirement: the wear floor goes 27 --> 32, so the wear
 * spare is 29 of 34 lines (85); the RAIN spare is 56. SMART reports the
 * minimum, and the media stays writable.
 *
 *   spare = min(wear 85, RAIN 56) = 56
 */
void femu_test_rain_wear_spare(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t log = guest_alloc(alloc, 512);
    uint8_t page[512];

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_test_message("available spare before the failure %u", page[3]);
    g_assert_true(femu_rain_fail(qts, 1));
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_assert_cmpuint(page[3], ==, 56);
    g_assert_cmpuint(page[0] & NVME_SMART_MEDIA_READ_ONLY, ==, 0);
    guest_free(alloc, log);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Fixture W with blk_pe_limit=20 (spread 50, so lines retire one by one)
 * and wear EOL: die 1 fails after the fill,
 * then one-page writes wear the 3 live dies out. The media goes read-only
 * with the spare at 0, writes fail with Write to RO, and no data is lost.
 *
 *   fill --> fail die 1 --> writes ... --> Write to RO
 *   then: SMART read-only bit, spare 0, 256 pages mapped, none lost
 */
void femu_test_rain_wear_eol(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t mapped, lost, orphans;
    uint32_t seed = 7;
    uint16_t st = NVME_SUCCESS;
    uint8_t page[512];
    uint64_t r = 0;
    int seen = 0;
    int n;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 64 * 4096);
    /* mdts=4: 16 pages a write at most */
    for (int i = 0; i < 256; i += 16) {
        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, i, 16, buf, list,
                                                        -1)), ==,
                        NVME_SUCCESS);
    }
    g_assert_true(femu_rain_fail(qts, 1));
    for (n = 0; n < 200000 && st == NVME_SUCCESS; n++) {
        seed = seed * 1103515245 + 12345;
        st = FEMU_SC(femu_write_pages_placed(&c, (seed >> 8) % 256, 1, buf,
                                             list, -1));
        /*
         * The wear spare against the room at start (34 lines), with 29
         * after the failure: 27 retired --> 2/34 = 5, 28 --> 1/34 = 2.
         * The RAIN spare is higher there, so SMART shows the wear part.
         */
        /* every 8th write, then every write from 26 retired lines */
        if (st == NVME_SUCCESS && (n % 8 == 0 || r >= 26)) {
            uint64_t was = r;

            r = femu_c0h_field(&c, log, 128);
            if (r != was && r >= 26) {
                g_test_message("write %d: %" PRIu64 " retired lines", n, r);
            }

            if (r == 27 || r == 28) {
                g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO,
                                                     log, sizeof(page), 0)),
                                ==, NVME_SUCCESS);
                qtest_memread(qts, log, page, sizeof(page));
                g_assert_cmpuint(page[3], ==, r == 27 ? 5 : 2);
                seen++;
            }
        }
    }
    g_assert_cmphex(st, ==, NVME_WRITE_TO_RO);
    g_assert_cmpint(seen, >, 0);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_test_message("read-only after %d writes: overworn %" PRIu64
                   " grown bad %" PRIu64 " retired lines %" PRIu64, n,
                   ldq_le_p(page + 112), ldq_le_p(page + 120),
                   ldq_le_p(page + 128));
    /*
     * Floor 32, room 34 at start, 29 after the failure: retirement 29
     * leaves a wear spare of 0, so read-only comes with it, not later.
     */
    g_assert_cmpuint(ldq_le_p(page + 128), ==, 29);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_assert_cmphex(page[0] & NVME_SMART_MEDIA_READ_ONLY, ==,
                    NVME_SMART_MEDIA_READ_ONLY);
    g_assert_cmpuint(page[3], ==, 0);

    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 256);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * rain_parity, 3 dies, FIFO GC, 40 lines, forced reserve 2. Old lines hold
 * 16 data pages, lines after die 1 fails hold 8. Lines 0 to 2 are the
 * first FIFO victims with 15 live pages each, 32 empty victims follow,
 * line 35 is full, line 36 is open with 3 pages, 3 lines are free.
 *
 *   victim 0 (15) fits, victim 1 (15) fits, victim 2 (15) does not:
 *   it goes back and an empty victim goes first, then 2 fits
 *
 * Without that, the write after the failure fails: victim 2 keeps the
 * head of the FIFO queue with no room left.
 */
void femu_test_rain_fifo_fit(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans;
    uint64_t gc0, er0;
    uint8_t last[65] = { 0 };
    int op = 0;
    QDict *rsp;
    QDict *ns;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (int k = 0; k < 1 + 33 + 1; k++) {
        int lo = k == 0 ? 0 : 48;
        int hi = k == 0 ? 48 : 64;

        for (int lpn = lo; lpn < hi; lpn++) {
            if (k == 34 && lpn > 50) {
                break;
            }
            /* the last pass overwrites 15, 31 and 47 */
            int l = k == 34 ? 15 + 16 * (lpn - 48) : lpn;

            last[l] = (uint8_t)(++op | 1);
            qtest_memset(qts, buf, last[l], 4096);
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, l * 8, buf)),
                            ==, NVME_SUCCESS);
        }
    }
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 64);
    g_assert_cmpuint(femu_rain_trace(qts, 4), ==, 0);
    gc0 = femu_rain_trace(qts, 4);
    er0 = femu_rain_trace(qts, 5);

    g_assert_true(femu_rain_fail(qts, 1));
    last[64] = 0x5b;
    qtest_memset(qts, buf, last[64], 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 64 * 8, buf)), ==,
                    NVME_SUCCESS);

    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 65);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    g_assert_cmpuint(femu_rain_trace(qts, 4) - gc0, ==, 45);
    /* a failed die takes no erase: 2 live dies, not 3 */
    g_assert_cmpuint(femu_rain_trace(qts, 5) - er0, ==, 12);
    ns = femu_query_ns(qts, "'kind':'lines','limit':4096", &rsp);
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(ns, "line-counts"),
                                   "free"), ==, 3);
    qobject_unref(rsp);
    for (int l = 0; l <= 64; l++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l * 8, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, buf), ==, last[l]);
    }
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * rain_parity with rain_rebuild, 4 dies (2 channels, 2 LUNs), one plane,
 * 8-page blocks: lines hold 24 data pages, 16 after one failure, 8 after
 * two.
 *
 *   40 pages: one full old line, one open --fail die 1 (t2)--> 2 old lines
 *   a second failure now could lose data: refused
 *   unrelated writes, one old line each: 40 pages moved, 0 old lines left
 *   fail die 0 (t0): accepted; the 40 pages read back at once, those on
 *   t0 through their stripes (degraded reads)
 *   the second rebuild moves the epoch 1 lines to S = 2 lines
 *   16 writes at S = 2: one parity each
 *   a third failure would leave one member: refused
 */
void femu_test_rain_rebuild(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans;
    uint64_t nfail, left, moved;
    uint64_t parity, nread, p0, d0;
    uint32_t result = 0;
    uint16_t want = 0;
    uint16_t cid = 0;
    uint8_t cw;
    double waf;
    int w2 = 0;
    int w = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (int l = 0; l < 40; l++) {
        qtest_memset(qts, buf, 0x80 | l, 4096);
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, l * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    g_assert_true(femu_rain_fail(qts, 1));
    /*
     * 45 lines past the GC reserve and the open line, 256 pages taken:
     * spare (45 * 8 * 2 - 256) / (45 * 8 * 3 - 256) = 56 %
     */
    g_assert_cmpuint(femu_rain_spare(&c, buf, &cw), ==, 56);
    g_assert_cmphex(cw & 0x05, ==, 0x04);
    femu_rain_check(qts, &nfail, &left, &moved);
    g_assert_cmpuint(nfail, ==, 1);
    g_assert_cmpuint(left, ==, 2);
    g_assert_cmpuint(moved, ==, 0);
    g_assert_false(femu_rain_fail(qts, 0));

    qtest_memset(qts, buf, 0x11, 4096);
    while (left && w < 20) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, (100 + w) * 8,
                                        buf)), ==, NVME_SUCCESS);
        w++;
        femu_rain_check(qts, &nfail, &left, &moved);
    }
    g_assert_cmpuint(left, ==, 0);
    g_assert_cmpuint(moved, ==, 40);
    g_assert_cmpint(w, <=, 2);
    /* query-femu reports the same */
    {
        QDict *rsp;
        QDict *ns = femu_query_ns(qts, "", &rsp);
        QDict *ctr = qdict_get_qdict(ns, "counters");

        g_assert_cmpuint(qdict_get_int(ctr, "failed-dies"), ==, 1);
        g_assert_cmpuint(qdict_get_int(ctr, "rebuild-lines-left"), ==, 0);
        g_assert_cmpuint(qdict_get_int(ctr, "rebuild-pages"), ==, 40);
        qobject_unref(rsp);
    }

    /* the spare event is on: the second failure crosses the threshold */
    want = femu_aer(&c);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c,
                                             NVME_ASYNCHRONOUS_EVENT_CONF,
                                             false, 0, 0x01, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_true(femu_rain_fail(qts, 0));
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &result), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(result & 0xffffff, ==, 0x020201);
    /* (45 * 8 - 256) / 824 = 12 %, below the threshold of 20: bit 0 */
    g_assert_cmpuint(femu_rain_spare(&c, buf, &cw), ==, 12);
    g_assert_cmphex(cw & 0x05, ==, 0x05);
    /* before any write: the pages now on t0 read through their stripes */
    femu_parity_counters(qts, &p0, &d0, &waf);
    for (int l = 0; l < 40; l++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l * 8, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, buf), ==, 0x80 | l);
    }
    femu_parity_counters(qts, &parity, &nread, &waf);
    g_assert_cmpuint(nread, >, d0);

    /* the second rebuild: the epoch 1 lines move to S = 2 lines */
    femu_rain_check(qts, &nfail, &left, &moved);
    g_assert_cmpuint(nfail, ==, 2);
    g_assert_cmpuint(left, >, 0);
    while (left && w2 < 20) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, (230 + w2) * 8,
                                        buf)), ==, NVME_SUCCESS);
        w2++;
        femu_rain_check(qts, &nfail, &left, &moved);
    }
    g_assert_cmpuint(left, ==, 0);

    /* at S = 2 a row is one data page and its parity */
    femu_parity_counters(qts, &p0, &nread, &waf);
    for (int i = 0; i < 16; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, (200 + i) * 8,
                                        buf)), ==, NVME_SUCCESS);
    }
    femu_parity_counters(qts, &parity, &nread, &waf);
    g_assert_cmpuint(parity - p0, ==, 16);
    g_assert_false(femu_rain_fail(qts, 3));

    for (int l = 0; l < 40; l++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, l * 8, buf)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, buf), ==, 0x80 | l);
    }
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 40 + w + w2 + 16);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* Get Features 0Dh into @buf: Dword 0 (EHM) and the attributes */
static uint32_t femu_hmb_get(FemuCtrlState *c, uint64_t buf)
{
    NvmeCmd cmd = { 0 };
    uint32_t res = 0xdead;

    cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
    cmd.cdw10 = cpu_to_le32(0x0d);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    g_assert_cmphex(FEMU_SC(femu_admin_result(c, &cmd, &res)), ==,
                    NVME_SUCCESS);
    return res;
}

/*
 * Host Memory Buffer (hmb_mb=1, DFTL with a one-page mapping cache, 50 ms
 * page reads, 1 ms HMB lookups). Identify asks for 256 pages. Without the
 * HMB a read whose translation page is not cached reads it first (100 ms
 * or more); with the HMB enabled the same read takes the 1 ms lookup and
 * the data read only. Set Features checks the descriptors, refuses a
 * second enable, and Get Features and a reset report the state.
 */
void femu_test_hmb(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t mem = guest_alloc(alloc, 2u << 20);
    uint64_t base = QEMU_ALIGN_UP(mem, 4096);
    uint32_t res = 0;
    int64_t us;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 272), ==, 256);    /* HMPRE */
    g_assert_cmpuint(qtest_readl(qts, buf + 276), ==, 256);    /* HMMIN */

    qtest_memset(qts, buf, 0x3c, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 2048 * 8, buf)), ==,
                    NVME_SUCCESS);
    /* the cache holds the translation page of 2048: page 0 misses */
    us = femu_timed_read(&c, 0, buf);
    g_test_message("hmb off: read %" PRId64 " us", us);
    g_assert_cmpint(us, >=, 100000);

    /* 128 pages, matching HSIZE but short of HMMIN, are refused */
    qtest_memset(qts, list, 0, 32);
    qtest_writeq(qts, list, base);
    qtest_writel(qts, list + 8, 128);
    g_assert_cmphex(femu_hmb_set(&c, true, 128, list, 1), ==,
                    NVME_INVALID_FIELD);
    /* 256 pages, then a size-0 entry whose address does not matter */
    qtest_writel(qts, list + 8, 256);
    qtest_writeq(qts, list + 16, 1);
    g_assert_cmphex(femu_hmb_set(&c, true, 256, list, 0), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_hmb_set(&c, true, 255, list, 2), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_hmb_set(&c, true, 256, list, 2), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_hmb_set(&c, true, 256, list, 1), ==,
                    NVME_CMD_SEQ_ERROR);
    res = femu_hmb_get(&c, buf);
    g_assert_cmpuint(res & 1, ==, 1);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 256);   /* HSIZE */
    g_assert_cmpuint(qtest_readl(qts, buf + 12), ==, 2); /* HMDLEC */

    us = femu_timed_read(&c, 2048, buf);
    g_test_message("hmb on: read %" PRId64 " us", us);
    g_assert_cmpint(us, >=, 51000);                /* lookup and data read */
    g_assert_cmpint(us, <, 90000);
    /* writes under the HMB move no translation page */
    {
        QDict *rsp;
        QDict *ns = femu_query_ns(qts, "", &rsp);
        int64_t tp0 = qdict_get_int(qdict_get_qdict(ns, "counters"),
                                    "map-write-pages");

        qobject_unref(rsp);
        qtest_memset(qts, buf, 0x3c, 4096);
        /* pages in three other translation pages of 512 mappings */
        for (int i = 1; i <= 3; i++) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                            (i * 1024 + 1) * 8, buf)), ==,
                            NVME_SUCCESS);
        }
        ns = femu_query_ns(qts, "", &rsp);
        g_assert_cmpint(qdict_get_int(qdict_get_qdict(ns, "counters"),
                                      "map-write-pages"), ==, tp0);
        qobject_unref(rsp);
    }

    g_assert_cmphex(femu_hmb_set(&c, false, 0, 0, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_hmb_set(&c, false, 0, 0, 0), ==, NVME_SUCCESS);
    /*
     * The HMB is off: the three translation pages changed under it are the
     * controller's again. The next request writes them, and none is left
     * with a version that is neither dirty nor pending.
     */
    {
        QDict *rsp;
        QDict *ns = femu_query_ns(qts, "", &rsp);
        int64_t tp0 = qdict_get_int(qdict_get_qdict(ns, "counters"),
                                    "map-write-pages");
        uint64_t tv[7];

        qobject_unref(rsp);
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                        NVME_SUCCESS);
        ns = femu_query_ns(qts, "", &rsp);
        g_assert_cmpint(qdict_get_int(qdict_get_qdict(ns, "counters"),
                                      "map-write-pages"), >=, tp0 + 3);
        qobject_unref(rsp);
        femu_tp_check(qts, "/machine/peripheral/hmb", tv);
        g_assert_cmpuint(tv[4], ==, 0);
        g_assert_cmpuint(tv[6], ==, 0);
    }
    g_assert_cmphex(femu_hmb_set(&c, true, 256, list, 1), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    res = femu_hmb_get(&c, buf);
    g_assert_cmpuint(res & 1, ==, 0);                  /* a reset disables */
    femu_disable(&c);
    guest_free(alloc, mem);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

void femu_test_stalls(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    int i;

    femu_enable(&c, &femu->dev, alloc);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);

    if (g_str_equal(mode, "gc")) {
        uint64_t writes, passes;

        femu_create_io_queues(&c);
        femu_wear_workload(&c, buf, list);
        writes = femu_c0h_field(&c, log, 192);
        passes = femu_c0h_field(&c, log, 200);
        g_test_message("%" PRIu64 " stalled writes, %" PRIu64 " passes",
                       writes, passes);
        g_assert_cmpuint(writes, >, 0);
        g_assert_cmpuint(passes, >=, writes);
        g_assert_cmpuint(writes, <=, 604);
    } else if (g_str_equal(mode, "buffer")) {
        femu_create_io_queues(&c);
        for (i = 0; i < 32; i++) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i * 4, 4, buf, list)),
                            ==, NVME_SUCCESS);
        }
        /* writes, not the batches they destaged */
        g_assert_cmpuint(femu_c0h_field(&c, log, 208), >, 0);
        g_assert_cmpuint(femu_c0h_field(&c, log, 208), <=, 32);
    } else if (g_str_equal(mode, "buffer-gc") || g_str_equal(mode, "fdp")) {
        uint64_t writes, passes;

        /* buffered or placed writes that collect count like direct ones */
        femu_create_io_queues(&c);
        for (i = 0; i < 40; i++) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (i * 64) % 192, 64,
                                                     buf, list)), ==,
                            NVME_SUCCESS);
        }
        writes = femu_c0h_field(&c, log, 192);
        passes = femu_c0h_field(&c, log, 200);
        g_test_message("%s: %" PRIu64 " stalled writes, %" PRIu64 " passes",
                       mode, writes, passes);
        g_assert_cmpuint(writes, >, 0);
        g_assert_cmpuint(passes, >=, writes);
        g_assert_cmpuint(writes, <=, 40);
    } else {
        FemuQueue q = { .qid = 1, .phase = 1 };
        NvmeCmd cmd;
        int head = 0;

        q.sq_addr = guest_alloc(alloc, 16 * sizeof(NvmeCmd));
        q.cq_addr = guest_alloc(alloc, 2 * sizeof(NvmeCqe));
        qtest_memset(qts, q.cq_addr, 0, 2 * sizeof(NvmeCqe));
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_CREATE_CQ;
        cmd.dptr.prp1 = cpu_to_le64(q.cq_addr);
        cmd.cdw10 = cpu_to_le32((1 << 16) | 1);
        cmd.cdw11 = cpu_to_le32(NVME_CQ_PC);
        g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_CREATE_SQ;
        cmd.dptr.prp1 = cpu_to_le64(q.sq_addr);
        cmd.cdw10 = cpu_to_le32((15 << 16) | 1);
        cmd.cdw11 = cpu_to_le32((1 << 16) | NVME_SQ_PC);
        g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);

        for (i = 0; i < 6; i++) {
            memset(&cmd, 0, sizeof(cmd));
            cmd.opcode = NVME_CMD_READ;
            cmd.cid = cpu_to_le16(c.cid++);
            cmd.nsid = cpu_to_le32(1);
            cmd.dptr.prp1 = cpu_to_le64(buf);
            cmd.cdw12 = cpu_to_le32(7);
            qtest_memwrite(qts, q.sq_addr + i * sizeof(NvmeCmd), &cmd,
                           sizeof(cmd));
        }
        qpci_io_writel(c.pdev, c.bar, femu_sq_doorbell(&c, 1), 6);
        /* let the device fill the queue before reaping anything */
        g_usleep(200 * 1000);
        for (i = 0; i < 6; i++) {
            uint64_t slot = q.cq_addr + head * sizeof(NvmeCqe);
            NvmeCqe cqe;
            int waited = 0;

            for (;;) {
                qtest_memread(qts, slot, &cqe, sizeof(cqe));
                if ((le16_to_cpu(cqe.status) & 1) == q.phase) {
                    break;
                }
                g_assert_cmpint(waited++, <, FEMU_POLL_LIMIT_MS);
                g_usleep(1000);
            }
            head = (head + 1) % 2;
            if (!head) {
                q.phase ^= 1;
            }
            qpci_io_writel(c.pdev, c.bar, femu_cq_doorbell(&c, 1), head);
        }
        g_assert_cmpuint(femu_c0h_field(&c, log, 216), >, 0);
    }

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A query copies a poller's stages and bands between two commands. Here a
 * poller stops inside the update of one read (x-stage-hold-ms), after its
 * histograms and before its band. A query sent during that stop must wait
 * for the update to end, and its copy must agree: one TOTAL command and one
 * band command. A copy taken without the sequence check shows the read in
 * TOTAL and in no band.
 */
void femu_test_io_stages_overlap(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeRwCmd rw;
    QDict *rsp, *ret;
    gint64 t0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    rsp = qtest_qmp(qts, "{'execute':'query-femu-stages',"
                    "'arguments':{'reset':true}}");
    qobject_unref(rsp);

    femu_stage_hold(qts, 400);
    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(4096 / c.lba_size - 1);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_usleep(100 * 1000);

    t0 = g_get_monotonic_time();
    rsp = qtest_qmp(qts, "{'execute':'query-femu-stages'}");
    g_test_message("the query took %" PRId64 " us",
                   g_get_monotonic_time() - t0);
    ret = qdict_get_qdict(rsp, "return");
    g_assert_cmpuint(qdict_get_int(femu_stage(ret, "total"), "count"), ==, 1);
    g_assert_cmpuint(qlist_size(qdict_get_qlist(ret, "bands")), ==, 1);
    femu_stages_check_bands(ret);
    qobject_unref(rsp);

    femu_stage_hold(qts, 0);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Write Zeroes and a buffer write-back each program one full row: the same
 * page on both planes of every LUN of a 2 x 2 x 2 device. With mp_program
 * (data non-zero) that is one program command per LUN, without it one per
 * page.
 */
void femu_test_mp_program_scopes(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t want = data ? 4 : 8;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t before;
    NvmeRwCmd rw;
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    before = femu_ftl_trace_field(qts, 7);
    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE_ZEROES;
    rw.nsid = cpu_to_le32(1);
    rw.slba = cpu_to_le64(0);
    rw.nlb = cpu_to_le16(8 * (4096 / c.lba_size) - 1);
    g_assert_cmpint(femu_io(&c, (NvmeCmd *)&rw), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ftl_trace_field(qts, 7) - before, ==, want);

    /* the buffer holds the eight pages; Flush writes them back */
    before = femu_ftl_trace_field(qts, 7);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 8, 8, buf, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_ftl_trace_field(qts, 7), ==, before);
    g_assert_cmpint(femu_io(&c, &flush), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ftl_trace_field(qts, 7) - before, ==, want);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * Two-page writes on a 2 x 2 x 2 device with mp_program. The default order
 * puts the two pages on two channels, so each write is two programs. With
 * plane_first they fill both planes of one LUN and form one multi-plane
 * program. Random overwrites then run garbage collection, which steps its
 * own pointer the same way, and the FTL must still hold every page once.
 */
void femu_test_plane_first(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint32_t pages = 256;
    uint64_t want = data ? 1 : 2;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans;
    uint32_t seed = 3;
    QDict *rsp;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 4096);

    for (i = 0; i < 8; i++) {
        uint64_t before = femu_ftl_trace_field(qts, 7);

        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 2 * i, 2, buf, list)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(femu_ftl_trace_field(qts, 7) - before, ==, want);
    }

    for (i = 16; i < pages; i += 16) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 16, buf, list)), ==,
                        NVME_SUCCESS);
    }
    for (i = 0; i < 600; i++) {
        uint32_t npages = i % 4 == 3 ? 16 : 1 + (i & 1);
        uint64_t page;

        seed = seed * 1103515245 + 12345;
        page = (seed >> 8) % (pages - npages + 1);
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, page, npages, buf, list)),
                        ==, NVME_SUCCESS);
    }
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(
                         femu_query_ns(qts, "", &rsp), "counters"),
                         "gc-write-pages"), >, 0);
    qobject_unref(rsp);

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/trace',"
                    "'property':'x-ftl-check'}}");
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           &mapped, &lost, &orphans), ==, 3);
    qobject_unref(rsp);
    g_test_message("%" PRIu64 " mapped, %" PRIu64 " lost, %" PRIu64
                   " orphans", mapped, lost, orphans);
    g_assert_cmpuint(mapped, ==, pages);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * An abrupt shutdown (CC.SHN 10b) that completes leaves nothing the host
 * was told is written in the write buffer: after SHST reads 10b, a power
 * cut keeps the new data. Before, only a normal shutdown flushed.
 */
void femu_test_shutdown_abrupt(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0xab, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    qpci_io_writel(c.pdev, c.bar, 0x14, FEMU_CC_ENABLE | (2 << 14));
    g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(c.pdev, c.bar, 0x1c)), ==,
                    2);
    rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                    "'path':'/machine/peripheral/power',"
                    "'property':'simulate-power-loss','value':true}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, c.pdev, c.alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf), ==, 0xab);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * A system reset ends a completed shutdown, with or without ocp, and
 * with CC.EN already 0: SHST reads 00b after it.
 */
void femu_test_shutdown_sysreset(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=sr,addr=5,devsz_mb=16,"
        "femu_mode=1");
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };

    femu_enable(&c, pdev, &qs->alloc);
    qpci_io_writel(pdev, c.bar, 0x14, (FEMU_CC_ENABLE & ~1) |
                   FEMU_CC_SHN_NORMAL);
    g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(pdev, c.bar, 0x1c)), ==, 2);
    qtest_qmp_assert_success(qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(qts, "RESET");
    qpci_device_enable(pdev);
    qpci_iounmap(pdev, c.bar);
    c.bar = qpci_iomap(pdev, 0, NULL);
    g_assert_cmpint(FEMU_CSTS_SHST(qpci_io_readl(pdev, c.bar, 0x1c)), ==, 0);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}

/*
 * shutdown_ms=200. A normal shutdown with CC.EN still 1 reads SHST 01b
 * until 200 ms of guest time pass, then 10b; RDY stays and nothing else
 * in CSTS changes. A second notification keeps the first deadline. A
 * reset during the 01b time ends the shutdown: SHST 00b, also past the
 * old deadline.
 */
void femu_test_shutdown_delay(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    qpci_io_writel(c.pdev, c.bar, 0x14, FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
    g_assert_cmphex(femu_csts(&c), ==, NVME_CSTS_READY | (1 << 2));
    qtest_clock_step(qts, 100 * 1000000LL);
    /* an abrupt notification now changes CC only */
    qpci_io_writel(c.pdev, c.bar, 0x14, FEMU_CC_ENABLE | (2 << 14));
    g_assert_cmphex(qpci_io_readl(c.pdev, c.bar, 0x14), ==,
                    FEMU_CC_ENABLE | (2 << 14));
    qtest_clock_step(qts, 100 * 1000000LL - 1);
    g_assert_cmphex(femu_csts(&c), ==, NVME_CSTS_READY | (1 << 2));
    qtest_clock_step(qts, 1);
    g_assert_cmphex(femu_csts(&c), ==, NVME_CSTS_READY | (2 << 2));
    femu_disable(&c);

    /* a reset during 01b ends the shutdown for good */
    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    qpci_io_writel(c.pdev, c.bar, 0x14, FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
    qtest_clock_step(qts, 100 * 1000000LL);
    qpci_io_writel(c.pdev, c.bar, 0x14, 0);
    g_assert_cmphex(femu_csts(&c), ==, 0);
    qtest_clock_step(qts, 200 * 1000000LL);
    g_assert_cmphex(femu_csts(&c), ==, 0);
    femu_queue_free(&c, &c.admin);
    qpci_iounmap(c.pdev, c.bar);
}

/* a shutdown_ms a Linux host would time out on is refused */
void femu_test_shutdown_bad(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                           "'driver':'femu','id':'sdb','addr':'6',"
                           "'devsz_mb':16,'femu_mode':1,"
                           "'shutdown_ms':5000}}");

    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                          "desc"), "shutdown_ms"));
    qobject_unref(rsp);
}

/*
 * Commands Supported and Effects lists every I/O command the controller
 * dispatches (Base 2.3, 5.2.12.1.6): Write Uncorrectable when ONCS offers it,
 * and I/O Management Receive and Send while placement is on.
 */
void femu_test_log_contents_fdp(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);
    g_assert_cmpint(femu_log_cmd(&c, 0, FEMU_LOG_CMD_EFFECTS, 0, buf, 4096),
                    ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf + 1024 + 4 * 0x04) & 1, ==, 1);
    g_assert_cmpint(qtest_readl(qts, buf + 1024 + 4 * 0x12) & 1, ==, 1);
    g_assert_cmpint(qtest_readl(qts, buf + 1024 + 4 * 0x1d) & 1, ==, 1);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/* @rus records from @offset, and where the listing continues (0 = end) */
static void femu_query_ru_window(QTestState *qts, uint32_t offset,
                                 uint32_t limit, uint32_t want, uint32_t next)
{
    g_autofree char *args = g_strdup_printf(
        "'kind':'reclaim-units','offset':%u,'limit':%u", offset, limit);
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, args, &rsp);
    QList *rus = qdict_get_qlist(qdict_get_qdict(ns, "fdp"), "reclaim-units");

    g_assert_cmpuint(qlist_size(rus), ==, want);
    g_assert_cmpuint(qdict_get_int(ns, "offset"), ==, offset);
    g_assert_cmpuint(qdict_get_int(qobject_to(QDict, qlist_peek(rus)),
                                   "unit"), ==, offset);
    if (next) {
        g_assert_cmpuint(qdict_get_int(ns, "next-offset"), ==, next);
    } else {
        g_assert_false(qdict_haskey(ns, "next-offset"));
    }
    qobject_unref(rsp);
}

/*
 * query-femu on an FDP namespace with four handles: writes through two
 * handles show up on those handles only, the counters agree with the FDP
 * Statistics log before and after collection, and the reclaim unit listing
 * accounts for every valid page.
 */
void femu_test_query_fdp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint32_t pages = 256;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t host[4] = { 0 };
    uint64_t gc;
    uint32_t total;
    uint32_t seed = 7;
    QDict *rsp;
    QDict *ns;
    QDict *fdp;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);

    ns = femu_query_ns(qts, "", &rsp);
    g_assert_cmpstr(qdict_get_str(ns, "mode"), ==, "bbssd");
    g_assert_false(qdict_haskey(ns, "line-counts"));
    fdp = qdict_get_qdict(ns, "fdp");
    g_assert_false(qdict_haskey(fdp, "reclaim-units"));
    g_assert_cmpuint(qdict_get_int(fdp, "reclaim-groups"), ==, 1);
    g_assert_cmpuint(qlist_size(qdict_get_qlist(fdp, "handles")), ==, 4);
    total = qdict_get_int(qdict_get_qdict(fdp, "unit-counts"), "total");
    g_assert_cmpuint(total, ==, 25);
    g_assert_cmpuint(total, ==, qdict_get_int(fdp, "units-per-group"));
    g_assert_cmpuint(qdict_get_int(fdp, "pages-per-unit"), ==, 16);
    /* each handle starts with a unit open: units 0 to 3, the rest free */
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(fdp, "unit-counts"),
                                   "open"), ==, 4);
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(fdp, "unit-counts"),
                                   "free"), ==, 21);
    qobject_unref(rsp);
    ns = femu_query_ns(qts, "'kind':'reclaim-units','limit':1", &rsp);
    fdp = qdict_get_qdict(ns, "fdp");
    {
        QDict *u = qobject_to(QDict, qlist_peek(qdict_get_qlist(
                                  fdp, "reclaim-units")));
        QDict *h = qobject_to(QDict, qlist_peek(qdict_get_qlist(
                                  fdp, "handles")));

        g_assert_cmpstr(qdict_get_str(u, "state"), ==, "open");
        g_assert_cmpuint(qdict_get_int(u, "handle"), ==, 0);
        g_assert_cmpstr(qdict_get_str(h, "type"), ==, "persistently-isolated");
    }
    g_assert_cmpuint(qdict_get_int(ns, "next-offset"), ==, 1);
    qobject_unref(rsp);
    femu_query_check_fdp(&c, log, 0, host);

    /* placement 1 then 2 */
    g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 0, 64, buf, list, 1)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 64, 32, buf, list, 2)),
                    ==, NVME_SUCCESS);
    femu_query_check_fdp(&c, log, 96, host);
    g_assert_cmpuint(host[0], ==, 0);
    g_assert_cmpuint(host[1], ==, 64 * 4096);
    g_assert_cmpuint(host[2], ==, 32 * 4096);
    g_assert_cmpuint(host[3], ==, 0);

    for (i = 0; i < pages; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, i, 64, buf, list,
                                                        (i / 64) % 4)),
                        ==, NVME_SUCCESS);
    }
    for (i = 0; i < 1200; i++) {
        uint32_t npages = i % 4 == 3 ? 64 : 1;
        uint64_t page;

        seed = seed * 1103515245 + 12345;
        page = (seed >> 8) % (pages - npages + 1);
        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, page, npages, buf,
                                                        list,
                                                        (seed >> 4) % 4)),
                        ==, NVME_SUCCESS);
    }
    ns = femu_query_ns(qts, "", &rsp);
    gc = qdict_get_int(qdict_get_qdict(ns, "counters"), "gc-write-pages");
    g_test_message("collection moved %" PRIu64 " pages", gc);
    g_assert_cmpuint(gc, >, 0);
    qobject_unref(rsp);
    femu_query_check_fdp(&c, log, pages, host);

    /* windows */
    femu_query_ru_window(qts, 0, 5, 5, 5);
    femu_query_ru_window(qts, 5, 5, 5, 10);
    femu_query_ru_window(qts, total - 1, 10, 1, 0);
    femu_query_ru_window(qts, 0, 4096, total, 0);
    {
        g_autofree char *past = g_strdup_printf(
            "'kind':'reclaim-units','offset':%u", total);

        femu_query_fails(qts, past, "past its last reclaim unit");
    }
    femu_query_fails(qts, "'kind':'reclaim-units','limit':0", "limit must be");
    femu_query_fails(qts, "'kind':'lines'", "use 'reclaim-units'");
    femu_query_fails(qts, "'kind':'zones'", "only to znssd");

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/* the state, valid and invalid pages of unit @unit of group 0 */
static void femu_query_ru(QTestState *qts, uint32_t unit, const char **state,
                          uint32_t *vpc, uint32_t *ipc, QDict **rsp)
{
    g_autofree char *args = g_strdup_printf(
        "'kind':'reclaim-units','offset':%u,'limit':1", unit);
    QDict *ns = femu_query_ns(qts, args, rsp);
    QDict *u = qobject_to(QDict, qlist_peek(qdict_get_qlist(
                              qdict_get_qdict(ns, "fdp"), "reclaim-units")));

    *state = qdict_get_str(u, "state");
    *vpc = qdict_get_int(u, "vpc");
    *ipc = qdict_get_int(u, "ipc");
}

/*
 * A Reclaim Unit Handle Update closes the open unit of handle 0 after one
 * page. The unit is a garbage collection candidate with no invalid page.
 */
void femu_test_query_fdp_update(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t pids = guest_alloc(alloc, 4096);
    const char *state;
    uint32_t vpc, ipc;
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);
    g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 0, 1, buf, list, 0)),
                    ==, NVME_SUCCESS);
    femu_query_ru(qts, 0, &state, &vpc, &ipc, &rsp);
    g_assert_cmpstr(state, ==, "open");
    g_assert_cmpuint(vpc, ==, 1);
    qobject_unref(rsp);

    qtest_writew(qts, pids, 0);
    g_assert_cmpint(femu_ruh_update(&c, pids, 1), ==, NVME_SUCCESS);
    femu_query_ru(qts, 0, &state, &vpc, &ipc, &rsp);
    g_assert_cmpstr(state, ==, "victim");
    g_assert_cmpuint(vpc, ==, 1);
    g_assert_cmpuint(ipc, ==, 0);
    qobject_unref(rsp);

    guest_free(alloc, pids);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/* host bytes of handle 0 from query-femu, and HBMW from log page 22h */
static void femu_query_fdp_hbmw(FemuCtrlState *c, uint64_t log,
                                uint64_t *handle0, uint64_t *hbmw)
{
    QTestState *qts = c->pdev->bus->qts;
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "", &rsp);
    QDict *h = qobject_to(QDict, qlist_peek(qdict_get_qlist(
                              qdict_get_qdict(ns, "fdp"), "handles")));

    *handle0 = qdict_get_int(h, "host-bytes");
    qobject_unref(rsp);
    *hbmw = femu_fdp_hbmw(c, log);
}

/*
 * A controller replaces another on the same FDP subsystem. The log keeps
 * the bytes the old controller wrote, and query-femu must report the same.
 */
void femu_test_query_fdp_replace(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuCtrlState c2 = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t handle0, hbmw;
    QPCIDevice *pdev;
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);
    g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 0, 8, buf, list, 0)),
                    ==, NVME_SUCCESS);
    femu_query_fdp_hbmw(&c, log, &handle0, &hbmw);
    g_assert_cmpuint(hbmw, ==, 8 * 4096);
    g_assert_cmpuint(handle0, ==, hbmw);
    femu_disable(&c);

    qtest_qmp_device_del_send(qts, "qr");
    qtest_outl(qts, 0xae00 + 8, 1 << 4);    /* ACPI PCI hotplug: eject slot 4 */
    qtest_qmp_eventwait(qts, "DEVICE_DELETED");

    rsp = qtest_qmp(qts,
        "{'execute':'device_add','arguments':{'driver':'femu','id':'qr2',"
        "'addr':'4','devsz_mb':1,'femu_mode':1,'secsz':512,"
        "'secs_per_pg':8,'pgs_per_blk':4,'blks_per_pl':25,"
        "'pls_per_lun':1,'luns_per_ch':2,'nchs':2,'subsys':'fdpsub'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(4, 0));
    g_assert_nonnull(pdev);
    femu_enable(&c2, pdev, alloc);
    femu_query_fdp_hbmw(&c2, log, &handle0, &hbmw);
    g_test_message("after the replacement: handle 0 %" PRIu64 " B, log %"
                   PRIu64 " B", handle0, hbmw);
    g_assert_cmpuint(hbmw, ==, 8 * 4096);
    g_assert_cmpuint(handle0, ==, hbmw);
    femu_disable(&c2);
    g_free(pdev);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * The most erases of a block of each reclaim unit, by group and then by unit,
 * into @erase, or -1 for a unit not retired. Returns the retired units. With
 * @idle set, no unit of a group above 0 may have been erased.
 */
static int femu_fdp_retired_erases(QTestState *qts, int64_t *erase, int max,
                                   bool idle)
{
    QListEntry *e;
    QDict *rsp;
    QDict *fdp = qdict_get_qdict(femu_query_ns(qts, "'kind':'reclaim-units',"
                                               "'limit':4096", &rsp), "fdp");
    int i = 0;
    int n = 0;

    QLIST_FOREACH_ENTRY(qdict_get_qlist(fdp, "reclaim-units"), e) {
        QDict *u = qobject_to(QDict, qlist_entry_obj(e));
        bool r = !strcmp(qdict_get_str(u, "state"), "retired");

        g_assert_cmpint(i, <, max);
        erase[i++] = r ? qdict_get_int(u, "erase-max") : -1;
        n += r;
        if (idle && qdict_get_int(u, "group")) {
            g_assert_cmpuint(qdict_get_int(u, "erase-max"), ==, 0);
        }
    }
    qobject_unref(rsp);
    return n;
}

/*
 * Block wear-out under FDP (blk_pe_limit, eol_read_only=off). The wear
 * workload erases every reclaim unit many times. @data pins blocks in
 * service past their limit, worn-out blocks out of service and retired
 * units from log page C0h, then SMART Available Spare and Percentage Used.
 * Every write must succeed: a unit retires only while its group keeps the
 * units the namespace and placement need. SMART and the Endurance Group
 * Information log agree, the units hold every mapped page, and query-femu
 * lists the retired units with no data and no handle.
 */
void femu_test_wear_fdp(void *obj, void *data, QGuestAllocator *alloc)
{
    /* "rg0": every write names reclaim group 0, handle 0 */
    bool rg0 = strstr(data, "rg0");
    /* "handles": the writes take handles 0 to 3 in turn */
    int pid = strstr(data, "handles") ? -2 : rg0 ? 0 : -1;
    /* "format": Format NVM after the wear, then the workload again */
    bool format = strstr(data, "format");
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    uint64_t want[5];
    uint64_t mapped, lost, orphans;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint8_t smart[512];
    uint8_t eg[512];
    uint64_t got[3];
    uint32_t retired = 0;
    uint64_t nsze;
    QListEntry *e;
    QDict *rsp;
    QDict *fdp;
    NvmeCmd cmd;
    int i;

    g_assert_cmpint(sscanf(data, "%" SCNu64 " %" SCNu64 " %" SCNu64
                           " %" SCNu64 " %" SCNu64, &want[0], &want[1],
                           &want[2], &want[3], &want[4]), ==, 5);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* two reclaim groups take 4 KiB blocks (lba_index=3) */
    femu_identify_ns(&c, &nsze, &c.lba_size);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);
    femu_wear_workload_placed(&c, buf, list, pid);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(smart), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, smart, sizeof(smart));
    for (i = 0; i < 3; i++) {
        got[i] = ldq_le_p(smart + 112 + 8 * i);
    }
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, log,
                                         sizeof(smart), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, smart, sizeof(smart));
    g_test_message("overworn %" PRIu64 " grown bad %" PRIu64 " retired %"
                   PRIu64 "; critical warning 0x%x available spare %u "
                   "percentage used %u", got[0], got[1], got[2], smart[0],
                   smart[3], smart[5]);
    for (i = 0; i < 3; i++) {
        g_assert_cmpuint(got[i], ==, want[i]);
    }
    g_assert_cmpuint(smart[0] & NVME_SMART_RELIABILITY, ==,
                     want[0] ? NVME_SMART_RELIABILITY : 0);
    g_assert_cmpuint(smart[3], ==, want[3]);
    g_assert_cmpuint(smart[5], ==, want[4]);
    g_assert_cmpuint(smart[0] & NVME_SMART_SPARE, ==,
                     want[3] < FEMU_SPARE_THRESHOLD ? NVME_SMART_SPARE : 0);
    /* the one endurance group holds all the media: EGCWS repeats it */
    g_assert_cmpuint(smart[6], ==,
                     smart[0] & (NVME_SMART_SPARE | NVME_SMART_RELIABILITY));

    /* Endurance Group 1: critical warning, spare and used as in SMART */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
    cmd.dptr.prp1 = cpu_to_le64(log);
    cmd.cdw10 = cpu_to_le32(NVME_LOG_ENDGRP | ((sizeof(eg) / 4 - 1) << 16));
    cmd.cdw11 = cpu_to_le32(1 << 16);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, eg, sizeof(eg));
    g_assert_cmpuint(eg[0], ==, smart[6]);
    g_assert_cmpuint(eg[3], ==, smart[3]);
    g_assert_cmpuint(eg[5], ==, smart[5]);

    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 256);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    g_assert_cmpuint(femu_fdp_check(qts), ==, 0);

    fdp = qdict_get_qdict(femu_query_ns(qts, "'kind':'reclaim-units',"
                                        "'limit':4096", &rsp), "fdp");
    QLIST_FOREACH_ENTRY(qdict_get_qlist(fdp, "reclaim-units"), e) {
        QDict *u = qobject_to(QDict, qlist_entry_obj(e));

        if (strcmp(qdict_get_str(u, "state"), "retired")) {
            continue;
        }
        retired++;
        g_assert_false(qdict_haskey(u, "handle"));
        g_assert_cmpuint(qdict_get_int(u, "vpc"), ==, 0);
        g_assert_cmpuint(qdict_get_int(u, "ipc"), ==, 0);
        /* data placed in one group wears that group alone */
        if (rg0) {
            g_assert_cmpuint(qdict_get_int(u, "group"), ==, 0);
        }
    }
    QLIST_FOREACH_ENTRY(qdict_get_qlist(fdp, "reclaim-units"), e) {
        QDict *u = qobject_to(QDict, qlist_entry_obj(e));

        if (rg0 && qdict_get_int(u, "group")) {
            g_assert_cmpuint(qdict_get_int(u, "erase-max"), ==, 0);
        }
    }
    g_assert_cmpuint(retired, ==, want[2]);
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(fdp, "unit-counts"),
                                   "retired"), ==, want[2]);
    /* eol_read_only=off holds no reserve */
    g_assert_false(qdict_haskey(qdict_get_qdict(fdp, "unit-counts"),
                                "reserve"));
    qobject_unref(rsp);

    /*
     * Format deallocates the data but keeps the media: retired units stay
     * retired, and the namespace takes the whole workload again.
     */
    if (format) {
        g_autofree int64_t *before = g_new0(int64_t, 4096);
        g_autofree int64_t *after = g_new0(int64_t, 4096);
        int units;

        units = femu_fdp_retired_erases(qts, before, 4096, rg0);
        g_assert_cmpint(units, ==, want[2]);
        g_assert_cmphex(FEMU_SC(femu_format(&c, 1, c.lba_size == 4096 ? 3 : 0,
                                            0)), ==, NVME_SUCCESS);
        g_assert_cmpuint(femu_fdp_check(qts), ==, 0);
        /* the same units stay retired, and none is erased again */
        g_assert_cmpint(femu_fdp_retired_erases(qts, after, 4096, rg0), ==,
                        units);
        for (i = 0; i < 4096; i++) {
            g_assert_cmpint(after[i], ==, before[i]);
        }
        femu_wear_workload_placed(&c, buf, list, pid);
        femu_fdp_retired_erases(qts, after, 4096, rg0);
        for (i = 0; i < 4096; i++) {
            if (before[i] >= 0) {
                g_assert_cmpint(after[i], ==, before[i]);
            }
        }
        g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                             sizeof(smart), 0)), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, log, smart, sizeof(smart));
        g_test_message("after format: retired %" PRIu64,
                       ldq_le_p(smart + 128));
        g_assert_cmpuint(ldq_le_p(smart + 128), >=, want[2]);
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, 256);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
        g_assert_cmpuint(femu_fdp_check(qts), ==, 0);
    }

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    /* the device is worn out now: the next test must not inherit it */
    qos_invalidate_command_line();
}

/*
 * FDP takes blk_pe_limit with eol_read_only=off, also with planes and
 * namespaces the line FTL refuses. It refuses the read-only end of life,
 * spare lines, the whole-device trim, levelling and pacing.
 */
void femu_test_wear_fdp_props(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    /* a placement subsystem takes one controller: each success has its own */
    const struct {
        const char *opts;
        const char *msg;        /* NULL: realize succeeds */
    } tc[] = {
        { "'blk_pe_limit':8", "the eol_read_only reserve (lower mdts)" },
        { "'blk_pe_limit':8,'eol_read_only':true,'mdts':0",
          "eol_read_only needs mdts" },
        { "'blk_pe_limit':8,'eol_read_only':false,'spare_lines':2",
          "spare_lines is not supported with FDP" },
        { "'blk_pe_limit':8,'eol_read_only':false,'fdp_trim_erase_all':1",
          "fdp_trim_erase_all is not supported with FDP" },
        { "'wl_spread':4", "wl_spread is not supported with FDP" },
        { "'blk_pe_limit':8,'eol_read_only':false,'gc_pace':true",
          "gc_pace is not supported with FDP" },
        { "'blk_pe_limit':8,'erase_fail_ppm':10",
          "erase_fail_ppm is not supported with FDP" },
        { "'blk_pe_limit':8,'eol_read_only':false,'subsys':'fdpsub'", NULL },
        { "'blk_pe_limit':8,'eol_read_only':false,'pls_per_lun':2,"
          "'subsys':'fdpsub-ii'", NULL },
        { "'blk_pe_limit':8,'eol_read_only':false,'namespaces':2,"
          "'subsys':'fdpsub-runs'", NULL },
    };
    QDict *rsp;

    for (int i = 0; i < ARRAY_SIZE(tc); i++) {
        /* a device that realizes keeps its slot: each case has its own */
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'wear%d','addr':'%d','devsz_mb':1,"
            "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':4,"
            "'blks_per_pl':40,'luns_per_ch':2,'nchs':2,%s%s}}", i, 8 + i,
            tc[i].opts, tc[i].msg ? ",'subsys':'fdpsub'" : "");

        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        if (!tc[i].msg) {
            if (qdict_haskey(rsp, "error")) {
                g_test_message("%s: %s", tc[i].opts,
                               qdict_get_str(qdict_get_qdict(rsp, "error"),
                                             "desc"));
            }
            g_assert_false(qdict_haskey(rsp, "error"));
            qobject_unref(rsp);
            continue;
        }
        g_assert_true(qdict_haskey(rsp, "error"));
        g_test_message("%s: %s", tc[i].opts,
                       qdict_get_str(qdict_get_qdict(rsp, "error"), "desc"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                             "desc"), tc[i].msg));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

#define FEMU_FMT_NS_PAGES       4096        /* 16 MiB of 4 KiB pages */

/*
 * A Format erases the namespace, so the FTL has to let go of the old pages.
 * Kept mapped, garbage collection goes on relocating data nobody can read.
 *
 * Fill the namespace with the two halves interleaved, so every line holds
 * both. Format, then rewrite only the first half until collection runs: the
 * lines it picks held nothing but erased data, so it should move nothing.
 */
void femu_test_format_ftl(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint32_t spp = 4096 / 512;
    uint64_t buf;
    uint8_t page[512];
    uint64_t gc;
    int pass;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, 4096);
    qtest_memset(qts, buf, 0x6b, 4096);

    for (i = 0; i < FEMU_FMT_NS_PAGES / 2; i++) {
        g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, i * spp, buf), ==,
                        NVME_SUCCESS);
        g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE,
                                (i + FEMU_FMT_NS_PAGES / 2) * spp, buf), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmpint(femu_format_dw10(&c, 0), ==, NVME_SUCCESS);

    for (pass = 0; pass < 8; pass++) {
        for (i = 0; i < FEMU_FMT_NS_PAGES / 2; i++) {
            g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, i * spp, buf), ==,
                            NVME_SUCCESS);
        }
    }

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, page, sizeof(page));
    gc = ldq_le_p(page + 16);
    g_assert_cmpint(ldq_le_p(page + 8), >, 0);
    g_assert_cmpint(gc, ==, 0);

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/* Sanitize with CDW11 (OVRPAT) */
static uint16_t femu_sanitize2(FemuCtrlState *c, uint32_t dw10, uint32_t dw11)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = FEMU_ADM_SANITIZE;
    cmd.cdw10 = cpu_to_le32(dw10);
    cmd.cdw11 = cpu_to_le32(dw11);
    return FEMU_SC(femu_admin(c, &cmd));
}

/*
 * Sanitize in the background (sanitize_ms=300) with Crypto Erase and
 * Overwrite (sanitize_ops): SANICAP, the in-progress state (SSTAT 010b,
 * SPROG below FFFFh), I/O and Format refused with 1Dh while Identify runs,
 * the completion event (type 6, info 01h, log 81h), a reset that does not
 * stop it, and the data each action leaves with and without NDAS.
 */
void femu_test_sanitize_bg(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint32_t res = 0;
    uint16_t cid, want, sprog = 0;
    NvmeCmd fmt = { 0 };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 328), ==, 0x7);    /* SANICAP */

    qtest_memset(qts, io, 0x77, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_sstat(&c, buf, &sprog) & 0x7, ==, 0x2);
    g_assert_cmpuint(sprog, <, 0xffff);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==, 0x01d);
    fmt.opcode = 0x80;
    fmt.nsid = cpu_to_le32(1);
    g_assert_cmphex(FEMU_SC(femu_admin(&c, &fmt)), ==, 0x01d);
    g_assert_cmphex(femu_sanitize(&c, 0x2), ==, 0x01d);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    want = femu_aer(&c);
    qtest_clock_step(qts, 450 * 1000 * 1000LL);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x810106);
    g_assert_cmphex(femu_sstat(&c, buf, &sprog), ==, 0x101);
    g_assert_cmphex(sprog, ==, 0xffff);
    qtest_memset(qts, io, 0xee, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, io), ==, 0);

    /* a reset does not stop it */
    g_assert_cmphex(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_sstat(&c, buf, NULL) & 0x7, ==, 0x2);
    qtest_clock_step(qts, 450 * 1000 * 1000LL);
    g_assert_cmphex(femu_sstat(&c, buf, NULL) & 0x7, ==, 0x1);

    /* Overwrite, one pass, NDAS: the pattern reads back */
    qtest_memset(qts, io, 0x77, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_sanitize2(&c, 1u << 9 | 1u << 4 | 0x3, 0xdeadbeef),
                    ==, NVME_SUCCESS);
    qtest_clock_step(qts, 450 * 1000 * 1000LL);
    g_assert_cmphex(femu_sstat(&c, buf, NULL), ==, 0x109);  /* OPC 1 */
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, io), ==, 0xdeadbeef);
    g_assert_cmphex(qtest_readl(qts, io + 512), ==, 0xdeadbeef);
    /*
     * Two passes with OIPBP: the first pass is inverted, so the last one
     * is OVRPAT again (Figure 705); OWPASS 0 counts as 16 passes.
     */
    g_assert_cmphex(femu_sanitize2(&c, 1u << 9 | 1u << 8 | 2u << 4 | 0x3,
                                   0x12345678), ==, NVME_SUCCESS);
    qtest_clock_step(qts, 450 * 1000 * 1000LL);
    g_assert_cmphex(femu_sstat(&c, buf, NULL), ==, 0x111);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, io), ==, 0x12345678);
    g_assert_cmphex(femu_sanitize2(&c, 1u << 9 | 0x3, 0xdeadbeef), ==,
                    NVME_SUCCESS);
    qtest_clock_step(qts, 450 * 1000 * 1000LL);
    g_assert_cmphex(femu_sstat(&c, buf, NULL), ==, 0x181);   /* OPC 16 */

    /* Crypto Erase with NDAS: completed (001b), not the old data */
    g_assert_cmphex(femu_sanitize(&c, 1u << 9 | 0x4), ==, NVME_SUCCESS);
    qtest_clock_step(qts, 450 * 1000 * 1000LL);
    g_assert_cmphex(femu_sstat(&c, buf, NULL), ==, 0x101);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, io), !=, 0xdeadbeef);
    g_assert_cmphex(qtest_readl(qts, io), !=, 0);
    g_assert_cmphex(femu_sanitize(&c, 0x4), ==, NVME_SUCCESS);
    qtest_clock_step(qts, 450 * 1000 * 1000LL);
    g_assert_cmphex(femu_sstat(&c, buf, NULL), ==, 0x101);
    qtest_memset(qts, io, 0xee, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, io), ==, 0);

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, io);
    guest_free(alloc, buf);
}

/*
 * Sanitize block erase (Base 2.3, 5.2.24) on a device of block namespaces:
 * SANICAP offers it, Global Data Erased holds until a write and again after
 * an erase, the data reads back as zeros, and the operations not offered are
 * refused.
 */
void femu_test_sanitize(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    uint64_t log;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, 4096);
    log = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 328) & 0x2, ==, 0x2);

    g_assert_cmpint(femu_log_cmd(&c, 0, FEMU_LOG_SANITIZE, 0, log, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, log + 2), ==, 0x100);     /* GDE, never */

    qtest_memset(qts, buf, 0x3c, 4096);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_log_cmd(&c, 0, FEMU_LOG_SANITIZE, 0, log, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, log + 2) & 0x100, ==, 0);

    g_assert_cmpint(femu_sanitize(&c, 0x2 | (1 << 10)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmpint(femu_sanitize(&c, 0x3), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);

    g_assert_cmpint(femu_log_cmd(&c, 0, FEMU_LOG_SANITIZE, 0, log, 512), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, log), ==, 0xffff);        /* SPROG */
    g_assert_cmphex(qtest_readw(qts, log + 2), ==, 0x101);     /* GDE, done */
    g_assert_cmphex(qtest_readl(qts, log + 4), ==, 0x2);       /* SCDW10 */

    qtest_memset(qts, buf, 0xff, 4096);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf), ==, 0);
    g_assert_cmpint(femu_sanitize(&c, 0x1), ==, NVME_SUCCESS);

    guest_free(alloc, log);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * Copy (NVM 1.2, 3.3.2): the limits Identify reports, two ranges landing back
 * to back at the destination and read back intact, the FTL charging the
 * programmed pages as a write would, and the refusals for an overlap, a range
 * or a command past the limits, and a descriptor format not offered.
 */
void femu_test_copy(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf, list, log;
    uint64_t slba[2] = { 0, 64 };
    uint16_t nlb[2] = { 8, 8 };
    uint64_t host_before;
    uint8_t page[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, 4096);
    list = guest_alloc(alloc, 4096);
    log = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readw(qts, buf + 534) & 1, ==, 1);    /* OCFS */
    g_assert_cmpint(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readw(qts, buf + 74), ==, 128);       /* MSSRL */
    g_assert_cmpint(qtest_readl(qts, buf + 76), ==, 1024);      /* MCL */
    g_assert_cmpint(qtest_readb(qts, buf + 80), ==, 127);       /* MSRC */

    qtest_memset(qts, buf, 0xa1, 4096);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0xb2, 4096);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 64, buf), ==, NVME_SUCCESS);

    g_assert_cmpint(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log, sizeof(page),
                                 0), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    host_before = ldq_le_p(page + 8);

    g_assert_cmpint(femu_copy(&c, list, 256, slba, nlb, 2, 2, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 256, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf), ==, 0xa1);
    g_assert_cmphex(qtest_readb(qts, buf + 4095), ==, 0xa1);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, 264, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf), ==, 0xb2);

    /* the destination was programmed through the FTL: two 4 KiB pages */
    g_assert_cmpint(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log, sizeof(page),
                                 0), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_assert_cmpint(ldq_le_p(page + 8) - host_before, ==, 2);

    /* a source that runs into the destination */
    slba[0] = 256;
    g_assert_cmpint(femu_copy(&c, list, 260, slba, nlb, 1, 1, 0), ==,
                    FEMU_OVERLAP_IO_RANGE);
    /* one range past MSSRL, more ranges than MSRC allows */
    slba[0] = 0;
    nlb[0] = 129;
    g_assert_cmpint(femu_copy(&c, list, 512, slba, nlb, 1, 1, 0), ==,
                    FEMU_CMD_SIZE_LIMIT);
    nlb[0] = 8;
    g_assert_cmpint(femu_copy(&c, list, 512, slba, nlb, 1, 256, 0), ==,
                    FEMU_CMD_SIZE_LIMIT);
    /* descriptor format 1 is not offered */
    g_assert_cmpint(femu_copy(&c, list, 512, slba, nlb, 1, 1, 1 << 8), ==,
                    NVME_INVALID_FIELD);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}
#define FEMU_LOG_TELEMETRY_CTRL 0x08

/*
 * Telemetry Host-Initiated (07h) and Controller-Initiated (08h) logs (Base
 * 2.3, 5.2.12.1.8-9): both advertised, a 512-byte header that is always
 * there, a capture on request whose data stays fixed until the next capture,
 * and whole blocks only. Data Area 1 carries the emulator's media counters,
 * the same bytes as the vendor page C0h at the moment of capture.
 */
void femu_test_telemetry(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t hdr[512];
    uint8_t blk[512];
    uint8_t c0[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 261) & (1 << 3), !=, 0); /* LPA */
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, 0x00, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readl(qts, buf + 4 * FEMU_LOG_TELEMETRY_HOST) & 1,
                    ==, 1);
    g_assert_cmpint(qtest_readl(qts, buf + 4 * FEMU_LOG_TELEMETRY_CTRL) & 1,
                    ==, 1);

    /* before any capture: a header and no data */
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, false,
                                       buf, 512, 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, hdr, sizeof(hdr));
    g_assert_cmpint(hdr[0], ==, FEMU_LOG_TELEMETRY_HOST);
    g_assert_cmpint(lduw_le_p(hdr + 8), ==, 0);
    g_assert_cmpint(hdr[380], ==, 1);                   /* controller scope */
    g_assert_cmpint(hdr[381], ==, 0);

    /* something to count, then a capture */
    femu_round_trip(&c, 3);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, true,
                                       buf, 1024, 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, hdr, sizeof(hdr));
    qtest_memread(qts, buf + 512, blk, sizeof(blk));
    g_assert_cmpint(lduw_le_p(hdr + 8), ==, 1);         /* area 1: block 1 */
    g_assert_cmpint(lduw_le_p(hdr + 10), >=, lduw_le_p(hdr + 8));
    g_assert_cmpint(lduw_le_p(hdr + 12), >=, lduw_le_p(hdr + 10));
    g_assert_cmpint(hdr[381], ==, 1);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf, 512,
                                         0)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, c0, sizeof(c0));
    g_assert_cmpint(memcmp(blk, c0, sizeof(blk)), ==, 0);
    g_assert_cmpuint(ldq_le_p(blk + 8), >, 0);          /* host pages */

    /* more traffic changes the vendor page but not the captured data */
    femu_round_trip(&c, 5);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, false,
                                       buf, 512, 512), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, c0, sizeof(c0));
    g_assert_cmpint(memcmp(blk, c0, sizeof(blk)), ==, 0);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, true,
                                       buf, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 381), ==, 2);

    /* only whole blocks */
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, false,
                                       buf, 256, 0), ==, NVME_INVALID_FIELD);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, false,
                                       buf, 512, 256), ==, NVME_INVALID_FIELD);

    /* no controller trigger has run in this test */
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_CTRL, false,
                                       buf, 512, 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, hdr, sizeof(hdr));
    g_assert_cmpint(hdr[0], ==, FEMU_LOG_TELEMETRY_CTRL);
    g_assert_cmpint(hdr[380], ==, 0);                   /* reserved */
    g_assert_cmpint(hdr[381], ==, 1);                   /* TCS: controller */
    g_assert_cmpint(hdr[382], ==, 0);                   /* no data available */

    femu_disable(&c);
    guest_free(alloc, buf);
}

/* a host capture of log 07h with Maximum Created Data Area @mcda */
static uint16_t femu_tel_mcda(FemuCtrlState *c, uint64_t buf, uint8_t mcda)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(FEMU_LOG_TELEMETRY_HOST | 1u << 8 |
                            (uint32_t)mcda << 9 | ((512 >> 2) - 1) << 16);
    return FEMU_SC(femu_admin(c, &cmd));
}

static uint16_t femu_tel_ctrl(FemuCtrlState *c, uint64_t buf, uint32_t len,
                              bool rae);
static void femu_tel_trigger(QTestState *qts);

/*
 * Telemetry Data Area 4 (telemetry_da4=on): LPA bit 6 and MCDAS in log
 * 00h. Without ETDAS a capture has no Data Area 4 beyond Data Area 3.
 * With ETDAS, Data Area 4 ends at block 1 + NN and block 1 + nsid holds
 * the counters of that namespace; with one namespace they equal the
 * controller block. MCDA 1 to 3 creates no Data Area 4, and 5 is refused.
 */
void femu_test_telemetry_da4(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t blk[512];
    uint8_t ns1[512];
    uint32_t nn;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    g_assert_cmpint(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf + 261) & (1 << 6), !=, 0);
    nn = qtest_readl(qts, buf + 516);
    g_assert_cmpuint(nn, >=, 1);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, 0x00, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 4 * FEMU_LOG_TELEMETRY_HOST),
                     ==, 1u | 1u << 16);

    /* ETDAS clear: Data Area 4 ends with Data Area 3 */
    femu_round_trip(&c, 3);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, true,
                                       buf, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 16), ==, 1);

    /* ETDAS set: one block per namespace slot */
    qtest_memset(qts, buf, 0, 512);
    qtest_writeb(qts, buf + 1, 1);
    g_assert_cmpint(femu_hbs(&c, true, buf), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, true,
                                       buf, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 16), ==, 1 + nn);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, false,
                                       buf, 1024, 512), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, blk, sizeof(blk));
    qtest_memread(qts, buf + 512, ns1, sizeof(ns1));
    g_assert_cmpuint(ldq_le_p(ns1 + 8), >, 0);          /* host pages */
    g_assert_cmpint(memcmp(blk, ns1, sizeof(blk)), ==, 0);

    /* The same read peak is available through a partial vendor log. */
    g_assert_cmpuint(ldq_le_p(ns1 + 32), >, 0);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0xc0, buf, 8, 32)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, ldq_le_p(ns1 + 32));

    /* MCDA: up to Data Area 3 creates none; a reserved value is refused */
    g_assert_cmpint(femu_tel_mcda(&c, buf, 3), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 16), ==, 1);
    g_assert_cmpint(femu_tel_mcda(&c, buf, 4), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf + 16), ==, 1 + nn);
    g_assert_cmpint(femu_tel_mcda(&c, buf, 5), ==, NVME_INVALID_FIELD);

    /*
     * Log 08h: a trigger captures Data Area 4 too; RAE keeps it, a read
     * without RAE hands it over, and the next trigger captures again.
     */
    {
        uint32_t res = 0;
        uint16_t cid, want;

        g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0,
                                                 1u << 10, NULL)), ==,
                        NVME_SUCCESS);
        for (int round = 0; round < 2; round++) {
            want = femu_aer(&c);
            femu_tel_trigger(qts);
            g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                            NVME_SUCCESS);
            g_assert_cmpint(cid, ==, want);
            /* header, controller block, namespace 1 */
            g_assert_cmphex(femu_tel_ctrl(&c, buf, 1536, true), ==,
                            NVME_SUCCESS);
            g_assert_cmpuint(qtest_readl(qts, buf + 16), ==, 1 + nn);
            qtest_memread(qts, buf + 1024, ns1, sizeof(ns1));
            g_assert_cmpuint(ldq_le_p(ns1 + 8), >, 0);  /* host pages */
            g_assert_cmphex(femu_tel_ctrl(&c, buf, 512, false), ==,
                            NVME_SUCCESS);
            g_assert_cmphex(femu_tel_ctrl(&c, buf, 512, true), ==,
                            NVME_SUCCESS);
            g_assert_cmpuint(qtest_readb(qts, buf + 382), ==, 0);
            g_assert_cmpuint(qtest_readl(qts, buf + 16), ==, 0);
            femu_round_trip(&c, 7);
        }
    }

    femu_disable(&c);
    guest_free(alloc, buf);
}

/* Get Log 08h with RAE set or clear, @len bytes from 0 (one PRP page) */
static uint16_t femu_tel_ctrl(FemuCtrlState *c, uint64_t buf, uint32_t len,
                              bool rae)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(0x08 | (rae ? 1u << 15 : 0) |
                            (((len >> 2) - 1) << 16));
    return FEMU_SC(femu_admin(c, &cmd));
}

static void femu_tel_trigger(QTestState *qts)
{
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/telc',"
                             "'property':'x-telemetry-trigger',"
                             "'value':true}}");
}

/*
 * Controller-initiated telemetry (log 08h, Base 2.3 Figure 220): empty
 * at first; a trigger captures once (TCDA 1, TCDGN 1, reason, data
 * areas) and sends Telemetry Log Changed when AEC bit 10 is on; both logs
 * show TCDA and TCDGN at 382 and 383; RAE keeps the capture, a read
 * without RAE hands it over; a held capture is not overwritten; a reset
 * keeps it; enabling bit 10 later sends the notice for a held capture.
 * The capture holds the statistics of its moment. Turning bit 10 off and on
 * does not resend a notice the host has not acknowledged. A temperature
 * threshold crossed without the thermal model triggers too, also after a
 * reset that moved the threshold back.
 */
void femu_test_telemetry_ctrl(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t raw = 0;
    uint64_t buf = femu_alloc_64k(alloc, &raw);
    uint8_t h[1024];
    uint8_t snap[512];
    uint64_t hw1;
    uint32_t res = 0;
    uint16_t cid, want;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (i = 0; i < 4; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8,
                                        buf + 32768)), ==, NVME_SUCCESS);
    }
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 512, false), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, h, 512);
    g_assert_cmpuint(h[381], ==, 1);
    g_assert_cmpuint(h[382], ==, 0);
    g_assert_cmpuint(h[383], ==, 0);
    g_assert_cmpuint(lduw_le_p(&h[8]), ==, 0);

    /* AEC bit 10 on, an AER out, then a trigger: the notice comes */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 10,
                                             NULL)), ==, NVME_SUCCESS);
    want = femu_aer(&c);
    femu_tel_trigger(qts);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x080202);
    /* the host log shows the same state */
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, false,
                                       buf, 512, 0), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 382), ==, 1);
    g_assert_cmpuint(qtest_readb(qts, buf + 383), ==, 1);
    /* RAE keeps it: header, reason, data areas */
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 1024, true), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, h, 1024);
    g_assert_cmpuint(h[382], ==, 1);
    g_assert_cmpuint(h[383], ==, 1);
    g_assert_cmpuint(lduw_le_p(&h[8]), ==, 1);
    g_assert_cmpmem(&h[384], 9, "FEMU test", 9);
    /* data area 1: the statistics, as a host capture of now shows them */
    g_assert_cmpuint(ldq_le_p(&h[512 + 8]), >, 0);  /* host_write_pages */
    memcpy(snap, &h[512], sizeof(snap));
    hw1 = ldq_le_p(&snap[8]);
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, true,
                                       buf, 1024, 0), ==, NVME_SUCCESS);
    qtest_memread(qts, buf + 512, h, 512);
    g_assert_cmpmem(h, 512, snap, 512);
    /* later writes and a second trigger leave the held capture as it was */
    for (i = 0; i < 4; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 64 + i * 8,
                                        buf + 32768)), ==, NVME_SUCCESS);
    }
    femu_tel_trigger(qts);
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 1024, true), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, h, 1024);
    g_assert_cmpuint(h[382], ==, 1);
    g_assert_cmpuint(h[383], ==, 1);
    g_assert_cmpmem(&h[512], 512, snap, 512);
    /*
     * The notice went out and is not acknowledged: bit 10 off and on again
     * sends nothing, so the next completion is this command's own.
     */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 10,
                                             NULL)), ==, NVME_SUCCESS);
    want = femu_aer(&c);
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 512, true), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 382), ==, 1);
    /* without RAE the capture goes; the log is header only */
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 512, false), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 1024, false), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, h, 1024);
    g_assert_cmpuint(h[382], ==, 0);
    g_assert_cmpuint(h[383], ==, 1);
    g_assert_cmpuint(lduw_le_p(&h[8]), ==, 0);

    /* the next capture is generation 2; a held one is not overwritten */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    femu_tel_trigger(qts);
    femu_tel_trigger(qts);
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 1024, true), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 382), ==, 1);
    g_assert_cmpuint(qtest_readb(qts, buf + 383), ==, 2);
    qtest_memread(qts, buf + 512, snap, sizeof(snap));
    g_assert_cmpuint(ldq_le_p(&snap[8]), >, hw1);

    /* a reset keeps it, data included; enabling bit 10 sends the notice */
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 1024, true), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, h, 1024);
    g_assert_cmpuint(h[382], ==, 1);
    g_assert_cmpuint(h[383], ==, 2);
    g_assert_cmpmem(&h[512], 512, snap, 512);
    want = femu_aer(&c);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 10,
                                             NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_complete(&c, &c.admin, &cid, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(cid, ==, want);
    g_assert_cmphex(res & 0xffffff, ==, 0x080202);

    /*
     * No thermal model: a threshold below the temperature is a trigger.
     * The reset restores the threshold, so lowering it again is a new one.
     */
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 512, false), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x04, false, 0, 200,
                                             NULL)), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 512, false), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, h, 512);
    g_assert_cmpuint(h[383], ==, 3);
    g_assert_cmpmem(&h[384], 16, "FEMU temperature", 16);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x04, false, 0, 200,
                                             NULL)), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_tel_ctrl(&c, buf, 512, true), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, buf + 382), ==, 1);
    g_assert_cmpuint(qtest_readb(qts, buf + 383), ==, 4);

    guest_free(alloc, raw);
    femu_disable(&c);
}

/* an I/O command of @nlb blocks at @slba with data at @prp; as above */
static uint16_t femu_opal_cmd(FemuCtrlState *c, uint8_t opc, uint64_t slba,
                              uint32_t nlb, uint32_t dw11, uint64_t prp)
{
    NvmeCmd cmd = { 0 };
    uint16_t sc;

    cmd.opcode = opc;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(prp);
    cmd.cdw10 = cpu_to_le32((uint32_t)slba);
    cmd.cdw11 = cpu_to_le32(dw11 ? dw11 : (uint32_t)(slba >> 32));
    cmd.cdw12 = cpu_to_le32(nlb - 1);
    sc = femu_io(c, &cmd);
    if (sc == NVME_ACCESS_DENIED) {
        g_assert_cmphex(femu_io_status & NVME_DNR, ==, NVME_DNR);
    }
    return sc;
}

/*
 * x-opal on a 256 MiB bbssd namespace, so the 128 MiB MBR (LBAs below
 * 262144) ends inside it: the shadow end, zeros outside the shadow,
 * Compare and a Copy source in the shadow, DSM, Write Zeroes and Write
 * Uncorrectable on a locked range, the Copy formats, and a system reset,
 * which is a TCG Hardware Reset.
 */
void femu_test_opal_shadow(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    static const char pin[] = "FEMU-MSID-opal-mbr";
    static const char mbr[] = "SHADOW-AT-LBA-8";
    static const int range[] = { 3, 4, 5, 6, 7, 8, -1 };
    static const uint64_t locked[] = { 262144, 64, 1, 1, 1, 1 };
    static const int rw[] = { 7, 8, -1 };
    static const uint64_t open[] = { 0, 0 };
    static const int en[] = { 1, -1 };
    static const int done[] = { 2, -1 };
    static const uint64_t one[] = { 1 };
    const uint64_t far = 300000;
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=om,addr=5,devsz_mb=256,"
        "femu_mode=1,oncs=415,x-opal=on,serial=opal-mbr");
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf;
    uint64_t io;
    uint64_t desc;
    uint8_t got[FEMU_DATA_SIZE];
    uint8_t want[FEMU_DATA_SIZE];
    uint8_t d[32] = { 0 };
    uint8_t r[256];
    uint8_t hw[2] = { 1, 0 };
    FemuTb t = { .n = 0 };
    uint32_t tsn = 0;

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(&qs->alloc, 8192);
    io = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);
    desc = guest_alloc(&qs->alloc, 4096);

    /* data in and out of the shadow before any lock */
    memset(want, 0x3C, sizeof(want));
    qtest_memwrite(qts, io, want, sizeof(want));
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 8, io), ==, 0);
    memset(want, 0xC3, sizeof(want));
    qtest_memwrite(qts, io, want, sizeof(want));
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 262144, io), ==, 0);

    g_assert_cmpuint(femu_opal_open(&c, qts, buf, 0x0000020500000001ull,
                                    0x0000000900000006ull, pin, &tsn), ==, 0);
    femu_tb_call(&t, FEMU_OPAL_LOCKING_SP, 0x0000000600000203ull);
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    femu_opal_eos(&c, qts, buf, tsn);
    g_assert_cmpuint(femu_opal_open(&c, qts, buf, FEMU_OPAL_LOCKING_SP,
                                    0x0000000900010001ull, pin, &tsn), ==, 0);
    /* Range1 is the 64 LBAs just past the shadow; MBR bytes at LBA 8 */
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    range, locked), ==, 0);
    t.n = 0;
    femu_tb_call(&t, 0x0000080400000000ull, 0x0000000600000017ull);
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 0;
    femu_tb_u(&t, 8 * 512);
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 1;
    femu_tb_bytes(&t, (const uint8_t *)mbr, strlen(mbr));
    t.b[t.n++] = 0xF3;
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_MBRCTL,
                                    en, one), ==, 0);

    /* inside: the MBR bytes of that LBA, not the media */
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 8, io), ==, 0);
    qtest_memread(qts, io, got, sizeof(got));
    memset(want, 0, sizeof(want));
    memcpy(want, mbr, strlen(mbr));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
    /* Compare against the MBR bytes: equal, then one byte off */
    qtest_memwrite(qts, io, want, sizeof(want));
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_COMPARE, 8, 8, 0, io), ==, 0);
    want[0] ^= 1;
    qtest_memwrite(qts, io, want, sizeof(want));
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_COMPARE, 8, 8, 0, io), ==,
                    NVME_CMP_FAILURE);
    want[0] ^= 1;
    /* across the shadow end: refused; past it, read locked: zeros */
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 262140, io), ==,
                    NVME_ACCESS_DENIED);
    qtest_memset(qts, io, 0xFF, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 262144, io), ==, 0);
    qtest_memread(qts, io, got, sizeof(got));
    memset(want, 0, sizeof(want));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_VERIFY, 262144, 8, 0, 0), ==,
                    NVME_ACCESS_DENIED);
    /* every write class on the locked range is refused */
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 262144, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_WRITE_ZEROES, 262150, 1, 0,
                                  0), ==, NVME_ACCESS_DENIED);
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_WRITE_UNCOR, 262150, 1, 0,
                                  0), ==, NVME_ACCESS_DENIED);
    memset(d, 0, sizeof(d));
    stl_le_p(d + 4, 4);
    stq_le_p(d + 8, 262200);
    qtest_memwrite(qts, desc, d, 16);
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_DSM, 0, 1, 1 << 2, desc), ==,
                    NVME_ACCESS_DENIED);

    /* Copy: format 2 refused; a shadow source copies the MBR bytes */
    memset(d, 0, sizeof(d));
    stq_le_p(d + 8, 8);
    stw_le_p(d + 16, 7);
    qtest_memwrite(qts, desc, d, 32);
    /* CDW12 holds NR - 1 and the format in bits 11:8 */
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_COPY, far, (2 << 8) + 1, 0,
                                  desc), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_COPY, 262144, 1, 0, desc),
                    ==, NVME_ACCESS_DENIED);
    g_assert_cmphex(femu_opal_cmd(&c, NVME_CMD_COPY, far, 1, 0, desc), ==, 0);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_MBRCTL,
                                    done, one), ==, 0);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, far, io), ==, 0);
    qtest_memread(qts, io, got, sizeof(got));
    memcpy(want, mbr, strlen(mbr));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
    /* Done: LBA 8 is the media again */
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 8, io), ==, 0);
    qtest_memread(qts, io, got, sizeof(got));
    memset(want, 0x3C, sizeof(want));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));

    /* unlock, then Block SID asks to clear on a Hardware Reset */
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    rw, open), ==, 0);
    memset(want, 0x77, sizeof(want));
    qtest_memwrite(qts, io, want, sizeof(want));
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 262144, io), ==, 0);
    qtest_memwrite(qts, buf, hw, sizeof(hw));
    g_assert_cmphex(femu_sec(&c, true, 2, 0x0005, buf, 512), ==, 0);
    qtest_memset(qts, buf, 0, 2048);
    g_assert_cmphex(femu_sec(&c, false, 1, 1, buf, 2048), ==, 0);
    qtest_memread(qts, buf, r, sizeof(r));
    g_assert_cmphex(r[152], ==, 0x02);

    /* system reset: Block SID clears; LockOnReset {0} does not lock */
    qtest_qmp_assert_success(qts, "{'execute':'system_reset'}");
    qtest_qmp_eventwait(qts, "RESET");
    qpci_device_enable(pdev);
    qpci_iounmap(pdev, c.bar);
    c.bar = qpci_iomap(pdev, 0, NULL);
    qtest_memset(qts, buf, 0, 2048);
    g_assert_cmphex(femu_sec(&c, false, 1, 1, buf, 2048), ==, 0);
    qtest_memread(qts, buf, r, sizeof(r));
    g_assert_cmphex(r[152], ==, 0);
    /* no lock and no shadow came back: the media, not zeros */
    qtest_memset(qts, io, 0, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 262144, io), ==, 0);
    qtest_memread(qts, io, got, sizeof(got));
    g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
    /* the old session is gone: a new one opens */
    g_assert_cmpuint(femu_opal_open(&c, qts, buf, FEMU_OPAL_LOCKING_SP,
                                    0x0000000900010001ull, pin, &tsn), ==, 0);
    femu_opal_eos(&c, qts, buf, tsn);

    g_free(pdev);
    qtest_pc_shutdown(qs);
}

static uint64_t femu_opal_gkey(QTestState *qts)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/ocf',"
                           "'property':'x-opal-gkey'}}");
    uint64_t value = qdict_get_int(rsp, "return");

    qobject_unref(rsp);
    return value;
}

/*
 * x-opal models encryption, so FNA has CRYES and Format SES 010b is a
 * cryptographic erase: the data goes and every range gets a new key. SES
 * 000b and 001b keep the keys, and a write-locked LBA refuses the Format
 * (SIIS 6.7.3). An open transaction stays true: its commit erases nothing
 * written after the Format. A crypto Sanitize also changes the keys.
 */
void femu_test_opal_crypto_format(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    static const char pin[] = "FEMU-MSID-opal-cry";
    static const int range[] = { 3, 4, 5, 6, 7, 8, -1 };
    static const uint64_t wlock[] = { 64, 64, 1, 1, 0, 1 };
    static const int rw[] = { 7, 8, -1 };
    static const uint64_t open[] = { 0, 0 };
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=ocf,addr=5,devsz_mb=256,"
        "femu_mode=1,sanitize_ops=on,x-opal=on,serial=opal-cry");
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    FemuTb t = { .n = 0 };
    uint8_t r[2048];
    uint32_t tsn = 0;
    uint64_t buf;
    uint64_t io;
    uint64_t g;

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(&qs->alloc, 8192);
    io = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);

    g_assert_cmphex(FEMU_SC(femu_identify(&c, 0, 1, 0, buf)), ==, 0);
    g_assert_cmphex(qtest_readb(qts, buf + FEMU_ID_FNA), ==, FEMU_FNA_CRYES);

    /* SES 010b: the data and the keys go */
    femu_opal_fill(&c, qts, 1, 64, io, 0x5A);
    g = femu_opal_gkey(qts);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 2)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_opal_gkey(qts), !=, g);
    femu_opal_expect(&c, qts, 1, 64, io, 0);
    /* SES 000b and 001b keep the keys; 011b is reserved */
    g = femu_opal_gkey(qts);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 1)), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 3)), ==, NVME_INVALID_FIELD);
    g_assert_cmpuint(femu_opal_gkey(qts), ==, g);
    /* a crypto Sanitize changes the keys too; a Block Erase does not */
    cmd.opcode = FEMU_ADM_SANITIZE;
    cmd.cdw10 = cpu_to_le32(2);
    g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_opal_gkey(qts), ==, g);
    cmd.cdw10 = cpu_to_le32(4);
    g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_opal_gkey(qts), !=, g);

    /* owned: a write-locked LBA refuses the Format and keeps the keys */
    g_assert_cmpuint(femu_opal_open(&c, qts, buf, 0x0000020500000001ull,
                                    0x0000000900000006ull, pin, &tsn), ==, 0);
    femu_tb_call(&t, FEMU_OPAL_LOCKING_SP, 0x0000000600000203ull);
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    femu_opal_eos(&c, qts, buf, tsn);
    g_assert_cmpuint(femu_opal_open(&c, qts, buf, FEMU_OPAL_LOCKING_SP,
                                    0x0000000900010001ull, pin, &tsn), ==, 0);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    range, wlock), ==, 0);
    g = femu_opal_gkey(qts);
    g_assert_cmphex(femu_format(&c, 1, 0, 2), ==,
                    NVME_INVALID_FORMAT | NVME_DNR);
    g_assert_cmpuint(femu_opal_gkey(qts), ==, g);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    rw, open), ==, 0);

    /* a Format in an open transaction; its commit keeps the new data */
    t.n = 0;
    t.b[t.n++] = 0xFB;
    t.b[t.n++] = 0;
    femu_tb_call(&t, 0x0000080400000000ull, 0x0000000600000017ull);
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 0;
    t.b[t.n++] = 0;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 1;
    femu_tb_bytes(&t, (const uint8_t *)"T", 1);
    t.b[t.n++] = 0xF3;
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 2)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_opal_gkey(qts), !=, g);
    femu_opal_fill(&c, qts, 1, 64, io, 0x6B);
    t.n = 0;
    t.b[t.n++] = 0xFC;
    t.b[t.n++] = 0;
    g_assert_cmpuint(femu_opal_xfer(&c, qts, buf, &t, tsn, r), ==, 2);
    g_assert_cmphex(r[57], ==, 0);
    femu_opal_expect(&c, qts, 1, 64, io, 0x6B);
    femu_opal_eos(&c, qts, buf, tsn);

    g_free(pdev);
    qtest_pc_shutdown(qs);
}

/* ---- x-opal-mpa: MEK Multiparty Authorization over NVMe ---- */

#define FEMU_MPA_AC(x)          (0x0000170100000000ull + (x))
#define FEMU_MPA_CERT(c)        (0x0000000A00000400ull + (c))
#define FEMU_MPA_CERTDATA(c)    (0x0000180000000000ull + ((uint64_t)(c) << 32))
#define FEMU_MPA_M(m)           (0x0000000600000B00ull + (m))
#define FEMU_MPA_KAES1          0x0000080600030001ull
#define FEMU_MPA_LSP_ADMIN1     0x0000000900010001ull

/* a uint atom at @p (tiny or short); *len gets its length */
static uint64_t femu_mpa_uint(const uint8_t *p, uint32_t *len)
{
    uint64_t v = 0;
    uint32_t i;

    if (p[0] < 0x40) {
        *len = 1;
        return p[0];
    }
    g_assert_cmphex(p[0] & 0xF0, ==, 0x80);
    for (i = 0; i < (p[0] & 0x0F); i++) {
        v = v << 8 | p[1 + i];
    }
    *len = 1 + (p[0] & 0x0F);
    return v;
}

/* read Certificate @cn: its CertSize, then its CertificateData bytes */
static uint32_t femu_mpa_cert(FemuCtrlState *c, QTestState *qts,
                              uint64_t buf, uint32_t tsn, int cn,
                              uint8_t *der)
{
    FemuTb t = { .n = 0 };
    uint8_t r[2048];
    uint32_t len;
    uint32_t al;
    uint64_t size;

    femu_tb_call(&t, FEMU_MPA_CERT(cn), 0x0000000600000016ull);
    t.b[t.n++] = 0xF0;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 3;                     /* startColumn 3 */
    t.b[t.n++] = 3;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 4;
    t.b[t.n++] = 4;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF1;
    femu_tb_end(&t);
    g_assert_cmpuint(femu_opal_xfer(c, qts, buf, &t, tsn, r), >, 0);
    /* SL SL SN 3 CertificateData-UID EN SN 4 size EN EL EL */
    g_assert_cmphex(r[59], ==, 3);
    g_assert_cmphex(r[60], ==, 0xA8);
    g_assert_cmphex(r[71], ==, 4);
    size = femu_mpa_uint(r + 72, &al);
    g_assert_cmpuint(size, >, 100);
    g_assert_cmpuint(size, <, 512);
    t.n = 0;
    femu_tb_call(&t, FEMU_MPA_CERTDATA(cn), 0x0000000600000016ull);
    t.b[t.n++] = 0xF0;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 1;
    t.b[t.n++] = 0;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 2;
    femu_tb_u(&t, size - 1);
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF1;
    femu_tb_end(&t);
    g_assert_cmpuint(femu_opal_xfer(c, qts, buf, &t, tsn, r), >, size);
    /* SL, a medium atom of @size bytes */
    g_assert_cmphex(r[56], ==, 0xF0);
    g_assert_cmphex(r[57] & 0xF8, ==, 0xD0);
    len = (r[57] & 0x07) << 8 | r[58];
    g_assert_cmpuint(len, ==, size);
    memcpy(der, r + 59, size);
    return size;
}

/* the key after the SubjectPublicKeyInfo header with OID 1.3.101.@alg */
static void femu_mpa_spki(const uint8_t *der, uint32_t len, uint8_t alg,
                          uint8_t pk[32])
{
    const uint8_t pat[] = { 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65,
                            alg, 0x03, 0x21, 0x00 };
    uint32_t i;

    for (i = 0; i + sizeof(pat) + 32 <= len; i++) {
        if (!memcmp(der + i, pat, sizeof(pat))) {
            memcpy(pk, der + i + sizeof(pat), 32);
            return;
        }
    }
    g_assert_not_reached();
}

/* the Ed25519 signature of @der: the TBS is its first item */
static bool femu_mpa_signed(const uint8_t *der, uint32_t len,
                            const uint8_t pk[32])
{
    uint32_t h = der[1] == 0x82 ? 4 : der[1] == 0x81 ? 3 : 2;
    uint32_t th = der[h + 1] == 0x82 ? 4 : der[h + 1] == 0x81 ? 3 : 2;
    uint32_t tl = th == 4 ? (der[h + 2] << 8 | der[h + 3]) :
                  th == 3 ? der[h + 2] : der[h + 1];

    return femu_ed25519_verify(der + len - 64, der + h, th + tl, pk);
}

/*
 * MPA method @m on AC @x, the access keys sealed on a host HPKE context
 * to @pk with info = method UID || AC UID. @ak2 is the new key of
 * ChangeAccessKey. @txn starts a transaction first. Returns the status.
 */
static uint8_t femu_mpa_call_t(FemuCtrlState *c, QTestState *qts,
                               uint64_t buf, uint32_t tsn, int m, int x,
                               const uint8_t *pk, const uint8_t *ak,
                               const uint8_t *ak2, bool txn)
{
    FemuTb t = { .n = 0 };
    FemuHpkeCtx h;
    uint8_t info[16];
    uint8_t ske[32];
    uint8_t enc[32];
    uint8_t ct[48];
    int i;

    stq_be_p(info, FEMU_MPA_M(m));
    stq_be_p(info + 8, FEMU_MPA_AC(x));
    for (i = 0; i < 32; i++) {
        ske[i] = g_test_rand_int();
    }
    g_assert_true(femu_hpke_setup_s(&h, enc, ske, pk, info, 16));
    if (txn) {
        t.b[t.n++] = 0xFB;
        t.b[t.n++] = 0;
    }
    femu_tb_call(&t, FEMU_MPA_AC(x), FEMU_MPA_M(m));
    if (ak) {
        femu_tb_bytes(&t, enc, 32);
        g_assert_true(femu_hpke_seal(&h, ct, NULL, 0, ak, 32));
        femu_tb_bytes(&t, ct, 48);
    }
    if (ak2) {
        g_assert_true(femu_hpke_seal(&h, ct, NULL, 0, ak2, 32));
        femu_tb_bytes(&t, ct, 48);
    }
    return femu_opal_run(c, qts, buf, &t, tsn);
}

static uint8_t femu_mpa_call(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                             uint32_t tsn, int m, int x, const uint8_t *pk,
                             const uint8_t *ak, const uint8_t *ak2)
{
    return femu_mpa_call_t(c, qts, buf, tsn, m, x, pk, ak, ak2, false);
}

/* Set column @col of @obj to a list of AC references; @acs ends with 0 */
static uint8_t femu_mpa_list(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                             uint32_t tsn, uint64_t obj, int col,
                             const int *acs)
{
    FemuTb t = { .n = 0 };
    int i;

    femu_tb_call(&t, obj, 0x0000000600000017ull);
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 1;
    t.b[t.n++] = 0xF0;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = col;
    t.b[t.n++] = 0xF0;
    for (i = 0; acs[i]; i++) {
        femu_tb_uid(&t, FEMU_MPA_AC(acs[i]));
    }
    t.b[t.n++] = 0xF1;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF1;
    t.b[t.n++] = 0xF3;
    return femu_opal_run(c, qts, buf, &t, tsn);
}

/* the AC count of list column @col of K_AES_256 Range1 */
static int femu_mpa_list_len(FemuCtrlState *c, QTestState *qts, uint64_t buf,
                             uint32_t tsn, int col)
{
    FemuTb t = { .n = 0 };
    uint8_t r[2048];
    int k = 0;
    int i;

    femu_tb_call(&t, FEMU_MPA_KAES1, 0x0000000600000016ull);
    t.b[t.n++] = 0xF0;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 3;
    t.b[t.n++] = col;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF2;
    t.b[t.n++] = 4;
    t.b[t.n++] = col;
    t.b[t.n++] = 0xF3;
    t.b[t.n++] = 0xF1;
    femu_tb_end(&t);
    g_assert_cmpuint(femu_opal_xfer(c, qts, buf, &t, tsn, r), >, 0);
    /* SL SL SN col SL {A8 uid} EL EN EL EL */
    g_assert_cmphex(r[59], ==, col);
    g_assert_cmphex(r[60], ==, 0xF0);
    for (i = 61; r[i] == 0xA8; i += 9) {
        k++;
    }
    g_assert_cmphex(r[i], ==, 0xF1);
    return k;
}

static void femu_mpa_power_cycle(QTestState *qts)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/mpa',"
                           "'property':'x-opal-power-cycle','value':true}}");

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/*
 * x-opal-mpa over NVMe: Certificate1 is signed by Certificate2 and names
 * the HPKE suite; a Range1 key bound to two ACs reads and writes only
 * while both are enabled; DisableAccess locks it and EnableAccess does not
 * unlock it; an aborted transaction undoes an Initialize; a TCG power
 * cycle disables every AC and makes a new KEM key, and the old access key
 * still works; a Format crypto erase keeps the lists.
 */
void femu_test_opal_mpa(void *obj, void *data, QGuestAllocator *alloc)
{
    static const char pin[] = "FEMU-MSID-opal-mpa";
    static const uint8_t hpke[] = { 0x06, 0x06, 0x67, 0x81, 0x05, 0x15, 0x01,
                                    0x01, 0x04, 0x0B, 0x30, 0x09, 0x02, 0x01,
                                    0x20, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03 };
    static const uint8_t ak1[32] = "party one access key, 32 bytes.";
    static const uint8_t ak2[32] = "party two access key, 32 bytes.";
    static const uint8_t ak3[32] = "party three access key, 32 byte";
    static const int range[] = { 3, 4, 5, 6, 7, 8, -1 };
    static const uint64_t open_r[] = { 64, 64, 1, 1, 0, 0 };
    static const int rw[] = { 7, 8, -1 };
    static const uint64_t unlock[] = { 0, 0 };
    static const int both[] = { 1, 2, 0 };
    static const int one[] = { 1, 0 };
    static const int two[] = { 2, 0 };
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=mpa,addr=5,devsz_mb=256,"
        "femu_mode=1,x-opal=on,x-opal-mpa=on,serial=opal-mpa");
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    FemuTb t = { .n = 0 };
    uint8_t c1[512];
    uint8_t c2[512];
    uint8_t id_pk[32];
    uint8_t kem[32];
    uint8_t kem0[32];
    uint8_t r[2048];
    uint32_t l1;
    uint32_t l2;
    uint32_t tsn = 0;
    uint32_t i;
    uint64_t buf;
    uint64_t io;
    bool found = false;

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(&qs->alloc, 8192);
    io = guest_alloc(&qs->alloc, FEMU_DATA_SIZE);

    g_assert_cmpuint(femu_opal_open(&c, qts, buf, 0x0000020500000001ull,
                                    0x0000000900000006ull, pin, &tsn), ==, 0);
    femu_tb_call(&t, FEMU_OPAL_LOCKING_SP, 0x0000000600000203ull);
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    femu_opal_eos(&c, qts, buf, tsn);
    g_assert_cmpuint(femu_opal_open(&c, qts, buf, FEMU_OPAL_LOCKING_SP,
                                    FEMU_MPA_LSP_ADMIN1, pin, &tsn), ==, 0);

    /* the certificates: Certificate2 signs Certificate1 and itself */
    l1 = femu_mpa_cert(&c, qts, buf, tsn, 1, c1);
    l2 = femu_mpa_cert(&c, qts, buf, tsn, 2, c2);
    femu_mpa_spki(c2, l2, 0x70, id_pk);
    femu_mpa_spki(c1, l1, 0x6E, kem);
    g_assert_true(femu_mpa_signed(c2, l2, id_pk));
    g_assert_true(femu_mpa_signed(c1, l1, id_pk));
    for (i = 0; i + sizeof(hpke) <= l1; i++) {
        found |= !memcmp(c1 + i, hpke, sizeof(hpke));
    }
    g_assert_true(found);

    /* Range1 at LBA 64, unlocked, bound to AC1 and AC2 */
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1,
                                    range, open_r), ==, 0);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 1, 1, kem, ak1, NULL),
                     ==, 0);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 1, 2, kem, ak2, NULL),
                     ==, 0);
    g_assert_cmpuint(femu_mpa_list(&c, qts, buf, tsn, FEMU_MPA_KAES1, 6,
                                   both), ==, 0);
    femu_opal_fill(&c, qts, 1, 64, io, 0x5A);
    t.n = 0;
    femu_tb_call(&t, FEMU_MPA_KAES1, 0x0000000600000010ull);
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    g_assert_cmpint(femu_mpa_list_len(&c, qts, buf, tsn, 5), ==, 2);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 64, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 4, 1, kem, ak2, NULL),
                     ==, 0x3F);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 4, 1, kem, ak1, NULL),
                     ==, 0);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_WRITE, 64, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 4, 2, kem, ak2, NULL),
                     ==, 0);
    /* both enabled: the GenKey erased the old data, the range works */
    femu_opal_expect(&c, qts, 1, 64, io, 0);
    femu_opal_fill(&c, qts, 1, 64, io, 0x6B);
    /* DisableAccess locks, EnableAccess does not unlock */
    t.n = 0;
    femu_tb_call(&t, FEMU_MPA_AC(2), FEMU_MPA_M(5));
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 64, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1, rw,
                                    unlock), ==, 0x01);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 4, 2, kem, ak2, NULL),
                     ==, 0);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 64, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1, rw,
                                    unlock), ==, 0);
    femu_opal_expect(&c, qts, 1, 64, io, 0x6B);

    /* an aborted transaction undoes the Initialize of AC3 */
    g_assert_cmpuint(femu_mpa_call_t(&c, qts, buf, tsn, 1, 3, kem, ak3, NULL,
                                     true), ==, 0);
    t.n = 0;
    t.b[t.n++] = 0xFC;
    t.b[t.n++] = 1;
    g_assert_cmpuint(femu_opal_xfer(&c, qts, buf, &t, tsn, r), ==, 2);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 4, 3, kem, ak3, NULL),
                     ==, 0x0C);

    /* a TCG power cycle: the ACs go disabled and Range1 locks */
    femu_opal_eos(&c, qts, buf, tsn);
    femu_mpa_power_cycle(qts);
    g_assert_cmphex(femu_opal_rw(&c, NVME_CMD_READ, 64, io), ==,
                    NVME_ACCESS_DENIED);
    g_assert_cmpuint(femu_opal_open(&c, qts, buf, FEMU_OPAL_LOCKING_SP,
                                    FEMU_MPA_LSP_ADMIN1, pin, &tsn), ==, 0);
    memcpy(kem0, kem, 32);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 4, 1, kem0, ak1, NULL),
                     ==, 0x0C);
    l1 = femu_mpa_cert(&c, qts, buf, tsn, 1, c1);
    femu_mpa_spki(c1, l1, 0x6E, kem);
    g_assert_cmpint(memcmp(kem, kem0, 32), !=, 0);
    g_assert_true(femu_mpa_signed(c1, l1, id_pk));
    /* the seals stay: the same access keys enable the ACs again */
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 4, 1, kem, ak1, NULL),
                     ==, 0);
    g_assert_cmpuint(femu_mpa_call(&c, qts, buf, tsn, 4, 2, kem, ak2, NULL),
                     ==, 0);
    g_assert_cmpuint(femu_opal_lset(&c, qts, buf, tsn, FEMU_OPAL_LOCK1, rw,
                                    unlock), ==, 0);
    femu_opal_expect(&c, qts, 1, 64, io, 0x6B);

    /* Format crypto erase with Active [AC1] and Pending [AC2] */
    g_assert_cmpuint(femu_mpa_list(&c, qts, buf, tsn, FEMU_MPA_KAES1, 6, one),
                     ==, 0);
    t.n = 0;
    femu_tb_call(&t, FEMU_MPA_KAES1, 0x0000000600000010ull);
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    g_assert_cmpuint(femu_mpa_list(&c, qts, buf, tsn, FEMU_MPA_KAES1, 6, two),
                     ==, 0);
    t.n = 0;
    femu_tb_call(&t, FEMU_MPA_AC(2), FEMU_MPA_M(5));
    g_assert_cmpuint(femu_opal_run(&c, qts, buf, &t, tsn), ==, 0);
    femu_opal_fill(&c, qts, 1, 64, io, 0x7C);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 2)), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_mpa_list_len(&c, qts, buf, tsn, 5), ==, 1);
    g_assert_cmpint(femu_mpa_list_len(&c, qts, buf, tsn, 6), ==, 1);
    femu_opal_expect(&c, qts, 1, 64, io, 0);
    femu_opal_eos(&c, qts, buf, tsn);

    g_free(pdev);
    qtest_pc_shutdown(qs);
}

/* Reservation Report into @buf: 4 KiB, extended layout if @eds */
static uint16_t femu_resv_report(FemuCtrlState *c, uint64_t buf, bool eds)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = 0x0e;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(1023);
    cmd.cdw11 = cpu_to_le32(eds);
    return femu_io(c, &cmd);
}

/*
 * Reservations (Base 2.3, 8.1.24) on one controller. Host Identifier 0
 * makes the controller host X. X registers key A and holds Write
 * Exclusive. A non-zero Host Identifier then makes the same controller a
 * new host Y, which does not hold it: writes conflict, reads do not. Y
 * registers B and preempts A as Write Exclusive - Registrants Only; X's
 * controller gets a Registration Preempted page in log 80h. Release,
 * clear, the generation count, PTPL, the mask and the reset of the Host
 * Identifier follow.
 */
void femu_test_resv(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t io = guest_alloc(alloc, FEMU_DATA_SIZE);
    const uint64_t ka = 0xa1, kb = 0xb2;
    uint8_t r[128];
    uint32_t res = 0;
    uint16_t cntlid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, buf + 520) & (1 << 5), ==, 1 << 5);
    g_assert_cmphex(qtest_readl(qts, buf + 96) & 1, ==, 1);
    cntlid = qtest_readw(qts, buf + 78);
    g_assert_cmphex(femu_identify(&c, 1, 0, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, buf + 31), ==, 0xff);

    /* nothing yet */
    g_assert_cmphex(femu_resv_report(&c, buf, false), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    g_assert_cmpuint(qtest_readb(qts, buf + 4), ==, 0);
    g_assert_cmpuint(qtest_readw(qts, buf + 5), ==, 0);

    /* register A twice; B from the same host conflicts */
    g_assert_cmphex(femu_resv(&c, 0x0d, 0, 0, buf, 0, ka), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_resv(&c, 0x0d, 0, 0, buf, 0, ka), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_resv(&c, 0x0d, 0, 0, buf, 0, kb), ==, 0x083);

    /* acquire WE; again the same type works, another type conflicts */
    g_assert_cmphex(femu_resv(&c, 0x11, 1 << 8, 0, buf, ka, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_resv(&c, 0x11, 1 << 8, 0, buf, ka, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_resv(&c, 0x11, 2 << 8, 0, buf, ka, 0), ==, 0x083);
    g_assert_cmphex(femu_resv(&c, 0x11, 1 << 8, 0, buf, kb, 0), ==, 0x083);
    g_assert_cmphex(femu_resv(&c, 0x11, 1 << 8 | 1 << 3, 0, buf, ka, 0), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_resv_report(&c, buf, false), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, r, 48);
    g_assert_cmpuint(ldl_le_p(r), ==, 2);               /* GEN */
    g_assert_cmpuint(r[4], ==, 1);                      /* RTYPE: WE */
    g_assert_cmpuint(lduw_le_p(r + 5), ==, 1);
    g_assert_cmpuint(lduw_le_p(r + 24), ==, cntlid);
    g_assert_cmpuint(r[26], ==, 1);                     /* holds it */
    g_assert_cmphex(ldq_le_p(r + 40), ==, ka);
    /* the holder writes */
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==,
                    NVME_SUCCESS);

    /* a 128-bit Host Identifier: the controller is now host Y */
    qtest_memset(qts, buf, 0x5a, 16);
    {
        NvmeCmd cmd = { 0 };

        cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(0x81);
        cmd.cdw11 = cpu_to_le32(1);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, 0x00c);
    }
    g_assert_cmphex(femu_resv_report(&c, buf, false), ==, 0x018);
    g_assert_cmphex(femu_resv_report(&c, buf, true), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, r, 128);
    g_assert_cmpuint(lduw_le_p(r + 5), ==, 1);
    g_assert_cmphex(lduw_le_p(r + 64), ==, 0xffff);     /* X: no controller */
    g_assert_cmpuint(r[66], ==, 1);

    /* Y holds nothing: a write conflicts, a read does not */
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==, 0x083);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, io)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_resv(&c, 0x0d, 0, 0, buf, 0, kb), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==, 0x083);

    /*
     * Y preempts A as WERO and X goes. X's controller is now host Y, the
     * issuer, so no notice is made: log 80h reads empty.
     */
    g_assert_cmphex(femu_resv(&c, 0x11, 3 << 8 | 1, 0, buf, kb, ka), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x80, buf, 64, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf), ==, 0);     /* empty */
    g_assert_cmphex(femu_resv_report(&c, buf, true), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, r, 128);
    g_assert_cmpuint(r[4], ==, 3);
    g_assert_cmpuint(lduw_le_p(r + 5), ==, 1);
    g_assert_cmpuint(lduw_le_p(r + 64), ==, cntlid);
    g_assert_cmphex(ldq_le_p(r + 72), ==, kb);
    g_assert_cmphex(r[80], ==, 0x5a);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, io)), ==,
                    NVME_SUCCESS);

    /* release: the type must match; then nothing is held */
    g_assert_cmphex(femu_resv(&c, 0x15, 1 << 8, 0, buf, kb, 0), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_resv(&c, 0x15, 3 << 8, 0, buf, kb, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_resv(&c, 0x15, 3 << 8, 0, buf, kb, 0), ==,
                    NVME_SUCCESS);
    /* PTPL by Set Features and by Register; then clear */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x83, false, 1, 1, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x83, 0, 1, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 1);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x83, 0, 0xffffffff, 0,
                                             NULL)), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_resv(&c, 0x0d, 2u << 30 | 2, 0, buf, kb, kb), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_resv(&c, 0x15, 1, 0, buf, kb, 0), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_resv_report(&c, buf, true), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, r, 64);
    /* register A, A, B, preempt, replace, clear */
    g_assert_cmpuint(ldl_le_p(r), ==, 6);
    g_assert_cmpuint(r[4], ==, 0);
    g_assert_cmpuint(lduw_le_p(r + 5), ==, 0);
    g_assert_cmpuint(r[9], ==, 0);                      /* PTPL cleared */

    /* the mask is namespace state; a reset clears the Host Identifier */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x82, false, 1, 0x2, NULL)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x82, 0, 1, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 0x2);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_resv_report(&c, buf, false), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x82, 0, 1, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 0x2);              /* namespace state stays */
    /* a Controller Level Reset clears the Host Identifier */
    {
        NvmeCmd cmd = { 0 };
        uint8_t hid[16];
        static const uint8_t zero[16];

        qtest_memset(qts, buf, 0xff, 16);
        cmd.opcode = NVME_ADM_CMD_GET_FEATURES;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(0x81);
        cmd.cdw11 = cpu_to_le32(1);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
        qtest_memread(qts, buf, hid, sizeof(hid));
        g_assert_cmpmem(hid, sizeof(hid), zero, sizeof(zero));
    }

    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, io);
    guest_free(alloc, buf);
}

/*
 * Delete and create NSID 1 again while a RAE=1 page holds the old
 * namespace. The RAE=0 read of that page installs nothing for the new
 * namespace, so its block 10 is new and steps LSGC.
 */
void femu_test_lsi_recreate(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t ibuf = guest_alloc(alloc, 4096);
    uint32_t nsid;
    uint16_t cntlid;
    uint8_t flbas;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, ibuf), ==, NVME_SUCCESS);
    cntlid = qtest_readw(qts, ibuf + 78);
    g_assert_cmpint(femu_identify(&c, 1, 0, 0, ibuf), ==, NVME_SUCCESS);
    flbas = qtest_readb(qts, ibuf + 26);
    femu_create_io_queues(&c);
    femu_mark_uncor(&c, 10, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, true), ==, 1);

    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, ibuf, 64, flbas, &nsid), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 1);
    g_assert_cmpint(femu_ns_attach(&c, ibuf, 1, cntlid, true), ==,
                    NVME_SUCCESS);
    femu_mark_uncor(&c, 10, 1);
    /* the held page of the old namespace */
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 2);

    guest_free(alloc, ibuf);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

#define FEMU_LSI_PERSIST_DEV \
    "'driver':'femu','id':'lsi-test','addr':'5','devsz_mb':16," \
    "'femu_mode':1,'oncs':415,'persist_file':%s"

/* unplug (a save of persist_file), plug again (a load), enable */
static QPCIDevice *femu_lsi_replug(QOSState *qs, FemuCtrlState *c,
                                   QPCIDevice *pdev, const char *path)
{
    QDict *rsp;

    femu_disable(c);
    femu_queue_free(c, &c->io);
    qpci_unplug_acpi_device_test(qs->qts, "lsi-test", 5);
    g_free(pdev);
    rsp = qtest_qmp(qs->qts, "{'execute':'device_add','arguments':{"
                    FEMU_LSI_PERSIST_DEV "}}", path);
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    memset(c, 0, sizeof(*c));
    femu_enable(c, pdev, &qs->alloc);
    femu_create_io_queues(c);
    return pdev;
}

/*
 * persist_file keeps the LBA status state (design 15), with a sentinel
 * R whose add_ver differs from the live one at the save:
 *   1: alert gen 1, read gen 1; a new block read at gen 2 before its
 *      alert; one more new block, not read
 *   2: the gen 3 alert comes one LSIRI after enable; read gen 3; a new
 *      block steps; a component failure with AEC off stays pending
 *   3: the pending component alert goes out at once; read gen 4
 *   4: everything acknowledged: no alert
 */
void femu_test_lsi_persist(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-lsi-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "data", NULL);
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=lsi-test,addr=5,"
        "devsz_mb=16,femu_mode=1,oncs=415,persist_file=%s", path);
    QTestState *qts = qs->qts;
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 8192);
    uint16_t want;

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    femu_lsi_aec(&c, true);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 16, false), ==, 0);
    want = femu_aer(&c);
    for (int i = 0; i < 257; i++) {
        femu_mark_uncor(&c, 2 * i, 1);
    }
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC * 11 / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 1);
    femu_mark_uncor(&c, 1000, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 2);
    femu_mark_uncor(&c, 1001, 1);

    pdev = femu_lsi_replug(qs, &c, pdev, path);
    femu_lsi_aec(&c, true);
    want = femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC - 1));
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 3);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 3);
    femu_mark_uncor(&c, 1002, 1);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 4);
    femu_lsi_aec(&c, false);
    femu_lsi_cmd(qts, "component:1");

    pdev = femu_lsi_replug(qs, &c, pdev, path);
    g_assert_cmpint(femu_lsi_state(qts, "comp"), ==, 1);
    want = femu_aer(&c);
    femu_lsi_aec(&c, true);
    g_assert_true(femu_lsi_after(&c, 1000));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 32, false), ==, 4);

    pdev = femu_lsi_replug(qs, &c, pdev, path);
    femu_lsi_aec(&c, true);
    femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, 3 * FEMU_LSI_SEC));
    g_assert_cmpint(femu_lsi_state(qts, "alert"), ==, 0);
    g_assert_cmpint(femu_lsi_state(qts, "g_r"), ==, 4);

    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    unlink(lock);
    unlink(path);
    rmdir(dir);
}

/*
 * persist_file keeps G_pub: generation 2 was announced for blocks 10 and
 * 20, then 20 was repaired. Only G_pub holds 2 after the load, so the
 * unread alert comes back at 2.
 */
void femu_test_lsi_persist_pub(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    g_autofree char *dir = g_dir_make_tmp("femu-lsi-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "data", NULL);
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    QOSState *qs = qtest_pc_boot(
        "-machine pc -nodefaults -device femu,id=lsi-test,addr=5,"
        "devsz_mb=16,femu_mode=1,oncs=415,persist_file=%s", path);
    QPCIDevice *pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(&qs->alloc, 8192);
    uint64_t dbuf = guest_alloc(&qs->alloc, 4096);
    uint16_t want;

    femu_enable(&c, pdev, &qs->alloc);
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
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 20, dbuf), ==, NVME_SUCCESS);

    pdev = femu_lsi_replug(qs, &c, pdev, path);
    femu_lsi_aec(&c, true);
    want = femu_aer(&c);
    g_assert_false(femu_lsi_after(&c, FEMU_LSI_SEC - 1));
    g_assert_true(femu_lsi_after(&c, FEMU_LSI_SEC / 10));
    femu_lsi_alert(&c, want);
    g_assert_cmpint(femu_lsi_gen(&c, buf, 48, false), ==, 2);

    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    guest_free(&qs->alloc, dbuf);
    guest_free(&qs->alloc, buf);
    g_free(pdev);
    qtest_pc_shutdown(qs);
    unlink(lock);
    unlink(path);
    rmdir(dir);
}

/*
 * Past the end of the data, RUH Status sends zeroes (Base 2.3, 7.3.1.1), and
 * so does telemetry, which sends every block asked for. The host's buffer is
 * filled with a pattern first so that bytes left untouched show up.
 */
void femu_test_report_zero_tail(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint8_t page[4096], zero[4096] = { 0 };
    uint64_t mem, buf;
    NvmeCmd cmd = { 0 };
    uint32_t used;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    mem = guest_alloc(alloc, 2 * 4096);
    buf = (mem + 4095) & ~4095ULL;

    memset(page, 0xa5, sizeof(page));
    qtest_memwrite(qts, buf, page, sizeof(page));
    cmd.opcode = FEMU_CMD_IO_MGMT_RECV;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(FEMU_IOMR_RUH_STATUS);
    cmd.cdw11 = cpu_to_le32(sizeof(page) / 4 - 1);
    g_assert_cmpint(femu_io(&c, &cmd), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, page, sizeof(page));
    used = 16 + 32 * lduw_le_p(page + 14);
    g_assert_cmpuint(used, <, sizeof(page));
    g_assert_cmpint(memcmp(page + used, zero, sizeof(page) - used), ==, 0);

    memset(page, 0xa5, sizeof(page));
    qtest_memwrite(qts, buf, page, sizeof(page));
    g_assert_cmpint(femu_get_telemetry(&c, FEMU_LOG_TELEMETRY_HOST, false,
                                       buf, sizeof(page), 0), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, page, sizeof(page));
    g_assert_cmpint(page[0], ==, FEMU_LOG_TELEMETRY_HOST);
    g_assert_cmpint(memcmp(page + 512, zero, sizeof(page) - 512), ==, 0);

    guest_free(alloc, mem);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_ns_mgmt_bbssd_cap(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t nsid;
    int limit = data ? GPOINTER_TO_INT(data) : 4;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    for (i = 1; i <= limit; i++) {
        g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==,
                       NVME_SUCCESS);
        g_assert_cmpuint(nsid, ==, i);
    }
    /* Detached allocations consume FTL resources too. */
    g_assert_cmphex(femu_ns_create(&c, buf, 8, 0, &nsid), ==, 0x116);
    g_assert_cmpint(femu_ns_delete(&c, 2), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 8, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 2);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_bbssd_boot_cap(void *obj, void *data,
                                      QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QDict *rsp;

    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'rejected','addr':'5',"
                    "'devsz_mb':5,'femu_mode':1,'ns_mgmt':true,"
                    "'namespaces':5,'secsz':512,'secs_per_pg':8,"
                    "'pgs_per_blk':16,'blks_per_pl':40,'pls_per_lun':1,"
                    "'luns_per_ch':1,'nchs':1}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                         "desc"), "bbssd_ns_limit"));
    qobject_unref(rsp);

    /*
     * The cap must not constrain fixed boot configurations. Each fixed
     * namespace numbers its pages from its backend offset, so the
     * geometry holds all 5 MiB.
     */
    rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                    "'driver':'femu','id':'fixed','addr':'5',"
                    "'devsz_mb':5,'femu_mode':1,'ns_mgmt':false,"
                    "'namespaces':5,'secsz':512,'secs_per_pg':8,"
                    "'pgs_per_blk':16,'blks_per_pl':80,'pls_per_lun':1,"
                    "'luns_per_ch':1,'nchs':1}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
    qpci_unplug_acpi_device_test(qts, "fixed", 5);
    qos_invalidate_command_line();
}

void femu_test_ns_mgmt_bbssd_capacity(void *obj, void *data,
                                      QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t nsid;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    /* The pool fits this size; one FTL needs part of it for GC reserves. */
    g_assert_cmphex(femu_ns_create(&c, buf, 8192, 0, &nsid), ==, 0x115);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 296), ==, 4 * 1024 * 1024);
    g_assert_cmpint(femu_identify(&c, 0, 0x10, 0, buf), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readl(qts, buf), ==, 0);
    g_assert_cmpint(femu_ns_create(&c, buf, 4096, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 1);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_ns_mgmt_bbssd_isolation(void *obj, void *data,
                                       QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint32_t nsid;
    uint16_t cntlid;
    int pass;
    int i;
    int ns;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    cntlid = qtest_readw(qts, buf + 78);
    g_assert_cmpint(femu_ns_delete(&c, 0xffffffff), ==, NVME_SUCCESS);
    for (ns = 1; ns <= 2; ns++) {
        g_assert_cmpint(femu_ns_create(&c, buf, 4096, 0, &nsid), ==,
                       NVME_SUCCESS);
        g_assert_cmpuint(nsid, ==, ns);
        g_assert_cmpint(femu_ns_attach(&c, buf, nsid, cntlid, true), ==,
                       NVME_SUCCESS);
    }
    femu_create_io_queues(&c);
    for (ns = 1; ns <= 2; ns++) {
        for (i = 0; i < 512; i++) {
            femu_ns_page(&c, buf, ns, i, ns * 32 + i % 17, true);
        }
    }
    for (ns = 1; ns <= 2; ns++) {
        for (i = 0; i < 512; i++) {
            femu_ns_page(&c, buf, ns, i, ns * 32 + i % 17, false);
        }
    }
    /* Every original line mixes cold pages with pages invalidated below. */
    for (pass = 0; pass < 8; pass++) {
        for (ns = 1; ns <= 2; ns++) {
            for (i = 0; i < 512; i += 2) {
                femu_ns_page(&c, buf, ns, i, ns * 64 + pass, true);
            }
        }
    }
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                         512, 0)), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readq(qts, buf + 16), >, 0);
    for (ns = 1; ns <= 2; ns++) {
        for (i = 0; i < 512; i++) {
            femu_ns_page(&c, buf, ns, i,
                         i % 2 ? ns * 32 + i % 17 : ns * 64 + 7, false);
        }
    }
    g_assert_cmpint(femu_format(&c, 1, 0, 1), ==, NVME_SUCCESS);
    for (i = 0; i < 512; i++) {
        femu_ns_page(&c, buf, 1, i, 0, false);
        femu_ns_page(&c, buf, 2, i,
                     i % 2 ? 64 + i % 17 : 135, false);
    }
    femu_ns_page(&c, buf, 1, 0, 0xa5, true);
    femu_ns_page(&c, buf, 1, 0, 0xa5, false);
    g_assert_cmpint(femu_ns_delete(&c, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_ns_create(&c, buf, 4096, 0, &nsid), ==, NVME_SUCCESS);
    g_assert_cmpuint(nsid, ==, 1);
    g_assert_cmpint(femu_ns_attach(&c, buf, 1, cntlid, true), ==, NVME_SUCCESS);
    femu_ns_page(&c, buf, 1, 0, 0, false);
    femu_ns_page(&c, buf, 2, 0, 135, false);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qpci_unplug_acpi_device_test(qts, "ns-test", 4);
}

/*
 * Shared namespaces are NoSSD or bbssd, so a controller that joins them
 * refuses the KV timing knobs, the second one as well as the first.
 */
void femu_test_kv_model_shared(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    int i;

    for (i = 0; i < 2; i++) {
        QDict *rsp = qtest_qmp(qts,
            "{'execute':'device_add','arguments':{'driver':'femu',"
            "'id':'kv-shared','addr':'6','subsys':'shared','devsz_mb':4,"
            "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,"
            "'blks_per_pl':80,'pls_per_lun':1,'luns_per_ch':1,'nchs':1,"
            "'kv_timing':'model'}}");
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s", desc);
        g_assert_nonnull(strstr(desc, "need a key-value namespace"));
        qobject_unref(rsp);
        /* then a plain first controller, so the next one joins it */
        if (i == 0) {
            femu_shared_add(qts, "shared-plain", 5, 1);
        }
    }
    qos_invalidate_command_line();
}
