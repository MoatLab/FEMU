/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

/* poll x-plm-pace of @id for up to @ms until a paced victim is open */
static void femu_pace_wait_open(QTestState *qts, const char *id, int ms)
{
    int64_t end = g_get_monotonic_time() + (int64_t)ms * 1000;
    int64_t p[FEMU_PACE_N];

    do {
        g_usleep(10 * 1000);
        femu_pace_get(qts, id, p);
    } while (!p[FEMU_PACE_OPEN] && g_get_monotonic_time() < end);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 1);
}

/*
 * The read bound of paced GC, with tR 200 us, tPROG 1 ms,
 * tBERS 10 ms and plm_ndwin_gc_us 5000. A copy books only while its
 * LUNs end within H of now; the copy itself and an erase can add to that:
 *
 *   read wait + tR <= H + tR (copy read) + tPROG + tBERS + tR (own read)
 *                   = 5 + 0.2 + 1 + 10 + 0.2 = 16.4 ms
 *
 * The FTL counts each wait from the later of the submission and the last
 * paced step that booked, so host delay before that step stays out.
 * Back-to-back reads run through the whole NDWIN. The longest read the
 * FTL saw must stay under the bound. A burst of one victim keeps a LUN
 * busy for 24 copies (28.8 ms) and its erase. It catches GC that books
 * past the horizon.
 */
void femu_test_plm_pace_wait(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    const int64_t bound = 5000000 + 2 * 200000 + 1000000 + 10000000;
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];
    int64_t rd_max = 0;
    int64_t end;
    bool done = false;
    uint32_t reads = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_start(&c, "plmp", buf, list, NULL);
    /* the host programs end first, then the maximum starts at zero */
    end = g_get_monotonic_time() + 5000 * 1000;
    do {
        g_usleep(20 * 1000);
        femu_pace_get(qts, "plmp", p);
    } while (p[FEMU_PACE_MEDIA_LEAD] && g_get_monotonic_time() < end);
    g_assert_cmpint(p[FEMU_PACE_MEDIA_LEAD], ==, 0);
    g_assert_cmpint(p[FEMU_PACE_NS], ==, 5000000);
    femu_plm_ftl(qts, "plmp", v0);

    femu_plm_win(&c, list, 2);
    end = g_get_monotonic_time() + 20000 * 1000;
    while (!done && g_get_monotonic_time() < end) {
        for (int i = 0; i < 64; i++, reads++) {
            g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ,
                                            (reads * 37 % 4096) * 8ull,
                                            buf)), ==, NVME_SUCCESS);
        }
        done = femu_pace_done(qts, "plmp", 0, &rd_max);
    }
    femu_plm_ftl(qts, "plmp", v);
    g_test_message("%u reads, longest %" PRId64 " us (bound %" PRId64
                   " us), %" PRId64 " copies", reads, rd_max / 1000,
                   bound / 1000, v[FEMU_PLMF_COPIES] - v0[FEMU_PLMF_COPIES]);
    g_assert_true(done);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], >, v0[FEMU_PLMF_COPIES]);
    g_assert_cmpint(rd_max, >, 0);
    g_assert_cmpint(rd_max, <=, bound);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * Paced GC keeps every LUN at work. On 4 x 4 LUNs with tR 400 us, tPROG
 * 2 ms, tBERS 20 ms and H 10 ms, each victim holds 384 valid pages, 24
 * on each LUN. Each copy reads one LUN and programs one, so the media
 * needs about
 *
 *   model = copies x (tR + tPROG) / 16 + victims x tBERS
 *
 * The NDWIN must reach its target within 1.5 x model + 50 ms. GC that
 * takes its copies from one LUN at a time reads at 1 page per tR: about
 * 2.3 x model. It catches a visit order that starves the other LUNs.
 * Then every page reads its last value, and no mapping is lost.
 */
void femu_test_plm_pace_rate(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t big = guest_alloc(alloc, FEMU_PACE_CMD * 4096);
    g_autofree uint32_t *vals = g_new0(uint32_t, 16384 / FEMU_PACE_CMD);
    g_autofree uint32_t *want = g_new0(uint32_t, 16384);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    int64_t copies;
    int64_t victims;
    int64_t model;
    int64_t t0;
    int64_t ns;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmp", 1000000);
    femu_plm_start(&c, list, 1);
    femu_pace_debt(&c, "plmp", buf, list, 16384, 1024, 640, 4, vals);
    g_usleep(500 * 1000);
    femu_plm_ftl(qts, "plmp", v0);

    t0 = g_get_monotonic_time();
    femu_plm_win(&c, list, 2);
    g_assert_true(femu_pace_done(qts, "plmp", 20000, NULL));
    ns = (g_get_monotonic_time() - t0) * 1000;
    femu_plm_ftl(qts, "plmp", v);
    copies = v[FEMU_PLMF_COPIES] - v0[FEMU_PLMF_COPIES];
    victims = (v[FEMU_PLMF_ERASES] - v0[FEMU_PLMF_ERASES]) / 16;
    model = copies * (400000 + 2000000) / 16 + victims * 20000000;
    g_test_message("%" PRId64 " copies, %" PRId64 " victims in %" PRId64
                   " ms; model %" PRId64 " ms", copies, victims,
                   ns / 1000000, model / 1000000);
    g_assert_cmpint(copies, >=, 384);
    g_assert_cmpint(ns, <=, model * 3 / 2 + 50000000);
    femu_pace_expand(vals, want, 16384);
    femu_pace_verify(&c, "plmp", big, list, want, 16384, 16384);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, big);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * The hold of a Set 14h DTWIN with paced GC, with
 * plm_ndwin_min_ms 1000:
 *
 *   debt to 4 free lines --> NDWIN --> Set 14h DTWIN at once: held
 *   in the hold: NDWIN, FTL hold 1 and prep 1 (paced GC goes on)
 *   CQE: success after NTWTML, with the target met, no open victim,
 *        and no GC booked past now
 *   DTWIN: 500 ms of writes run no copy and no erase
 *
 * It catches a hold that stops paced GC, or a DTWIN that runs it.
 */
void femu_test_plm_pace_hold(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];
    int64_t t0;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_start(&c, "plmp", buf, list, NULL);
    femu_plm_win(&c, list, 2);
    t0 = g_get_monotonic_time();
    cid = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 1, list);
    femu_plm_hold_check(&c, list, "plmp", 2, 1, 1);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
    g_test_message("hold %" PRId64 " ms",
                   (g_get_monotonic_time() - t0) / 1000);
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, 900 * 1000);
    femu_plm_ftl(qts, "plmp", v0);
    femu_pace_get(qts, "plmp", p);
    g_assert_cmpint(v0[FEMU_PLMF_FREE], >=, 10);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 0);
    g_assert_cmpint(p[FEMU_PACE_READY], ==, 1);
    g_assert_cmpint(p[FEMU_PACE_GC_LEAD], ==, 0);
    femu_plm_hold_check(&c, list, "plmp", 1, 1, 0);

    for (int k = 0; k < 20; k++) {
        femu_pace_write(&c, buf, list, k, 7, NULL);
        g_usleep(25 * 1000);
    }
    femu_plm_ftl(qts, "plmp", v);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], ==, v0[FEMU_PLMF_COPIES]);
    g_assert_cmpint(v[FEMU_PLMF_ERASES], ==, v0[FEMU_PLMF_ERASES]);
    femu_plm_hold_check(&c, list, "plmp", 1, 1, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * Host I/O in the hold does not move its end. With
 * plm_ndwin_min_ms 1000 and 1.5 s programs, a write right after the
 * Set 14h DTWIN books 1.5 s of host work. No GC is due, so the hold
 * ends at NTWTML, before that program ends. It catches a hold that
 * waits for all media work.
 */
void femu_test_plm_pace_io_hold(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    NvmeRwCmd rw = { 0 };
    int64_t t0;
    int64_t ms;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x4e, FEMU_DATA_SIZE);
    t0 = g_get_monotonic_time();
    cid = femu_plm_hold_start(&c, lbuf);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(4096 / c.lba_size - 1);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    femu_plm_hold_check(&c, lbuf, "plmq", 2, 1, 1);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
    ms = (g_get_monotonic_time() - t0) / 1000;
    g_test_message("hold %" PRId64 " ms", ms);
    g_assert_cmpint(ms, >=, 1000);
    g_assert_cmpint(ms, <, 1400);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, 1400 * 1000);
    femu_plm_hold_check(&c, lbuf, "plmq", 1, 1, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/*
 * A stall ends the hold. Sequential writes leave no
 * victim. x-plm-lines asks for 20 free lines: the paced step finds no
 * victim and stalls, with no copy. A Set 14h DTWIN then completes at
 * once, though the target is not met; the hold cap is 3 s. It catches
 * a hold that waits through a stall.
 */
void femu_test_plm_pace_stall(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];
    int64_t end;
    int64_t t0;
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_start(&c, list, 2);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    for (uint32_t k = 0; k < 4096 / FEMU_PACE_CMD; k++) {
        femu_pace_write(&c, buf, list, k, k, NULL);
    }
    femu_plm_ftl(qts, "plmp", v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], >=, 10);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], ==, 0);
    femu_pace_set(qts, "plmp", "x-plm-hold-cap", 3000);
    femu_pace_set(qts, "plmp", "x-plm-lines", 20);
    end = g_get_monotonic_time() + 2000 * 1000;
    do {
        g_usleep(20 * 1000);
        femu_pace_get(qts, "plmp", p);
    } while (!p[FEMU_PACE_STALLED] && g_get_monotonic_time() < end);
    g_assert_cmpint(p[FEMU_PACE_STALLED], ==, 1);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 0);
    g_assert_cmpint(p[FEMU_PACE_CAP], ==, 3000);

    t0 = g_get_monotonic_time();
    femu_plm_win(&c, list, 1);
    g_assert_cmpint(g_get_monotonic_time() - t0, <, 1000 * 1000);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, list, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 1);
    femu_plm_ftl(qts, "plmp", v);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * The hold cap. With tBERS 2 s, paced GC needs many
 * seconds to reach the target. The default cap is 30 s; x-plm-hold-cap
 * sets 1.5 s. The Set 14h DTWIN then completes at the cap, below the
 * target, and log 0Ah says so: DTWWE is below DTWWT. It catches a hold
 * with no cap.
 */
void femu_test_plm_pace_cap(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];
    uint8_t log[512];
    uint64_t dtwwt;
    int64_t ms;
    int64_t t0;
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_log0a(&c, true, list, log);
    dtwwt = ldq_le_p(log + 40);
    femu_pace_start(&c, "plmp", buf, list, NULL);
    femu_plm_dtwwt(qts, "plmp", (int)dtwwt);
    femu_pace_get(qts, "plmp", p);
    g_assert_cmpint(p[FEMU_PACE_CAP], ==, 30000);
    femu_pace_set(qts, "plmp", "x-plm-hold-cap", 1500);

    femu_plm_win(&c, list, 2);
    t0 = g_get_monotonic_time();
    femu_plm_win(&c, list, 1);
    ms = (g_get_monotonic_time() - t0) / 1000;
    g_test_message("hold %" PRId64 " ms", ms);
    g_assert_cmpint(ms, >=, 1400);
    g_assert_cmpint(ms, <, 3000);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, list, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 1);
    femu_plm_ftl(qts, "plmp", v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], <, 10);
    femu_plm_log0a(&c, true, list, log);
    g_assert_cmpuint(ldq_le_p(log + 40), ==, dtwwt);
    g_assert_cmpuint(ldq_le_p(log + 136), <, dtwwt);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * Forced GC stays unpaced. tBERS is 500 ms, and
 * x-plm-gc-us sets H to 1 us, so paced GC holds a victim open most of
 * the NDWIN and gains little. Overwrites then take the free lines to
 * gc_thres_lines_high: five line writes go out together.
 *
 *   write   1 2 3 4 5 (queued)  -->  complete 1 to 5
 *   free    5 4 3 2 [forced]        paced GC: LUN end > now + H
 *
 * The forced pass finishes the open victim and
 * collects past the high mark: every write succeeds, the NDWIN record
 * counts forced victims, and log C0h counts a takeover. A new NDWIN
 * then reaches the target, and every page reads its last value. It
 * catches a forced pass that waits for the paced victim, or one that
 * starts the paced victim at the wrong page.
 */
void femu_test_plm_pace_forced(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t big = guest_alloc(alloc, FEMU_PACE_CMD * 4096);
    g_autofree uint32_t *vals = g_new0(uint32_t, 4096 / FEMU_PACE_CMD);
    g_autofree uint32_t *want = g_new0(uint32_t, 4096);
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];
    uint8_t log[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_start(&c, "plmp", buf, list, vals);
    femu_pace_set(qts, "plmp", "x-plm-gc-us", 1);
    femu_pace_set(qts, "plmp", "x-plm-hold-cap", 1000);
    femu_plm_win(&c, list, 2);
    g_usleep(100 * 1000);
    femu_pace_get(qts, "plmp", p);
    g_assert_cmpint(p[FEMU_PACE_NS], ==, 1000);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 1);
    /*
     * 5 line overwrites in flight: the FTL books them before any ends, so
     * the LUNs stay past now + H and the free lines reach the high mark.
     * One write at a time does not: the LUNs drain while the host waits,
     * and paced GC keeps up.
     */
    qtest_writel(qts, buf, 0x40000);
    for (uint32_t i = 0; i + 1 < 256; i++) {
        qtest_writeq(qts, list + i * 8, buf);
    }
    for (uint32_t i = 0; i < 5; i++) {
        NvmeRwCmd rw;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.dptr.prp2 = cpu_to_le64(list);
        rw.slba = cpu_to_le64((uint64_t)i * 256 * (4096 / c.lba_size));
        rw.nlb = cpu_to_le16(256 * (4096 / c.lba_size) - 1);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }
    for (uint32_t i = 0; i < 5; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }
    for (uint32_t k = 0; k < 5 * 256 / FEMU_PACE_CMD; k++) {
        vals[k] = 0x40000;
    }
    femu_plm_ftl(qts, "plmp", v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], >, 1);
    femu_plm_win(&c, list, 1);
    femu_plm_c0(&c, list, log);
    g_test_message("forced %" PRIu64 ", paced %" PRIu64 ", takeovers %"
                   PRIu64, femu_plmr(log, FEMU_PLMR_FORCED),
                   femu_plmr(log, FEMU_PLMR_PREP),
                   femu_c0h_field(&c, list, 240));
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_FORCED), >=, 1);
    /* pace_takeovers: pace_finish() emptied the open paced victim */
    g_assert_cmpuint(femu_c0h_field(&c, list, 240), >=, 1);

    /* the next NDWIN finishes the paced victims; then read every page */
    femu_plm_win(&c, list, 2);
    g_assert_true(femu_pace_done(qts, "plmp", 30000, NULL));
    femu_pace_expand(vals, want, 4096);
    femu_pace_verify(&c, "plmp", big, list, want, 4096, 4096);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, big);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * plm_ndwin_gc_us=0 keeps the burst preparation of S7a: x-plm-pace
 * reports no horizon, preparation steps run, one pass books 3 ms or
 * more ahead, and the hold (plm_ndwin_min_ms 1000) stops the
 * preparation (prep 0). It catches a 0 that still paces.
 */
void femu_test_plm_pace_zero(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];
    uint8_t log[512];
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_start(&c, "plmz", buf, list, NULL);
    femu_pace_get(qts, "plmz", p);
    g_assert_cmpint(p[FEMU_PACE_NS], ==, 0);
    femu_plm_ftl(qts, "plmz", v0);
    femu_plm_win(&c, list, 2);
    femu_plm_wait(qts, "plmz", FEMU_PLMF_FREE, 10, 10000, v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], >=, 10);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], >, v0[FEMU_PLMF_STEPS]);
    cid = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 1, list);
    femu_plm_hold_check(&c, list, "plmz", 2, 1, 0);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
    femu_plm_c0(&c, list, log);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_AHEAD_MAX), >=, 3000000);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * plm=off keeps the old FTL: x-plm-pace refuses, and background GC
 * collects once gc_thres_lines (3) lines are free. A fill and 12.5
 * lines of overwrites take the free lines from 15 to 3, above the high
 * mark (1), so only background GC can copy. The overwrites touch 7 of
 * the 8 chunks of each line once, so each victim holds valid pages.
 * The NDWIN record stays zero. It catches paced GC that holds
 * background GC with plm=off.
 */
void femu_test_plm_pace_off(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint8_t log[512];
    QDict *rsp;

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/plmn',"
                    "'property':'x-plm-pace'}}");
    g_assert_true(qdict_haskey(rsp, "error"));
    qobject_unref(rsp);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    for (uint32_t k = 0; k < 4096 / FEMU_PACE_CMD; k++) {
        femu_pace_write(&c, buf, list, k, k, NULL);
    }
    for (uint32_t i = 0; i < 100; i++) {
        femu_pace_write(&c, buf, list, (i / 7 % 16) * 8 + i % 7, i, NULL);
    }
    femu_plm_c0(&c, list, log);
    g_test_message("GC pages %" PRIu64, ldq_le_p(log + 16));
    g_assert_cmpuint(ldq_le_p(log + 16), >, 0);
    g_assert_true(femu_plm_zero(log + 352, 496 - 352));
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * CC.EN 0 with a paced victim open (tBERS 500 ms keeps one open). The
 * reset ends the window and gives the victim back to the queue: after
 * the next enable no victim is open, and every page reads the value of
 * its last write. It catches a reset that keeps or loses the victim.
 */
void femu_test_plm_pace_reset(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    g_autofree uint32_t *vals = g_new0(uint32_t, 4096 / FEMU_PACE_CMD);
    int64_t p[FEMU_PACE_N];
    int64_t end;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_start(&c, "plmr", buf, list, vals);
    femu_plm_win(&c, list, 2);
    end = g_get_monotonic_time() + 2000 * 1000;
    do {
        g_usleep(10 * 1000);
        femu_pace_get(qts, "plmr", p);
    } while (!p[FEMU_PACE_OPEN] && g_get_monotonic_time() < end);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 1);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_pace_get(qts, "plmr", p);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 0);

    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (uint32_t pg = 0; pg < 4096; pg++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, pg * 8ull, buf)),
                        ==, NVME_SUCCESS);
        g_assert_cmphex(qtest_readl(qts, buf), ==, vals[pg / FEMU_PACE_CMD]);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * Host writes and deallocates under and ahead of the cursor of an open
 * paced victim. tBERS is 500 ms and x-plm-gc-us sets H to 1 us, so a new
 * victim waits behind the erase of the last one with no copy made. Each
 * LUN cursor then rests on the first valid page of the victim there:
 *
 *   user line L (pages L x 256 + i); i < 160 was overwritten, so the
 *   victim holds i = 160 to 255, and i = 160 to 163 sit under cursors
 *   deallocate i = 160, 161 (under)   write i = 162, 163 (under)
 *   write i = 200 to 207 (ahead)      deallocate i = 240 to 243 (ahead)
 *
 * GC must skip what the host took, reach the target with no stall, and
 * keep every mapping. It catches a cursor that skips a page, and a copy
 * of a page that the host made invalid.
 */
void femu_test_plm_pace_churn(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t big = guest_alloc(alloc, FEMU_PACE_CMD * 4096);
    g_autofree uint32_t *vals = g_new0(uint32_t, 4096 / FEMU_PACE_CMD);
    g_autofree uint32_t *want = g_new0(uint32_t, 4096);
    const uint32_t newval = 0x7a0000;
    int64_t p[FEMU_PACE_N];
    int64_t v[FEMU_PLMF_N];
    NvmeRwCmd rw[2];
    uint64_t base;
    uint64_t vpc = 0;
    int64_t end;
    int line = -1;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_start(&c, "plmc", buf, list, vals);
    femu_pace_expand(vals, want, 4096);
    femu_pace_set(qts, "plmc", "x-plm-gc-us", 1);
    femu_plm_win(&c, list, 2);

    /* an open victim of user line 0 to 15, behind 200 ms or more of erase */
    end = g_get_monotonic_time() + 10000 * 1000;
    while (line < 0 && g_get_monotonic_time() < end) {
        g_usleep(5 * 1000);
        femu_pace_get(qts, "plmc", p);
        if (!p[FEMU_PACE_OPEN] || p[FEMU_PACE_GC_LEAD] < 200000000) {
            continue;
        }
        for (int id = 0; id < 16 && line < 0; id++) {
            g_autofree char *st = femu_line_state(qts,
                                                  "/machine/peripheral/plmc",
                                                  id, &vpc);

            if (!strcmp(st, "reclaiming") && vpc) {
                line = id;
            }
        }
    }
    g_assert_cmpint(line, >=, 0);
    g_test_message("victim line %d, %" PRIu64 " valid pages", line, vpc);
    base = (uint64_t)line * 256;

    g_assert_cmphex(femu_plm_trim(&c, list, base + 160, 2), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_trim(&c, list, base + 240, 4), ==, NVME_SUCCESS);
    want[base + 160] = 0;
    want[base + 161] = 0;
    for (int i = 240; i < 244; i++) {
        want[base + i] = 0;
    }
    /* both writes reach the FTL before the erase ends: one doorbell each */
    qtest_writel(qts, buf, newval);
    for (int i = 0; i < 7; i++) {
        qtest_writeq(qts, list + i * 8, buf);
    }
    memset(rw, 0, sizeof(rw));
    for (int k = 0; k < 2; k++) {
        uint64_t pg = base + (k ? 200 : 162);
        uint32_t n = k ? 8 : 2;

        rw[k].opcode = NVME_CMD_WRITE;
        rw[k].nsid = cpu_to_le32(1);
        rw[k].dptr.prp1 = cpu_to_le64(buf);
        rw[k].dptr.prp2 = cpu_to_le64(n > 2 ? list : buf);
        rw[k].slba = cpu_to_le64(pg * (4096 / c.lba_size));
        rw[k].nlb = cpu_to_le16(n * (4096 / c.lba_size) - 1);
        for (uint32_t i = 0; i < n; i++) {
            want[pg + i] = newval;
        }
        femu_submit(&c, &c.io, (NvmeCmd *)&rw[k]);
    }
    for (int k = 0; k < 2; k++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }

    g_assert_true(femu_pace_done(qts, "plmc", 20000, NULL));
    femu_plm_ftl(qts, "plmc", v);
    femu_pace_get(qts, "plmc", p);
    g_assert_cmpint(v[FEMU_PLMF_STALLED], ==, 0);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 0);
    femu_pace_verify(&c, "plmc", big, list, want, 4096, 4096 - 6);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, big);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * The release paths of an open paced victim (tBERS 500 ms keeps one
 * open). The FTL thread is held across the command, so no paced step
 * can finish the victim first; the victim must be back in the queue
 * when the command returns:
 *
 *   "lpe":    Set 13h LPE=0 (the window ends)
 *   "format": Format NVM (every page then reads 0, none is mapped)
 *   "gcus":   x-plm-gc-us 0 (the burst preparation does not know it)
 *
 * Then every page reads back and x-ftl-check finds no lost mapping.
 * Format and "gcus" then reach the target with no open victim. It
 * catches a path that keeps the victim.
 */
void femu_test_plm_pace_release(void *obj, void *data, QGuestAllocator *alloc)
{
    const char *mode = data;
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t big = guest_alloc(alloc, FEMU_PACE_CMD * 4096);
    g_autofree uint32_t *vals = g_new0(uint32_t, 4096 / FEMU_PACE_CMD);
    g_autofree uint32_t *want = g_new0(uint32_t, 4096);
    bool format = !strcmp(mode, "format");
    int64_t p[FEMU_PACE_N];
    int64_t v[FEMU_PLMF_N];
    uint8_t cfg[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_start(&c, "plmx", buf, list, vals);
    femu_pace_expand(vals, want, 4096);
    femu_plm_win(&c, list, 2);
    femu_pace_wait_open(qts, "plmx", 2000);

    femu_pace_set(qts, "plmx", "x-ftl-hold", 1);
    if (!strcmp(mode, "lpe")) {
        femu_plm_cfg(cfg, 0, 0, 0, 0);
        g_assert_cmphex(femu_plm_set13(&c, 0, cfg, list), ==, NVME_SUCCESS);
    } else if (format) {
        g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
        memset(want, 0, 4096 * sizeof(*want));
    } else {
        femu_pace_set(qts, "plmx", "x-plm-gc-us", 0);
    }
    femu_pace_get(qts, "plmx", p);
    g_test_message("%s: open %" PRId64, mode, p[FEMU_PACE_OPEN]);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 0);
    femu_pace_set(qts, "plmx", "x-ftl-hold", 0);

    femu_pace_verify(&c, "plmx", big, list, want, 4096, format ? 0 : 4096);
    if (strcmp(mode, "lpe")) {
        femu_plm_wait(qts, "plmx", FEMU_PLMF_FREE, 10, 20000, v);
        g_assert_cmpint(v[FEMU_PLMF_FREE], >=, 10);
        femu_pace_get(qts, "plmx", p);
        g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 0);
        femu_pace_verify(&c, "plmx", big, list, want, 4096,
                         format ? 0 : 4096);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, big);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * maint_idle work runs in a paced NDWIN; only idle collection waits
 * there. One LUN, 80 lines of 16 pages, gc_idle_ms 5, read limit 4.
 * Idle steps on the FTL thread are held, so only the kicks run one:
 *
 *   NDWIN, paced (prep 1) --> fill line 0 --> 4 reads of LPN 0 queue it
 *   kick --> the idle step rewrites line 0 (one idle read reclaim)
 *
 * It catches an idle check that holds all idle work in a paced NDWIN.
 */
void femu_test_plm_pace_maint(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    g_autofree char *what = NULL;
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];
    uint64_t m[6];

    femu_gci_hold(qts, true);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_start(&c, buf, 2);
    femu_pace_get(qts, "gc-test", p);
    g_assert_cmpint(p[FEMU_PACE_NS], ==, 1000000);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 16; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    for (int i = 0; i < 4; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
    }
    g_usleep(50 * 1000);
    femu_plm_ftl(qts, "gc-test", v);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 0);
    g_assert_cmpint(v[FEMU_PLMF_PREP], ==, 1);
    femu_maint_state(qts, m);
    g_assert_cmpuint(m[0], ==, 0);
    g_assert_cmpuint(m[4], ==, 0);

    what = femu_maint_kick_work(qts);
    g_test_message("paced NDWIN: kick %s", what);
    femu_maint_state(qts, m);
    g_assert_cmpuint(m[0], ==, 1);
    g_assert_cmpuint(m[2], ==, 1);
    g_assert_cmpuint(m[4], ==, 16);
    femu_plm_ftl(qts, "gc-test", v);
    g_assert_cmpint(v[FEMU_PLMF_PREP], ==, 1);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 15 * 8, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(qtest_readb(qts, buf), ==, 0x3c);
    femu_gci_hold(qts, false);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * The hold cap counts from the Set 14h, also before NTWTML ends. With
 * plm_ndwin_min_ms 8000 and a cap of 1 s (x-plm-hold-cap), a Set 14h
 * DTWIN right after the NDWIN starts completes at the cap:
 *
 *   NDWIN at 0 --> Set 14h at 0: held --> CQE at 1 s, DTWIN (not 8 s)
 *
 * No GC is due, so only the cap or NTWTML can end the hold. It catches
 * a cap that waits for NTWTML.
 */
void femu_test_plm_pace_cap_min(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t list = guest_alloc(alloc, 4096);
    int64_t t0;
    int64_t ms;
    uint32_t res;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_set(qts, "plmm", "x-plm-hold-cap", 1000);
    femu_plm_start(&c, list, 2);
    t0 = g_get_monotonic_time();
    cid = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 1, list);
    femu_plm_hold_check(&c, list, "plmm", 2, 1, 1);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
    ms = (g_get_monotonic_time() - t0) / 1000;
    g_test_message("hold %" PRId64 " ms", ms);
    g_assert_cmpint(ms, >=, 900);
    g_assert_cmpint(ms, <, 3000);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, list, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 1);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    qos_invalidate_command_line();
}

/*
 * No step runs before a LUN can take a copy. tBERS is 500 ms; once a
 * victim erase is booked, every LUN ends past now + H until it ends.
 * Over 300 ms of that time, the steps that copy nothing (x-plm-pace
 * waits) stay few: one at the wake time, not one per pass of the idle
 * FTL thread. It catches a step due on each idle pass.
 */
void femu_test_plm_pace_spin(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    int64_t p0[FEMU_PACE_N];
    int64_t p[FEMU_PACE_N];
    int64_t end;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_pace_start(&c, "plms", buf, list, NULL);
    femu_plm_win(&c, list, 2);
    end = g_get_monotonic_time() + 10000 * 1000;
    do {
        g_usleep(5 * 1000);
        femu_pace_get(qts, "plms", p0);
    } while ((!p0[FEMU_PACE_OPEN] || p0[FEMU_PACE_GC_LEAD] < 400000000) &&
             g_get_monotonic_time() < end);
    g_assert_cmpint(p0[FEMU_PACE_OPEN], ==, 1);
    g_assert_cmpint(p0[FEMU_PACE_GC_LEAD], >=, 400000000);
    g_usleep(300 * 1000);
    femu_pace_get(qts, "plms", p);
    g_test_message("%" PRId64 " steps with no copy in 300 ms",
                   p[FEMU_PACE_WAITS] - p0[FEMU_PACE_WAITS]);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 1);
    g_assert_cmpint(p[FEMU_PACE_WAITS] - p0[FEMU_PACE_WAITS], <, 100);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * Paced GC also runs where background GC would. plm_ndwin_lines is 2,
 * below gc_thres_lines (3). A debt to 3 free lines leaves the target
 * met, but background GC would collect there. Paced GC must raise the
 * free lines to 4, past gc_thres_lines. It catches a band of free lines
 * where no GC runs until forced GC.
 *
 * The debt overwrites 7 of the 8 chunks of each user line, once. With 5
 * chunks, the debt to 3 free lines starts a second pass, and the first
 * overwrite lines become empty. GC then frees an empty line with no copy.
 *
 *   band 160: 16 x 5 writes = 10 lines, free 16 --> 6 --> second pass
 *             --> overwrite line 0 has 0 valid pages --> 0 copies
 *   band 224: 16 x 7 writes = 14 lines, free 16 --> 3 in one pass
 *             --> each victim has 32 valid pages --> copies > 0
 */
void femu_test_plm_pace_band(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmb", 1000000);
    femu_plm_start(&c, list, 1);
    femu_pace_debt(&c, "plmb", buf, list, 4096, 256, 224, 3, NULL);
    femu_plm_ftl(qts, "plmb", v0);
    g_assert_cmpint(v0[FEMU_PLMF_TARGET], ==, 2);
    g_assert_cmpint(v0[FEMU_PLMF_FREE], <=, 3);
    g_assert_cmpint(v0[FEMU_PLMF_FREE], >=, 2);
    femu_plm_win(&c, list, 2);
    femu_plm_wait(qts, "plmb", FEMU_PLMF_FREE, 4, 10000, v);
    g_test_message("free %" PRId64 " --> %" PRId64 ", %" PRId64 " copies",
                   v0[FEMU_PLMF_FREE], v[FEMU_PLMF_FREE],
                   v[FEMU_PLMF_COPIES] - v0[FEMU_PLMF_COPIES]);
    g_assert_cmpint(v[FEMU_PLMF_FREE], >=, 4);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], >, v0[FEMU_PLMF_COPIES]);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * In the band, paced GC takes victims as background GC does. 27 user
 * lines of 32 leave about 5 free lines. The debt to 3 free lines writes
 * at most one chunk in each user line, so each victim has 32 of 256
 * pages invalid: 12.5 %, under gc_bg_invalid_pcent=20. The target (2) is
 * met and should_gc() holds, so this is the band.
 *
 *   forced choice --> a victim with 224 valid pages --> copies > 0
 *   background choice --> no victim --> 0 copies, no victim open,
 *   the hold may end (READY)
 *
 * It catches paced GC that copies nearly full lines without end in the
 * band and holds each Set 14h to the cap.
 */
void femu_test_plm_pace_band_valid(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    int64_t p[FEMU_PACE_N];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmv", 1000000);
    femu_plm_start(&c, list, 1);
    femu_pace_debt(&c, "plmv", buf, list, 27 * 256, 256, 32, 3, NULL);
    femu_plm_ftl(qts, "plmv", v0);
    g_assert_cmpint(v0[FEMU_PLMF_TARGET], ==, 2);
    g_assert_cmpint(v0[FEMU_PLMF_FREE], ==, 3);
    femu_plm_win(&c, list, 2);
    /* the forced choice opens a victim in the first idle pass */
    g_usleep(300 * 1000);
    femu_plm_ftl(qts, "plmv", v);
    femu_pace_get(qts, "plmv", p);
    g_test_message("free %" PRId64 " --> %" PRId64 ", %" PRId64
                   " copies, open %" PRId64 ", ready %" PRId64,
                   v0[FEMU_PLMF_FREE], v[FEMU_PLMF_FREE],
                   v[FEMU_PLMF_COPIES] - v0[FEMU_PLMF_COPIES],
                   p[FEMU_PACE_OPEN], p[FEMU_PACE_READY]);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], ==, v0[FEMU_PLMF_COPIES]);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 3);
    g_assert_cmpint(p[FEMU_PACE_OPEN], ==, 0);
    g_assert_cmpint(p[FEMU_PACE_READY], ==, 1);
    g_assert_cmpint(p[FEMU_PACE_STALLED], ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * The NDWIN record with two planes per LUN (pls_per_lun 2, 40 lines of
 * 32 pages, 24 of them user data, target 8, plm_ndwin_gc_us 0). The
 * victim erase is one multi-plane operation of tBERS on the LUN:
 *
 *   ERASES = 2 x PREP (one block on each plane per victim)
 *   GC_LUN = copies x 240 us + PREP x 2 ms, plus at most 100 us per
 *            erase for the plane busy time of the media layer
 *
 * It catches a multi-plane GC booking that the record misses.
 */
void femu_test_plm_gc_record_2pl(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int64_t v[FEMU_PLMF_N];
    uint8_t log[512];
    uint64_t copies;
    uint64_t erases;
    uint64_t prep;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmg2", 1000000);
    femu_plm_start(&c, buf, 1);
    qtest_memset(qts, buf, 0x6d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < FEMU_PLM_USER_PGS; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    for (int k = 0; ; k++) {
        if (k % 16 == 0) {
            femu_plm_ftl(qts, "plmg2", v);
            if (v[FEMU_PLMF_FREE] <= 4) {
                break;
            }
        }
        g_assert_cmpint(k, <, FEMU_PLM_USER_PGS);
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)(2 * k) * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    g_usleep(300 * 1000);
    femu_plm_win(&c, buf, 2);
    femu_plm_wait(qts, "plmg2", FEMU_PLMF_FREE, 8, 10000, v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], >=, 8);
    g_usleep(300 * 1000);
    femu_plm_win(&c, buf, 1);
    femu_plm_c0(&c, buf, log);
    copies = femu_plmr(log, FEMU_PLMR_COPIES);
    erases = femu_plmr(log, FEMU_PLMR_ERASES);
    prep = femu_plmr(log, FEMU_PLMR_PREP);
    g_test_message("%" PRIu64 " copies, %" PRIu64 " erases, %" PRIu64
                   " victims, LUN time %" PRIu64 " ns", copies, erases, prep,
                   femu_plmr(log, FEMU_PLMR_GC_LUN));
    g_assert_cmpuint(prep, >=, 4);
    g_assert_cmpuint(erases, ==, 2 * prep);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_GC_LUN), >=,
                     copies * (40000 + 200000) + prep * 2000000);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_GC_LUN), <=,
                     copies * (40000 + 200000) + prep * 2100000);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Read disturb with real draws: rber_read_double=1 doubles the error mean
 * with each read of the block. A fresh block reads with no retry; after 40
 * reads the mean reaches the cap and reads need retries. Without the read
 * term, the mean stays near 1e-5 and no read retries.
 */
void femu_test_rber_disturb(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t v[9];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_rber_read(&c, buf, 0);
    femu_rber_state(qts, v);
    g_assert_cmpuint(v[3], ==, 0);
    for (int i = 0; i < 40; i++) {
        femu_rber_read(&c, buf, 0);
    }
    femu_rber_state(qts, v);
    g_test_message("after 41 reads: %" PRIu64 " retry reads, %" PRIu64
                   " passes, %" PRIu64 " soft", v[3], v[4], v[5]);
    g_assert_cmpuint(v[3], >, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * rber_ppb=0 given: reads draw nothing and count nothing. The generator
 * stays at its seed (1) and no read adds time.
 */
void femu_test_rber_off(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t v[9];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    for (int i = 0; i < 16; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        NVME_SUCCESS);
        femu_rber_read(&c, buf, i);
    }
    femu_rber_state(qts, v);
    for (int i = 0; i < 4; i++) {
        g_assert_cmpuint(v[3 + i], ==, 0);
        g_assert_cmpuint(femu_c0h_field(&c, log, 296 + 8 * i), ==, 0);
    }
    g_assert_cmpuint(v[7], ==, 1);
    g_assert_cmpuint(v[8], ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, buf);
}

/*
 * The age term, from the first program (pd_open_age), with no ECC tiers.
 * age_scale=1000000 and rber_age_double_sec=1000 double the error mean
 * every ms of wall time. A read right after the write needs no retry; after
 * 300 ms the mean is at the cap, and reads retry. Without the age term the
 * mean stays near 1e-5.
 */
void femu_test_rber_age(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t v0[9];
    uint64_t v[9];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_rber_state(qts, v0);
    g_usleep(300000);
    femu_rber_read(&c, buf, 0);
    femu_rber_state(qts, v);
    g_test_message("after 300 ms: %" PRIu64 " retry reads, %" PRIu64
                   " passes", v[3] - v0[3], v[4] - v0[4]);
    g_assert_cmpuint(v[3] - v0[3], ==, 1);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The wear term: rber_ppb=2000000 gives a fresh mean of 16 bit errors per
 * codeword, far below 40, so a fresh block reads with no retry. Eight
 * sequential overwrites of the whole namespace erase each line about five
 * times; with rber_pe_double=1, two erases already give a mean of 64, and
 * the last written page retries. Without the wear term it does not.
 */
void femu_test_rber_wear(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t v0[9];
    uint64_t v[9];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_rber_state(qts, v0);
    femu_rber_read(&c, buf, 0);
    femu_rber_state(qts, v);
    g_assert_cmpuint(v[3] - v0[3], ==, 0);
    for (int round = 0; round < 8; round++) {
        for (int lpn = 0; lpn < 768; lpn++) {
            g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, lpn * 8,
                                            buf)), ==, NVME_SUCCESS);
        }
    }
    femu_rber_state(qts, v0);
    femu_rber_read(&c, buf, 767);
    femu_rber_state(qts, v);
    g_test_message("worn read: %" PRIu64 " retry reads, %" PRIu64 " passes",
                   v[3] - v0[3], v[4] - v0[4]);
    g_assert_cmpuint(v[3] - v0[3], ==, 1);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* rber_ppb is refused where its booking or inputs would be wrong */
void femu_test_rber_refused(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'pg_xfer_lat':1000", "bus phase timing" },
        { "'cmd_addr_lat':100", "bus phase timing" },
        { "'ch_xfer_lat':100", "bus phase timing" },
        { "'status_lat':100", "bus phase timing" },
        { "'onfi_mode':0", "ONFI timing" },
        { "'pe_suspend':1", "pe_suspend" },
        { "'mp_read':1", "mp_read or onfi_cache_read" },
        { "'gc_copyback':true", "gc_copyback" },
        { "'ecc_step_ns':100", "ecc_step_ns" },
        { "'mapping':'hybrid'", "a mapping other than page or dftl" },
        { "'ecc_cw_bytes':1000", "ecc_cw_bytes must be" },
        { "'ecc_hard_bits':2000", "ecc_hard_bits must be" },
        { "'ecc_soft_bits':10", "ecc_soft_bits must be" },
        { "'rr_steps':17", "rr_steps must be" },
        { "'rr_gain':1", "rr_gain must be" },
        { "'rr_floor_pct':101", "rr_floor_pct must be" },
        { "'rr_soft_senses':9", "rr_soft_senses must be" },
        { "'ecc_hard_cw_ns':10000001", "ecc_hard_cw_ns" },
        { "'ecc_soft_cw_ns':10000001", "ecc_soft_cw_ns" },
        { "'rr_set_ns':10000001", "rr_set_ns" },
        { "'rr_soft_ns':20000000", "rr_soft_ns must be" },
    };

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        for (int on = 1; on >= 0; on--) {
            g_autofree char *cmd = g_strdup_printf(
                "{'execute':'device_add','arguments':{'driver':'femu',"
                "'id':'rbr','addr':'5','devsz_mb':4,'femu_mode':1,"
                "'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,"
                "'blks_per_pl':80,'pls_per_lun':1,'luns_per_ch':1,"
                "'nchs':1,'rber_ppb':%d,%s}}", on, cases[i].opts);
            QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

            if (on) {
                const char *desc;

                g_assert_true(qdict_haskey(rsp, "error"));
                desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
                g_test_message("%s: %s", cases[i].opts, desc);
                g_assert_nonnull(strstr(desc, cases[i].msg));
            } else {
                /* the control: the same line with the model off */
                if (!qdict_haskey(rsp, "return")) {
                    g_test_message("control %s refused: %s", cases[i].opts,
                                   qdict_get_str(qdict_get_qdict(rsp,
                                                 "error"), "desc"));
                    g_assert_not_reached();
                }
                qpci_unplug_acpi_device_test(qts, "rbr", 5);
            }
            qobject_unref(rsp);
        }
    }
}

/*
 * The namespace atomic unit, made certain: a 16-block write over two 4 KiB
 * pages stops halfway through its first page (x-copy-hold). A read of the
 * second page, sent on another queue, must wait: one range lock covers the
 * whole write, not the page being copied. After the hold ends, the read
 * returns the new data.
 */
void femu_test_atomic_hold(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q1, q2;
    uint64_t oldb = guest_alloc(alloc, 2 * 4096);
    uint64_t newb = guest_alloc(alloc, 2 * 4096);
    uint64_t rd = guest_alloc(alloc, 4096);
    uint8_t got[4096];
    NvmeRwCmd rw;
    uint64_t waits;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q1, 1);
    femu_zap_create_queue(&c, &q2, 2);
    qtest_memset(qts, oldb, 0x11, 2 * 4096);
    qtest_memset(qts, newb, 0x22, 2 * 4096);
    for (i = 0; i < 2; i++) {
        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(i ? newb : oldb);
        rw.dptr.prp2 = cpu_to_le64((i ? newb : oldb) + 4096);
        rw.nlb = cpu_to_le16(16 - 1);
        if (i) {
            femu_rwa_hold(qts, 1);
        }
        femu_zap_queue(&c, &q1, (NvmeCmd *)&rw);
        femu_zap_ring(&c, &q1);
        if (!i) {
            g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==,
                            NVME_SUCCESS);
        }
    }
    for (i = 0; i < FEMU_POLL_LIMIT_MS && !femu_rwa_get(qts, "x-copy-held");
         i++) {
        g_usleep(1000);
    }
    g_assert_cmpuint(femu_rwa_get(qts, "x-copy-held"), !=, 0);
    waits = femu_rwa_get(qts, "x-range-waits");

    /* the second page: blocks 8 to 15, which the held copy has not reached */
    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_READ;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(rd);
    rw.slba = cpu_to_le64(8);
    rw.nlb = cpu_to_le16(8 - 1);
    femu_zap_queue(&c, &q2, (NvmeCmd *)&rw);
    femu_zap_ring(&c, &q2);
    for (i = 0; i < FEMU_POLL_LIMIT_MS &&
         femu_rwa_get(qts, "x-range-waits") == waits; i++) {
        g_usleep(1000);
    }
    g_usleep(200000);
    g_assert_false(femu_rwa_cq_ready(&c, &q2));
    g_assert_cmpuint(femu_rwa_get(qts, "x-range-waits"), >, waits);

    femu_rwa_hold(qts, 0);
    g_assert_cmpint(femu_zap_complete(&c, &q1, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_zap_complete(&c, &q2, NULL), ==, NVME_SUCCESS);
    qtest_memread(qts, rd, got, sizeof(got));
    for (i = 0; i < (int)sizeof(got); i++) {
        g_assert_cmphex(got[i], ==, 0x22);
    }
    femu_queue_free(&c, &q2);
    femu_queue_free(&c, &q1);
    femu_disable(&c);
    guest_free(alloc, rd);
    guest_free(alloc, newb);
    guest_free(alloc, oldb);
}

/* the five hints of namespace 1: NPWG, NPWA, NPDG, NPDA, NOWS */
static void femu_hints(FemuCtrlState *c, uint64_t buf, uint16_t *h,
                       uint8_t *nsfeat)
{
    QTestState *qts = c->pdev->bus->qts;

    g_assert_cmpint(femu_identify(c, 1, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    for (int i = 0; i < 5; i++) {
        h[i] = qtest_readw(qts, buf + 64 + 2 * i);
    }
    *nsfeat = qtest_readb(qts, buf + 24);
}

/*
 * perf_hints from a known geometry: a 4 KiB page of 512 B blocks on 2
 * channels of 2 LUNs. @data "on": NPWG = NPWA = NPDG = NPDA = 7 (one page)
 * and NOWS = 31 (one stripe); after Format to 4 KiB blocks, 0 and 3.
 * "off": every hint 0. NSFEAT bits 5:4 stay 01b in every case.
 */
void femu_test_perf_hints(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool on = !strcmp(data, "on");
    uint16_t h[5];
    uint8_t nsfeat;

    femu_enable(&c, &femu->dev, alloc);
    femu_hints(&c, buf, h, &nsfeat);
    g_assert_cmphex(nsfeat & 0x30, ==, 0x10);
    for (int i = 0; i < 4; i++) {
        g_assert_cmpuint(h[i], ==, on ? 7 : 0);
    }
    g_assert_cmpuint(h[4], ==, on ? 31 : 0);
    if (on) {
        /* format 3 is 4 KiB: one block per page, four per stripe */
        g_assert_cmpint(femu_format_dw10(&c, 3), ==, NVME_SUCCESS);
        femu_hints(&c, buf, h, &nsfeat);
        for (int i = 0; i < 4; i++) {
            g_assert_cmpuint(h[i], ==, 0);
        }
        g_assert_cmpuint(h[4], ==, 3);
        g_assert_cmpint(femu_format_dw10(&c, 0), ==, NVME_SUCCESS);
        femu_hints(&c, buf, h, &nsfeat);
        g_assert_cmpuint(h[0], ==, 7);
        g_assert_cmpuint(h[4], ==, 31);
    }
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * A managed bbssd namespace addresses its own FTL from block zero, and the
 * FTL decides that from the controller's capabilities. Those must be in
 * place from realize: with them filled in only by Identify Controller, a
 * host that wrote before asking addressed the second namespace at its
 * backend offset and was refused near its end.
 */
void femu_test_ns_mgmt_before_identify(void *obj, void *data,
                                       QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    NvmeIdNs id;
    NvmeCmd cmd;
    uint64_t nsze;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, 4096);

    g_assert_cmpint(femu_identify(&c, 2, NVME_ID_CNS_NS, 0, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, &id, sizeof(id));
    nsze = le64_to_cpu(id.nsze);
    g_assert_cmpuint(nsze, >, 0);

    for (int op = 0; op < 2; op++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = op ? NVME_CMD_READ : NVME_CMD_WRITE;
        cmd.nsid = cpu_to_le32(2);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32((uint32_t)(nsze - 1));
        cmd.cdw11 = cpu_to_le32((uint32_t)((nsze - 1) >> 32));
        g_assert_cmphex(femu_io(&c, &cmd), ==, NVME_SUCCESS);
    }

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * Compare, Write Zeroes, Verify and Copy are on by default. Each is listed in
 * ONCS and does its work; with oncs=0 each is left out and refused.
 */
void femu_test_oncs_default(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    QTestState *qts;
    bool on = data != NULL;
    uint16_t want = on ? NVME_SUCCESS : NVME_INVALID_OPCODE;
    uint64_t buf, list, src = 0, zero, dst;
    uint16_t nlb;
    uint8_t got[FEMU_DATA_SIZE];
    NvmeIdCtrl id;
    NvmeCmd cmd;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qts = c.pdev->bus->qts;
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    list = guest_alloc(alloc, 4096);
    nlb = FEMU_DATA_SIZE / c.lba_size;
    zero = nlb;
    dst = 2 * nlb;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_CTRL);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, &id, sizeof(id));
    g_assert_cmphex(le16_to_cpu(id.oncs) & 0x189, ==, on ? 0x189 : 0);

    qtest_memset(qts, buf, 0x5a, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_WRITE, src, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_WRITE, zero, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_COMPARE, src, buf), ==, want);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_VERIFY, src, 0), ==, want);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_WRITE_ZEROES, zero, 0), ==,
                    want);
    g_assert_cmphex(femu_copy(&c, list, dst, &src, &nlb, 1, 1, 0), ==, want);
    if (!on) {
        femu_disable(&c);
        return;
    }

    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_READ, zero, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, got, sizeof(got));
    for (i = 0; i < sizeof(got); i++) {
        g_assert_cmphex(got[i], ==, 0);
    }
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_READ, dst, buf), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, got, sizeof(got));
    for (i = 0; i < sizeof(got); i++) {
        g_assert_cmphex(got[i], ==, 0x5a);
    }
    femu_disable(&c);
}

#define FEMU_STATS_PLANE_READS  160     /* C0h: plane operations that read */

static uint64_t femu_plane_reads(FemuCtrlState *c, uint64_t buf)
{
    g_assert_cmpint(FEMU_SC(femu_get_log(c, FEMU_LOG_FEMU_STATS, buf, 512, 0)),
                    ==, NVME_SUCCESS);
    return qtest_readq(c->pdev->bus->qts, buf + FEMU_STATS_PLANE_READS);
}

/*
 * Compare and Verify read the media, so the FTL charges each a NAND read, as
 * it does a Read, and a miscompare as well. Before, none of them read the
 * media.
 */
void femu_test_compare_verify_media(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf, log, before;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    log = guest_alloc(alloc, 512);

    qtest_memset(c.pdev->bus->qts, buf, 0x5a, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_WRITE, 0, buf), ==,
                    NVME_SUCCESS);
    /* a Read moves the counter, so the counter can show a media read */
    before = femu_plane_reads(&c, log);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_READ, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_plane_reads(&c, log), >, before);
    qtest_memset(c.pdev->bus->qts, buf, 0x5a, FEMU_DATA_SIZE);
    before = femu_plane_reads(&c, log);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_COMPARE, 0, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_plane_reads(&c, log), >, before);
    before = femu_plane_reads(&c, log);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_VERIFY, 0, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_plane_reads(&c, log), >, before);
    /* a miscompare read the media too */
    qtest_memset(c.pdev->bus->qts, buf, 0xa5, FEMU_DATA_SIZE);
    before = femu_plane_reads(&c, log);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_COMPARE, 0, buf), ==,
                    NVME_CMP_FAILURE);
    g_assert_cmpuint(femu_plane_reads(&c, log), >, before);
    femu_disable(&c);
}

/*
 * One LUN, a 100 ms read and a 400 ms program: a one-page Copy reads the
 * source and then programs the destination on the same LUN, which takes
 * 500 ms. The program used to be issued at the start of the Copy, so it also
 * waited for the read and the Copy took 600 ms.
 */
void femu_test_copy_timing(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf, list, src = 0;
    uint16_t nlb;
    gint64 start, ms;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    list = guest_alloc(alloc, 4096);
    nlb = FEMU_DATA_SIZE / c.lba_size;

    qtest_memset(c.pdev->bus->qts, buf, 0x5a, FEMU_DATA_SIZE);
    g_assert_cmphex(femu_oncs_cmd(&c, NVME_CMD_WRITE, src, buf), ==,
                    NVME_SUCCESS);
    start = g_get_monotonic_time();
    g_assert_cmphex(femu_copy(&c, list, 2 * nlb, &src, &nlb, 1, 1, 0), ==,
                    NVME_SUCCESS);
    ms = (g_get_monotonic_time() - start) / 1000;
    g_test_message("one-page Copy took %" PRId64 " ms", ms);
    g_assert_cmpint(ms, >=, 480);
    g_assert_cmpint(ms, <, 560);
    femu_disable(&c);
}

/*
 * Program disturb actions (phase 2). The devices use id=trace, so the
 * latency helpers of the phase 1 tests work, and these read the FTL checks
 * of the same device.
 */
static void femu_pd2_ftl_check(QTestState *qts, uint64_t *mapped,
                               uint64_t *lost, uint64_t *orphans)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/trace',"
                           "'property':'x-ftl-check'}}");

    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           mapped, lost, orphans), ==, 3);
    qobject_unref(rsp);
}

/* query-femu pad-write-pages of namespace 1, -1 when absent, and its waf */
static int64_t femu_pd2_query_pads(QTestState *qts, double *waf)
{
    QDict *rsp;
    QDict *ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");
    int64_t pads = qdict_haskey(ctr, "pad-write-pages") ?
                   qdict_get_int(ctr, "pad-write-pages") : -1;

    *waf = qdict_get_double(ctr, "waf");
    qobject_unref(rsp);
    return pads;
}

/* query-femu media-bytes minus host-bytes of FDP handle @h */
static uint64_t femu_pd2_handle_extra(QTestState *qts, int h)
{
    QDict *rsp;
    QDict *fdp = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "fdp");
    QList *hs = qdict_get_qlist(fdp, "handles");
    uint64_t extra = UINT64_MAX;
    QListEntry *e;

    QLIST_FOREACH_ENTRY(hs, e) {
        QDict *d = qobject_to(QDict, qlist_entry_obj(e));

        if (qdict_get_int(d, "id") == h) {
            extra = qdict_get_int(d, "media-bytes") -
                    qdict_get_int(d, "host-bytes");
        }
    }
    qobject_unref(rsp);
    return extra;
}

/*
 * Line mode, 16-page blocks. @data names the case:
 *   "read":   pd_open_read_limit=4, one LUN, gc_copyback=on. Four reads of
 *             page 0 of the open line, then a one-page write: the FTL
 *             seals the frontier and rewrites it, so 8 pages move, none by
 *             copyback (C0h 248), pd_open_reclaims (256) counts 1, and
 *             read_reclaims (40) none.
 *   "under":  the same with three reads: nothing moves.
 *   "master": read_reclaim_limit=4 only. The same reads queue the frontier,
 *             and the write drops the request: nothing moves.
 *   "closed": pd_open_read_limit=4, two channels. 31 pages fill the
 *             channel 0 block of the frontier line and leave the channel 1
 *             block one page short. Page 0 sits in the full block, so four
 *             reads of it queue nothing, though its line is still open.
 *   "pad":    pd_open_close_sec=1 at age_scale 1000 and pd_open_tiers=1.
 *             8 pages, then 20 ms: the next read pads the other 8 pages on
 *             the LUN first, 8 plane programs (C0h 168), so it waits 8
 *             programs (1.6 ms), and the full block takes no open tier.
 *             C0h 264 counts 8 pads, 272 one close, and the amplification
 *             is (8 + 8) / 8, in C0h and in query-femu, which reports
 *             pad-write-pages only after a pad.
 *   "nopad":  the same without pd_open_close_sec: no pad, and the read of
 *             the open block pays the open tier.
 * Every case ends with overwrite passes that make collection erase the
 * lines, then checks the mapping.
 */
void femu_test_pd2(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    bool closed = !strcmp(mode, "closed");
    bool pad = !strcmp(mode, "pad");
    bool nopad = !strcmp(mode, "nopad");
    int npages = closed ? 31 : 8;
    int reads = !strcmp(mode, "under") ? 3 : 4;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 32 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t gc0, rr0, or0, pp0, cb0, gc, rr, orr, pads, closes, progs, t0, t1;
    uint64_t mapped, lost, orphans;
    double waf;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 32 * 4096);
    femu_pd_write_ns(&c, qts, 0, npages, buf, list);

    if (pad || nopad) {
        g_usleep(20 * 1000);
        pp0 = femu_c0h_field(&c, log, 168);
        t0 = femu_pd_read_ns(&c, qts, 0, buf);
        progs = femu_c0h_field(&c, log, 168) - pp0;
        t1 = femu_pd_read_ns(&c, qts, 0, buf);
        pads = femu_c0h_field(&c, log, 264);
        closes = femu_c0h_field(&c, log, 272);
        g_test_message("pd2 %s: reads %" PRIu64 " %" PRIu64 " ns, %" PRIu64
                       " pads, %" PRIu64 " closes, %" PRIu64 " programs, "
                       "waf x1000 %" PRIu64, mode, t0, t1, pads, closes,
                       progs, femu_c0h_field(&c, log, 0) & 0xffffffffu);
        if (pad) {
            g_assert_cmpuint(pads, ==, 8);
            g_assert_cmpuint(closes, ==, 1);
            g_assert_cmpuint(progs, ==, 8);
            g_assert_cmpuint(t0, >=, 8 * 200000);
            g_assert_cmpuint(t0, <, FEMU_PD_STEP_NS);
            g_assert_cmpuint(t1, <, 8 * 200000);
            g_assert_cmpuint(femu_c0h_field(&c, log, 0) & 0xffffffffu, ==,
                             2000);
            g_assert_cmpint(femu_pd2_query_pads(qts, &waf), ==, 8);
            g_assert_cmpfloat(waf, ==, 2.0);
        } else {
            g_assert_cmpuint(pads + closes + progs, ==, 0);
            g_assert_cmpuint(t0, >=, FEMU_PD_STEP_NS);
            g_assert_cmpuint(femu_c0h_field(&c, log, 0) & 0xffffffffu, ==,
                             1000);
            g_assert_cmpint(femu_pd2_query_pads(qts, &waf), ==, -1);
            g_assert_cmpfloat(waf, ==, 1.0);
        }
    } else {
        for (int i = 0; i < reads; i++) {
            g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==,
                            NVME_SUCCESS);
        }
        gc0 = femu_c0h_field(&c, log, 16);
        rr0 = femu_c0h_field(&c, log, 40);
        or0 = femu_c0h_field(&c, log, 256);
        cb0 = femu_c0h_field(&c, log, 248);
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 100, 1, buf, list)), ==,
                        NVME_SUCCESS);
        /* gc_copyback is on: a refresh still reads every page */
        g_assert_cmpuint(femu_c0h_field(&c, log, 248), ==, cb0);
        gc = femu_c0h_field(&c, log, 16) - gc0;
        rr = femu_c0h_field(&c, log, 40) - rr0;
        orr = femu_c0h_field(&c, log, 256) - or0;
        g_test_message("pd2 %s: %" PRIu64 " open reclaims, %" PRIu64
                       " read reclaims, %" PRIu64 " pages moved", mode, orr,
                       rr, gc);
        g_assert_cmpuint(rr, ==, 0);
        if (!strcmp(mode, "read")) {
            g_assert_cmpuint(orr, ==, 1);
            g_assert_cmpuint(gc, ==, 8);
        } else {
            g_assert_cmpuint(orr, ==, 0);
            g_assert_cmpuint(gc, ==, 0);
        }
        femu_pd2_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, npages + 1);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
    }
    femu_pd2_readback(&c, qts, buf, npages, 0x5a);

    /* three passes over the 256-page namespace make collection erase */
    for (int pass = 0; pass < 3; pass++) {
        for (int p = 0; p < 256; p += 16) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, p, 16, buf, list)),
                            ==, NVME_SUCCESS);
        }
    }
    femu_pd2_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 256);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_pd2_readback(&c, qts, buf, 16, 0x5a);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A stream line padded and closed: one page of stream 7, then 300 ms, three
 * times pd_open_close_sec at age_scale 10. The next request pads the 15
 * free pages. The stream then takes a new line, and its data reads back.
 */
void femu_test_pd2_stream(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t mapped, lost, orphans;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x4f, 4096);
    g_assert_cmphex(femu_directive(&c, false, 0xffffffff, 1, 0x101,
                                   0, 0, NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_stream_write(&c, 1, 0, buf, 1, 7), ==, NVME_SUCCESS);
    g_usleep(300 * 1000);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    g_test_message("pd2 stream: %" PRIu64 " pads, %" PRIu64 " closes",
                   femu_c0h_field(&c, log, 264), femu_c0h_field(&c, log, 272));
    g_assert_cmpuint(femu_c0h_field(&c, log, 264), ==, 15);
    g_assert_cmpuint(femu_c0h_field(&c, log, 272), ==, 1);
    for (int i = 1; i < 8; i++) {
        g_assert_cmphex(femu_stream_write(&c, 1, i * (4096 / c.lba_size),
                                          buf, 1, 7), ==, NVME_SUCCESS);
    }
    femu_pd2_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 8);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_pd2_readback(&c, qts, buf, 8, 0x4f);

    guest_free(alloc, log);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* FDP host bytes and media bytes written, from the endurance group log */
static void femu_pd2_fdp_bytes(FemuCtrlState *c, uint64_t log, uint64_t *hbmw,
                               uint64_t *mbmw)
{
    uint8_t st[64];

    g_assert_cmpint(femu_endgrp_log(c, FEMU_LOG_FDP_STATS, 0, log,
                                    sizeof(st)), ==, NVME_SUCCESS);
    qtest_memread(c->pdev->bus->qts, log, st, sizeof(st));
    *hbmw = ldq_le_p(st);
    *mbmw = ldq_le_p(st + 16);
}

/*
 * FDP, 16-page reclaim units. @data names the case:
 *   "pad":     pd_open_close_sec=1, real time. Two pages through placement
 *              0, then 1.1 s: the next request pads the other 14 pages of
 *              the unit, moves handle 0 to a fresh unit (full RUAMW) and
 *              logs host event 01h. MBMW grows by the pads, HBMW does not,
 *              and only handle 0's media bytes in query-femu take them.
 *              ERUTL stays 0: the limit counts from the first program,
 *              not from when the handle took the unit.
 *   "read":    pd_open_read_limit=4. Four reads of page 0 in handle 0's
 *              open unit, then a write through placement 1: handle 0 moves
 *              to a fresh unit (controller event 81h) and the unit is
 *              refreshed, 2 pages, into handle 0's collection unit. Four
 *              reads there and one more write refresh that unit too, with
 *              no new 81h: the host never sees a collection unit.
 *   "read-ii": the same first step on fdpsub-ii through placement 3, the
 *              initially isolated handle that collection also writes: the
 *              2 pages move into its fresh unit, and its RUAMW shows them.
 *   "quiet":   "read" with event 81h turned off for placement 0: the move
 *              and the refresh happen, and no 81h is logged. The device
 *              also uses the per-handle collection policy (gc_strategy=4),
 *              whose units sit in two victim heaps.
 */
void femu_test_pd2_fdp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    bool pad = !strcmp(mode, "pad");
    bool ii = !strcmp(mode, "read-ii");
    bool quiet = !strcmp(mode, "quiet");
    int ph = ii ? 3 : 0;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans, hbmw0, mbmw0, hbmw, mbmw, ruamw0;
    uint64_t per_page = 4096 / 512;
    uint16_t ruhid = 0xffff;
    int nmapped;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6e, 4096);
    if (quiet) {
        femu_fdp_move_events_set(&c, log, 0, "1", false);
    }
    g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 0, 2, buf, list, ph)),
                    ==, NVME_SUCCESS);
    femu_pd2_fdp_bytes(&c, log, &hbmw0, &mbmw0);
    ruamw0 = femu_ruh_ruamw(&c, log, ph);
    if (pad) {
        g_usleep(1100 * 1000);
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
        g_assert_cmpuint(femu_c0h_field(&c, log, 264), ==, 14);
        g_assert_cmpuint(femu_c0h_field(&c, log, 272), ==, 1);
        g_assert_cmpint(femu_pd2_events(&c, log, true, 0x01, &ruhid), ==, 1);
        g_assert_cmpint(ruhid, ==, 0);
        g_assert_cmpint(femu_pd2_events(&c, log, false, 0x81, &ruhid), ==, 0);
        g_assert_cmpuint(femu_ruh_ruamw(&c, log, 0), ==,
                         ruamw0 + 2 * per_page);
        /* the limit counts from the first program, so ERUTL stays unset */
        g_assert_cmpint(femu_endgrp_log(&c, NVME_LOG_FDP_CONFS, 0, log, 64),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readl(qts, log + 16 + 24), ==, 0);
        femu_pd2_fdp_bytes(&c, log, &hbmw, &mbmw);
        g_assert_cmpuint(hbmw, ==, hbmw0);
        g_assert_cmpuint(mbmw - mbmw0, ==, 14 * 4096);
        g_assert_cmpuint(femu_pd2_handle_extra(qts, 0), ==, 14 * 4096);
        g_assert_cmpuint(femu_pd2_handle_extra(qts, 1), ==, 0);
        nmapped = 4;
    } else {
        for (int i = 0; i < 4; i++) {
            g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==,
                            NVME_SUCCESS);
        }
        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 50, 1, buf, list,
                                                        1)), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(femu_c0h_field(&c, log, 256), ==, 1);
        g_assert_cmpuint(femu_c0h_field(&c, log, 40), ==, 0);
        g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, 2);
        g_assert_cmpint(femu_pd2_events(&c, log, false, 0x81, &ruhid), ==,
                        quiet ? 0 : 1);
        if (!quiet) {
            g_assert_cmpint(ruhid, ==, ph);
        }
        femu_pd2_fdp_bytes(&c, log, &hbmw, &mbmw);
        g_assert_cmpuint(hbmw - hbmw0, ==, 4096);
        g_assert_cmpuint(mbmw - mbmw0, ==, 4096 + 2 * 4096);
        if (ii) {
            g_assert_cmpuint(femu_ruh_ruamw(&c, log, 3), ==,
                             (16 - 2) * per_page);
        }
        nmapped = 5;
        if (!ii) {
            /* page 0 now sits in handle 0's open collection unit */
            for (int i = 0; i < 4; i++) {
                g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==,
                                NVME_SUCCESS);
            }
            g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 51, 1, buf,
                                                            list, 1)), ==,
                            NVME_SUCCESS);
            g_assert_cmpuint(femu_c0h_field(&c, log, 256), ==, 2);
            g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, 4);
            g_assert_cmpint(femu_pd2_events(&c, log, false, 0x81, &ruhid),
                            ==, quiet ? 0 : 1);
            nmapped = 6;
        }
    }

    /* the handle took a fresh unit: more writes and the data are sound */
    g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 2, 2, buf, list,
                                                    ph)), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_pd2_fdp_check(qts), ==, 0);
    femu_pd2_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, nmapped);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_pd2_readback(&c, qts, buf, 4, 0x6e);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * RUAMW counts every program into a unit, also a relocation into the active
 * unit of the initially isolated handle. fdpsub-ii, one LUN, 16-page units,
 * buffer_size=32, pd_open_read_limit=4, onfi_cache_read at mode 26 (which
 * reads these 2-page groups plain). An FUA
 * write puts 2 pages in handle 3's unit: 14 pages of room. Two reads of
 * both pages queue the open unit. A buffered write through placement 1
 * moves handle 3 to a fresh unit and refreshes the old one into it, so the
 * fresh unit has 14 pages of room, not 16. One more held page through
 * placement 3 and a Flush leave 13.
 */
void femu_test_pd2_fdp_ruamw(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 2 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t per_page = 4096 / 512;
    uint64_t mapped, lost, orphans;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x71, 2 * 4096);
    g_assert_cmphex(femu_fdp_wb_write(&c, 0, 2, buf, list, 3, true), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_ruh_ruamw(&c, log, 3), ==, 14 * per_page);
    for (int i = 0; i < 2; i++) {
        g_assert_cmphex(femu_read_pages(&c, 0, 2, buf, list), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(femu_fdp_wb_write(&c, 50, 1, buf, list, 1, false), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_c0h_field(&c, log, 256), ==, 1);
    g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, 2);
    g_test_message("RUAMW of placement 3 after the refresh: %" PRIu64,
                   femu_ruh_ruamw(&c, log, 3));
    g_assert_cmpuint(femu_ruh_ruamw(&c, log, 3), ==, 14 * per_page);
    g_assert_cmpuint(femu_fdp_open_vpc(qts, 3), ==, 2);

    g_assert_cmphex(femu_fdp_wb_write(&c, 60, 1, buf, list, 3, false), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_ruh_ruamw(&c, log, 3), ==, 14 * per_page);
    g_assert_cmphex(femu_fdp_wb_flush(&c), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_ruh_ruamw(&c, log, 3), ==, 13 * per_page);

    g_assert_cmpuint(femu_pd2_fdp_check(qts), ==, 0);
    femu_pd2_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 4);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_pd2_readback(&c, qts, buf, 2, 0x71);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Combinations of the FDP write buffer, the program disturb actions, the
 * ONFI protocols and the FDP victim policies. Each case runs the pieces
 * together, which their own tests run apart.
 */

/* one 4 KiB page at @page with Force Unit Access, unplaced */
static void femu_combo_fua_page(FemuCtrlState *c, uint64_t buf, uint64_t page)
{
    NvmeRwCmd rw = { 0 };

    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.slba = cpu_to_le64(page * (4096 / c->lba_size));
    rw.nlb = cpu_to_le16(4096 / c->lba_size - 1);
    rw.control = cpu_to_le16(NVME_RW_FUA);
    g_assert_cmphex(FEMU_SC(femu_io(c, (NvmeCmd *)&rw)), ==, NVME_SUCCESS);
}

/*
 * Held pages follow their handle to the unit that replaces its unit. FDP,
 * 16-page units, buffer_size=16. @data names the case:
 *   "pad":  pd_open_close_sec=1. 2 pages through placement 0 with FUA, 4
 *           held. After 1.1 s a read pads the unit (14 pages) and moves
 *           handle 0 to a fresh unit with host event 01h. A Flush puts the
 *           4 held pages in the fresh unit: 12 pages of room.
 *   "seal": fdpsub-ii, pd_open_read_limit=4, placement 3 (the initially
 *           isolated handle). 2 pages with FUA, 4 held, 4 reads of page 0.
 *           A held write through placement 1 seals the unit: event 81h,
 *           then 80h for the 2 pages moved into the fresh unit. A Flush
 *           adds the 4 held pages there: 6 valid pages, 10 pages of room.
 */
void femu_test_combo_fdp_hold(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool pad = !strcmp(data, "pad");
    int ph = pad ? 0 : 3;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans;
    uint16_t ruhid = 0xffff;
    uint8_t ev[8 * 64];
    uint32_t nev;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x73, 4 * 4096);
    g_assert_cmphex(femu_fdp_wb_write(&c, 0, 2, buf, list, ph, true), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_fdp_wb_write(&c, 2, 4, buf, list, ph, false), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_c0h_field(&c, log, 24), ==, 2);
    if (pad) {
        g_usleep(1100 * 1000);
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
        g_assert_cmpuint(femu_c0h_field(&c, log, 264), ==, 14);
        g_assert_cmpint(femu_pd2_events(&c, log, true, 0x01, &ruhid), ==, 1);
        g_assert_cmpint(ruhid, ==, 0);
        g_assert_cmpint(femu_pd2_events(&c, log, false, 0x81, &ruhid), ==, 0);
    } else {
        for (int i = 0; i < 4; i++) {
            g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==,
                            NVME_SUCCESS);
        }
        g_assert_cmphex(femu_fdp_wb_write(&c, 50, 1, buf, list, 1, false), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(femu_c0h_field(&c, log, 256), ==, 1);
        g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, 2);
        /* the handle leaves its unit before the moves land in the new one */
        nev = femu_fdp_ctrl_events(&c, log, ev, 8);
        g_test_message("combo seal: %u controller events, first %02x %02x",
                       nev, ev[0], nev > 1 ? ev[64] : 0);
        g_assert_cmpuint(nev, ==, 2);
        g_assert_cmphex(ev[0], ==, FEMU_FDP_EVT_RUH_MODIFIED);
        g_assert_cmphex(ev[64], ==, FEMU_FDP_EVT_MEDIA_REALLOC);
        g_assert_cmpint(lduw_le_p(ev + 34), ==, 3);
    }
    /* the held pages were never in the old unit */
    g_assert_cmpuint(femu_c0h_field(&c, log, 24), ==, 2);
    g_assert_cmphex(femu_fdp_wb_flush(&c), ==, NVME_SUCCESS);
    g_assert_cmpuint(femu_fdp_open_vpc(qts, ph), ==, pad ? 4 : 6);
    g_assert_cmpuint(femu_fdp_handle_vpc(qts, ph), ==, 6);
    g_assert_cmpuint(femu_ruh_ruamw(&c, log, ph), ==, (pad ? 12 : 10) * 8);

    g_assert_cmpuint(femu_pd2_fdp_check(qts), ==, 0);
    femu_pd2_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, pad ? 6 : 7);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_pd2_readback(&c, qts, buf, 6, 0x73);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * The open-block read limit counts media reads only, with the write buffer
 * and onfi_cache_read on. Line mode, one LUN, 16-page blocks,
 * pd_open_read_limit=4. Pages 0 to 3 go to the open line with FUA, then
 * pages 2 and 3 are rewritten into the buffer. A read of pages 0 to 3 reads
 * 2 pages from the media and 2 from the buffer, so the block has 2 reads
 * and the next write refreshes nothing. A second read of the 4 pages
 * reaches 4, and the next write refreshes the line. @data "m0" (mode 0)
 * reads the 2 media pages as one sequence: 105555 + 65005 = 170560 ns;
 * "m26" reads them plain, which ends first.
 */
void femu_test_combo_read_limit(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t mapped, lost, orphans, hits0, before, rd;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x74, 4 * 4096);
    for (int p = 0; p < 4; p++) {
        femu_combo_fua_page(&c, buf, p);
    }
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 2, 2, buf, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_c0h_field(&c, log, 24), ==, 4);

    hits0 = femu_c0h_field(&c, log, 64);
    g_usleep(50 * 1000);
    before = femu_ftl_trace_field(qts, 1);
    g_assert_cmphex(femu_read_pages(&c, 0, 4, buf, list), ==, NVME_SUCCESS);
    rd = femu_ftl_trace_field(qts, 1) - before;
    g_test_message("combo read limit %s: 4-page read %" PRIu64 " ns",
                   (const char *)data, rd);
    g_assert_cmpuint(femu_c0h_field(&c, log, 64) - hits0, ==, 2);
    /* mode 26: two plain reads of 41541 ns end before a sequence would */
    g_assert_cmpuint(rd, ==, !strcmp(data, "m0") ? 170560 : 2 * 41541);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 100, 1, buf, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_c0h_field(&c, log, 256), ==, 0);
    g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, 0);

    g_assert_cmphex(femu_read_pages(&c, 0, 4, buf, list), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 101, 1, buf, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(femu_c0h_field(&c, log, 256), ==, 1);
    g_assert_cmpuint(femu_c0h_field(&c, log, 16), >, 0);

    femu_pd2_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_pd2_readback(&c, qts, buf, 4, 0x74);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Pads are NAND programs on the ONFI bus, with and without SCA. Line mode,
 * one LUN, mode 26, pd_open_close_sec=1 at age_scale 1000. 8 pages, then
 * 20 ms: the next read pads the other 8 pages first, so it waits behind 8
 * programs of 200 us. The read after it does not.
 */
void femu_test_combo_pad_onfi(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t t0, t1;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x75, 8 * 4096);
    femu_pd_write_ns(&c, qts, 0, 8, buf, list);
    g_usleep(20 * 1000);
    t0 = femu_pd_read_ns(&c, qts, 0, buf);
    t1 = femu_pd_read_ns(&c, qts, 0, buf);
    g_test_message("pad %s: reads %" PRIu64 " and %" PRIu64 " ns",
                   (const char *)data, t0, t1);
    g_assert_cmpuint(femu_c0h_field(&c, log, 264), ==, 8);
    g_assert_cmpuint(femu_c0h_field(&c, log, 272), ==, 1);
    g_assert_cmpuint(t0, >=, t1 + 8 * 200000);
    g_assert_cmpuint(t1, <, 200000);
    femu_pd2_readback(&c, qts, buf, 8, 0x75);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Each FDP victim policy with units that a program disturb action retires
 * early. FDP, 16-page units. Placed writes over 72 pages run for 8 passes
 * and until collection has erased units; a pass gives handles 0 to 3 20,
 * 20, 16 and 16 pages. @data is "<policy>/<action>", one action per device, so one
 * action cannot take a unit before the other:
 *   "seal": pd_open_read_limit=4. 4 reads of a page just written seal its
 *           unit, and the refresh moves its pages; no unit is padded.
 *   "pad":  pd_open_close_sec=1 at age_scale 10, a 100 ms limit, and a
 *           150 ms pause per pass. Handle 1 leaves 4 pages in a fresh unit
 *           at the end of a pass, and the next request pads that unit.
 *           A padded unit holds no valid page, so collection may move
 *           nothing. Every unit stays in one place
 * (x-fdp-check 0) and every mapping holds.
 */
void femu_test_combo_policy(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool seal = g_str_has_suffix(data, "/seal");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t mapped, lost, orphans, gc = 0, mbe = 0, seals, pads;
    int round;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x76, 4 * 4096);
    for (round = 0; round < 40 && (round < 8 || !mbe); round++) {
        for (int p = 0; p < 72; p += 4) {
            g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, p, 4, buf,
                                                            list,
                                                            (p / 4) % 4)),
                            ==, NVME_SUCCESS);
            for (int i = 0; seal && p % 16 == 0 && i < 4; i++) {
                g_assert_cmphex(femu_rw(&c, NVME_CMD_READ,
                                        p * (4096 / c.lba_size), buf),
                                ==, NVME_SUCCESS);
            }
        }
        if (!seal) {
            g_usleep(150 * 1000);
        }
        gc = femu_c0h_field(&c, log, 16);
        g_assert_cmpint(femu_endgrp_log(&c, FEMU_LOG_FDP_STATS, 0, log, 64),
                        ==, NVME_SUCCESS);
        mbe = qtest_readq(qts, log + 32);
        g_assert_cmpuint(femu_pd2_fdp_check(qts), ==, 0);
    }
    seals = femu_c0h_field(&c, log, 256);
    pads = femu_c0h_field(&c, log, 264);
    g_test_message("policy %s: %d rounds, %" PRIu64 " moved, %" PRIu64
                   " bytes erased, %" PRIu64 " open reclaims, %" PRIu64
                   " pads", (const char *)data, round, gc, mbe, seals, pads);
    /* collection erased units; with pads their pages are all invalid */
    g_assert_cmpuint(mbe, >, 0);
    if (seal) {
        g_assert_cmpuint(gc, >, 0);
    }
    g_assert_cmpuint(seal ? seals : pads, >, 0);
    g_assert_cmpuint(seal ? pads : seals, ==, 0);
    femu_pd2_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 72);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_pd2_readback(&c, qts, buf, 8, 0x76);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* hold the FTL thread off its rings (x-ftl-hold), or let it go */
static void femu_eol_hold(QTestState *qts, bool hold)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-ftl-hold','value':%d}}", hold);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/*
 * dsm-partial: discard the mapping when the last allocated LBA goes
 * (8 LBAs to a page here). A page that keeps some LBAs keeps its mapping,
 * and those LBAs still read back.
 *   pages 0 to 6 written
 *   DSM LBA 1           part of page 0          --> 7 mapped
 *   DSM LBAs 8 to 15    page 1 in full          --> 6 mapped
 *   DSM LBAs 17 to 31   part of 2, all of 3     --> 5 mapped
 *   WZ DEAC LBAs 33, 34 part of page 4          --> 5 mapped
 *   WZ DEAC LBAs 40..47 page 5 in full          --> 4 mapped
 *   DSM LBAs 48 to 50   the head of page 6      --> 4 mapped
 */
void femu_test_dsm_partial(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans;
    uint8_t got[1024];
    static const struct {
        bool wz;
        uint64_t slba;
        uint32_t nlb;
        uint64_t mapped;
    } step[] = {
        { false, 1, 1, 7 },
        { false, 8, 8, 6 },
        { false, 17, 15, 5 },
        { true, 33, 2, 5 },
        { true, 40, 8, 4 },
        { false, 48, 3, 4 },
    };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0xa7, 4096);
    for (int i = 0; i < 7; i++) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 1, buf, list)), ==,
                        NVME_SUCCESS);
    }
    if (data) {
        femu_hybrid_flush(&c);
    }
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 7);
    for (size_t i = 0; i < ARRAY_SIZE(step); i++) {
        uint16_t st = step[i].wz ?
                      femu_wz(&c, step[i].slba, step[i].nlb, true) :
                      femu_dealloc_range(&c, step[i].slba, step[i].nlb, list);

        g_assert_cmphex(FEMU_SC(st), ==, NVME_SUCCESS);
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_test_message("step %zu: %" PRIu64 " pages mapped", i, mapped);
        g_assert_cmpuint(mapped, ==, step[i].mapped);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
    }
    /*
     * Unordered, overlapping ranges jointly cover page 6. Page 4 has
     * a one-block gap and must stay mapped. Empty ranges do no work.
     */
    {
        const NvmeDsmRange ranges[] = {
            { .slba = cpu_to_le64(52), .nlb = cpu_to_le32(4) },
            { .slba = cpu_to_le64(32), .nlb = cpu_to_le32(4) },
            { .slba = cpu_to_le64(48), .nlb = cpu_to_le32(3) },
            { .slba = cpu_to_le64(36) },
            { .slba = cpu_to_le64(37), .nlb = cpu_to_le32(3) },
            { .slba = cpu_to_le64(51), .nlb = cpu_to_le32(2) },
        };
        NvmeCmd cmd = {
            .opcode = NVME_CMD_DSM,
            .nsid = cpu_to_le32(1),
            .cdw10 = cpu_to_le32(ARRAY_SIZE(ranges) - 1),
            .cdw11 = cpu_to_le32(FEMU_DSM_AD),
        };

        cmd.dptr.prp1 = cpu_to_le64(list);
        qtest_memwrite(qts, list, ranges, sizeof(ranges));
        g_assert_cmphex(FEMU_SC(femu_io(&c, &cmd)), ==, NVME_SUCCESS);
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, 3);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
    }
    /* LBA 0 of page 0 kept its data; LBA 1 reads as deallocated */
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, got, sizeof(got));
    g_assert_cmphex(got[0], ==, 0xa7);
    g_assert_cmphex(got[511], ==, 0xa7);
    for (int i = 512; i < 1024; i++) {
        g_assert_cmphex(got[i], ==, 0);
    }

    /* A rewrite of LBA 17 keeps page 2 alive after discarding LBA 16. */
    g_assert_cmphex(FEMU_SC(femu_wz(&c, 17, 1, false)), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_dealloc_range(&c, 16, 1, list)), ==,
                    NVME_SUCCESS);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 3);

    /* Close the remaining gaps on pages 2 and 4 in separate commands. */
    g_assert_cmphex(FEMU_SC(femu_wz(&c, 17, 1, true)), ==, NVME_SUCCESS);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 2);
    g_assert_cmphex(FEMU_SC(femu_dealloc_range(&c, 36, 1, list)), ==,
                    NVME_SUCCESS);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 1);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);

    if (data) {
        /* A page held only in DRAM must not appear on the next Flush. */
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 9, 1, buf, list)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_dealloc_range(&c, 72, 3, list)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_wz(&c, 75, 5, true)), ==, NVME_SUCCESS);

        /* Trim the middle of the buffered interval, keeping both ends. */
        for (int page = 10; page <= 15; page++) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, page, 1, buf, list)),
                            ==, NVME_SUCCESS);
        }
        g_assert_cmphex(FEMU_SC(femu_dealloc_range(&c, 88, 32, list)), ==,
                        NVME_SUCCESS);
        femu_hybrid_flush(&c);
        femu_ftl_check(qts, &mapped, &lost, &orphans);
        g_assert_cmpuint(mapped, ==, 3);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * With read-only end of life, one write-class command needs a bound, so
 * Write Zeroes and Copy get limits that follow MDTS (16 KiB here): WZSL in
 * the NVM Identify Controller, a hard limit since ONCS bit 3 (NVMWZSV) is
 * clear, and MCL and MSSRL of two blocks of the largest format (8 KiB).
 * The reserve is one line of 16 pages. Fifteen 16 KiB writes queued at
 * once cost 5 pages each, so at most three hold credits at a time and the
 * rest wait in the queue; all complete, and the credits all come back.
 * @data "off" turns eol_read_only off: the limits and the reserve go.
 */
void femu_test_eol_limits(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool on = strcmp(data, "off") != 0;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t id = guest_alloc(alloc, 4096);
    const uint64_t slba[3] = { 0, 1, 2 };
    const uint16_t nlb[3] = { 1, 1, 1 };
    NvmeIdCtrl ctrl;
    NvmeIdNs ns;
    uint8_t nvm[24];
    bool ro;
    uint64_t cap, pages, reqs;
    uint64_t mapped, lost, orphans;
    bool seen[FEMU_QSIZE - 1] = { false };
    uint16_t want, got;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4 * 4096);

    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, id), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, id, &ctrl, sizeof(ctrl));
    g_assert_cmphex(le16_to_cpu(ctrl.oncs) & NVME_ONCS_WRITE_ZEROES, ==,
                    on ? 0 : NVME_ONCS_WRITE_ZEROES);
    g_assert_cmphex(femu_identify(&c, 0, FEMU_CNS_CS_CTRL, 0, id), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, id, nvm, sizeof(nvm));
    g_assert_cmpuint(nvm[1], ==, on ? 2 : 0);
    /* the end-of-life reply carries the version as well (NVM 1.1) */
    g_assert_cmphex(ldl_le_p(nvm + 20), ==, 0x00010100);
    g_assert_cmphex(femu_identify(&c, 1, NVME_ID_CNS_NS, 0, id), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, id, &ns, sizeof(ns));
    g_assert_cmpuint(le32_to_cpu(ns.mcl), ==, on ? 2 : 1024);
    g_assert_cmpuint(le16_to_cpu(ns.mssrl), ==, on ? 2 : 128);

    /* 32 blocks of 512 bytes are 16 KiB, the limit */
    g_assert_cmphex(femu_wz(&c, 0, 32, false), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_wz(&c, 0, 33, false), ==,
                    on ? NVME_INVALID_FIELD : NVME_SUCCESS);
    g_assert_cmphex(femu_wz(&c, 0, 33, true), ==,
                    on ? NVME_INVALID_FIELD : NVME_SUCCESS);
    g_assert_cmphex(femu_copy(&c, list, 64, slba, nlb, 2, 2, 0), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_copy(&c, list, 64, slba, nlb, 3, 3, 0), ==,
                    on ? FEMU_CMD_SIZE_LIMIT : NVME_SUCCESS);

    g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs) == on);
    if (on) {
        g_assert_false(ro);
        g_assert_cmpuint(cap, ==, 16);
    }

    /* fifteen 16 KiB writes in the queue at once */
    for (i = 0; i < 4; i++) {
        qtest_writeq(qts, list + i * 8, buf + (i + 1) * 4096);
    }
    want = c.cid;
    for (i = 0; i < FEMU_QSIZE - 1; i++) {
        NvmeRwCmd rw;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.dptr.prp2 = cpu_to_le64(list);
        rw.slba = cpu_to_le64(32 * i + 1);
        rw.nlb = cpu_to_le16(31);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }
    for (i = 0; i < FEMU_QSIZE - 1; i++) {
        uint16_t slot;

        /* Independent writes can finish in a different order. */
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                        NVME_SUCCESS);
        slot = (uint16_t)(got - want);
        g_assert_cmpuint(slot, <, ARRAY_SIZE(seen));
        g_assert_false(seen[slot]);
        seen[slot] = true;
    }
    if (on) {
        g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
        g_assert_cmpuint(pages, ==, 0);
        g_assert_cmpuint(reqs, ==, 0);
    }
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_query_check_lines(qts, "/machine/peripheral/gc-test", mapped);

    guest_free(alloc, id);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * Read-only end of life needs a bound on one write and a ring to the FTL
 * that takes every request, so realize refuses MDTS 0, more requests than
 * the ring holds (65535 entries), and a reserve the geometry cannot hold.
 */
/*
 * Single-page writes, the fill of pages 0 to 255 and then random pages,
 * until @n writes ran or one failed. A failure must be the read-only end
 * of life (eol_read_only). Returns whether the media went read-only.
 */
static bool femu_death_writes(FemuCtrlState *c, uint64_t buf, uint64_t list,
                              int n)
{
    uint32_t seed = 1;

    for (int i = 0; i < n; i++) {
        uint64_t page = i < 256 ? i : (seed >> 8) % 256;
        uint16_t st;

        seed = seed * 1103515245 + 12345;
        st = femu_write_pages(c, page, 1, buf, list);
        if (FEMU_SC(st) != NVME_SUCCESS) {
            g_assert_cmphex(FEMU_SC(st), ==, NVME_WRITE_TO_RO);
            return true;
        }
    }
    return false;
}

/* a uint property of the gc-test device */
static uint64_t femu_death_prop(QTestState *qts, const char *name)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':%s}}", name);
    uint64_t v;

    g_assert_true(qdict_haskey(rsp, "return"));
    v = qdict_get_int(rsp, "return");
    qobject_unref(rsp);
    return v;
}

static uint64_t femu_death_mix(uint64_t x)
{
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

/* the draw rule of the design: h * 10^6 < ppm * 2^64 */
static bool femu_death_hit(uint64_t h, uint32_t ppm)
{
    uint64_t hi;
    uint64_t lo;

    mulu64(&lo, &hi, h, 1000000);
    return hi < ppm;
}

/*
 * The listing of kind blocks, paged to the end, into @out (one entry per
 * block, in channel, LUN, plane, block order). Returns the block count.
 */
static uint32_t femu_death_blocks(QTestState *qts, QDict **out, uint32_t max)
{
    uint32_t seen = 0;
    bool more = true;

    while (more) {
        g_autofree char *args = g_strdup_printf(
            "'kind':'blocks','offset':%u,'limit':4096", seen);
        QDict *rsp;
        QDict *ns = femu_query_ns(qts, args, &rsp);
        QListEntry *e;

        QLIST_FOREACH_ENTRY(qdict_get_qlist(ns, "blocks"), e) {
            g_assert_cmpuint(seen, <, max);
            out[seen] = qdict_clone_shallow(qobject_to(QDict,
                                                       qlist_entry_obj(e)));
            seen++;
        }
        more = qdict_haskey(ns, "next-offset");
        qobject_unref(rsp);
    }
    return seen;
}

/*
 * Before any erase, each block's limit follows the early-life rule of the
 * design, from the device's own properties (blk_pe_spread is 0): a block
 * in the cohort (hash A under blk_early_ppm) gets min(blk_pe_limit, 1 +
 * hash B % blk_early_pe), the others blk_pe_limit. Returns the cohort.
 */
static uint32_t femu_death_check_limits(QTestState *qts, uint32_t *total)
{
    uint64_t seed = femu_death_prop(qts, "blk_pe_seed");
    uint64_t limit = femu_death_prop(qts, "blk_pe_limit");
    uint32_t ppm = femu_death_prop(qts, "blk_early_ppm");
    uint32_t bound = femu_death_prop(qts, "blk_early_pe");
    QDict *blk[4096];
    uint32_t cohort = 0;
    uint32_t n = femu_death_blocks(qts, blk, ARRAY_SIZE(blk));

    for (uint32_t i = 0; i < n; i++) {
        uint64_t want = limit;

        if (ppm && femu_death_hit(femu_death_mix(seed ^
                                  0x6561726c79636f68ULL ^
                                  (i + 1) * 0x9e3779b97f4a7c15ULL), ppm)) {
            want = MIN(limit, 1 + femu_death_mix(seed ^
                                  0x6561726c7962646eULL ^
                                  (i + 1) * 0xd6e8feb86659fd93ULL) % bound);
            cohort++;
        }
        g_assert_cmpuint(qdict_get_int(blk[i], "erase-count"), ==, 0);
        g_assert_cmpuint(qdict_get_int(blk[i], "pe-limit"), ==, want);
        qobject_unref(blk[i]);
    }
    *total = n;
    return cohort;
}

/*
 * Each failed block sits in a retired or a spare line, never in service,
 * and the failed blocks add up to @failed, the statistics log count.
 */
static void femu_death_check_failed(QTestState *qts, uint64_t failed)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "'kind':'lines','limit':4096", &rsp);
    QList *lines = qdict_get_qlist(ns, "lines");
    g_autofree char **state = g_new0(char *, qlist_size(lines));
    QDict *blk[4096];
    uint64_t seen = 0;
    uint32_t nl = 0;
    uint32_t n;
    QListEntry *e;

    QLIST_FOREACH_ENTRY(lines, e) {
        state[nl++] = g_strdup(qdict_get_str(qobject_to(QDict,
                               qlist_entry_obj(e)), "state"));
    }
    qobject_unref(rsp);
    n = femu_death_blocks(qts, blk, ARRAY_SIZE(blk));
    for (uint32_t i = 0; i < n; i++) {
        uint32_t line = qdict_get_int(blk[i], "block");

        if (qdict_get_bool(blk[i], "failed")) {
            g_assert_cmpuint(line, <, nl);
            if (strcmp(state[line], "retired") &&
                strcmp(state[line], "spare")) {
                g_test_message("failed block %u in a %s line", i,
                               state[line]);
                g_assert_not_reached();
            }
            seen++;
        }
        qobject_unref(blk[i]);
    }
    for (uint32_t i = 0; i < nl; i++) {
        g_free(state[i]);
    }
    g_assert_cmpuint(seen, ==, failed);
}

/*
 * Block death beyond the erase limit, with @data:
 *   "early":      every block in the early-life cohort (limit at most 3
 *                 of 1000): blocks wear out under a load that wears none
 *   "early-off":  the control, without the cohort: no block wears out
 *   "erase":      erase_fail_ppm=1000000: every erase kills its block;
 *                 spares go first, then the media goes read-only
 *   "erase-rate": erase_fail_ppm=100000: some erases kill their block
 *   "early-part": part of the blocks in the cohort, with a seed
 * Each block's limit starts as the early-life rule gives it. Every killed
 * block counts once as grown bad, and none stays in service.
 */
void femu_test_block_death(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *kind = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t mapped, lost, orphans;
    uint64_t overworn, grown, erases, failed;
    uint32_t cohort, blocks;
    uint8_t page[512];
    bool ro;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    cohort = femu_death_check_limits(qts, &blocks);
    g_test_message("%s: %u of %u blocks in the early-life cohort", kind,
                   cohort, blocks);
    qtest_memset(qts, buf, 0x5d, 4096);
    ro = femu_death_writes(&c, buf, list, 6000);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    overworn = ldq_le_p(page + 112);
    grown = ldq_le_p(page + 120);
    erases = ldq_le_p(page + 176);
    failed = ldq_le_p(page + 328);
    g_test_message("%s: read-only %d overworn %" PRIu64 " grown bad %" PRIu64
                   " erases %" PRIu64 " erase failures %" PRIu64, kind, ro,
                   overworn, grown, erases, failed);
    g_assert_cmpuint(erases, >, 0);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_assert_cmpuint(!!(page[0] & NVME_SMART_MEDIA_READ_ONLY), ==, ro);

    femu_death_check_failed(qts, failed);
    if (!strcmp(kind, "early")) {
        g_assert_cmpuint(cohort, ==, blocks);
        g_assert_cmpuint(failed, ==, 0);
        g_assert_cmpuint(grown + overworn, >, 0);
    } else if (!strcmp(kind, "early-part")) {
        g_assert_cmpuint(cohort, >, 0);
        g_assert_cmpuint(cohort, <, blocks);
        g_assert_cmpuint(failed, ==, 0);
    } else if (!strcmp(kind, "early-off")) {
        g_assert_cmpuint(cohort, ==, 0);
        g_assert_cmpuint(failed, ==, 0);
        g_assert_cmpuint(grown, ==, 0);
        g_assert_cmpuint(overworn, ==, 0);
        g_assert_false(ro);
    } else {
        /* a failed block retires or swaps, never stays in service */
        g_assert_cmpuint(overworn, ==, 0);
        g_assert_cmpuint(cohort, ==, 0);
        g_assert_cmpuint(failed, >, 0);
        g_assert_cmpuint(grown, ==, failed);
        if (strcmp(kind, "erase-rate")) {
            g_assert_cmpuint(failed, ==, erases);
            g_assert_true(ro);
            g_assert_cmpuint(page[3], ==, 0);
        } else {
            g_assert_cmpuint(failed, <, erases);
        }
    }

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
 * A failure-rate property without blk_pe_limit is refused: the dead block
 * needs the spare, retirement and end-of-life paths.
 */
void femu_test_block_death_refused(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const char *const cases[][2] = {
        { "'erase_fail_ppm':10", "erase_fail_ppm needs blk_pe_limit" },
        { "'blk_early_ppm':10,'blk_early_pe':2",
          "blk_early_ppm needs blk_pe_limit" },
    };

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'death','addr':'5','devsz_mb':1,"
            "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':4,"
            "'blks_per_pl':40,'luns_per_ch':2,'nchs':2,%s}}", cases[i][0]);
        QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", cases[i][0], desc);
        g_assert_nonnull(strstr(desc, cases[i][1]));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

void femu_test_eol_refused(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'mdts':0", "eol_read_only needs mdts" },
        { "'mdts':10", "eol_read_only reserve" },
    };
    QDict *rsp;
    int i;

    for (i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'eol','addr':'5','devsz_mb':1,"
            "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':4,"
            "'blks_per_pl':40,'luns_per_ch':2,'nchs':2,'blk_pe_limit':9,"
            "%s}}", cases[i].opts);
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
 * A queue deleted with admitted writes in it gives their credits back: a
 * write the FTL never ran programs nothing. Then writes still run.
 */
void femu_test_eol_sq_delete(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    bool ro;
    uint64_t cap, pages, reqs;
    int round, i;

    femu_enable(&c, &femu->dev, alloc);
    qtest_memset(qts, buf, 0x2d, 4096);
    for (round = 0; round < 8; round++) {
        NvmeCmd cmd;

        femu_create_io_queues(&c);
        /* every other round, the FTL leaves the admitted writes queued */
        femu_eol_hold(qts, round % 2 == 0);
        for (i = 0; i < FEMU_QSIZE - 1; i++) {
            NvmeRwCmd rw;

            memset(&rw, 0, sizeof(rw));
            rw.opcode = i % 3 ? NVME_CMD_WRITE : NVME_CMD_WRITE_ZEROES;
            rw.nsid = cpu_to_le32(1);
            rw.dptr.prp1 = cpu_to_le64(buf);
            rw.slba = cpu_to_le64(8 * (i + round * FEMU_QSIZE));
            rw.nlb = cpu_to_le16(7);
            femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        }
        if (round % 2 == 0) {
            /* 2 pages each, for 4 KiB anywhere: 16 pages of credits */
            femu_eol_wait_held(qts, 8);
        }
        g_assert_cmpint(FEMU_SC(femu_delete_sq(&c, c.io.qid)), ==,
                        NVME_SUCCESS);
        femu_eol_hold(qts, false);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_DELETE_CQ;
        cmd.cdw10 = cpu_to_le32(c.io.qid);
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
        femu_queue_free(&c, &c.io);

        g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
        g_test_message("round %d: %" PRIu64 " pages, %" PRIu64 " requests",
                       round, pages, reqs);
        g_assert_cmpuint(pages, ==, 0);
        g_assert_cmpuint(reqs, ==, 0);
    }
    femu_create_io_queues(&c);
    for (i = 0; i < 32; i++) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 1, buf, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_queue_free(&c, &c.io);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * A write admitted against the end-of-life reserve was costed in the LBA
 * format it came in, so Format NVM fails with Command Sequence Error while
 * such a write waits for the FTL. First a deallocating Dataset Management
 * and a deallocating Write Zeroes, which hold no pages but would still run
 * in the new format; then fifteen 16 KiB writes, of which three take the 16
 * pages of credits (5 each) and the rest wait in the queue. Each time the
 * FTL is held, a Format to 4 KiB blocks fails; released, everything
 * completes and the Format runs.
 */
void femu_test_eol_format_busy(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x4e, 4096);
    for (i = 0; i < 4; i++) {
        qtest_writeq(qts, list + i * 8, buf);
    }
    /* zero-cost requests: a DSM range at list + 2048, a DEAC Write Zeroes */
    qtest_memset(qts, list + 2048, 0, 16);
    qtest_writel(qts, list + 2048 + 4, 8);
    qtest_writeq(qts, list + 2048 + 8, 64);
    femu_eol_hold(qts, true);
    {
        NvmeCmd cmd;
        bool ro;
        uint64_t cap, pages, reqs;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_CMD_DSM;
        cmd.nsid = cpu_to_le32(1);
        cmd.dptr.prp1 = cpu_to_le64(list + 2048);
        cmd.cdw11 = cpu_to_le32(FEMU_DSM_AD);
        femu_submit(&c, &c.io, &cmd);
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_CMD_WRITE_ZEROES;
        cmd.nsid = cpu_to_le32(1);
        cmd.cdw10 = cpu_to_le32(128);
        cmd.cdw12 = cpu_to_le32(7 | 1u << 25);
        femu_submit(&c, &c.io, &cmd);
        femu_eol_wait_held(qts, 2);
        g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
        g_assert_cmpuint(pages, ==, 0);
    }
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 3, 0)), ==,
                    NVME_CMD_SEQ_ERROR);
    femu_eol_hold(qts, false);
    for (i = 0; i < 2; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }
    femu_eol_wait_held(qts, 0);

    femu_eol_hold(qts, true);
    for (i = 0; i < FEMU_QSIZE - 1; i++) {
        NvmeRwCmd rw;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.dptr.prp2 = cpu_to_le64(list);
        rw.slba = cpu_to_le64(32 * i);
        rw.nlb = cpu_to_le16(31);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }
    femu_eol_wait_held(qts, 3);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 3, 0)), ==,
                    NVME_CMD_SEQ_ERROR);
    femu_eol_hold(qts, false);
    for (i = 0; i < FEMU_QSIZE - 1; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }
    femu_eol_wait_held(qts, 0);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 3, 0)), ==, NVME_SUCCESS);
    /* the namespace changed format: the next test needs a new device */
    qos_invalidate_command_line();

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * Read-only end of life with mapping=dftl. The CMT holds one TP and the
 * writes go to TPs 0 and 1 in turn, so each write evicts a dirty TP and
 * programs it. When the media goes read-only, the reserve lines are for
 * the writes admitted before: a TP program must not open one. Every write
 * completes with success or 82h, and the map and the TPs stay consistent.
 * @data is the pages of each write; with 8 pages and MDTS 128 KiB the
 * reserve is 3 lines, more than the 2 free lines TP traffic leaves alone.
 */
void femu_test_eol_dftl(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t bufs = guest_alloc(alloc, FEMU_EOL_SLOTS * 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint32_t np = atoi(data);
    uint64_t v[7];
    uint32_t rnd = 11;
    bool ro = false;
    int batch, k, ok = 0, refused = 0;

    /* every page of a write takes its data from the slot's buffer */
    for (k = 0; k < 512; k++) {
        qtest_writeq(qts, list + k * 8, bufs);
    }
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (batch = 0; batch < 4000 && !ro; batch++) {
        for (k = 0; k < FEMU_EOL_SLOTS; k++) {
            NvmeRwCmd rw;
            uint64_t b = bufs + k * 4096;

            rnd = rnd * 1103515245 + 12345;
            memset(&rw, 0, sizeof(rw));
            rw.opcode = NVME_CMD_WRITE;
            rw.nsid = cpu_to_le32(1);
            rw.dptr.prp1 = cpu_to_le64(b);
            rw.dptr.prp2 = cpu_to_le64(np == 2 ? b : np > 2 ? list : 0);
            rw.slba = cpu_to_le64(((k & 1) * 512 +
                                   (rnd >> 8) % (513 - np)) * 8);
            rw.nlb = cpu_to_le16(np * 8 - 1);
            femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        }
        for (k = 0; k < FEMU_EOL_SLOTS; k++) {
            uint16_t st = femu_complete(&c, &c.io, NULL, NULL);

            if (FEMU_SC(st) == NVME_SUCCESS) {
                ok++;
                continue;
            }
            g_assert_cmphex(FEMU_SC(st), ==, NVME_WRITE_TO_RO);
            g_assert_cmphex(st & FEMU_DNR, ==, FEMU_DNR);
            refused++;
            ro = true;
        }
    }
    g_test_message("read-only after %d batches: %d writes done, %d refused",
                   batch, ok, refused);
    g_assert_true(ro);
    g_assert_cmpuint(femu_c0h_field(&c, log, 280), >, 0);
    femu_tp_check(qts, "/machine/peripheral/gc-test", v);
    g_assert_cmpuint(v[1], ==, 0);
    g_assert_cmpuint(v[2], ==, 0);
    g_assert_cmpuint(v[4], ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, log);
    guest_free(alloc, bufs);
    femu_disable(&c);
    /* the device is worn out now: the next test must not inherit it */
    qos_invalidate_command_line();
}

/* x-eol-enter: end the life of the media of the device "gc-test" now */
static void femu_eol_enter(QTestState *qts)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/gc-test',"
                           "'property':'x-eol-enter','value':true}}");

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/* submit a write of @np pages from @page through placement identifier @pid */
static void femu_eol_submit_placed(FemuCtrlState *c, uint64_t page,
                                   uint32_t np, uint64_t buf, uint64_t list,
                                   int pid)
{
    NvmeRwCmd rw;

    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.dptr.prp2 = cpu_to_le64(np > 2 ? list : np == 2 ? buf + 4096 : 0);
    rw.slba = cpu_to_le64(page * (4096 / c->lba_size));
    rw.nlb = cpu_to_le16(np * (4096 / c->lba_size) - 1);
    if (pid >= 0) {
        rw.control = cpu_to_le16(2 << 4);
        rw.dspec = cpu_to_le16(pid);
    }
    femu_submit(c, &c->io, (NvmeCmd *)&rw);
}

/*
 * The writes in flight at the end of life under FDP. Forced collection
 * keeps one unit free, so overwrites through four handles leave about one
 * free unit. As many 4-page writes as the credits take (each costs 5
 * pages), one per handle in turn, are admitted and held before the FTL.
 * The credits (32 pages, or 24 with two groups) and the reserve units of
 * each group (6, or 7) are what the formula gives. The media then goes
 * read-only (x-eol-enter), and two more writes are refused. Released, the
 * six admitted writes must all succeed, from the frontiers and the reserve
 * units, with no erase; the two later ones fail with 82h and change
 * nothing. @data: "pad" adds pd_open_close_sec=1 and waits past it, and no
 * pad page may follow the transition; "reclaim" queues a read reclaim
 * before it, which must not run after; "rg1" places every write in reclaim
 * group 1 of two, whose own reserve must take them.
 */
void femu_test_eol_fdp_drain(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t rbuf = guest_alloc(alloc, 4096);
    uint64_t wbuf = guest_alloc(alloc, 6 * 4 * 4096);
    uint64_t wlist = guest_alloc(alloc, 6 * 4096);
    uint64_t mapped, lost, orphans, erases, cap, pages, reqs;
    int64_t host;
    int64_t pads = 0;
    double waf;
    uint32_t rnd = 11;
    uint64_t nsze;
    /* placement identifier of handle 0 of group 1 of two (RGIF 1) */
    int rg = !strcmp(data, "rg1") ? 0x8000 : 0;
    bool ro;
    int i, k, n;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_identify_ns(&c, &nsze, &c.lba_size);
    g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
    g_assert_cmpuint(cap, ==, rg ? 24 : 32);
    g_assert_cmpint(femu_eol_query_int(qts, "units", "reserve"), ==,
                    rg ? 2 * 7 : 6);
    /* every group holds the whole reserve */
    {
        int per[2] = { 0, 0 };
        QListEntry *e;
        QDict *rsp;
        QDict *fdp = qdict_get_qdict(femu_query_ns(qts,
                                                   "'kind':'reclaim-units',"
                                                   "'limit':4096", &rsp),
                                     "fdp");

        QLIST_FOREACH_ENTRY(qdict_get_qlist(fdp, "reclaim-units"), e) {
            QDict *u = qobject_to(QDict, qlist_entry_obj(e));

            if (!strcmp(qdict_get_str(u, "state"), "reserve")) {
                per[qdict_get_int(u, "group")]++;
            }
        }
        qobject_unref(rsp);
        g_assert_cmpint(per[0], ==, rg ? 7 : 6);
        g_assert_cmpint(per[1], ==, rg ? 7 : 0);
    }
    n = MIN(cap / 5, 6);
    g_assert_cmpint(n, >=, 4);
    for (i = 0; i < 3; i++) {
        qtest_writeq(qts, list + 8 * i, buf + 4096 * (i + 1));
    }
    qtest_memset(qts, buf, 0x10, 4 * 4096);
    for (i = 0; i < 256; i += 4) {
        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, i, 4, buf, list,
                                                        rg | i / 64)), ==,
                        NVME_SUCCESS);
    }
    for (i = 0; i < 400; i++) {
        rnd = rnd * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, (rnd >> 8) % 253,
                                                        1 + (rnd >> 20) % 4,
                                                        buf, list,
                                                        rg | i % 4)),
                        ==, NVME_SUCCESS);
    }
    if (!strcmp(data, "reclaim")) {
        /* page 0's block passes read_reclaim_limit: its unit is queued */
        for (i = 0; i < 8; i++) {
            g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 1, rbuf, list)), ==,
                            NVME_SUCCESS);
        }
    }

    femu_eol_hold(qts, true);
    for (k = 0; k < n; k++) {
        qtest_memset(qts, wbuf + k * 4 * 4096, 0x60 + k, 4 * 4096);
        for (i = 0; i < 3; i++) {
            qtest_writeq(qts, wlist + k * 4096 + 8 * i,
                         wbuf + k * 4 * 4096 + 4096 * (i + 1));
        }
        femu_eol_submit_placed(&c, 40 * k, 4, wbuf + k * 4 * 4096,
                               wlist + k * 4096, rg | k % 4);
    }
    femu_eol_wait_held(qts, n);
    host = femu_eol_query_int(qts, "counters", "host-write-pages");
    femu_eol_enter(qts);
    g_assert_cmpint(femu_eol_query_int(qts, "units", "reserve"), ==, 0);
    erases = femu_eol_erases(qts);
    if (!strcmp(data, "pad")) {
        pads = femu_pd2_query_pads(qts, &waf);
    }
    /* refused writes: their pages must keep the data of the preparation */
    qtest_memset(qts, rbuf, 0x7e, 4096);
    for (k = 0; k < 2; k++) {
        femu_eol_submit_placed(&c, 250 + k, 1, rbuf, list, rg | k);
    }
    femu_eol_hold(qts, false);
    for (k = 0; k < n + 2; k++) {
        uint16_t got;
        uint16_t st = femu_complete(&c, &c.io, &got, NULL);
        int idx = (uint16_t)(got - (c.cid - n - 2));

        g_test_message("write %d: 0x%x", idx, st);
        g_assert_cmpint(idx, <, n + 2);
        if (idx < n) {
            g_assert_cmphex(FEMU_SC(st), ==, NVME_SUCCESS);
        } else {
            g_assert_cmphex(FEMU_SC(st), ==, NVME_WRITE_TO_RO);
        }
    }

    if (!strcmp(data, "pad")) {
        /* a request after the limit would pad an open unit */
        g_usleep(1200 * 1000);
        g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 1, rbuf, list)), ==,
                        NVME_SUCCESS);
        g_assert_cmpint(femu_pd2_query_pads(qts, &waf), ==, pads);
    }
    g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
    g_assert_true(ro);
    g_assert_cmpuint(pages, ==, 0);
    g_assert_cmpuint(reqs, ==, 0);
    g_assert_cmpuint(femu_eol_erases(qts), ==, erases);
    /* the FTL programmed every page of every admitted write */
    g_assert_cmpint(femu_eol_query_int(qts, "counters", "host-write-pages"),
                    ==, host + 4 * n);
    for (k = 0; k < n; k++) {
        for (i = 0; i < 4; i++) {
            g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 40 * k + i, 1, rbuf,
                                                    list)), ==, NVME_SUCCESS);
            g_assert_cmphex(qtest_readb(qts, rbuf + 4095), ==, 0x60 + k);
        }
    }
    for (k = 0; k < 2; k++) {
        g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 250 + k, 1, rbuf, list)),
                        ==, NVME_SUCCESS);
        g_assert_cmphex(qtest_readb(qts, rbuf), ==, 0x10);
        g_assert_cmphex(qtest_readb(qts, rbuf + 4095), ==, 0x10);
    }
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 256);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    g_assert_cmpuint(femu_fdp_check(qts), ==, 0);

    guest_free(alloc, wlist);
    guest_free(alloc, wbuf);
    guest_free(alloc, rbuf);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * RUH Update at the end of life under FDP. An update of placement handle 0,
 * whose unit holds a page, and a write behind it are held before the FTL,
 * then the media goes read-only. The write finishes; the update fails with
 * Capacity Exceeded,
 * as one with no empty unit to give, and the handle keeps its written
 * unit. An update sent after the transition fails the same way, and RUH
 * Status still answers.
 */
void femu_test_eol_fdp_ruh(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t pids = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t full, left;
    uint16_t pid = cpu_to_le16(0);
    NvmeCmd cmd;
    int k;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x21, 4096);
    qtest_memwrite(qts, pids, &pid, sizeof(pid));
    full = femu_ruh_ruamw(&c, log, 0);

    /* the write fills handle 0's unit before the update can move it */
    g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, 6, 1, buf, list, 0)),
                    ==, NVME_SUCCESS);
    femu_eol_hold(qts, true);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = FEMU_CMD_IO_MGMT_SEND;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(pids);
    cmd.cdw10 = cpu_to_le32(FEMU_IOMS_RUH_UPDATE);
    femu_submit(&c, &c.io, &cmd);
    /* one queue runs in order: once the write is admitted, so is the update */
    femu_eol_submit_placed(&c, 7, 1, buf, list, 0);
    femu_eol_wait_held(qts, 1);
    femu_eol_enter(qts);
    femu_eol_hold(qts, false);
    for (k = 0; k < 2; k++) {
        uint16_t got;
        uint16_t st = femu_complete(&c, &c.io, &got, NULL);

        g_test_message("command %u: 0x%x", got, st);
        if (got == (uint16_t)(c.cid - 1)) {
            g_assert_cmphex(FEMU_SC(st), ==, NVME_SUCCESS);
        } else {
            g_assert_cmphex(FEMU_SC(st), ==, NVME_CAP_EXCEEDED);
            g_assert_cmphex(st & FEMU_DNR, ==, FEMU_DNR);
        }
    }
    /* the handle did not move: its unit holds the page */
    left = femu_ruh_ruamw(&c, log, 0);
    g_test_message("RUAMW %" PRIu64 " of %" PRIu64, left, full);
    g_assert_cmpuint(left, <, full);

    g_assert_cmphex(femu_ruh_update(&c, pids, 1), ==, NVME_CAP_EXCEEDED);
    g_assert_cmpuint(femu_ruh_ruamw(&c, log, 0), ==, left);
    g_assert_cmpuint(femu_fdp_check(qts), ==, 0);

    guest_free(alloc, log);
    guest_free(alloc, pids);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Out of units under FDP. With both collection watermarks at 100, a
 * persistently isolated handle can find no free unit to collect into, and
 * then a write finds none for its handle either. A write the poller
 * admitted has changed data already, so with eol_read_only that ends the
 * life of the media: the write finishes from the reserve units, and later
 * writes fail with 82h. No write fails with Capacity Exceeded.
 */
void femu_test_eol_fdp_full(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t mapped, lost, orphans, cap, pages, reqs;
    uint32_t rnd = 5;
    bool ro = false;
    int i, ok = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (i = 0; i < 3; i++) {
        qtest_writeq(qts, list + 8 * i, buf + 4096 * (i + 1));
    }
    qtest_memset(qts, buf, 0x33, 4 * 4096);
    for (i = 0; i < 4000; i++) {
        uint16_t st;

        rnd = rnd * 1103515245 + 12345;
        st = FEMU_SC(femu_write_pages_placed(&c, i < 64 ? 4 * i :
                                             (rnd >> 8) % 253,
                                             i < 64 ? 4 : 1 + (rnd >> 20) % 4,
                                             buf, list, i % 4));
        if (st == NVME_WRITE_TO_RO) {
            ro = true;
            break;
        }
        g_assert_cmphex(st, ==, NVME_SUCCESS);
        ok++;
    }
    g_test_message("%d writes, then read-only: %d", ok, ro);
    g_assert_true(ro);
    g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
    g_assert_true(ro);
    g_assert_cmpuint(reqs, ==, 0);
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, 256);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    g_assert_cmpuint(femu_fdp_check(qts), ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Read-only end of life with dftl: once the media is read-only, a TP
 * program opens no line, since the reserve lines belong to the writes
 * admitted before. This is the set-up of dftl-tp-reserve with MDTS 16 KiB,
 * so the reserve is 9 lines of 4 pages: 36 pages of credits. The fill
 * leaves 5 free lines, and 47 TPs are pending.
 *   - With the FTL held, four 4 KiB writes take all 36 credits.
 *   - The hold on the TPs ends, and x-eol-enter ends the life of the media
 *     before the FTL runs the writes, as a worn-out block would. The free
 *     lines are now 14.
 *   - The FTL runs the four writes. Each one succeeds, and the 47 TPs stay
 *     pending, in power-loss-protected DRAM.
 * If a TP could open a line, the first write would publish the 47 TPs into
 * 12 lines, down to the 2 forced lines, and a later write would find no
 * page.
 */
void femu_test_eol_dftl_tp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *id = "/machine/peripheral/gc-test";
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t cap, pages, reqs, v[7];
    bool ro;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_dftl_tp_pending(&c, id, buf, list, 5);

    femu_eol_hold(qts, true);
    for (i = 0; i < 4; i++) {
        NvmeRwCmd rw;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.slba = cpu_to_le64(8 + 16 * i);
        rw.nlb = cpu_to_le16(7);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }
    femu_eol_wait_held(qts, 4);
    g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
    g_assert_cmpuint(cap, ==, 36);
    g_assert_cmpuint(pages, ==, 36);

    femu_tp_hold(qts, id, false);
    femu_eol_enter(qts);
    g_assert_true(femu_eol_state(qts, &ro, &cap, &pages, &reqs));
    g_assert_true(ro);
    g_assert_cmpuint(femu_free_lines(qts), ==, 14);
    femu_eol_hold(qts, false);
    for (i = 0; i < 4; i++) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
    }

    femu_tp_check(qts, id, v);
    g_assert_cmpuint(v[0], ==, 64 * 64 - 47);
    g_assert_cmpuint(v[1] + v[2] + v[4], ==, 0);
    g_assert_cmpuint(v[6], ==, 47);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 1, buf, list)), ==,
                    NVME_WRITE_TO_RO);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    /* the media is read-only now: the next test must not inherit it */
    qos_invalidate_command_line();
}

/*
 * A write that waits in its queue for credits can still be aborted: it was
 * not fetched, so the Abort marks it, and it then completes as aborted
 * without taking credits. A controller reset drops admitted writes from the
 * ring and their credits come back.
 */
void femu_test_eol_abort_reset(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint16_t first, cid;
    uint32_t result;
    NvmeCmd cmd;
    int i, done = 0, aborted = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (i = 0; i < 4; i++) {
        qtest_writeq(qts, list + i * 8, buf);
    }
    femu_eol_hold(qts, true);
    first = c.cid;
    for (i = 0; i < 4; i++) {
        NvmeRwCmd rw;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.dptr.prp2 = cpu_to_le64(list);
        rw.slba = cpu_to_le64(32 * i);
        rw.nlb = cpu_to_le16(31);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }
    /* three hold 15 of the 16 pages; the fourth waits in the queue */
    femu_eol_wait_held(qts, 3);
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_ABORT;
    cmd.cdw10 = cpu_to_le32((uint32_t)(first + 3) << 16 | c.io.qid);
    g_assert_cmphex(FEMU_SC(femu_admin_result(&c, &cmd, &result)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(result & 1, ==, 0);
    femu_eol_hold(qts, false);
    for (i = 0; i < 4; i++) {
        uint16_t st = FEMU_SC(femu_complete(&c, &c.io, &cid, NULL));

        if (cid == (uint16_t)(first + 3)) {
            g_assert_cmphex(st, ==, FEMU_CMD_ABORT_REQ);
            aborted++;
        } else {
            g_assert_cmphex(st, ==, NVME_SUCCESS);
            done++;
        }
    }
    g_assert_cmpint(aborted, ==, 1);
    g_assert_cmpint(done, ==, 3);
    femu_eol_wait_held(qts, 0);

    /* admitted writes in the ring when the controller resets */
    femu_eol_hold(qts, true);
    for (i = 0; i < 4; i++) {
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_CMD_WRITE;
        cmd.nsid = cpu_to_le32(1);
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(8 * i);
        cmd.cdw12 = cpu_to_le32(7);
        femu_submit(&c, &c.io, &cmd);
    }
    femu_eol_wait_held(qts, 4);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    /*
     * Still held, so only the reset can have given the credits back;
     * query-femu needs an enabled controller.
     */
    femu_enable(&c, &femu->dev, alloc);
    femu_eol_wait_held(qts, 0);
    femu_eol_hold(qts, false);
    femu_create_io_queues(&c);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 1, buf, buf)), ==,
                    NVME_SUCCESS);

    femu_queue_free(&c, &c.io);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * WZSL under read-only end of life. With 8 metadata bytes interleaved in
 * each block (@data "meta"), the limit (MDTS, 8 KiB) counts them: 15 blocks
 * of 520 bytes fit, 16 do not. With Write Zeroes off in oncs ("nowz"),
 * Identify reports neither ONCS bit 3 nor a WZSL.
 */
void femu_test_eol_wzsl(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool meta = !strcmp(data, "meta");
    FemuCtrlState c = { 0 };
    uint64_t id = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, NVME_ID_CNS_CTRL, 0, id), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readw(qts, id + 520) & NVME_ONCS_WRITE_ZEROES, ==,
                    0);
    g_assert_cmphex(femu_identify(&c, 0, FEMU_CNS_CS_CTRL, 0, id), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, id + 1), ==, meta ? 1 : 0);
    if (meta) {
        g_assert_cmphex(femu_wz(&c, 0, 15, false), ==, NVME_SUCCESS);
        g_assert_cmphex(femu_wz(&c, 0, 16, false), ==, NVME_INVALID_FIELD);
    } else {
        g_assert_cmphex(femu_wz(&c, 0, 8, false), ==, NVME_INVALID_OPCODE);
    }

    femu_queue_free(&c, &c.io);
    guest_free(alloc, id);
    femu_disable(&c);
}

/*
 * A power cut with dftl: the mapping DRAM is power-loss protected, so the
 * GTD and the CMT stay. Writes the buffer held are undone and never
 * reached the mapping. FUA writes to TPs 0 to 3 leave TPs 0 to 2 on flash
 * and TP 3 in the CMT. A deallocate of a page of TP 1 while x-tp-hold
 * keeps publication back leaves TP 1 pending, as the forced reserve would;
 * the deallocate writes the buffer back first, which may evict TP 3 too.
 * After the cut the mappings, the TP pages and the pending TP are as
 * before. Once released, the next request publishes TP 1, and each FUA
 * page reads back.
 */
void femu_test_dftl_power(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t v[7], before[7], reads, writes;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (uint32_t i = 0; i < 4; i++) {
        femu_power_write(&c, buf, 1, (uint64_t)i * 512 * 8, 8, 0x30 + i, true);
        femu_power_write(&c, buf, 1, (uint64_t)i * 512 * 8 + 8, 8, 0x40 + i,
                         false);
    }
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/power',"
                             "'property':'x-tp-hold','value':true}}");
    g_assert_cmphex(femu_dealloc_pages(&c, 513, 1, log), ==, NVME_SUCCESS);
    femu_tp_check(qts, "/machine/peripheral/power", before);
    g_assert_cmpuint(before[3], >=, 3);
    g_assert_cmpuint(before[6], ==, 1);
    reads = femu_c0h_field(&c, log, 288);
    femu_power_cut(&c);
    femu_tp_check(qts, "/machine/peripheral/power", v);
    g_assert_cmpuint(v[1] + v[2] + v[4], ==, 0);
    g_assert_cmpuint(v[0], ==, before[0]);
    g_assert_cmpuint(v[3], ==, before[3]);
    g_assert_cmpuint(v[6], ==, 1);
    g_assert_cmpuint(femu_c0h_field(&c, log, 288), ==, reads);

    /* released, a Flush, which touches no TP, publishes TP 1 */
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/power',"
                             "'property':'x-tp-hold','value':false}}");
    writes = femu_c0h_field(&c, log, 280);
    femu_hybrid_flush(&c);
    femu_tp_check(qts, "/machine/peripheral/power", v);
    g_assert_cmpuint(v[4] + v[6], ==, 0);
    g_assert_cmpuint(femu_c0h_field(&c, log, 280), ==, writes + 1);
    for (uint32_t i = 0; i < 4; i++) {
        femu_power_read(&c, buf, 1, (uint64_t)i * 512 * 8, 0x30 + i);
    }

    guest_free(alloc, log);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* log page C0h counters the media test reads */
#define FEMU_C0H_READ_RECLAIMS  40
#define FEMU_C0H_RETENTION      48
#define FEMU_C0H_WL_LINES       136
#define FEMU_C0H_PD_RECLAIMS    256
#define FEMU_C0H_PAD_PAGES      264
#define FEMU_C0H_PAD_CLOSES     272

/*
 * Translation pages (TPs) are real pages: read stress, data age and an open
 * block act on a TP line as on a data line, and the TP pointer joins the
 * open-line actions. 2048 pages are 4 TPs; the CMT holds one. A line is 32
 * pages on 4 dies. @data selects the case:
 *   "reads": read_reclaim_limit=20. Reads of pages in TPs 0 and 1 in turn
 *            read the TP copies 40 times, and the data blocks at most 10
 *            times each. The open TP line is queued, sealed and rewritten
 *            on the next write: TPs move, and no data page does.
 *   "open":  pd_open_read_limit=20 instead: the same, as an open-block
 *            refresh.
 *   "publish": read_reclaim_limit=4, and deallocates of one page in TPs
 *            0 and 1 in turn instead of reads. Each publication reads and
 *            rewrites its TP, with no CMT access, and those reads queue
 *            the TP line as host reads do. The deallocates also leave data
 *            lines for collection, so data pages may move too.
 *   "age":   retention_limit_sec=1. TPs 2 and 3, then 0 and 1 in turn,
 *            fill the first TP line; 1.5 s later a read of a page of TP 2
 *            reads it from that closed line, and the next write refreshes
 *            the line.
 *   "pad":   pd_open_close_sec=1. A fill programs 3 TPs into a TP line;
 *            1.5 s later the next request pads its 29 free pages and
 *            closes it. No TP program counts the pads; only TP moves
 *            follow, if collection takes the padded line.
 */
void femu_test_dftl_media(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *id = "/machine/peripheral/tp";
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t v[7], moves, gc, map;
    uint32_t i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 64 * 4096);

    if (g_str_equal(mode, "age")) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 1024, 1, buf, list)), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 1536, 1, buf, list)), ==,
                        NVME_SUCCESS);
        for (i = 0; i < 40; i++) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (i & 1) * 512 + i, 1,
                                                     buf, list)), ==,
                            NVME_SUCCESS);
        }
    } else {
        for (i = 0; i < 2048; i += 64) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 64, buf, list)),
                            ==, NVME_SUCCESS);
        }
    }
    femu_tp_check(qts, id, v);
    moves = v[5];
    gc = femu_c0h_field(&c, log, 16);
    map = femu_c0h_field(&c, log, 280);

    if (g_str_equal(mode, "pad")) {
        g_usleep(1500 * 1000);
        g_assert_cmphex(femu_read_pages(&c, 1600, 1, buf, list), ==,
                        NVME_SUCCESS);
        g_assert_cmpuint(femu_c0h_field(&c, log, FEMU_C0H_PAD_PAGES), ==, 29);
        g_assert_cmpuint(femu_c0h_field(&c, log, FEMU_C0H_PAD_CLOSES), ==, 1);
        femu_tp_check(qts, id, v);
        g_assert_cmpuint(v[1] + v[2] + v[4], ==, 0);
        /* collection may take the padded line: only its moves program TPs */
        g_assert_cmpuint(femu_c0h_field(&c, log, 280) - map, ==,
                         v[5] - moves);
        goto out;
    }
    if (g_str_equal(mode, "age")) {
        g_usleep(1500 * 1000);
        g_assert_cmphex(femu_read_pages(&c, 1025, 1, buf, list), ==,
                        NVME_SUCCESS);
    } else if (g_str_equal(mode, "publish")) {
        for (i = 0; i < 16; i++) {
            g_assert_cmphex(femu_dealloc_pages(&c, (i & 1) * 512 + i, 1, log),
                            ==, NVME_SUCCESS);
        }
    } else {
        for (i = 0; i < 40; i++) {
            g_assert_cmphex(femu_read_pages(&c, (i & 1) * 512 + i, 1, buf,
                                            list), ==, NVME_SUCCESS);
        }
    }
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 1700, 1, buf, list)), ==,
                    NVME_SUCCESS);
    femu_tp_check(qts, id, v);
    g_test_message("%s: %" PRIu64 " TPs moved, read %" PRIu64 ", age %" PRIu64
                   ", open %" PRIu64, mode, v[5] - moves,
                   femu_c0h_field(&c, log, FEMU_C0H_READ_RECLAIMS),
                   femu_c0h_field(&c, log, FEMU_C0H_RETENTION),
                   femu_c0h_field(&c, log, FEMU_C0H_PD_RECLAIMS));
    g_assert_cmpuint(v[1] + v[2] + v[4], ==, 0);
    g_assert_cmpuint(v[5], >, moves);
    if (!g_str_equal(mode, "publish")) {
        g_assert_cmpuint(femu_c0h_field(&c, log, 16), ==, gc);
    }
    g_assert_cmpuint(femu_c0h_field(&c, log,
                                    g_str_equal(mode, "reads") ||
                                    g_str_equal(mode, "publish") ?
                                    FEMU_C0H_READ_RECLAIMS :
                                    g_str_equal(mode, "age") ?
                                    FEMU_C0H_RETENTION :
                                    FEMU_C0H_PD_RECLAIMS), ==, 1);

out:
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Static wear levelling moves a cold, full TP line through the TP pointer.
 * A line is 4 pages on one die. Writes of pages 512, 1024, 1536, 0 and 513
 * leave TPs 1, 2, 3 and 0 on flash, each in its only copy: the first TP
 * line is full. The CMT then holds TP 1, and random writes inside TP 1
 * (pages 512 to 1023) program no TP and wear the data lines. Wear
 * levelling then moves the TP line, the coldest full line: TPs move and
 * collection has no reason to (a full line is no victim).
 */
void femu_test_dftl_wl(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *id = "/machine/peripheral/tp";
    static const uint32_t first[] = { 512, 1024, 1536, 0, 513 };
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint64_t v[7];
    uint32_t seed = 9;
    uint32_t i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3e, 4096);
    for (i = 0; i < ARRAY_SIZE(first); i++) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, first[i], 1, buf, list)),
                        ==, NVME_SUCCESS);
    }
    femu_tp_check(qts, id, v);
    g_assert_cmpuint(v[3], ==, 4);
    g_assert_cmpuint(femu_c0h_field(&c, log, 280), ==, 4);
    for (i = 0; i < 20000 && !v[5]; i++) {
        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 512 + (seed >> 8) % 512,
                                                 1, buf, list)), ==,
                        NVME_SUCCESS);
        if (i % 500 == 499) {
            femu_tp_check(qts, id, v);
        }
    }
    femu_tp_check(qts, id, v);
    g_test_message("wl: %" PRIu64 " lines moved, %" PRIu64 " TPs moved "
                   "after %u writes", femu_c0h_field(&c, log,
                                                     FEMU_C0H_WL_LINES),
                   v[5], i);
    g_assert_cmpuint(v[1] + v[2] + v[4], ==, 0);
    g_assert_cmpuint(v[3], ==, 4);
    g_assert_cmpuint(v[5], ==, 4);
    g_assert_cmpuint(femu_c0h_field(&c, log, FEMU_C0H_WL_LINES), >=, 1);
    /* the free count must match the free list, after the move and later */
    femu_query_check_lines(qts, id, v[0]);
    for (i = 0; i < 2000; i++) {
        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 512 + (seed >> 8) % 512,
                                                 1, buf, list)), ==,
                        NVME_SUCCESS);
    }
    femu_tp_check(qts, id, v);
    femu_query_check_lines(qts, id, v[0]);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}
