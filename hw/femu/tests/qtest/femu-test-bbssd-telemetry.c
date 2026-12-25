/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"

/*
 * dram_hit_ns: the DRAM time of a page hit. One LUN with 100 ms page
 * reads. @data names the case: "buffer" reads a page the write buffer
 * holds; "cache" reads a page twice, so the read cache answers the second
 * read. Device lines ending in "on" set dram_hit_ns to 20 ms, so a hit
 * takes 20 to 100 ms; without it the hit takes pg_rd_lat / 16, 6.25 ms.
 * The page stays in the buffer or the cache, so the test reads it 5 times
 * and keeps the shortest: a busy host only adds to each read.
 */
void femu_test_dram_hit(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    bool on = g_str_has_suffix(mode, "-on");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    int64_t us;
    int64_t t;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6d, 4096);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    if (g_str_has_prefix(mode, "cache")) {
        /* the first read misses and fills the cache */
        us = femu_timed_read(&c, 0, buf);
        g_test_message("dram_hit %s: miss %" PRId64 " us", mode, us);
        g_assert_cmpint(us, >=, 100000);
    }
    us = INT64_MAX;
    for (i = 0; i < 5; i++) {
        t = femu_timed_read(&c, 0, buf);
        g_test_message("dram_hit %s: hit %" PRId64 " us", mode, t);
        us = MIN(us, t);
    }
    if (on) {
        g_assert_cmpint(us, >=, 20000);
        g_assert_cmpint(us, <, 100000);
    } else {
        g_assert_cmpint(us, >=, 6000);
        g_assert_cmpint(us, <, 20000);
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * fw_gc_page_ns: the firmware time of a collection move. The device has one
 * channel, one LUN and one plane, so every move and every host operation
 * share one die, and each move adds its firmware slot to that die:
 *
 *   die  [read][slot ......][program][read][slot ......][program]
 *
 * The workload writes every page, overwrites 600 seeded pages, which is
 * more than the raw capacity, and reads one page; that read waits for the
 * collection work left on the die. C0h gives the GC pages (16), the moves
 * with a slot (336) and their firmware time (344); x-ftl-trace field 1 is
 * the summed modelled time of the host commands. @data names the case:
 *
 *   on        each move takes one 5 ms slot; the host waits about that
 *             time per move in all. A background pass loses the host gap
 *             before the next command, so the bound is half to 1.5 times.
 *   off       the control: the same workload with no slot stays far below
 *             half of the GC pages times 5 ms
 *   copyback  every move is a copyback on the die and takes one slot
 *   pace      paced moves take one slot each
 *   fdp       FDP collection on the trace geometry, 1 us slots
 *
 * The time bounds are smoke checks: host time between commands can hide
 * collection work. The exact time math is in the unit test test-gc-fw.c.
 */
#define FEMU_GC_FW_NS 5000000ULL

void femu_test_gc_fw(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    bool on = strcmp(mode, "off") != 0;
    bool fdp = !strcmp(mode, "fdp");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    const uint32_t pages = fdp ? 256 : 768;
    uint32_t seed = 11;
    uint64_t gc, fw_pages, fw_ns, cb, model, f;
    uint64_t v[4];
    QDict *rsp;
    uint32_t i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x47, 16 * 4096);
    for (i = 0; i < pages; i += 16) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 16, buf, list)), ==,
                        NVME_SUCCESS);
    }
    for (i = 0; i < 600; i++) {
        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (seed >> 8) % pages, 1,
                                                 buf, list)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-fw',"
                    "'property':'fw_gc_page_ns'}}");
    f = qdict_get_int(rsp, "return");
    qobject_unref(rsp);
    femu_gc_fw_counts(&c, log, NULL, v);
    gc = v[0];
    fw_pages = v[1];
    fw_ns = v[2];
    cb = femu_c0h_field(&c, log, 248);
    model = femu_ftl_trace_id(qts, "gc-fw", 1);
    g_test_message("gc_fw %s: %" PRIu64 " moved, %" PRIu64 " slots, %" PRIu64
                   " fw ns, %" PRIu64 " by copyback, %" PRIu64 " model ns",
                   mode, gc, fw_pages, fw_ns, cb, model);
    g_assert_cmpuint(gc, >, 0);
    if (!on) {
        g_assert_cmpuint(f, ==, 0);
        g_assert_cmpuint(fw_pages, ==, 0);
        g_assert_cmpuint(fw_ns, ==, 0);
        g_assert_cmpuint(model, <, gc * FEMU_GC_FW_NS / 2);
    } else {
        g_assert_cmpuint(f, >, 0);
        g_assert_cmpuint(fw_pages, ==, gc);
        g_assert_cmpuint(fw_ns, ==, fw_pages * f);
        if (!strcmp(mode, "copyback")) {
            g_assert_cmpuint(cb, ==, gc);
        }
        /*
         * One die and F far above the NAND times: the host waits for nearly
         * every slot. Host gaps and the pass after the last read hide a
         * part, so the bounds are wide. They catch a dropped or doubled
         * slot, as the controls K1, K2 and K5 show.
         */
        if (!strcmp(mode, "on") || !strcmp(mode, "copyback")) {
            g_assert_cmpuint(model, >=, fw_pages * f / 4);
            g_assert_cmpuint(model, <=, fw_pages * f * 3 / 2);
        }
    }
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/* the NAND times of FEMU_GC_FW_GEO */
#define FEMU_GC_FW_TR   10000ULL
#define FEMU_GC_FW_TP   10000ULL
/* the slot of the path tests, 1 ms */
#define FEMU_GC_FW_PATH_NS 1000000ULL

/* fill the first @pages pages, then overwrite 600 random ones */
static void femu_gc_fw_workload(FemuCtrlState *c, uint64_t buf, uint64_t list,
                                uint32_t pages)
{
    uint32_t seed = 11;
    uint32_t i;

    for (i = 0; i < pages; i += 16) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(c, i, 16, buf, list)), ==,
                        NVME_SUCCESS);
    }
    for (i = 0; i < 600; i++) {
        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages(c, (seed >> 8) % pages, 1,
                                                 buf, list)), ==,
                        NVME_SUCCESS);
    }
}

/*
 * fw_gc_page_ns on the paths outside line collection, on one LUN. @data
 * names the case:
 *
 *   hybrid        hybrid full merges and line collection
 *   hybrid-small  the same with a slot below tR: a slot from the pass
 *                 start would end before the read
 *   fast          FAST random merges
 *
 * Every move takes one slot (P == G, N == P F). The x-gc-fw checks read
 * the media bookings: no program asks to start before its slot or read
 * end, no erase starts before a copy ends, and each merge copy ends
 * exactly F + tP after its read.
 */
void femu_test_gc_fw_path(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t f = femu_gc_fw_ns(qts, "gc-fw");
    uint64_t w[FEMU_GC_FW_FIELDS];

    g_assert_cmpuint(f, >, 0);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x47, 16 * 4096);
    femu_gc_fw_workload(&c, buf, list, 768);
    g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 0, buf), ==, NVME_SUCCESS);
    if (!strncmp(mode, "hybrid", 6)) {
        /* C0h 96: hybrid full merges */
        g_assert_cmpuint(femu_c0h_field(&c, log, 96), >, 0);
    }
    /*
     * Line collection takes slots but adds no gap; only a merge copy does.
     * So a gap above 0 shows that a merge copied a page.
     */
    femu_gc_fw_check(qts, "gc-fw", w);
    g_assert_cmpuint(w[FEMU_GC_FW_GAP_MAX], >, 0);
    femu_gc_fw_assert(&c, log, "gc-fw", f, FEMU_GC_FW_TP, FEMU_GC_FW_TP);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/*
 * One hybrid full merge of 16 copies on one LUN, timed. The 16 pages of
 * logical block 0 are written in reverse order, so the log is not in
 * order, and the last write fills it and merges it. L is the modelled
 * time of that write (x-ftl-trace field 1).
 *
 *   on   each copy reads, waits for its slot, programs: L is the merge
 *        end, 16 (tR + F + tP), plus at most the host program and delay
 *   off  the control: no slot; L stays below half of that with F = 1 ms
 *
 *   LUN    [R1]     [P1 ][R2]     [P2 ] ... [P16]
 *   GC fw      [ F ]          [ F ]
 */
void femu_test_gc_fw_merge(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool on = strcmp(data, "off") != 0;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t f = femu_gc_fw_ns(qts, "gc-fw");
    uint64_t copies = 16 * (FEMU_GC_FW_TR + FEMU_GC_FW_PATH_NS +
                            FEMU_GC_FW_TP);
    uint64_t before;
    uint64_t lat;
    int i;

    g_assert_cmpuint(f, ==, on ? FEMU_GC_FW_PATH_NS : 0);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 4096);
    for (i = 15; i > 0; i--) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 1, buf, list)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmpuint(femu_c0h_field(&c, log, 96), ==, 0);
    /* let the media go idle, so the first read does not queue */
    g_usleep(50000);
    before = femu_ftl_trace_id(qts, "gc-fw", 1);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 1, buf, list)), ==,
                    NVME_SUCCESS);
    lat = femu_ftl_trace_id(qts, "gc-fw", 1) - before;
    g_test_message("merge write: %" PRIu64 " ns, 16 copies %" PRIu64 " ns",
                   lat, copies);
    g_assert_cmpuint(femu_c0h_field(&c, log, 96), ==, 1);
    if (on) {
        g_assert_cmpuint(lat, >=, copies);
        g_assert_cmpuint(lat, <=, copies + 5000000);
    } else {
        g_assert_cmpuint(lat, <, copies / 2);
    }
    femu_gc_fw_assert(&c, log, "gc-fw", f, FEMU_GC_FW_TP, FEMU_GC_FW_TP);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    qos_invalidate_command_line();
}

/* Set Features 12h (Read Recovery Level): @sv, @nsid, CDW11, CDW12 */
static uint16_t femu_rrl_set_full(FemuCtrlState *c, bool sv, uint32_t nsid,
                                  uint32_t dw11, uint32_t dw12)
{
    NvmeCmd cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.cdw10 = cpu_to_le32(0x12 | (sv ? 1u << 31 : 0));
    cmd.cdw11 = cpu_to_le32(dw11);
    cmd.cdw12 = cpu_to_le32(dw12);
    return FEMU_SC(femu_admin(c, &cmd));
}

static uint16_t femu_rrl_set(FemuCtrlState *c, uint32_t dw12)
{
    return femu_rrl_set_full(c, false, 0, 0, dw12);
}

/*
 * Read Recovery Levels (rrl=on) on the rber-retry device: rr_steps=2, four
 * codewords per page, scripted decode draws (1 fails, 0 passes). Identify
 * reports RRLVLS and levels 4, 9 and 15; the default is 4; level 5 and a
 * reserved bit fail. Then, per level, a read with a given script:
 *   15 "0 1 0 0"        codeword 1 fails its one decode: the read fails
 *   9  "1 1 1 0 0 0"    codeword 0 fails 3 hard decodes, no soft: fails
 *   9  "0 0 1 1 0 0"    codeword 2 passes on retry 2: the read passes
 *   4  "1 1 1 0 0 0 0"  soft decode recovers codeword 0: passes
 * A failed read has DNR set and counts in the SMART media errors. With the
 * read cache on, a failed page is not cached: a second level 15 read
 * draws again and fails again, and a later read of the second page of a
 * failed 8 KiB read draws again too. Feature 12h takes NSID 0 only, is not
 * saveable (SEL 3 is 4h, SEL 1 and 2 return 4), and a reset keeps it.
 */
void femu_test_rrl(void *obj, void *data, QGuestAllocator *alloc)
{
    static const struct {
        uint32_t level;
        const char *u;
        uint64_t used;
        bool fails;
        uint64_t extra_ns;      /* retries and soft decode the level made */
    } cases[] = {
        { 15, "0 1 0 0", 4, true, 0 },
        { 9, "1 1 1 0 0 0", 6, true, 200000000 },
        { 9, "0 0 1 1 0 0", 6, false, 200000000 },
        { 4, "1 1 1 0 0 0 0", 7, false, 510000000 },
    };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8192);
    uint64_t log = guest_alloc(alloc, 512);
    uint8_t id[4096];
    uint32_t res;
    uint64_t v[9];
    uint64_t err0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, id, sizeof(id));
    g_assert_cmphex(ldl_le_p(id + 96) & (1 << 3), ==, 1 << 3);
    g_assert_cmphex(lduw_le_p(id + 100), ==, 0x8210);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 4);
    g_assert_cmphex(femu_rrl_set(&c, 5), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_rrl_set(&c, 0x10 | 15), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(femu_rrl_set_full(&c, false, 1, 0, 15), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_rrl_set_full(&c, false, 0xffffffff, 0, 15), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_rrl_set_full(&c, false, 0, 1u << 16, 15), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_rrl_set_full(&c, true, 0, 0, 15), ==,
                    NVME_FID_NOT_SAVEABLE);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 4);
    /* NVMSETID is ignored: there are no NVM Sets */
    g_assert_cmphex(femu_rrl_set_full(&c, false, 0, 7, 15), ==, NVME_SUCCESS);
    for (uint8_t sel = 1; sel <= 3; sel++) {
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, sel, 0, 0, &res)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(res, ==, sel == 3 ? 0x4 : 4);
    }
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 1, 0, &res)), ==,
                    NVME_INVALID_FIELD);
    /* a Controller Level Reset keeps the level (Base 2.3, 4.4) */
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 15);

    /* one page per case: the read cache would answer a page read before */
    qtest_memset(qts, buf, 0x3c, 8192);
    for (int i = 0; i < 7; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    for (size_t i = 0; i < G_N_ELEMENTS(cases); i++) {
        uint16_t st;

        g_assert_cmphex(femu_rrl_set(&c, cases[i].level), ==, NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 0, &res)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(res, ==, cases[i].level);
        err0 = femu_rrl_media_errors(&c, log);
        femu_rber_script(qts, cases[i].u);
        st = femu_rw(&c, NVME_CMD_READ, i * 8, buf);
        femu_rber_state(qts, v);
        g_test_message("rrl %u: status 0x%x, draws %" PRIu64,
                       cases[i].level, st, v[0]);
        g_assert_cmpuint(v[0], ==, cases[i].used);
        g_assert_cmpuint(v[2], ==, 0);              /* no script underrun */
        g_assert_cmpuint(v[8], ==, cases[i].extra_ns);
        if (cases[i].fails) {
            g_assert_cmphex(st & 0x7fff, ==,
                            NVME_UNRECOVERED_READ | NVME_DNR);
            g_assert_cmpuint(femu_rrl_media_errors(&c, log) - err0, ==, 1);
        } else {
            g_assert_cmphex(FEMU_SC(st), ==, NVME_SUCCESS);
            g_assert_cmpuint(femu_rrl_media_errors(&c, log) - err0, ==, 0);
        }
        femu_rber_script(qts, "off");
    }

    /* the read cache keeps no page that failed: the retry fails too */
    g_assert_cmphex(femu_rrl_set(&c, 15), ==, NVME_SUCCESS);
    femu_rber_script(qts, "0 1 0 0 0 1 0 0");
    for (int i = 0; i < 2; i++) {
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, 4 * 8, buf) & 0x7fff, ==,
                        NVME_UNRECOVERED_READ | NVME_DNR);
    }
    femu_rber_state(qts, v);
    g_assert_cmpuint(v[0], ==, 8);

    /* both pages of a failed 8 KiB read leave the cache, not the first only */
    femu_rber_script(qts, "0 1 0 0 0 1 0 0");
    femu_crypto_submit(&c, NVME_CMD_READ, 5 * 8, buf, 0);
    g_assert_cmphex(femu_complete(&c, &c.io, NULL, NULL) & 0x7fff, ==,
                    NVME_UNRECOVERED_READ | NVME_DNR);
    femu_rber_script(qts, "0 0 0 0");
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 6 * 8, buf)), ==,
                    NVME_SUCCESS);
    femu_rber_state(qts, v);
    g_assert_cmpuint(v[0], ==, 4);
    femu_rber_script(qts, "off");
    g_assert_cmphex(femu_rrl_set(&c, 4), ==, NVME_SUCCESS);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, buf);
}

/*
 * rrl=on with rber_ppb 0: Feature 12h takes levels 4, 9 and 15, but the
 * retry model is off, so no level changes a read. Each read returns the
 * written data with success, as at level 4, and no media error counts.
 */
void femu_test_rrl_no_rber(void *obj, void *data, QGuestAllocator *alloc)
{
    static const uint32_t levels[] = { 4, 9, 15, 4 };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint8_t id[4096];
    uint8_t want[4096];
    uint8_t got[4096];
    uint64_t err0;
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, id, sizeof(id));
    g_assert_cmphex(ldl_le_p(id + 96) & (1 << 3), ==, 1 << 3);
    g_assert_cmphex(lduw_le_p(id + 100), ==, 0x8210);
    g_assert_cmphex(femu_rrl_set(&c, 5), ==, NVME_INVALID_FIELD);

    for (size_t i = 0; i < sizeof(want); i++) {
        want[i] = i * 7 + 3;
    }
    qtest_memwrite(qts, buf, want, sizeof(want));
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    err0 = femu_rrl_media_errors(&c, log);
    for (size_t i = 0; i < G_N_ELEMENTS(levels); i++) {
        g_assert_cmphex(femu_rrl_set(&c, levels[i]), ==, NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 0, &res)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(res, ==, levels[i]);
        qtest_memset(qts, buf, 0, sizeof(got));
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, got, sizeof(got));
        g_assert_cmpmem(got, sizeof(got), want, sizeof(want));
    }
    g_assert_cmpuint(femu_rrl_media_errors(&c, log), ==, err0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, log);
    guest_free(alloc, buf);
}

/* device_add @opts; NULL @msg expects success, else an error naming @msg */
static void femu_rrl_add(QTestState *qts, const char *opts, const char *msg)
{
    g_autofree char *cmd = g_strdup_printf(
        "{'execute':'device_add','arguments':{'driver':'femu',%s}}", opts);
    QDict *rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));

    if (msg) {
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", opts, desc);
        g_assert_nonnull(strstr(desc, msg));
    } else {
        if (!qdict_haskey(rsp, "return")) {
            g_test_message("%s refused: %s", opts,
                           qdict_get_str(qdict_get_qdict(rsp, "error"),
                                         "desc"));
            g_assert_not_reached();
        }
    }
    qobject_unref(rsp);
}

#define FEMU_RRL_GEO \
    "'devsz_mb':64,'secsz':512,'secs_per_pg':8,'pgs_per_blk':16," \
    "'blks_per_pl':80,'pls_per_lun':1,'luns_per_ch':4,'nchs':4"

/*
 * rrl in a femu-subsys. The main controller has rrl=on in rrlsub. @data
 * "one": it realizes, and Identify reports Endurance Groups and RRLVLS;
 * Feature 12h works. "two": a second controller in rrlsub is refused,
 * with or without rrl; an rrl controller is refused in rrlsub-b, which
 * holds a NoSSD controller already. The control: the same rrl controller
 * realizes in the empty rrlsub-c.
 */
void femu_test_rrl_subsys(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *msg = "a subsystem with rrl takes a single controller";
    FemuCtrlState c = { 0 };
    uint64_t buf;
    uint8_t id[4096];
    uint32_t res;

    if (!strcmp(data, "one")) {
        buf = guest_alloc(alloc, 4096);
        femu_enable(&c, &femu->dev, alloc);
        g_assert_cmphex(femu_identify(&c, 0, 1, 0, buf), ==, NVME_SUCCESS);
        qtest_memread(qts, buf, id, sizeof(id));
        g_assert_cmphex(ldl_le_p(id + 96) & 0x18, ==, 0x18);
        g_assert_cmpuint(lduw_le_p(id + 340), ==, 1);       /* ENDGIDMAX */
        g_assert_cmphex(femu_rrl_set(&c, 15), ==, NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 0, &res)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(res, ==, 15);
        g_assert_cmphex(femu_rrl_set(&c, 4), ==, NVME_SUCCESS);
        femu_disable(&c);
        guest_free(alloc, buf);
        return;
    }
    femu_rrl_add(qts, "'id':'rrl2','addr':'5','femu_mode':2,'devsz_mb':1,"
                 "'subsys':'rrlsub'", msg);
    femu_rrl_add(qts, "'id':'rrl2','addr':'5','femu_mode':1,'rrl':true,"
                 "'subsys':'rrlsub'," FEMU_RRL_GEO, msg);
    femu_rrl_add(qts, "'id':'rrlb','addr':'5','femu_mode':2,'devsz_mb':1,"
                 "'subsys':'rrlsub-b'", NULL);
    femu_rrl_add(qts, "'id':'rrlb2','addr':'6','femu_mode':1,'rrl':true,"
                 "'subsys':'rrlsub-b'," FEMU_RRL_GEO, msg);
    femu_rrl_add(qts, "'id':'rrlc','addr':'6','femu_mode':1,'rrl':true,"
                 "'subsys':'rrlsub-c'," FEMU_RRL_GEO, NULL);
    qpci_unplug_acpi_device_test(qts, "rrlc", 6);
    qpci_unplug_acpi_device_test(qts, "rrlb", 5);
    qos_invalidate_command_line();
}

/*
 * rrl without rber_ppb asks for one bbssd FTL: other modes, ns_mgmt and
 * namespace_modes are refused with an rrl message; persist_file stays
 * refused.
 */
void femu_test_rrl_modes(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'femu_mode':2", "rrl is not supported with a femu_mode other" },
        { "'femu_mode':3", "rrl is not supported with a femu_mode other" },
        { "'femu_mode':1,'ns_mgmt':true",
          "rrl is not supported with managed or shared namespaces" },
        { "'femu_mode':1,'namespaces':2,'namespace_modes':'bbssd,,znssd,',"
          "'secsz':512,'secs_per_pg':8,'pgs_per_blk':64,'blks_per_pl':80,"
          "'pls_per_lun':1,'luns_per_ch':2,'nchs':2",
          "rrl is not supported with namespace_modes" },
        { "'femu_mode':1,'persist_file':'rrl.img'",
          "rrl is not supported with persist_file" },
    };

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *opts = g_strdup_printf(
            "'id':'rrlm','addr':'5','rrl':true,'devsz_mb':64,%s",
            cases[i].opts);

        femu_rrl_add(qts, opts, cases[i].msg);
    }
    qos_invalidate_command_line();
}

/* Identify @cns with CDW11 @dw11 into @id; the command must succeed */
static void femu_plm_identify(FemuCtrlState *c, uint64_t buf, uint32_t nsid,
                              uint32_t cns, uint32_t dw11, uint8_t *id)
{
    QTestState *qts = c->pdev->bus->qts;

    qtest_memset(qts, buf, 0xa5, 4096);
    g_assert_cmphex(femu_identify(c, nsid, cns, dw11, buf), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, id, 4096);
}

/*
 * plm=on: Identify Controller sets CTRATT bit 2 (NSETS), bit 5 (PLM),
 * OAES bit 12 (PLEAN) and NSETIDMAX 1, with bits 3 and 4 (rrl, subsystem).
 * Namespace 1
 * reports NVMSETID 1 in CNS 00h and 08h. CNS 04h with a start of 0 or 1
 * lists one set: NSETID 1, ENDGID 1, R4KRT above 0, TNVMSC equal to
 * TNVMCAP and UNVMSC 0; every other byte is 0. A start of 2 or FFFFh
 * lists no set. OWS follows NOWS of CNS 00h: @data "hints" (perf_hints=on)
 * has a NOWS hint and OWS (NOWS + 1) blocks in bytes; without it NOWS is
 * 0 and OWS is 0h, not specified.
 */
void femu_test_plm_identify(void *obj, void *data, QGuestAllocator *alloc)
{
    static const uint32_t starts[] = { 0, 1, 2, 0xffff };
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t ctrl[4096];
    uint8_t id[4096];
    uint8_t *e = id + 128;
    bool hints = data && !strcmp(data, "hints");
    uint32_t nows;
    uint32_t ows;
    uint8_t lbads;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_identify(&c, buf, 0, 0x01, 0, ctrl);
    g_assert_cmphex(ldl_le_p(ctrl + 96) & 0x3c, ==, 0x3c);
    g_assert_cmphex(ldl_le_p(ctrl + 92) & (1u << 12), ==, 1u << 12);
    g_assert_cmpuint(lduw_le_p(ctrl + 338), ==, 1);         /* NSETIDMAX */
    g_assert_cmpuint(lduw_le_p(ctrl + 340), ==, 1);         /* ENDGIDMAX */
    g_assert_cmpuint(ldq_le_p(ctrl + 280), >, 0);           /* TNVMCAP */

    femu_plm_identify(&c, buf, 1, 0x00, 0, id);
    g_assert_cmpuint(lduw_le_p(id + 100), ==, 1);           /* NVMSETID */
    g_assert_cmpuint(lduw_le_p(id + 102), ==, 1);           /* ENDGID */
    nows = lduw_le_p(id + 72);
    lbads = id[128 + 4 * (id[26] & 0xf) + 2];
    ows = nows ? (nows + 1) << lbads : 0;
    if (hints) {
        g_assert_cmpuint(nows, >, 0);
        g_assert_cmpuint(ows, >=, 4096);
    } else {
        g_assert_cmpuint(nows, ==, 0);
    }
    femu_plm_identify(&c, buf, 1, 0x08, 0, id);
    g_assert_cmpuint(lduw_le_p(id + 10), ==, 1);
    g_assert_cmpuint(lduw_le_p(id + 12), ==, 1);

    for (size_t i = 0; i < G_N_ELEMENTS(starts); i++) {
        femu_plm_identify(&c, buf, 0, 0x04, starts[i], id);
        g_test_message("CNS 04h from %u: NUMENT %u, R4KRT %u, OWS %u",
                       starts[i], id[0], ldl_le_p(e + 8), ldl_le_p(e + 12));
        g_assert_true(femu_plm_zero(id + 1, 127));
        if (starts[i] > 1) {
            g_assert_cmpuint(id[0], ==, 0);
            g_assert_true(femu_plm_zero(e, 4096 - 128));
            continue;
        }
        g_assert_cmpuint(id[0], ==, 1);
        g_assert_cmpuint(lduw_le_p(e), ==, 1);               /* NSETID */
        g_assert_cmpuint(lduw_le_p(e + 2), ==, 1);           /* ENDGID */
        g_assert_true(femu_plm_zero(e + 4, 4));
        g_assert_cmpuint(ldl_le_p(e + 8), >, 0);             /* R4KRT */
        g_assert_cmpuint(ldl_le_p(e + 12), ==, ows);         /* OWS */
        g_assert_cmpmem(e + 16, 16, ctrl + 280, 16);         /* TNVMSC */
        g_assert_true(femu_plm_zero(e + 32, 16));            /* UNVMSC */
        g_assert_true(femu_plm_zero(e + 48, 4096 - 128 - 48));
    }
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * plm=on: Feature 12h has NVM Set scope. Set and Get refuse NVMSETID 0
 * (reserved), 2 and 7, and take 1; NSID stays 0 only. A refused Set
 * leaves level 4. NVMSETID is CDW11 bits 15:0, and bits 31:16 are
 * reserved (Figure 419), so 10001h fails too. SEL 3 reports changeable
 * only: not saveable, not namespace specific. The FID Supported and
 * Effects log gives 12h FSUPP and NSETSCPE (bit 22) and no other scope.
 */
void femu_test_plm_rrl(void *obj, void *data, QGuestAllocator *alloc)
{
    static const uint32_t bad[] = { 0, 2, 7, 0xffff, 0x10001, 0xffff0001 };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 1024);
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    for (size_t i = 0; i < G_N_ELEMENTS(bad); i++) {
        g_assert_cmphex(femu_rrl_set_full(&c, false, 0, bad[i], 15), ==,
                        NVME_INVALID_FIELD);
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, bad[i],
                                                 &res)), ==,
                        NVME_INVALID_FIELD);
    }
    g_assert_cmphex(femu_rrl_set_full(&c, false, 1, 1, 15), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 1, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 4);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 3, 0, 1, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 0x4);
    g_assert_cmphex(femu_rrl_set_full(&c, false, 0, 1, 15), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 1, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 15);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 1, 0, 1, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 4);
    g_assert_cmphex(femu_rrl_set_full(&c, false, 0, 1, 4), ==, NVME_SUCCESS);

    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x12, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 0x12 * 4), ==, 1u | 1u << 22);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * plm=off, the default. @data "plain" is a bbssd controller in a
 * subsystem, which master also realizes; "rrl" adds rrl=on. Every field
 * that plm sets stays 0: CTRATT bit 2, NSETIDMAX and NVMSETID in CNS 00h
 * and 08h. CNS 04h fails with Invalid Field. With rrl, Feature 12h keeps
 * subsystem scope (bit 25) and ignores NVMSETID. Features 13h and 14h
 * fail with Invalid Field, and logs 0Ah and 0Bh with Invalid Log Page.
 *
 * The SHA-256 of Identify Controller, Identify Namespace, log 00h and
 * log 12h must equal femu_plm_golden[], which master eef4fb15b gave for
 * "plain". Master refuses rrl in a subsystem, so the "rrl" values come
 * from the first tree that realizes it, before plm existed. To
 * regenerate, run this test on that build with FEMU_PLM_GOLDEN=print,
 * which prints the values and compares nothing.
 */
static const char *const femu_plm_golden[2][4] = {
    {
        "4f51ababd520c5bca4fa9f9038031ea5318cb154e4b51387b2b6cfff17380878",
        "2611eafefd226dc7d768d699240d97411e26f04eb5e0a4cffd50b1a928c0b32b",
        "0253d961acfe6adabee05a88d730b644363ab6b9c3264c41c792ede241d26bce",
        "fcf558eb92572823c8b1c1b6975e0f3d58452668f03f3a4f2a64475e25e7a2d4",
    }, {
        "137233ea5054ce9772641e372d87e171e391962fa9b7cb32340d87aef75c3a50",
        "2611eafefd226dc7d768d699240d97411e26f04eb5e0a4cffd50b1a928c0b32b",
        "0253d961acfe6adabee05a88d730b644363ab6b9c3264c41c792ede241d26bce",
        "2c1673fc32beac858dc52f14b09310af4caca1c9d8d0011508fa3a290a207c5b",
    },
};

void femu_test_plm_golden_off(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool rrl = !strcmp(data, "rrl");
    const char *golden = g_getenv("FEMU_PLM_GOLDEN");
    bool print = golden && !strcmp(golden, "print");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t data4k[4][4096];
    uint8_t ns08[4096];
    static const uint32_t len[4] = { 4096, 4096, 1024, 1024 };
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_identify(&c, buf, 0, 0x01, 0, data4k[0]);
    g_assert_cmphex(ldl_le_p(data4k[0] + 96) & 0x3c, ==, rrl ? 0x18 : 0x10);
    g_assert_cmphex(ldl_le_p(data4k[0] + 92) & (1u << 12), ==, 0);
    g_assert_cmpuint(lduw_le_p(data4k[0] + 338), ==, 0);
    femu_plm_identify(&c, buf, 1, 0x00, 0, data4k[1]);
    g_assert_cmpuint(lduw_le_p(data4k[1] + 100), ==, 0);
    g_assert_cmpuint(lduw_le_p(data4k[1] + 102), ==, 1);
    femu_plm_identify(&c, buf, 1, 0x08, 0, ns08);
    g_assert_cmpuint(lduw_le_p(ns08 + 10), ==, 0);
    g_assert_cmpuint(lduw_le_p(ns08 + 12), ==, 1);
    g_assert_cmphex(femu_identify(&c, 0, 0x04, 0, buf), ==,
                    NVME_INVALID_FIELD);

    qtest_memset(qts, buf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x00, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, data4k[2], 1024);
    g_assert_cmphex(ldl_le_p(data4k[2] + 0x0a * 4), ==, 0);
    g_assert_cmphex(ldl_le_p(data4k[2] + 0x0b * 4), ==, 0);
    qtest_memset(qts, buf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x12, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, data4k[3], 1024);
    g_assert_cmphex(ldl_le_p(data4k[3] + 0x12 * 4), ==,
                    rrl ? 1u | 1u << 25 : 0);
    g_assert_cmphex(ldl_le_p(data4k[3] + 0x13 * 4), ==, 0);
    g_assert_cmphex(ldl_le_p(data4k[3] + 0x14 * 4), ==, 0);

    for (int i = 0; i < 4; i++) {
        g_autofree char *sum = g_compute_checksum_for_data(G_CHECKSUM_SHA256,
                                                           data4k[i], len[i]);

        g_test_message("plm-golden-off %s %d: %s", (char *)data, i, sum);
        if (!print) {
            g_assert_cmpstr(sum, ==, femu_plm_golden[rrl][i]);
        }
    }

    /* plm=off: the plm bytes of log C0h stay zero */
    qtest_memset(qts, buf, 0xa5, 4096);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf, 512,
                                         0)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, data4k[2], 512);
    for (int i = 352; i < 512; i++) {
        g_assert_cmpuint(data4k[2][i], ==, 0);
    }

    /* as on master: no PLM features or logs */
    for (uint8_t fid = 0x13; fid <= 0x14; fid++) {
        NvmeCmd cmd = { 0 };

        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, fid, 0, 0, 1, &res)),
                        ==, NVME_INVALID_FIELD);
        cmd.opcode = NVME_ADM_CMD_SET_FEATURES;
        cmd.dptr.prp1 = cpu_to_le64(buf);
        cmd.cdw10 = cpu_to_le32(fid);
        cmd.cdw11 = cpu_to_le32(1);
        cmd.cdw12 = cpu_to_le32(1);
        qtest_memset(qts, buf, 0, 512);
        g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==,
                        NVME_INVALID_FIELD);
    }
    g_assert_cmphex(FEMU_SC(femu_log_cmd(&c, NVME_NSID_BROADCAST,
                                         0x0a | 1u << 15, 0, buf, 512)), ==,
                    NVME_INVALID_LOG_ID);
    g_assert_cmphex(FEMU_SC(femu_log_cmd(&c, NVME_NSID_BROADCAST, 0x0b, 0,
                                         buf, 16)), ==, NVME_INVALID_LOG_ID);

    if (rrl) {
        g_assert_cmphex(femu_rrl_set_full(&c, false, 0, 7, 15), ==,
                        NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x12, 0, 0, 7, &res)),
                        ==, NVME_SUCCESS);
        g_assert_cmpuint(res, ==, 15);
        g_assert_cmphex(femu_rrl_set(&c, 4), ==, NVME_SUCCESS);
    }
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Each realize refusal of plm, by device_add into empty subsystems:
 * plmsub-r, plmsub-sh (ns_mgmt=on) and fdpsub (FDP). The control, the
 * same controller with none of them, realizes in plmsub-r.
 */
#define FEMU_PLM_OK "'devsz_mb':64,'femu_mode':1,'rrl':true," \
                    "'subsys':'plmsub-r'"

void femu_test_plm_refused(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'devsz_mb':64,'femu_mode':2,'rrl':true,'subsys':'plmsub-r'",
          "plm is not supported with a femu_mode other than 1" },
        { "'devsz_mb':64,'femu_mode':3,'rrl':true,'subsys':'plmsub-r'",
          "plm is not supported with a femu_mode other than 1" },
        { "'devsz_mb':64,'femu_mode':1,'rrl':true,'subsys':'plmsub-r',"
          "'namespaces':2,'namespace_modes':'bbssd,,znssd,',"
          "'secsz':512,'secs_per_pg':8,'pgs_per_blk':64,'blks_per_pl':80,"
          "'pls_per_lun':1,'luns_per_ch':2,'nchs':2",
          "plm is not supported with namespace_modes" },
        { "'devsz_mb':64,'femu_mode':1,'rrl':true,'ns_mgmt':true",
          "plm is not supported with managed or shared namespaces" },
        { "'devsz_mb':64,'femu_mode':1,'rrl':true,'subsys':'plmsub-sh'",
          "plm is not supported with managed or shared namespaces" },
        { "'devsz_mb':64,'femu_mode':1,'rrl':true,'subsys':'fdpsub'",
          "plm is not supported with FDP" },
        { "'devsz_mb':64,'femu_mode':1,'rrl':true,'ocp':true",
          "plm is not supported with ocp" },
        { FEMU_PLM_OK ",'gc_pace':true", "plm is not supported with gc_pace" },
        { FEMU_PLM_OK ",'streams':true", "plm is not supported with streams" },
        { FEMU_PLM_OK ",'tier_mode':'static'",
          "plm is not supported with tier_mode" },
        { FEMU_PLM_OK ",'power_loss':true",
          "plm is not supported with power_loss" },
        { FEMU_PLM_OK ",'persist_file':'plm.img'",
          "plm is not supported with persist_file" },
        { "'devsz_mb':64,'femu_mode':1,'subsys':'plmsub-r'",
          "plm needs rrl=on" },
        { "'devsz_mb':64,'femu_mode':1,'rrl':true", "plm needs a femu-subsys" },
        { FEMU_PLM_OK ",'namespaces':2", "plm needs exactly one namespace" },
        { FEMU_PLM_OK ",'mapping':'dftl'", "plm needs mapping=page" },
        { FEMU_PLM_OK ",'plm_dtwin_ms':0", "plm_dtwin_ms must be 1 to" },
        { FEMU_PLM_OK ",'plm_dtwin_ms':3600001",
          "plm_dtwin_ms must be 1 to" },
        { FEMU_PLM_OK ",'plm_dtwin_reads':0", "plm_dtwin_reads must be 1 to" },
        { FEMU_PLM_OK ",'plm_dtwin_reads':1099511627777",
          "plm_dtwin_reads must be 1 to" },
        { FEMU_PLM_OK ",'plm_ndwin_ms':3600001",
          "plm_ndwin_ms must be 0 to" },
        { FEMU_PLM_OK ",'plm_ndwin_min_ms':1001",
          "plm_ndwin_min_ms must be 0 to plm_ndwin_ms" },
        { FEMU_PLM_OK ",'plm_dtwin_writes':1000000000",
          "plm_dtwin_writes must be 0 to" },
        { FEMU_PLM_OK ",'plm_ndwin_gc_us':1000001",
          "plm_ndwin_gc_us must be 0 to 1000000" },
        /* 74 of 80 lines hold data: no line is left above the high mark */
        { "'devsz_mb':74,'femu_mode':1,'rrl':true,'subsys':'plmsub-r',"
          "'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':80,"
          "'pls_per_lun':1,'luns_per_ch':4,'nchs':4",
          "plm needs free lines above gc_thres_pcent_high" },
        /* 64 data lines of 80: the target is 5 (high 4, plus 1) to 14 */
        { "'devsz_mb':64,'femu_mode':1,'rrl':true,'subsys':'plmsub-r',"
          "'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':80,"
          "'pls_per_lun':1,'luns_per_ch':4,'nchs':4,'plm_ndwin_lines':4",
          "plm_ndwin_lines must be 5 to 14" },
        { "'devsz_mb':64,'femu_mode':1,'rrl':true,'subsys':'plmsub-r',"
          "'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,'blks_per_pl':80,"
          "'pls_per_lun':1,'luns_per_ch':4,'nchs':4,'plm_ndwin_lines':15",
          "plm_ndwin_lines must be 5 to 14" },
    };
    static const char *const unset[] = {
        "'plm_dtwin_ms':999", "'plm_dtwin_reads':7", "'plm_ndwin_ms':0",
        "'plm_ndwin_min_ms':1", "'plm_ndwin_lines':5",
        "'plm_dtwin_writes':7", "'plm_ndwin_gc_us':0",
    };

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *opts = g_strdup_printf(
            "'id':'plmr','addr':'5','plm':true,%s", cases[i].opts);

        femu_rrl_add(qts, opts, cases[i].msg);
    }
    /* a window limit without plm=on is a mistake, not a no-op */
    for (int i = 0; i < ARRAY_SIZE(unset); i++) {
        g_autofree char *opts = g_strdup_printf(
            "'id':'plmr','addr':'5'," FEMU_PLM_OK ",%s", unset[i]);

        femu_rrl_add(qts, opts, "needs plm=on");
    }
    /* the control, with the largest target that the data leaves free */
    femu_rrl_add(qts, "'id':'plmr','addr':'5','plm':true,'femu_mode':1,"
                 "'rrl':true,'subsys':'plmsub-r','plm_ndwin_lines':14,"
                 FEMU_RRL_GEO, NULL);
    qpci_unplug_acpi_device_test(qts, "plmr", 5);
    qos_invalidate_command_line();
}

/* NUMENT of log 0Bh, with entry 1 checked against it */
static uint64_t femu_plm_nument(FemuCtrlState *c, bool rae, uint64_t buf)
{
    uint8_t agg[16];

    g_assert_cmphex(femu_plm_log(c, 0x0b, 0, rae, 0, 16, buf, agg), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(lduw_le_p(agg + 8), ==, ldq_le_p(agg) ? 1 : 0);
    g_assert_true(femu_plm_zero(agg + 10, 6));
    return ldq_le_p(agg);
}

/* x-plm-event of device "plmd": record ETYP bits as the FTL will */
static void femu_plm_inject(QTestState *qts, uint32_t etyp)
{
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/plmd',"
                             "'property':'x-plm-event','value':%d}}",
                             (int)etyp);
}

/*
 * NSID 1h and FFFFFFFFh on Get and Set Features 12h, 13h and 14h fail
 * with Invalid Field (4.4 and Figure 92); NSID 0 succeeds. PLM is on,
 * so 14h fails for the NSID and not for a disabled PLM.
 */
void femu_test_plm_nsid(void *obj, void *data, QGuestAllocator *alloc)
{
    static const uint32_t nsids[] = { 1, NVME_NSID_BROADCAST };
    static const uint8_t fids[] = { 0x12, 0x13, 0x14 };
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t cfg[512];
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_cfg(cfg, 0, 0, 0, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, buf), ==, NVME_SUCCESS);
    for (size_t i = 0; i < G_N_ELEMENTS(fids); i++) {
        uint32_t dw12 = fids[i] == 0x12 ? 4 : fids[i] == 0x14 ? 2 : 1;

        for (size_t j = 0; j < G_N_ELEMENTS(nsids); j++) {
            qtest_memwrite(femu->dev.bus->qts, buf, cfg, 512);
            g_assert_cmphex(femu_plm_get(&c, fids[i], 0, nsids[j], 1, buf,
                                         &res), ==, NVME_INVALID_FIELD);
            g_assert_cmphex(femu_plm_set(&c, fids[i], false, nsids[j], 1,
                                         dw12, buf), ==, NVME_INVALID_FIELD);
        }
        qtest_memwrite(femu->dev.bus->qts, buf, cfg, 512);
        g_assert_cmphex(femu_plm_set(&c, fids[i], false, 0, 1, dw12, buf),
                        ==, NVME_SUCCESS);
        g_assert_cmphex(femu_plm_get(&c, fids[i], 0, 0, 1, buf, &res), ==,
                        NVME_SUCCESS);
    }
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Features 13h and 14h, and what plm=on lists for them.
 *
 *   13h  NVMSETID 0, 2, FFFFh, 10001h and CDW12 bit 1 refused; SV=1 is
 *        Not Saveable; reserved ENEV bits and bytes refused; the data
 *        round trips in exactly 512 bytes; Select 1 and 2 give LPE 0
 *        and zeros, Select 3 changeable only
 *   14h  refused while PLM is disabled, Select 3 still answers; WSEL 0,
 *        3 to 7 and CDW12 bit 3 refused; LPE=1 gives NDWIN; 13h LPE=1
 *        in DTWIN gives NDWIN again
 *   log  12h: FSUPP and NVM Set scope for 13h and 14h; 00h: 0Ah and 0Bh;
 *        Identify sets CTRATT bit 5 (PLM) and OAES bit 12 (PLEAN)
 *   AEC  Feature 0Bh keeps bit 12
 */
void femu_test_plm_config(void *obj, void *data, QGuestAllocator *alloc)
{
    static const uint32_t bad_set[] = { 0, 2, 0xffff, 0x10001, 0xffff0001 };
    static const struct {
        size_t at;
        uint8_t val;
    } bad_cfg[] = {
        { 0, 0x08 }, { 1, 0x20 }, { 2, 1 }, { 31, 1 }, { 56, 1 }, { 511, 1 },
    };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t cfg[512];
    uint8_t got[1024];
    uint8_t ctrl[4096];
    uint8_t log[512];
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_identify(&c, buf, 0, 0x01, 0, ctrl);
    g_assert_cmphex(ldl_le_p(ctrl + 96) & (1u << 5), ==, 1u << 5);
    g_assert_cmphex(ldl_le_p(ctrl + 92) & (1u << 12), ==, 1u << 12);

    /* disabled: 14h refused, its capabilities still answer */
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 1, 0, 1, buf, &res), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 1, buf), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 3, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 0x4);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmpuint(log[0], ==, 0);
    g_assert_true(femu_plm_zero(log + 128, 24));

    femu_plm_cfg(cfg, 0xc007, 1234, 56, 78);
    for (size_t i = 0; i < G_N_ELEMENTS(bad_set); i++) {
        qtest_memwrite(qts, buf, cfg, 512);
        g_assert_cmphex(femu_plm_set(&c, 0x13, false, 0, bad_set[i], 1, buf),
                        ==, NVME_INVALID_FIELD);
        g_assert_cmphex(femu_plm_get(&c, 0x13, 0, 0, bad_set[i], buf, &res),
                        ==, NVME_INVALID_FIELD);
        g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, bad_set[i], 2, buf),
                        ==, NVME_INVALID_FIELD);
        g_assert_cmphex(femu_plm_get(&c, 0x14, 3, 0, bad_set[i], buf, &res),
                        ==, NVME_INVALID_FIELD);
    }
    g_assert_cmphex(femu_plm_set13(&c, 0x3, cfg, buf), ==,
                    NVME_INVALID_FIELD);
    qtest_memwrite(qts, buf, cfg, 512);
    g_assert_cmphex(femu_plm_set(&c, 0x13, true, 0, 1, 1, buf), ==,
                    NVME_FID_NOT_SAVEABLE);
    for (size_t i = 0; i < G_N_ELEMENTS(bad_cfg); i++) {
        uint8_t bad[512];

        memcpy(bad, cfg, sizeof(bad));
        bad[bad_cfg[i].at] |= bad_cfg[i].val;
        g_assert_cmphex(femu_plm_set13(&c, 1, bad, buf), ==,
                        NVME_INVALID_FIELD);
    }
    /* nothing above took: PLM is still disabled */
    g_assert_cmphex(femu_plm_get(&c, 0x13, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 0);

    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, buf), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0xa5, sizeof(got));
    g_assert_cmphex(femu_plm_get(&c, 0x13, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, got, sizeof(got));
    g_assert_cmpuint(res, ==, 1);
    g_assert_cmpmem(got, 512, cfg, 512);
    for (size_t i = 512; i < sizeof(got); i++) {
        g_assert_cmphex(got[i], ==, 0xa5);
    }
    for (uint8_t sel = 1; sel <= 2; sel++) {
        qtest_memset(qts, buf, 0xa5, 512);
        g_assert_cmphex(femu_plm_get(&c, 0x13, sel, 0, 1, buf, &res), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, buf, got, 512);
        g_assert_cmpuint(res, ==, 0);
        g_assert_true(femu_plm_zero(got, 512));
    }
    g_assert_cmphex(femu_plm_get(&c, 0x13, 3, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 0x4);
    g_assert_cmphex(femu_plm_get(&c, 0x13, 4, 0, 1, buf, &res), ==,
                    NVME_INVALID_FIELD);

    /* LPE=1: NDWIN */
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 2);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmpuint(log[0], ==, 2);
    for (uint32_t w = 0; w < 8; w++) {
        if (w == 1 || w == 2) {
            continue;
        }
        g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, w, buf), ==,
                        NVME_INVALID_FIELD);
    }
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 0x9, buf), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_plm_set(&c, 0x14, true, 0, 1, 1, buf), ==,
                    NVME_FID_NOT_SAVEABLE);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 1, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 1);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 1, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 2);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmpuint(log[0], ==, 1);
    /* 13h LPE=1 always ends in NDWIN, also from DTWIN */
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 2);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);

    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x12, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 0x13 * 4), ==, 1u | 1u << 22);
    g_assert_cmphex(qtest_readl(qts, buf + 0x14 * 4), ==, 1u | 1u << 22);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, 0x00, buf, 1024, 0)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, buf + 0x0a * 4), ==, 1);
    g_assert_cmphex(qtest_readl(qts, buf + 0x0b * 4), ==, 1);
    /* AEC keeps bit 12 (PLEALCN), the enable of the notice */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 12,
                                             NULL)), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, 0x0b, 0, 0, 0, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(res, ==, 1u << 12);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Set 13h LPE=0 in DTWIN: PLMW 000b, the new thresholds stored, Get 14h
 * refused, and the event of the DTWIN kept until log 0Ah is read: ETYP
 * MVEAT and the log 0Bh entry stay over LPE=0. LPE=0 from DISABLED only
 * stores the thresholds. The estimates read 0 while disabled.
 */
void femu_test_plm_lpe0(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t cfg[512];
    uint8_t got[512];
    uint8_t log[512];
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_cfg(cfg, 1u << 14, 0, 0, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 1, buf), ==,
                    NVME_SUCCESS);
    femu_plm_inject(qts, 1u << 14);

    femu_plm_cfg(cfg, 0x7, 11, 22, 33);
    g_assert_cmphex(femu_plm_set13(&c, 0, cfg, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_get(&c, 0x13, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, got, 512);
    g_assert_cmpuint(res, ==, 0);
    g_assert_cmpmem(got, 512, cfg, 512);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_INVALID_FIELD);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmpuint(log[0], ==, 0);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    g_assert_true(femu_plm_zero(log + 128, 24));
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 1);

    /* from DISABLED: the thresholds change, nothing else */
    femu_plm_cfg(cfg, 0x4000, 44, 55, 66);
    g_assert_cmphex(femu_plm_set13(&c, 0, cfg, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_get(&c, 0x13, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, got, 512);
    g_assert_cmpmem(got, 512, cfg, 512);
    femu_plm_log0a(&c, false, buf, log);
    g_assert_cmpuint(log[0], ==, 0);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 0);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Logs 0Ah and 0Bh. The device sets plm_dtwin_ms 2000, plm_dtwin_reads
 * 4096, plm_ndwin_ms 3000 and plm_ndwin_min_ms 500.
 *
 *   0Ah  LSI 0, 2, FFFFh and an offset of 512 refused; the limits, the
 *        NDWIN estimates and zero reserved bytes; an offset read equals
 *        the same bytes of a whole read; DTWTE falls in DTWIN, and a
 *        second 14h DTWIN does not restart it
 *   0Bh  10 bytes, zeros past them, also from an offset past them
 *   RAE  an RAE read keeps ETYP and the entry; 0Bh without RAE keeps the
 *        entry; 0Ah without RAE clears both, but only when the read
 *        returns ETYP (offset 508 or 4 keeps them). DEAT with ENEV clear sets
 *        ETYP and no entry; a warning needs its ENEV bit
 */
void femu_test_plm_logs(void *obj, void *data, QGuestAllocator *alloc)
{
    static const uint16_t bad_lsi[] = { 0, 2, 0xffff };
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t cfg[512];
    uint8_t log[512];
    uint8_t part[16];
    uint8_t agg[512];
    uint64_t dtwwt;
    uint64_t dtwte;
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    for (size_t i = 0; i < G_N_ELEMENTS(bad_lsi); i++) {
        g_assert_cmphex(femu_plm_log(&c, 0x0a, bad_lsi[i], true, 0, 512,
                                     buf, NULL), ==, NVME_INVALID_FIELD);
    }
    g_assert_cmphex(femu_plm_log(&c, 0x0a, 1, true, 512, 4, buf, NULL), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(femu_plm_log(&c, 0x0a, 1, true, 508, 4, buf, part), ==,
                    NVME_SUCCESS);
    g_assert_true(femu_plm_zero(part, 4));

    femu_plm_cfg(cfg, 1u << 14, 0, 0, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, buf), ==, NVME_SUCCESS);
    femu_plm_log0a(&c, true, buf, log);
    dtwwt = ldq_le_p(log + 40);
    g_test_message("log 0Ah: DTWWT %" PRIu64 ", DTWWE %" PRIu64, dtwwt,
                   ldq_le_p(log + 136));
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmpuint(log[1], ==, 0);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_true(femu_plm_zero(log + 4, 28));
    g_assert_cmpuint(ldq_le_p(log + 32), ==, 4096);          /* DTWRT */
    g_assert_cmpuint(dtwwt, >, 0);                           /* DTWWT */
    g_assert_cmpuint(ldq_le_p(log + 48), ==, 2000);          /* DTWTM */
    g_assert_cmpuint(ldq_le_p(log + 56), ==, 3000);          /* NTWTMH */
    g_assert_cmpuint(ldq_le_p(log + 64), ==, 500);           /* NTWTML */
    g_assert_true(femu_plm_zero(log + 72, 56));
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 4096);         /* DTWRE */
    g_assert_cmpuint(ldq_le_p(log + 136), ==, dtwwt);        /* DTWWE */
    g_assert_cmpuint(ldq_le_p(log + 144), ==, 2000);         /* DTWTE */
    g_assert_true(femu_plm_zero(log + 152, 512 - 152));
    g_assert_cmphex(femu_plm_log(&c, 0x0a, 1, true, 32, 16, buf, part), ==,
                    NVME_SUCCESS);
    g_assert_cmpmem(part, 16, log + 32, 16);

    /* DTWIN: the time estimate falls, and 14h DTWIN again keeps it */
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 1, buf), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, buf, log);
    dtwte = ldq_le_p(log + 144);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 4096);
    g_assert_cmpuint(ldq_le_p(log + 136), <=, dtwwt);
    g_assert_cmpuint(dtwte, <=, 2000);
    g_assert_cmpuint(dtwte, >, 1000);
    g_usleep(400 * 1000);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 1, buf), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, buf, log);
    g_test_message("DTWTE %" PRIu64 ", then %" PRIu64, dtwte,
                   ldq_le_p(log + 144));
    g_assert_cmpuint(ldq_le_p(log + 144), <=, dtwte - 300);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);

    /* 0Bh: no entry yet; past 10 bytes zeros, at any offset */
    g_assert_cmphex(femu_plm_log(&c, 0x0b, 0, true, 0, 512, buf, agg), ==,
                    NVME_SUCCESS);
    g_assert_true(femu_plm_zero(agg, 512));
    g_assert_cmphex(femu_plm_log(&c, 0x0b, 0, true, 12, 16, buf, part), ==,
                    NVME_SUCCESS);
    g_assert_true(femu_plm_zero(part, 16));
    g_assert_cmphex(femu_plm_log(&c, 0x0b, 0, true, 4096, 8, buf, part), ==,
                    NVME_SUCCESS);
    g_assert_true(femu_plm_zero(part, 8));

    /* an enabled event: RAE keeps it, 0Ah without RAE clears it */
    femu_plm_inject(qts, 1u << 14);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    g_assert_cmphex(femu_plm_log(&c, 0x0b, 0, true, 8, 4, buf, part), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(lduw_le_p(part), ==, 1);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 1);
    g_assert_cmpuint(femu_plm_nument(&c, false, buf), ==, 1);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 1);
    /* without RAE, but ETYP not returned: the events stay */
    g_assert_cmphex(femu_plm_log(&c, 0x0a, 1, false, 508, 4, buf, part), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_plm_log(&c, 0x0a, 1, false, 4, 8, buf, part), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 1);
    femu_plm_log0a(&c, false, buf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 0);

    /* ETYP without ENEV: DEAT sets its bit, a warning does not */
    femu_plm_inject(qts, 1u << 15 | 1u << 0);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 15);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 0);
    femu_plm_log0a(&c, false, buf, log);
    femu_plm_cfg(cfg, 0x1, 0, 0, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, buf), ==, NVME_SUCCESS);
    femu_plm_inject(qts, 1u << 0);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 1);
    femu_plm_log0a(&c, false, buf, log);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * A Controller Level Reset in DTWIN with an event pending: 13h and 14h
 * do not persist (Figure 403), so after it LPE is 0, the thresholds are
 * zero, 14h is refused, log 0Ah shows PLMW 000b and no ETYP, and log
 * 0Bh is empty. The 12h level, which persists, stays 15.
 */
void femu_test_plm_reset(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t cfg[512];
    uint8_t got[512];
    uint8_t log[512];
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_cfg(cfg, 0xc007, 1, 2, 3);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, buf), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 1, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_rrl_set_full(&c, false, 0, 1, 15), ==, NVME_SUCCESS);
    femu_plm_inject(qts, 1u << 14);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 1);
    femu_disable(&c);

    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    qtest_memset(qts, buf, 0xa5, 512);
    g_assert_cmphex(femu_plm_get(&c, 0x13, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    qtest_memread(qts, buf, got, 512);
    g_assert_cmpuint(res, ==, 0);
    g_assert_true(femu_plm_zero(got, 512));
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, buf, &res), ==,
                    NVME_INVALID_FIELD);
    femu_plm_log0a(&c, true, buf, log);
    g_assert_cmpuint(log[0], ==, 0);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, buf), ==, 0);
    g_assert_cmphex(femu_plm_get(&c, 0x12, 0, 0, 1, buf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 15);
    g_assert_cmphex(femu_rrl_set_full(&c, false, 0, 1, 4), ==, NVME_SUCCESS);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * A log read never pauses the data plane. Each idle GC step sleeps 1 s
 * inside the FTL sweep (x-gc-idle-latch), where a pause would wait for
 * it. Log 0Ah reads run back to back for 3 s while steps run, and each
 * must return within 800 ms. x-gc-idle-order then shows that steps ran.
 */
void femu_test_plm_no_pause(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t cfg[512];
    int64_t end;
    int64_t worst = 0;
    unsigned int reads = 0;
    unsigned int steps = 0;
    int running;
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_cfg(cfg, 0, 0, 0, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, lbuf), ==, NVME_SUCCESS);
    femu_gci_hold(qts, true);
    femu_gci_dead_lines(&c, qts, buf);
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/gc-test',"
                             "'property':'x-gc-idle-latch','value':1000}}");
    femu_gci_hold(qts, false);
    end = g_get_monotonic_time() + 3 * G_USEC_PER_SEC;
    while (g_get_monotonic_time() < end) {
        int64_t t0 = g_get_monotonic_time();
        uint8_t log[512];

        femu_plm_log0a(&c, true, lbuf, log);
        g_assert_cmpuint(log[0], ==, 2);
        worst = MAX(worst, g_get_monotonic_time() - t0);
        reads++;
    }
    femu_gci_hold(qts, true);
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/gc-test',"
                             "'property':'x-gc-idle-latch','value':0}}");
    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-test',"
                    "'property':'x-gc-idle-order'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"), "%d %u",
                           &running, &steps), ==, 2);
    qobject_unref(rsp);
    g_test_message("%u log reads, the slowest %" PRId64 " us; %u steps",
                   reads, worst, steps);
    g_assert_cmpint(running, ==, 0);
    g_assert_cmpuint(steps, >, 0);
    g_assert_cmpint(worst, <, 800 * 1000);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/*
 * Write every user page once, then overwrite from LPN 0 on until at most
 * @lines lines are free. Each overwritten line holds no valid page. The
 * loop fails, and does not hang, when something frees lines during it.
 */
static void femu_plm_fill(FemuCtrlState *c, QTestState *qts, const char *id,
                          uint64_t buf, int64_t lines)
{
    int64_t v[FEMU_PLMF_N];

    qtest_memset(qts, buf, 0x5c, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < FEMU_PLM_USER_PGS; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    for (int lpn = 0; ; lpn++) {
        if (lpn % 16 == 0) {
            femu_plm_ftl(qts, id, v);
            if (v[FEMU_PLMF_FREE] <= lines) {
                return;
            }
        }
        g_assert_cmpint(lpn, <, FEMU_PLM_USER_PGS);
        g_assert_cmpint(FEMU_SC(femu_rw(c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
}

/*
 * DTWIN holds background work; NDWIN runs it (design 2.1). The device
 * has gc_idle_ms 1 and gc_idle_pcent 50 (idle target 40 lines).
 *
 *   DTWIN: writes take the free lines from 31 to 6, under gc_thres_lines
 *          (7), and no erase and no GC copy happens: background GC waits
 *   DTWIN: 300 ms of idle time run no idle GC step and no erase
 *   NDWIN: idle GC steps run and erase, with no host I/O
 *
 * It catches a background GC or an idle GC step that ignores the DTWIN.
 */
void femu_test_plm_defer(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    int g0[4];
    int g[4];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "gc-test", 1000000);
    femu_plm_start(&c, buf, 1);
    femu_plm_ftl(qts, "gc-test", v0);
    femu_gci_state(qts, g0);
    g_assert_cmpint(v0[FEMU_PLMF_HOLD], ==, 1);
    g_assert_cmpint(v0[FEMU_PLMF_TARGET], ==, 7);

    femu_plm_fill(&c, qts, "gc-test", buf, 6);
    femu_plm_ftl(qts, "gc-test", v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 6);
    g_assert_cmpint(v[FEMU_PLMF_ERASES], ==, v0[FEMU_PLMF_ERASES]);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], ==, v0[FEMU_PLMF_COPIES]);

    g_usleep(300 * 1000);
    femu_gci_state(qts, g);
    femu_plm_ftl(qts, "gc-test", v);
    g_assert_cmpint(g[0], ==, g0[0]);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 6);
    g_assert_cmpint(v[FEMU_PLMF_ERASES], ==, v0[FEMU_PLMF_ERASES]);

    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);
    femu_plm_wait(qts, "gc-test", FEMU_PLMF_FREE, 8, 3000, v);
    femu_gci_state(qts, g);
    g_test_message("NDWIN: %d idle steps, %" PRId64 " free lines, %" PRId64
                   " erases", g[0], v[FEMU_PLMF_FREE], v[FEMU_PLMF_ERASES]);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 0);
    g_assert_cmpint(g[0], >, g0[0]);
    g_assert_cmpint(v[FEMU_PLMF_ERASES], >, v0[FEMU_PLMF_ERASES]);
    g_assert_cmpint(v[FEMU_PLMF_FREE], >=, 8);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The NDWIN preparation runs in the idle pass of the FTL thread. The
 * device has no gc_idle_ms and plm_ndwin_lines 12.
 *
 *   DTWIN: fill to 6 free lines; 300 ms idle: no step, no erase
 *   NDWIN: with no host I/O, steps raise the free lines to exactly 12
 *          (one line per step), then stop: no step runs in 300 ms
 *
 * It catches a preparation that runs only after requests, or an idle
 * term of the FTL thread without plm.
 */
void femu_test_plm_ndwin_prep(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    int64_t steps;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmg", 1000000);
    femu_plm_start(&c, buf, 1);
    femu_plm_fill(&c, qts, "plmg", buf, 6);
    g_usleep(300 * 1000);
    femu_plm_ftl(qts, "plmg", v0);
    g_assert_cmpint(v0[FEMU_PLMF_TARGET], ==, 12);
    g_assert_cmpint(v0[FEMU_PLMF_FREE], ==, 6);
    g_assert_cmpint(v0[FEMU_PLMF_STEPS], ==, 0);
    g_assert_cmpint(v0[FEMU_PLMF_PREP], ==, 0);

    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_FREE, 12, 5000, v);
    g_test_message("NDWIN: %" PRId64 " free lines after %" PRId64 " steps",
                   v[FEMU_PLMF_FREE], v[FEMU_PLMF_STEPS]);
    g_assert_cmpint(v[FEMU_PLMF_PREP], ==, 1);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 12);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], >=, 6);
    g_assert_cmpint(v[FEMU_PLMF_STALLED], ==, 0);
    steps = v[FEMU_PLMF_STEPS];
    g_usleep(300 * 1000);
    femu_plm_ftl(qts, "plmg", v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 12);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], ==, steps);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * A steady state where every victim is 15/16 (94 %) valid, below the
 * one-eighth invalid share that a background pass needs. x-plm-lines
 * sets a target of 60 lines, past what the data leaves free, so only the
 * stop rule can end the preparation.
 *
 *   NDWIN: forced passes still free lines (a background pass frees none),
 *          but never more than 31: 48 lines of data and the open line
 *   then:  a step frees no line: stalled is set, and over 300 ms no
 *          further step runs, so the FTL thread does not spin; a read
 *          completes
 *   15 page writes, one less than a line: no step and no GC copy
 *   the 16th page: one more step runs, and it stalls again
 *   a deallocate of 15 mapped pages: no step; one more page: one step
 *   Format: every page is invalid, and steps run with no host write
 */
void femu_test_plm_prep_steady(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    int64_t steps;
    int64_t copies;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmg", 1000000);
    femu_plm_start(&c, buf, 1);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < FEMU_PLM_USER_PGS; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    /* one invalid page in each of the 48 data lines */
    for (int j = 0; j < FEMU_PLM_USER_PGS / 16; j++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)(16 * j + 5) * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/plmg',"
                             "'property':'x-plm-lines','value':60}}");
    femu_plm_ftl(qts, "plmg", v0);
    g_assert_cmpint(v0[FEMU_PLMF_STEPS], ==, 0);

    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_STALLED, 1, 10000, v);
    g_test_message("steady: free %" PRId64 " --> %" PRId64 " in %" PRId64
                   " steps, %" PRId64 " copies", v0[FEMU_PLMF_FREE],
                   v[FEMU_PLMF_FREE], v[FEMU_PLMF_STEPS],
                   v[FEMU_PLMF_COPIES] - v0[FEMU_PLMF_COPIES]);
    g_assert_cmpint(v[FEMU_PLMF_STALLED], ==, 1);
    g_assert_cmpint(v[FEMU_PLMF_FREE], >, v0[FEMU_PLMF_FREE]);
    g_assert_cmpint(v[FEMU_PLMF_FREE], <=, 80 - 48 - 1);
    steps = v[FEMU_PLMF_STEPS];
    g_usleep(300 * 1000);
    femu_plm_ftl(qts, "plmg", v);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], ==, steps);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);

    /* one page short of a line since the stall: no retry */
    copies = v[FEMU_PLMF_COPIES];
    for (int i = 0; i < 15; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)(16 * i + 7) * 8, buf)),
                        ==, NVME_SUCCESS);
    }
    g_usleep(300 * 1000);
    femu_plm_ftl(qts, "plmg", v);
    g_assert_cmpint(v[FEMU_PLMF_STALLED], ==, 1);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], ==, steps);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], ==, copies);

    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, (16 * 15 + 7) * 8,
                                    buf)), ==, NVME_SUCCESS);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_STEPS, steps + 1, 5000, v);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], >, steps);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_STALLED, 1, 5000, v);
    g_assert_cmpint(v[FEMU_PLMF_STALLED], ==, 1);

    /* a deallocated page counts as a written one toward the retry */
    steps = v[FEMU_PLMF_STEPS];
    copies = v[FEMU_PLMF_COPIES];
    g_assert_cmphex(femu_plm_trim(&c, buf, 400, 15), ==, NVME_SUCCESS);
    g_usleep(300 * 1000);
    femu_plm_ftl(qts, "plmg", v);
    g_assert_cmpint(v[FEMU_PLMF_STALLED], ==, 1);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], ==, steps);
    g_assert_cmpint(v[FEMU_PLMF_COPIES], ==, copies);
    g_assert_cmphex(femu_plm_trim(&c, buf, 415, 1), ==, NVME_SUCCESS);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_STEPS, steps + 1, 5000, v);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], >, steps);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_STALLED, 1, 5000, v);

    /* Format deallocates every page: the stall clears with no write */
    steps = v[FEMU_PLMF_STEPS];
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_STEPS, steps + 1, 5000, v);
    g_test_message("Format: %" PRId64 " steps, %" PRId64 " free lines",
                   v[FEMU_PLMF_STEPS] - steps, v[FEMU_PLMF_FREE]);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], >, steps);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The NDWIN record of log C0h (design S7a), on one LUN with flat timing:
 * a copy books tR + tPROG = 240 us and an erase tBERS = 2 ms.
 *
 *   NDWIN 1 (LPE=1 to Set 14h DTWIN): no GC, every counter 0
 *   DTWIN:   all pages once, then even pages only: every data line holds
 *            8 of 16 valid pages; down to 6 free lines; 300 ms idle
 *   NDWIN 2: preparation to 12 free lines, then 300 ms idle; Set 14h
 *            DTWIN closes the record:
 *              free 6 --> 12, target 12, nothing booked ahead at entry
 *              copies, erases = the x-plm-ftl differences; >= 48 copies
 *              every victim a preparation victim; 1 erase per victim
 *              LUN time = copies x 240 us + erases x 2 ms, exactly
 *              most booked ahead after a pass: >= 3 ms (8 copies and an
 *              erase from one clock), at most the LUN time
 *   NDWIN 3: target already met: no GC, and the lead of NDWIN 2 is gone
 *
 * It catches a record that counts host work, mixes the victim kinds,
 * takes its debt as an absolute time, or keeps the lead of an old NDWIN.
 */
void femu_test_plm_gc_record(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    const uint64_t copy_ns = 40000 + 200000;
    const uint64_t erase_ns = 2000000;
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    uint8_t log[512];
    int64_t t0;
    int64_t t1;
    uint64_t copies;
    uint64_t erases;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmg", 1000000);
    femu_plm_start(&c, buf, 1);
    femu_plm_c0(&c, buf, log);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_NDWINS), ==, 1);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_SEQ), ==, 1);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_TARGET), ==, 12);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_LUNS), ==, 1);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_FREE0), >=, 12);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_FREE1), ==,
                     femu_plmr(log, FEMU_PLMR_FREE0));
    for (int off = FEMU_PLMR_AHEAD_MAX; off <= FEMU_PLMR_GC_TOTAL;
         off += 8) {
        g_assert_cmpuint(femu_plmr(log, off), ==, 0);
    }

    qtest_memset(qts, buf, 0x6d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < FEMU_PLM_USER_PGS; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    for (int k = 0; ; k++) {
        int lpn = (2 * k) % FEMU_PLM_USER_PGS;

        if (k % 16 == 0) {
            femu_plm_ftl(qts, "plmg", v);
            if (v[FEMU_PLMF_FREE] <= 6) {
                break;
            }
        }
        g_assert_cmpint(k, <, FEMU_PLM_USER_PGS);
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    g_usleep(300 * 1000);
    femu_plm_ftl(qts, "plmg", v0);
    g_assert_cmpint(v0[FEMU_PLMF_FREE], ==, 6);

    t0 = g_get_monotonic_time();
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_FREE, 12, 10000, v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 12);
    g_usleep(300 * 1000);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 1, buf), ==,
                    NVME_SUCCESS);
    t1 = g_get_monotonic_time();
    femu_plm_ftl(qts, "plmg", v);
    femu_plm_c0(&c, buf, log);
    copies = femu_plmr(log, FEMU_PLMR_COPIES);
    erases = femu_plmr(log, FEMU_PLMR_ERASES);
    g_test_message("NDWIN 2: %" PRIu64 " ms, free %" PRIu64 " --> %" PRIu64
                   ", %" PRIu64 " victims at entry, %" PRIu64 " copies, %"
                   PRIu64 " erases, LUN time %" PRIu64 " ns, most ahead %"
                   PRIu64 " ns, FTL time %" PRIu64 " ns",
                   femu_plmr(log, FEMU_PLMR_MS),
                   femu_plmr(log, FEMU_PLMR_FREE0),
                   femu_plmr(log, FEMU_PLMR_FREE1),
                   femu_plmr(log, FEMU_PLMR_VICTIMS0), copies, erases,
                   femu_plmr(log, FEMU_PLMR_GC_LUN),
                   femu_plmr(log, FEMU_PLMR_AHEAD_MAX),
                   femu_plmr(log, FEMU_PLMR_WALL));
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_NDWINS), ==, 2);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_SEQ), ==, 2);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_MS), >=, 300);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_MS), <=, (t1 - t0) / 1000 + 2);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_TARGET), ==, 12);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_FREE0), ==, 6);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_FREE1), ==, 12);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_VICTIMS0), >=, 6);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_AHEAD0), ==, 0);
    g_assert_cmpuint(copies, ==, v[FEMU_PLMF_COPIES] - v0[FEMU_PLMF_COPIES]);
    g_assert_cmpuint(erases, ==, v[FEMU_PLMF_ERASES] - v0[FEMU_PLMF_ERASES]);
    g_assert_cmpuint(copies, >=, 48);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_PREP), ==, erases);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_BG), ==, 0);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_FORCED), ==, 0);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_GC_LUN), ==,
                     copies * copy_ns + erases * erase_ns);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_GC_TOTAL), ==,
                     femu_plmr(log, FEMU_PLMR_GC_LUN));
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_AHEAD_MAX), >=, 3000000);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_AHEAD_MAX), <=,
                     femu_plmr(log, FEMU_PLMR_GC_LUN));
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_WALL), >, 0);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_WALL), <, 1000000000);

    /* a later read in DTWIN gives the same record */
    femu_plm_c0(&c, buf, log);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_SEQ), ==, 2);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_COPIES), ==, copies);

    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);
    g_usleep(100 * 1000);
    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 1, buf), ==,
                    NVME_SUCCESS);
    femu_plm_c0(&c, buf, log);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_SEQ), ==, 3);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_FREE0), ==, 12);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_COPIES), ==, 0);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_ERASES), ==, 0);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_GC_LUN), ==, 0);
    g_assert_cmpuint(femu_plmr(log, FEMU_PLMR_AHEAD_MAX), ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * The preparation shares gc_idle_fence with idle GC (gc_idle_ms 3000).
 * With no victim, an idle GC step moves the fence 3 s ahead. x-plm-lines
 * then makes a step due in every other way. No step may run for 1.5 s;
 * after the fence one runs. It catches a due check without the fence.
 */
void femu_test_plm_fence(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int64_t v[FEMU_PLMF_N];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_gci_hold(qts, true);
    femu_plm_start(&c, buf, 2);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < FEMU_PLM_USER_PGS; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    g_usleep(3300 * 1000);
    {
        g_autofree char *k = femu_gci_kick(qts);

        g_assert_cmpstr(k, ==, "none");
    }
    femu_plm_ftl(qts, "gc-test", v);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], ==, 0);
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/gc-test',"
                             "'property':'x-plm-lines','value':40}}");
    g_usleep(1500 * 1000);
    femu_plm_ftl(qts, "gc-test", v);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], ==, 0);
    femu_plm_wait(qts, "gc-test", FEMU_PLMF_STEPS, 1, 3000, v);
    g_assert_cmpint(v[FEMU_PLMF_STEPS], >=, 1);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * read_reclaim_limit 4: eight reads of LPN 0 queue its line. A write in
 * DTWIN leaves it queued, with no reclaim. After Set 14h NDWIN, the next
 * write runs it. It catches a read reclaim that ignores the DTWIN.
 */
void femu_test_plm_reclaim(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int64_t v[FEMU_PLMF_N];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmg", 1000000);
    femu_plm_start(&c, buf, 1);
    qtest_memset(qts, buf, 0x2d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 64; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    for (int i = 0; i < 8; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 100 * 8, buf)), ==,
                    NVME_SUCCESS);
    femu_plm_ftl(qts, "plmg", v);
    g_assert_cmpint(v[FEMU_PLMF_RECLAIMS], ==, 0);

    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 101 * 8, buf)), ==,
                    NVME_SUCCESS);
    femu_plm_ftl(qts, "plmg", v);
    g_assert_cmpint(v[FEMU_PLMF_RECLAIMS], ==, 1);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Idle write-back (buffer_size 64, buffer_low_pcent 25): 40 buffered
 * pages stay in the buffer through 500 ms of idle DTWIN. In NDWIN the
 * idle FTL thread writes 24 back, down to the low mark. It catches an
 * idle write-back that ignores the DTWIN.
 */
void femu_test_plm_buffer(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    int64_t v[FEMU_PLMF_N];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_start(&c, buf, 1);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 40; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    g_usleep(500 * 1000);
    femu_plm_ftl(qts, "plmg", v);
    g_assert_cmpint(v[FEMU_PLMF_BGPAGES], ==, 0);

    g_assert_cmphex(femu_plm_set(&c, 0x14, false, 0, 1, 2, buf), ==,
                    NVME_SUCCESS);
    femu_plm_wait(qts, "plmg", FEMU_PLMF_BGPAGES, 24, 5000, v);
    g_assert_cmpint(v[FEMU_PLMF_BGPAGES], ==, 24);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * A Deterministic Excursion (DEAT). A full device in DTWIN, with ENEV
 * bit 15 (DTE): the first fill needs no GC, and the set stays in DTWIN
 * with no ETYP bit. Overwrites then reach the high mark, and the first
 * forced GC pass moves the set to NDWIN: ETYP DEAT alone, and the log
 * 0Bh entry. Every write succeeds, so DTWIN never blocks the GC that a
 * write needs, and GC erased lines. x-plm-dtwwt keeps the writes under
 * DTWWT, so only the excursion can end the DTWIN. DTWTE in NDWIN keeps
 * the time the DTWIN had left. A second DTWIN with ENEV clear ends with
 * ETYP DEAT alone and no log 0Bh entry.
 */
void femu_test_plm_excursion(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    int64_t v0[FEMU_PLMF_N];
    int64_t v[FEMU_PLMF_N];
    uint8_t log[512];
    int exit_at = -1;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmg", 1000000);
    femu_plm_enable(&c, lbuf, 1u << 15);
    femu_plm_win(&c, lbuf, 1);
    femu_plm_ftl(qts, "plmg", v0);
    qtest_memset(qts, buf, 0x7e, FEMU_DATA_SIZE);
    for (int i = 0; i < FEMU_PLM_USER_PGS + 600; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)(i % FEMU_PLM_USER_PGS) * 8,
                                        buf)), ==, NVME_SUCCESS);
        if (exit_at < 0) {
            femu_plm_ftl(qts, "plmg", v);
            if (!v[FEMU_PLMF_HOLD]) {
                exit_at = i;
                femu_plm_log0a(&c, true, lbuf, log);
            }
        }
    }
    femu_plm_ftl(qts, "plmg", v);
    g_test_message("DEAT at write %d; %" PRId64 " erases, %" PRId64
                   " free lines", exit_at,
                   v[FEMU_PLMF_ERASES] - v0[FEMU_PLMF_ERASES],
                   v[FEMU_PLMF_FREE]);
    g_assert_cmpint(exit_at, >=, FEMU_PLM_USER_PGS);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 15);
    /* DTWTE keeps what the DTWIN of one hour had left */
    g_assert_cmpuint(ldq_le_p(log + 144), <, 3600000);
    g_assert_cmpuint(ldq_le_p(log + 144), >, 3600000 - 600000);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    g_assert_cmpint(v[FEMU_PLMF_ERASES], >, v0[FEMU_PLMF_ERASES]);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);

    /* ENEV clear: a second DEAT sets ETYP DEAT and adds no entry */
    femu_plm_enable(&c, lbuf, 0);
    femu_plm_win(&c, lbuf, 1);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 144), <=, 3600000);
    exit_at = -1;
    for (int i = 0; i < 4 * FEMU_PLM_USER_PGS && exit_at < 0; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)(i % FEMU_PLM_USER_PGS) * 8,
                                        buf)), ==, NVME_SUCCESS);
        femu_plm_ftl(qts, "plmg", v);
        if (!v[FEMU_PLMF_HOLD]) {
            exit_at = i;
        }
    }
    g_assert_cmpint(exit_at, >=, 0);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0x8000);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);
    femu_plm_log0a(&c, false, lbuf, log);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/*
 * A failed die is a Deterministic Excursion. In DTWIN with ENEV bit 15,
 * x-rain-fail of die 1 moves the set to NDWIN with ETYP DEAT and the log
 * 0Bh entry. DTWTE keeps the time the DTWIN had left.
 */
void femu_test_plm_rain(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t log[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_enable(&c, lbuf, 1u << 15);
    femu_plm_win(&c, lbuf, 1);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_true(femu_rain_fail(qts, 1));
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 15);
    g_assert_cmpuint(ldq_le_p(log + 144), <=, 3600000);
    g_assert_cmpuint(ldq_le_p(log + 144), >, 3600000 - 600000);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmpuint(femu_plm_nument(&c, false, lbuf), ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * The read limit, plm_dtwin_reads 64 (DTWRT). Reads count in 4 KiB units,
 * so a 16 KiB read takes DTWRE down by 4. DTWRE falls by one with each
 * 4 KiB read and never rises. After 64 reads the set is still in DTWIN;
 * read 65 passes DTWRT, and the set leaves on its own: PLMW 010b, ETYP
 * MVEAT. With ENEV clear, ETYP still has MVEAT and log 0Bh has no entry.
 * With ENEV bit 14 (EXV), four 64 KiB reads stay in DTWIN and the fifth
 * exits with the entry.
 */
void femu_test_plm_limits(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t log[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_enable(&c, lbuf, 0);
    qtest_memset(qts, buf, 0x4d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 16; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_win(&c, lbuf, 1);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmpuint(ldq_le_p(log + 32), ==, 64);           /* DTWRT */
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 64);          /* DTWRE */

    g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 4, buf, list)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 60);
    for (int i = 0; i < 60; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ,
                                        (uint64_t)(i % 16) * 8, buf)), ==,
                        NVME_SUCCESS);
        femu_plm_log0a(&c, true, lbuf, log);
        g_assert_cmpuint(log[0], ==, 1);
        g_assert_cmpuint(ldq_le_p(log + 128), ==, 59 - i);
    }
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 64);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);
    femu_plm_log0a(&c, false, lbuf, log);

    /* ENEV EXV: the same exit adds the log 0Bh entry */
    femu_plm_enable(&c, lbuf, 1u << 14);
    femu_plm_win(&c, lbuf, 1);
    for (int i = 0; i < 4; i++) {
        g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 16, buf, list)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);
    g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 16, buf, list)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * The write limit, plm_dtwin_writes 32 (DTWWT), with no NOWS: one unit is
 * a flash page (4 KiB). DTWWE falls by one with each 4 KiB write, by four
 * with a 16 KiB write and by one with a 4 KiB Write Zeroes. After 32
 * units the set is still in DTWIN with DTWWE 0; write 33 exits with
 * MVEAT. In NDWIN DTWWE is DTWWT again.
 */
void femu_test_plm_mveat_writes(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t log[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_start(&c, lbuf, 1);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 40), ==, 32);           /* DTWWT */
    g_assert_cmpuint(ldq_le_p(log + 136), ==, 32);          /* DTWWE */

    qtest_memset(qts, buf, 0x5d, FEMU_DATA_SIZE);
    for (int i = 0; i < 16; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)i * 8, buf)), ==,
                        NVME_SUCCESS);
        femu_plm_log0a(&c, true, lbuf, log);
        g_assert_cmpuint(ldq_le_p(log + 136), ==, 31 - i);
    }
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 16, 4, buf, list)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 136), ==, 12);
    g_assert_cmphex(femu_write_zeroes(&c, 20 * 8, 8), ==, NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 136), ==, 11);
    for (int i = 0; i < 11; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)(21 + i) * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmpuint(ldq_le_p(log + 136), ==, 0);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 32 * 8, buf)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    g_assert_cmpuint(ldq_le_p(log + 136), ==, 32);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * DTWWE never rises in DTWIN (8.1.20.1), also when the room does. With
 * buffer_size 64, 20 buffered writes take the room, and DTWWE, down by
 * 20; a deallocate of 10 of them gives the room back, and DTWWE stays.
 * In NDWIN DTWWE follows the room again and is 10 higher, so the room
 * did rise. x-plm-dtwwt puts DTWWT above the room, so the room bounds
 * DTWWE.
 */
void femu_test_plm_dtwwe_min(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t log[512];
    uint64_t e0;
    uint64_t e1;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmg", 1000000);
    femu_plm_start(&c, lbuf, 1);
    femu_plm_log0a(&c, true, lbuf, log);
    e0 = ldq_le_p(log + 136);
    g_assert_cmpuint(e0, >, 20);
    g_assert_cmpuint(e0, <, 1000000);

    qtest_memset(qts, buf, 0x6d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 20; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_log0a(&c, true, lbuf, log);
    e1 = ldq_le_p(log + 136);
    g_assert_cmpuint(e1, ==, e0 - 20);
    g_assert_cmphex(femu_dealloc_pages(&c, 0, 10, buf), ==, NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmpuint(ldq_le_p(log + 136), ==, e1);

    femu_plm_win(&c, lbuf, 2);
    femu_plm_log0a(&c, true, lbuf, log);
    g_test_message("DTWWE %" PRIu64 " --> %" PRIu64 ", NDWIN %" PRIu64,
                   e0, e1, ldq_le_p(log + 136));
    g_assert_cmpuint(ldq_le_p(log + 136), ==, e1 + 10);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/* DTWRE and DTWWE of log 0Ah, with RAE */
static void femu_plm_est(FemuCtrlState *c, uint64_t lbuf, uint64_t *re,
                         uint64_t *we)
{
    uint8_t log[512];

    femu_plm_log0a(c, true, lbuf, log);
    *re = ldq_le_p(log + 128);
    *we = ldq_le_p(log + 136);
}

/*
 * What each command adds to the DTWIN amounts, from log 0Ah. OWS is one
 * 4 KiB page here.
 *
 *   command                           DTWRE   DTWWE
 *   Compare, 4 pages                  -4      0
 *   Verify, 4 pages                   -4      0
 *   Copy, 4 pages                     -4      -4
 *   Write Zeroes with DEAC, 1 page    0       -1
 *   DSM Deallocate, Flush             0       0
 *   Read past the namespace (fails)   0       0
 *
 * Write Zeroes counts with DEAC too, as its blocks change. The deallocate
 * raises the room, but DTWWE never rises in DTWIN.
 */
void femu_test_plm_counts(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint64_t src = 0;
    uint16_t nlb = 4 * (4096 / 512);
    NvmeCmd wz = { 0 };
    uint64_t re0;
    uint64_t we0;
    uint64_t re;
    uint64_t we;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_enable(&c, lbuf, 0);
    qtest_memset(qts, buf, 0x6e, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 8; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_win(&c, lbuf, 1);
    femu_plm_est(&c, lbuf, &re0, &we0);

    g_assert_cmphex(femu_plm_pages(&c, NVME_CMD_COMPARE, 0, 4, buf, list),
                    ==, NVME_SUCCESS);
    femu_plm_est(&c, lbuf, &re, &we);
    g_assert_cmpuint(re, ==, re0 - 4);
    g_assert_cmpuint(we, ==, we0);

    g_assert_cmphex(FEMU_SC(femu_lba_cmd(&c, NVME_CMD_VERIFY, 0, nlb)), ==,
                    NVME_SUCCESS);
    femu_plm_est(&c, lbuf, &re, &we);
    g_assert_cmpuint(re, ==, re0 - 8);
    g_assert_cmpuint(we, ==, we0);

    g_assert_cmphex(FEMU_SC(femu_copy(&c, list, 64, &src, &nlb, 1, 1, 0)),
                    ==, NVME_SUCCESS);
    femu_plm_est(&c, lbuf, &re, &we);
    g_assert_cmpuint(re, ==, re0 - 12);
    g_assert_cmpuint(we, ==, we0 - 4);

    /* Write Zeroes of page 4, DEAC (CDW12 bit 25) */
    wz.opcode = NVME_CMD_WRITE_ZEROES;
    wz.nsid = cpu_to_le32(1);
    wz.cdw10 = cpu_to_le32(4 * (4096 / 512));
    wz.cdw12 = cpu_to_le32((4096 / 512 - 1) | (1u << 25));
    g_assert_cmphex(FEMU_SC(femu_io(&c, &wz)), ==, NVME_SUCCESS);
    femu_plm_est(&c, lbuf, &re, &we);
    g_assert_cmpuint(re, ==, re0 - 12);
    g_assert_cmpuint(we, ==, we0 - 5);

    g_assert_cmphex(femu_plm_trim(&c, buf, 5, 2), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 1ULL << 40, buf)), !=,
                    NVME_SUCCESS);
    femu_plm_est(&c, lbuf, &re, &we);
    g_assert_cmpuint(re, ==, re0 - 12);
    g_assert_cmpuint(we, ==, we0 - 5);
    femu_plm_win(&c, lbuf, 2);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * perf_hints=on over 16 LUNs: OWS is 64 KiB, sixteen 4 KiB pages. The
 * write bytes of a DTWIN round up to OWS units once:
 *
 *   16 writes of 4 KiB --> DTWWE - 1
 *   one more           --> DTWWE - 2 (68 KiB rounds up to 2)
 *
 * A count that rounds each command up alone gives 16 and 17.
 */
void femu_test_plm_ows(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint64_t re;
    uint64_t we0;
    uint64_t we;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_enable(&c, lbuf, 0);
    femu_plm_win(&c, lbuf, 1);
    femu_plm_est(&c, lbuf, &re, &we0);
    g_assert_cmpuint(we0, >, 2);
    qtest_memset(qts, buf, 0x4f, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 16; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_est(&c, lbuf, &re, &we);
    g_assert_cmpuint(we, ==, we0 - 1);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 16 * 8, buf)), ==,
                    NVME_SUCCESS);
    femu_plm_est(&c, lbuf, &re, &we);
    g_assert_cmpuint(we, ==, we0 - 2);
    femu_plm_win(&c, lbuf, 2);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/*
 * The time limit, plm_dtwin_ms 300 (DTWTM), with no I/O: the idle FTL
 * thread ends the DTWIN. No read sees NDWIN before 300 ms from the Set
 * 14h, and the exit comes within 800 ms, with ETYP MVEAT.
 */
void femu_test_plm_mveat_time(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t log[512];
    int64_t t0;
    int64_t t;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_enable(&c, lbuf, 0);
    t0 = g_get_monotonic_time();
    femu_plm_win(&c, lbuf, 1);
    for (;;) {
        femu_plm_log0a(&c, true, lbuf, log);
        t = g_get_monotonic_time() - t0;
        if (log[0] != 1 || t > 800 * 1000) {
            break;
        }
        g_usleep(10 * 1000);
    }
    g_test_message("DTWIN left after %" PRId64 " us", t);
    g_assert_cmpuint(log[0], ==, 2);
    /* the limit counts whole ms from the entry: allow 1 ms */
    g_assert_cmpint(t, >=, 299 * 1000);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    g_assert_cmpuint(ldq_le_p(log + 144), ==, 300);
    femu_plm_log0a(&c, false, lbuf, log);
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * The warnings (Figure 423), with plm_dtwin_reads 64, plm_dtwin_writes 32
 * and plm_dtwin_ms 2000. Each warning sets its ETYP bit and the log 0Bh
 * entry once, when its estimate falls below its threshold while its ENEV
 * bit is set:
 *
 *   DTRW  DTRT 60: DTWRE 60 gives none, 59 gives it; three more reads
 *         after log 0Ah clears it give no second one
 *   none  ENEV clear, DTRT 60: ten reads give no warning bit, no entry
 *   DTRW  a new DTWIN gives it again
 *   DTWW  DTWT 30: DTWWE 30 gives none, 29 gives it
 *   DTTW  DTTT 1800, no I/O: the idle FTL thread gives it when DTWTE
 *         falls below 1800, after 200 ms, in DTWIN
 */
void femu_test_plm_warn(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t cfg[512];
    uint8_t log[512];
    int64_t t0;
    int64_t t;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_enable(&c, lbuf, 0);
    qtest_memset(qts, buf, 0x7d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 16; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }

    /* DTRW */
    femu_plm_cfg(cfg, 0x1, 60, 0, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, lbuf), ==, NVME_SUCCESS);
    femu_plm_win(&c, lbuf, 1);
    g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 4, buf, list)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 60);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);
    for (int i = 0; i < 3; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 56);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);

    /* ENEV clear: the threshold alone gives nothing */
    femu_plm_cfg(cfg, 0, 60, 0, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, lbuf), ==, NVME_SUCCESS);
    femu_plm_win(&c, lbuf, 1);
    for (int i = 0; i < 10; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 128), ==, 54);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);

    /* a new DTWIN: DTRW fires again */
    femu_plm_cfg(cfg, 0x1, 60, 0, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, lbuf), ==, NVME_SUCCESS);
    femu_plm_win(&c, lbuf, 1);
    for (int i = 0; i < 5; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 0);

    /* DTWW */
    femu_plm_cfg(cfg, 0x2, 0, 30, 0);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, lbuf), ==, NVME_SUCCESS);
    femu_plm_win(&c, lbuf, 1);
    for (int i = 0; i < 2; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)i * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(ldq_le_p(log + 136), ==, 30);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 2 * 8, buf)), ==,
                    NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 1);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);

    /* DTTW: from the idle FTL thread */
    femu_plm_cfg(cfg, 0x4, 0, 0, 1800);
    g_assert_cmphex(femu_plm_set13(&c, 1, cfg, lbuf), ==, NVME_SUCCESS);
    t0 = g_get_monotonic_time();
    femu_plm_win(&c, lbuf, 1);
    for (;;) {
        femu_plm_log0a(&c, true, lbuf, log);
        t = g_get_monotonic_time() - t0;
        if (lduw_le_p(log + 2) || t > 1000 * 1000) {
            break;
        }
        g_usleep(10 * 1000);
    }
    g_test_message("DTTW after %" PRId64 " us", t);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 2);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmpint(t, >=, 199 * 1000);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);
    femu_plm_win(&c, lbuf, 2);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/* wait up to @ms for the AER @cid: its Dword 0, or -1 when none came */
static int64_t femu_plm_aer_wait(FemuCtrlState *c, uint16_t cid, int ms)
{
    int64_t end = g_get_monotonic_time() + (int64_t)ms * 1000;
    uint32_t res = 0;
    uint16_t got;

    while (!femu_cq_ready(c, &c->admin)) {
        if (g_get_monotonic_time() > end) {
            return -1;
        }
        g_usleep(10 * 1000);
    }
    g_assert_cmphex(FEMU_SC(femu_complete(c, &c->admin, &got, &res)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(got, ==, cid);
    return res;
}

/*
 * The Predictable Latency Event Aggregate Log Change notice (AEN Notice,
 * information 04h, log 0Bh), with ENEV bit 14 and plm_dtwin_reads 16.
 *
 *   AEC 12 clear  an MVEAT entry gives no AEN; 0Ah without RAE clears
 *                 ETYP and the entry
 *   AEC 12 set    a real MVEAT exit (read 17) completes the AER
 *   masked, FTL   0Ah clears the entry, a real MVEAT exit on the FTL
 *                 thread adds it again: no AEN
 *   masked        0Ah clears the entry, a new entry comes: no AEN until
 *                 log 0Bh is read; that read drops the queued notice
 *   no new entry  an event while the entry stays gives no AEN
 *   unmasked      0Ah clears the entry, a new entry gives the AEN
 *
 * Any AEN that comes early completes before an admin command, which
 * then fails its CID check.
 */
void femu_test_plm_aen(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t log[512];
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_enable(&c, lbuf, 1u << 14);
    qtest_memset(qts, buf, 0x8d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 4; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }

    /* AEC bit 12 clear: the entry, and no AEN */
    cid = femu_aer(&c);
    femu_plm_inject(qts, 1u << 14);
    g_assert_cmpint(femu_plm_aer_wait(&c, cid, 300), ==, -1);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);

    /* AEC bit 12 set: a real MVEAT completes the outstanding AER */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 12,
                                             NULL)), ==, NVME_SUCCESS);
    femu_plm_win(&c, lbuf, 1);
    for (int i = 0; i < 4; i++) {
        g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 4, buf, list)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmpint(femu_plm_aer_wait(&c, cid, 300), ==, -1);
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_plm_aer_wait(&c, cid, 2000), ==, 0x000b0402);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);

    /* masked: an MVEAT exit of the FTL thread adds the entry, no AEN */
    cid = femu_aer(&c);
    femu_plm_log0a(&c, false, lbuf, log);
    femu_plm_win(&c, lbuf, 1);
    for (int i = 0; i < 4; i++) {
        g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 4, buf, list)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_plm_aer_wait(&c, cid, 500), ==, -1);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);

    /* masked: a new entry waits for the log 0Bh read */
    femu_plm_log0a(&c, false, lbuf, log);
    femu_plm_inject(qts, 1u << 14);
    g_assert_cmpint(femu_plm_aer_wait(&c, cid, 300), ==, -1);
    g_assert_cmpuint(femu_plm_nument(&c, false, lbuf), ==, 1);
    g_assert_cmpint(femu_plm_aer_wait(&c, cid, 300), ==, -1);

    /* the entry stays: no new entry, no AEN */
    femu_plm_inject(qts, 1u << 14);
    g_assert_cmpint(femu_plm_aer_wait(&c, cid, 300), ==, -1);

    /* unmasked: the next new entry completes the AER */
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);
    femu_plm_inject(qts, 1u << 14);
    g_assert_cmphex(femu_plm_aer_wait(&c, cid, 2000), ==, 0x000b0402);
    g_assert_cmpuint(femu_plm_nument(&c, false, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * An entry that comes after the log 0Bh copy and before the read drops
 * the queued notice, with AEC bit 12 and ENEV bit 14. The race test
 * cannot reach this window on demand; x-plm-after-copy places the entry
 * there, as the FTL thread may:
 *
 *   Get Log 0Bh --> copy NUMENT 0 --> entry, notice queued --> drop
 *                                     --> notice queued again --> AEN
 *
 * The copy shows no entry, so the AEN must come, and the next log 0Bh
 * read must show the entry.
 */
void femu_test_plm_aen_after_copy(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint64_t gbuf = guest_alloc(alloc, 4096);
    NvmeCmd get = { 0 };
    uint8_t log[512];
    bool aen = false;
    bool logged = false;
    uint16_t log_cid;
    uint16_t aer;
    uint16_t got;
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_enable(&c, lbuf, 1u << 14);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 12,
                                             NULL)), ==, NVME_SUCCESS);
    aer = femu_aer(&c);
    qtest_qmp_assert_success(qts, "{'execute':'qom-set','arguments':{"
                             "'path':'/machine/peripheral/plmd',"
                             "'property':'x-plm-after-copy','value':%d}}",
                             1 << 14);

    /* the AEN may complete before or after the Get Log */
    get.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    get.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
    get.dptr.prp1 = cpu_to_le64(gbuf);
    get.cdw10 = cpu_to_le32(0x0b | 3u << 16);   /* 16 bytes, no RAE */
    qtest_memset(qts, gbuf, 0xa5, 16);
    log_cid = c.cid;
    femu_submit(&c, &c.admin, &get);
    while (!logged) {
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &got, &res)), ==,
                        NVME_SUCCESS);
        if (got == log_cid) {
            logged = true;
        } else {
            g_assert_cmpint(got, ==, aer);
            g_assert_cmphex(res, ==, 0x000b0402);
            aen = true;
        }
    }
    g_assert_cmpuint(qtest_readq(qts, gbuf), ==, 0);
    if (!aen) {
        g_assert_cmphex(femu_plm_aer_wait(&c, aer, 2000), ==, 0x000b0402);
    }
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 14);

    /* the hook fired once: a second read adds nothing */
    femu_plm_log0a(&c, false, lbuf, log);
    g_assert_cmpuint(femu_plm_nument(&c, false, lbuf), ==, 0);
    femu_disable(&c);
    guest_free(alloc, gbuf);
    guest_free(alloc, lbuf);
}

/*
 * A log 0Bh read without RAE races an MVEAT exit of the FTL thread, 64
 * times, with AEC bit 12 and ENEV bit 14. The read copies the entry,
 * then drops a queued notice. Each time, the host must learn of the new
 * entry from the log data or from the AEN:
 *
 *   I/O read 9 (DTWRT 8) --> FTL thread: entry, notice queued
 *   Get Log 0Bh ----------> copy NUMENT ... drop queued notice
 *   NUMENT 0 in the copy --> the AEN must still come
 *
 * The race is timing dependent, so one run may not reach it.
 */
void femu_test_plm_aen_race(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint64_t gbuf = guest_alloc(alloc, 4096);
    uint8_t log[512];
    int seen = 0;
    int sent = 0;
    uint16_t aer;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_enable(&c, lbuf, 1u << 14);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 12,
                                             NULL)), ==, NVME_SUCCESS);
    qtest_memset(qts, buf, 0x9d, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 4; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    aer = femu_aer(&c);
    for (int round = 0; round < 64; round++) {
        NvmeRwCmd rw = { 0 };
        NvmeCmd get = { 0 };
        uint16_t log_cid;
        uint16_t got;
        uint32_t res;
        uint64_t nument;
        bool aen = false;
        bool logged = false;
        int64_t r;

        /* clear ETYP and the entry, then a new DTWIN at its read limit */
        femu_plm_log0a(&c, false, lbuf, log);
        femu_plm_win(&c, lbuf, 1);
        for (int i = 0; i < 2; i++) {
            g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 4, buf, list)),
                            ==, NVME_SUCCESS);
        }
        rw.opcode = NVME_CMD_READ;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.nlb = cpu_to_le16(4096 / c.lba_size - 1);
        get.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
        get.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
        get.dptr.prp1 = cpu_to_le64(gbuf);
        get.cdw10 = cpu_to_le32(0x0b | 3u << 16);   /* 16 bytes, no RAE */
        qtest_memset(qts, gbuf, 0xa5, 16);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        log_cid = c.cid;
        femu_submit(&c, &c.admin, &get);
        g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                        NVME_SUCCESS);
        while (!logged) {
            g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.admin, &got,
                                                  &res)), ==, NVME_SUCCESS);
            if (got == log_cid) {
                logged = true;
            } else {
                g_assert_cmpint(got, ==, aer);
                g_assert_cmphex(res, ==, 0x000b0402);
                aen = true;
            }
        }
        nument = qtest_readq(qts, gbuf);
        if (!aen) {
            r = femu_plm_aer_wait(&c, aer, nument ? 200 : 2000);
            if (r >= 0) {
                g_assert_cmphex(r, ==, 0x000b0402);
                aen = true;
            }
        }
        g_assert_true(aen || nument);
        seen += nument != 0;
        sent += aen;
        if (aen) {
            /* the posted notice masks the type until a log 0Bh read */
            femu_plm_nument(&c, false, lbuf);
            aer = femu_aer(&c);
        }
    }
    g_test_message("64 rounds: the log showed the entry %d times, the AEN "
                   "came %d times", seen, sent);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, gbuf);
    guest_free(alloc, lbuf);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/*
 * Format NVM (@data "format") or Sanitize ("sanitize") in DTWIN, with
 * every ENEV bit and AEC bit 12 set (design D2):
 *
 *   DTWIN --Format or Sanitize--> NDWIN, ETYP 0, no 0Bh entry, no AEN
 *
 * The FTL then runs NDWIN work again. It catches a command that raises
 * DEAT, and one that leaves the set in DTWIN.
 */
void femu_test_plm_format(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    bool san = !strcmp(data, "sanitize");
    const char *id = san ? "plms" : "plmf";
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    int64_t v[FEMU_PLMF_N];
    uint8_t log[512];
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x0b, false, 0, 1u << 12,
                                             NULL)), ==, NVME_SUCCESS);
    femu_plm_enable(&c, lbuf, 0xc007);
    femu_plm_win(&c, lbuf, 1);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 16; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_ftl(qts, id, v);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 1);
    cid = femu_aer(&c);
    if (san) {
        g_assert_cmphex(femu_sanitize(&c, 0x2), ==, NVME_SUCCESS);
    } else {
        g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);
    femu_plm_ftl(qts, id, v);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 0);
    g_assert_cmpint(v[FEMU_PLMF_PREP], ==, 1);
    g_assert_cmpint(femu_plm_aer_wait(&c, cid, 300), ==, -1);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/*
 * A cache disable (Set Features 06h, WCE 0) drains the write buffer. The
 * host caused that drain, so a forced GC in it is a DEAT (design D2).
 * ENEV bit 15 is set; x-plm-dtwwt keeps the writes under DTWWT.
 *
 *   DTWIN, 8 pages buffered, many free lines --> WCE 0: no GC, DTWIN
 *   DTWIN, free lines at the high mark + 1, 40 pages buffered
 *     --> WCE 0: the drain forces GC --> NDWIN, ETYP DEAT, 0Bh entry
 *
 * It catches a drain that skips the excursion check.
 */
void femu_test_plm_vwc(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    int64_t v[FEMU_PLMF_N];
    uint8_t log[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmv", 1000000);
    femu_plm_enable(&c, lbuf, 1u << 15);
    femu_plm_win(&c, lbuf, 1);
    qtest_memset(qts, buf, 0x2e, FEMU_DATA_SIZE);
    for (int lpn = 0; lpn < 8; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);

    /* the cache is off: the fill programs each write */
    femu_plm_fill(&c, qts, "plmv", buf, 5);
    femu_plm_ftl(qts, "plmv", v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 5);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 1);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 1, NULL)),
                    ==, NVME_SUCCESS);
    for (int lpn = 0; lpn < 40; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_ftl(qts, "plmv", v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 5);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 1);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 1);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 1u << 15);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 1);
    femu_plm_log0a(&c, false, lbuf, log);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/*
 * Format NVM in DTWIN with 40 pages in the write buffer and the free
 * lines at the high mark + 1, as plm-vwc sets them up. There a cache
 * disable drains them and forces GC (DEAT). Format drops them instead:
 *
 *   DTWIN, 40 pages buffered, 5 free lines --> Format: NDWIN, ETYP 0,
 *     no 0Bh entry
 *
 * The Format drain runs only with power_loss, which plm refuses. So no
 * test can tell NDWIN before the drain from after it. This one catches
 * a Format that writes the buffer back in DTWIN.
 */
void femu_test_plm_format_buffer(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    int64_t v[FEMU_PLMF_N];
    uint8_t log[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_plm_dtwwt(qts, "plmb", 1000000);
    femu_plm_enable(&c, lbuf, 0xc007);
    femu_plm_win(&c, lbuf, 1);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 0, NULL)),
                    ==, NVME_SUCCESS);
    femu_plm_fill(&c, qts, "plmb", buf, 5);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, 0x06, false, 0, 1, NULL)),
                    ==, NVME_SUCCESS);
    for (int lpn = 0; lpn < 40; lpn++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        (uint64_t)lpn * 8, buf)), ==,
                        NVME_SUCCESS);
    }
    femu_plm_ftl(qts, "plmb", v);
    g_assert_cmpint(v[FEMU_PLMF_FREE], ==, 5);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 1);
    g_assert_cmphex(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
    femu_plm_log0a(&c, true, lbuf, log);
    g_assert_cmpuint(log[0], ==, 2);
    g_assert_cmphex(lduw_le_p(log + 2), ==, 0);
    g_assert_cmpuint(femu_plm_nument(&c, true, lbuf), ==, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/*
 * The held Set 14h DTWIN completes at its deadline (design 5.2), on a
 * device with plm_ndwin_min_ms 1000 and 1.5 s programs:
 *
 *   LPE=1 (NDWIN) --> 14h DTWIN: held; Get 14h answers NDWIN, and the
 *     FTL holds background work --> success after >= 1000 ms, DTWIN
 *   NDWIN, 1100 ms on --> a write books a 1.5 s program --> 14h DTWIN:
 *     success only when that program ends, about 1.5 s after the write
 *
 * It catches a hold that ignores NTWTML or the media end.
 */
void femu_test_plm_hold(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    uint64_t lbuf = guest_alloc(alloc, 4096);
    NvmeRwCmd rw = { 0 };
    int64_t t0;
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    t0 = g_get_monotonic_time();
    cid = femu_plm_hold_start(&c, lbuf);
    femu_plm_hold_check(&c, lbuf, "plmt", 2, 1, 0);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, 1000 * 1000);
    femu_plm_hold_check(&c, lbuf, "plmt", 1, 1, 0);

    /* NTWTML has passed: only the booked program holds the request */
    femu_plm_win(&c, lbuf, 2);
    g_usleep(1100 * 1000);
    qtest_memset(qts, buf, 0x4d, FEMU_DATA_SIZE);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(4096 / c.lba_size - 1);
    t0 = g_get_monotonic_time();
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_usleep(100 * 1000);
    cid = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 1, lbuf);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
    g_test_message("14h after the write: %" PRId64 " ms",
                   (g_get_monotonic_time() - t0) / 1000);
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, 1200 * 1000);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    NVME_SUCCESS);
    femu_plm_hold_check(&c, lbuf, "plmt", 1, 1, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
    guest_free(alloc, buf);
}

/*
 * CC.EN 1 to 0 while a Set 14h waits (plm_ndwin_min_ms 2000): no CQE of
 * it comes after the next enable, past its deadline, and the FTL holds
 * nothing. It catches a reset that leaves the timer or the hold.
 *
 * A normal shutdown with CC.EN still 1 runs the same teardown, but no
 * reset follows it. Past the deadline, no CQE of the held command comes
 * and the FTL holds nothing. It catches a shutdown that leaves the hold.
 */
void femu_test_plm_hold_reset(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    int64_t v[FEMU_PLMF_N];
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    femu_plm_hold_start(&c, lbuf);
    qpci_io_writel(c.pdev, c.bar, 0x14, FEMU_CC_ENABLE | FEMU_CC_SHN_NORMAL);
    g_assert_cmphex(femu_csts(&c), ==, NVME_CSTS_READY | (2 << 2));
    g_usleep(2500 * 1000);
    g_assert_false(femu_cq_ready(&c, &c.admin));
    femu_plm_ftl(femu->dev.bus->qts, "plmh", v);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 0);
    femu_disable(&c);

    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    femu_plm_hold_start(&c, lbuf);
    femu_disable(&c);

    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    g_usleep(2500 * 1000);
    g_assert_false(femu_cq_ready(&c, &c.admin));
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, lbuf, &res), ==,
                    NVME_INVALID_FIELD);
    femu_plm_ftl(femu->dev.bus->qts, "plmh", v);
    g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 0);
    g_assert_cmpint(v[FEMU_PLMF_PREP], ==, 0);
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * Abort (SQID 0) of the held Set 14h: its CQE comes first with Command
 * Abort Requested, then the Abort with Dword 0 bit 0 clear (performed).
 * The set stays in NDWIN, the FTL works again, and nothing posts at the
 * old deadline.
 */
void femu_test_plm_hold_abort(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint16_t cid;
    uint16_t acid;
    uint32_t res = 1;

    femu_enable(&c, &femu->dev, alloc);
    cid = femu_plm_hold_start(&c, lbuf);
    acid = femu_plm_send(&c, NVME_ADM_CMD_ABORT, 0, (uint32_t)cid << 16, 0,
                         0, 0);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_CMD_ABORT_REQ);
    g_assert_cmphex(femu_plm_next(&c, acid, &res), ==, NVME_SUCCESS);
    g_assert_cmpuint(res & 1, ==, 0);
    femu_plm_hold_check(&c, lbuf, "plmh", 2, 0, 1);
    g_usleep(2300 * 1000);
    g_assert_false(femu_cq_ready(&c, &c.admin));
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * Cancel is an I/O command on its own I/O queue (Base 2.3, 7.1), so it
 * cannot name an admin command. A Cancel that names the held CID on SQID
 * 0 fails, and the hold stays: the Set 14h completes at its deadline
 * with success, and the set enters DTWIN. (cancel=on refuses a
 * femu-subsys, which plm needs.)
 */
void femu_test_plm_hold_cancel(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    NvmeCmd cancel = { 0 };
    uint16_t cid;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    cid = femu_plm_hold_start(&c, lbuf);
    cancel.opcode = FEMU_IO_CANCEL;
    cancel.nsid = cpu_to_le32(1);
    cancel.cdw10 = cpu_to_le32((uint32_t)cid << 16);
    g_assert_cmphex(femu_io(&c, &cancel), !=, NVME_SUCCESS);
    g_assert_false(femu_cq_ready(&c, &c.admin));
    femu_plm_hold_check(&c, lbuf, "plmh", 2, 1, 0);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
    femu_plm_hold_check(&c, lbuf, "plmh", 1, 1, 0);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * A second Set 14h ends the held one with Command Sequence Error, whose
 * CQE comes first:
 *
 *   held DTWIN, then NDWIN --> 0Ch, then success; NDWIN, FTL works
 *   held DTWIN, then DTWIN --> 0Ch; the second is held, then success
 */
void femu_test_plm_hold_second(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint16_t cid;
    uint16_t cid2;
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    cid = femu_plm_hold_start(&c, lbuf);
    cid2 = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 2, 0);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_CMD_SEQ_ERROR);
    g_assert_cmphex(femu_plm_next(&c, cid2, NULL), ==, NVME_SUCCESS);
    femu_plm_hold_check(&c, lbuf, "plmh", 2, 0, 1);

    cid = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 1, 0);
    cid2 = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 1, 0);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_CMD_SEQ_ERROR);
    g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, lbuf, &res), ==,
                    NVME_SUCCESS);
    g_assert_cmpuint(res, ==, 2);
    g_assert_cmphex(femu_plm_next(&c, cid2, NULL), ==, NVME_SUCCESS);
    femu_plm_hold_check(&c, lbuf, "plmh", 1, 1, 0);
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * Set 13h while a Set 14h waits; its CQE comes first. @data "lpe0":
 * Invalid Field, as PLM is no longer enabled (5.2.26.1.13), and the set
 * is DISABLED. "lpe1": Command Sequence Error, and the set is in a new
 * NDWIN. Nothing posts at the old deadline.
 */
void femu_test_plm_hold_lpe(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    bool lpe = !strcmp(data, "lpe1");
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint8_t cfg[512];
    uint16_t cid;
    uint16_t cid13;
    uint32_t res;

    femu_enable(&c, &femu->dev, alloc);
    cid = femu_plm_hold_start(&c, lbuf);
    femu_plm_cfg(cfg, 0, 0, 0, 0);
    qtest_memwrite(c.pdev->bus->qts, lbuf, cfg, sizeof(cfg));
    cid13 = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x13, 1, lpe,
                          lbuf);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==,
                    lpe ? NVME_CMD_SEQ_ERROR : NVME_INVALID_FIELD);
    g_assert_cmphex(femu_plm_next(&c, cid13, NULL), ==, NVME_SUCCESS);
    if (lpe) {
        femu_plm_hold_check(&c, lbuf, "plmh", 2, 0, 1);
    } else {
        int64_t v[FEMU_PLMF_N];

        g_assert_cmphex(femu_plm_get(&c, 0x14, 0, 0, 1, lbuf, &res), ==,
                        NVME_INVALID_FIELD);
        femu_plm_ftl(c.pdev->bus->qts, "plmh", v);
        g_assert_cmpint(v[FEMU_PLMF_HOLD], ==, 0);
        g_assert_cmpint(v[FEMU_PLMF_PREP], ==, 0);
    }
    g_usleep(2300 * 1000);
    g_assert_false(femu_cq_ready(&c, &c.admin));
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * Format NVM (@data "format") or Sanitize ("sanitize") while a Set 14h
 * waits: the held CQE comes first with Command Sequence Error, then the
 * command succeeds. The set is in NDWIN and the FTL works again.
 */
void femu_test_plm_hold_format(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    bool san = !strcmp(data, "sanitize");
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint16_t cid;
    uint16_t fcid;

    femu_enable(&c, &femu->dev, alloc);
    cid = femu_plm_hold_start(&c, lbuf);
    if (san) {
        fcid = femu_plm_send(&c, FEMU_ADM_SANITIZE, 0, 0x2, 0, 0, 0);
    } else {
        fcid = femu_plm_send(&c, NVME_ADM_CMD_FORMAT_NVM, 1, 0, 0, 0, 0);
    }
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_CMD_SEQ_ERROR);
    g_assert_cmphex(femu_plm_next(&c, fcid, NULL), ==, NVME_SUCCESS);
    femu_plm_hold_check(&c, lbuf, "plmh", 2, 0, 1);
    g_usleep(2300 * 1000);
    g_assert_false(femu_cq_ready(&c, &c.admin));
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/* admin CQ slot @k past the head holds a new CQE */
static bool femu_plm_slot_ready(FemuCtrlState *c, uint16_t k)
{
    uint16_t size = c->acq_entries ? c->acq_entries : FEMU_QSIZE;
    uint16_t slot = (c->admin.cq_head + k) % size;
    uint8_t phase = c->admin.phase ^ (slot < c->admin.cq_head);
    NvmeCqe cqe;

    qtest_memread(c->pdev->bus->qts, c->admin.cq_addr + slot * sizeof(cqe),
                  &cqe, sizeof(cqe));
    return (le16_to_cpu(cqe.status) & 1) == phase;
}

/*
 * A held Set 14h with an admin CQ of two entries, which holds one CQE.
 * The two-slot fetch rule does not apply, so commands still run:
 *
 *   "abort": Abort of the held CID --> the Abort's CQE, then 07h; NDWIN
 *   "seq":   a second 14h --> 0Ch, nothing changes; the held 14h
 *            completes at its deadline with success, DTWIN
 *   "full":  a Get 14h fills the CQ past the deadline --> no held CQE;
 *            the host takes the Get --> the timer posts the 14h, DTWIN
 *
 * It catches a rule that never fetches with a size-2 CQ, and a held CQE
 * written into a full CQ.
 */
void femu_test_plm_hold_small(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { .acq_entries = 2 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint16_t cid;
    uint16_t ncid;
    uint32_t res = 1;

    femu_enable(&c, &femu->dev, alloc);
    cid = femu_plm_hold_start(&c, lbuf);
    if (!strcmp(data, "abort")) {
        ncid = femu_plm_send(&c, NVME_ADM_CMD_ABORT, 0, (uint32_t)cid << 16,
                             0, 0, 0);
        g_assert_cmphex(femu_plm_next(&c, ncid, &res), ==, NVME_SUCCESS);
        g_assert_cmpuint(res & 1, ==, 0);
        g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==,
                        NVME_CMD_ABORT_REQ);
        femu_plm_hold_check(&c, lbuf, "plmh", 2, 0, 1);
    } else if (!strcmp(data, "seq")) {
        ncid = femu_plm_send(&c, NVME_ADM_CMD_SET_FEATURES, 0, 0x14, 1, 2,
                             0);
        g_assert_cmphex(femu_plm_next(&c, ncid, NULL), ==,
                        NVME_CMD_SEQ_ERROR);
        femu_plm_hold_check(&c, lbuf, "plmh", 2, 1, 0);
        g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
        femu_plm_hold_check(&c, lbuf, "plmh", 1, 1, 0);
    } else {
        ncid = femu_plm_send(&c, NVME_ADM_CMD_GET_FEATURES, 0, 0x14, 1, 0,
                             lbuf);
        g_usleep(2300 * 1000);
        g_assert_true(femu_plm_slot_ready(&c, 0));
        g_assert_false(femu_plm_slot_ready(&c, 1));
        g_assert_cmphex(femu_plm_next(&c, ncid, &res), ==, NVME_SUCCESS);
        g_assert_cmpuint(res, ==, 2);
        g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_SUCCESS);
        femu_plm_hold_check(&c, lbuf, "plmh", 1, 1, 0);
    }
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * A held Set 14h with an admin CQ of four entries and one free slot:
 *
 *   two Get 14h CQEs not taken, then an Abort of the held CID
 *     --> the Abort waits in the SQ: no third CQE
 *   the host takes one --> 07h, then the Abort's CQE
 *
 * It catches the fetch of a dropping command without room for two.
 */
void femu_test_plm_hold_room(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { .acq_entries = 4 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    uint16_t cid;
    uint16_t g1;
    uint16_t g2;
    uint16_t acid;
    uint32_t res = 1;

    femu_enable(&c, &femu->dev, alloc);
    cid = femu_plm_hold_start(&c, lbuf);
    g1 = femu_plm_send(&c, NVME_ADM_CMD_GET_FEATURES, 0, 0x14, 1, 0, lbuf);
    g2 = femu_plm_send(&c, NVME_ADM_CMD_GET_FEATURES, 0, 0x14, 1, 0, lbuf);
    acid = femu_plm_send(&c, NVME_ADM_CMD_ABORT, 0, (uint32_t)cid << 16, 0,
                         0, 0);
    g_usleep(200 * 1000);
    g_assert_true(femu_plm_slot_ready(&c, 0));
    g_assert_true(femu_plm_slot_ready(&c, 1));
    g_assert_false(femu_plm_slot_ready(&c, 2));
    g_assert_cmphex(femu_plm_next(&c, g1, NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_next(&c, g2, NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(femu_plm_next(&c, cid, NULL), ==, NVME_CMD_ABORT_REQ);
    g_assert_cmphex(femu_plm_next(&c, acid, &res), ==, NVME_SUCCESS);
    g_assert_cmpuint(res & 1, ==, 0);
    femu_plm_hold_check(&c, lbuf, "plmh", 2, 0, 1);
    femu_disable(&c);
    guest_free(alloc, lbuf);
}

/*
 * Unplug a plm controller while its Set 14h waits. The teardown drops
 * the hold and frees its timer. Without a sanitizer build this proves
 * liveness only: QEMU still answers past the deadline. The sanitizer
 * run of the qtests checks that the timer does not leak.
 */
void femu_test_plm_hold_unplug(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t lbuf = guest_alloc(alloc, 4096);
    QPCIDevice *pdev;

    femu_rrl_add(qts, "'id':'plmu','addr':'5','plm':true,'femu_mode':1,"
                 "'rrl':true,'subsys':'plmsub-r','plm_ndwin_ms':3000,"
                 "'plm_ndwin_min_ms':2000," FEMU_RRL_GEO, NULL);
    pdev = qpci_device_find(femu->dev.bus, QPCI_DEVFN(5, 0));
    g_assert_nonnull(pdev);
    femu_enable(&c, pdev, alloc);
    femu_plm_hold_start(&c, lbuf);
    qpci_unplug_acpi_device_test(qts, "plmu", 5);
    g_usleep(2500 * 1000);
    qtest_qmp_assert_success(qts, "{'execute':'query-status'}");
    g_free(pdev);
    guest_free(alloc, lbuf);
    qos_invalidate_command_line();
}
