/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Dual-build unit tests for decoupled Tier-2 BBSSD, FDP, and ZNS engines.
 */

#include "qemu/osdep.h"
#include <unistd.h>
#ifdef __linux__
#include <fcntl.h>
#include <sys/stat.h>
#include "hw/femu/femu-file-lock.h"
#endif
#include "hw/femu/inc/femu-model.h"

static void reject_geometry(FemuBlockConfig *cfg, const char *reason)
{
    char *err = NULL;

    g_assert_null(ftl_engine_create(cfg, &err));
    g_assert_nonnull(err);
    g_assert_nonnull(strstr(err, reason));
    free(err);
}

static void test_geometry_bounds(void)
{
    FemuBlockConfig cfg;

    femu_block_config_default(&cfg);
    cfg.nchs = 4097;
    reject_geometry(&cfg, "nchs");
    cfg.nchs = 4096;
    cfg.luns_per_ch = 128;
    cfg.pgs_per_blk = 1024;
    reject_geometry(&cfg, "a line has");
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 4096;
    reject_geometry(&cfg, "blocks");
    femu_block_config_default(&cfg);
    cfg.secsz = INT32_MAX;
    reject_geometry(&cfg, "a page has");
    cfg.secsz = -1;
    reject_geometry(&cfg, "secsz");
    cfg.secsz = 512;
    cfg.devsz_mb = (UINT64_C(1) << 44) + 1;
    reject_geometry(&cfg, "devsz_mb");
}

static void test_bbssd_write_read_gc(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *e1;
    FemuBlockEngine *e2;
    FtlEngineStats s1;
    FtlEngineStats s2;
    char *err = NULL;

    femu_block_config_default(&cfg);
    cfg.devsz_mb = 3;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pls_per_lun = 1;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 20;
    cfg.gc_thres_pcent = 70;
    cfg.gc_thres_pcent_high = 85;
    cfg.dep_mode = FEMU_DEP_DETAILED;

    e1 = ftl_engine_create(&cfg, &err);
    g_assert_null(err);
    g_assert_nonnull(e1);
    e2 = ftl_engine_create(&cfg, &err);
    g_assert_null(err);
    g_assert_nonnull(e2);

    /* Overwrite logical space pseudo-randomly to force GC page copies. */
    uint64_t rng = 0x123456789abcdef0ULL;
    for (uint64_t step = 0; step < 2400; step++) {
        uint64_t lpn;

        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        lpn = (rng >> 32) % 768ULL;
        FemuIssue issue = {
            .id = step + 1,
            .arrival_ns = step * 10000ULL,
            .sequence = step + 1,
            .domain_id = 1,
        };
        FtlIo wio = {
            .op = FTL_OP_WRITE,
            .nsid = 1,
            .slba = lpn * 8ULL,
            .nlb = 8,
        };
        FtlResult r1 = ftl_submit(e1, &issue, &wio);
        FtlResult r2 = ftl_submit(e2, &issue, &wio);

        g_assert_cmpuint(r1.status, ==, FEMU_MODEL_OK);
        g_assert_cmpuint(r1.completion_ns, ==, r2.completion_ns);
        g_assert_cmpuint(r1.latency_ns, ==, r2.latency_ns);
        g_assert_true(r1.causes_valid);
        {
            uint64_t sum = r1.causes.residual_ns;

            for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
                sum += r1.causes.ns[c];
            }
            g_assert_cmpuint(sum, ==, r1.causes.model_ns);
        }
    }

    for (uint64_t i = 0; i < 48; i++) {
        FemuIssue issue = {
            .id = 5000 + i,
            .arrival_ns = 30000000ULL + i * 5000ULL,
            .sequence = 5000 + i,
            .domain_id = 1,
        };
        FtlIo rio = {
            .op = FTL_OP_READ,
            .nsid = 1,
            .slba = (i * 12ULL) * 8ULL,
            .nlb = 8,
        };
        FtlResult r1 = ftl_submit(e1, &issue, &rio);
        FtlResult r2 = ftl_submit(e2, &issue, &rio);

        g_assert_cmpuint(r1.status, ==, FEMU_MODEL_OK);
        g_assert_cmpuint(r1.completion_ns, ==, r2.completion_ns);
    }

    ftl_engine_stats(e1, &s1);
    ftl_engine_stats(e2, &s2);
    g_assert_cmpuint(s1.total_erases, >, 0);
    g_assert_cmpuint(s1.gc_write_pages, >, 0);
    g_assert_cmpuint(s1.waf_x1000, >, 1000);
    g_assert_true(s1.victim_digest != 0);
    g_assert_true(s1.victim_digest == s2.victim_digest);
    g_assert_true(ftl_engine_check_invariants(e1, &err));
    g_assert_null(err);
    g_assert_true(ftl_engine_check_invariants(e2, &err));
    g_assert_null(err);

    ftl_engine_destroy(e1);
    ftl_engine_destroy(e2);
}

static void test_discard_buffered_sectors(void)
{
    FemuBlockConfig cfg;
    FemuIssue issue = { .id = 1, .arrival_ns = 1000 };
    uint8_t data[8192], readback[8192];
    FtlIo io = {
        .op = FTL_OP_WRITE, .nsid = 1, .nlb = 16,
        .flags = FTL_IO_F_FUA, .write_buf = data,
    };
    FtlDiscardRange ranges[] = {
        { .slba = 7, .nlb = 2 }, { .slba = 2047, .nlb = 2 },
    };
    FemuBlockEngine *eng;

    femu_block_config_default(&cfg);
    cfg.devsz_mb = 1;
    cfg.nchs = cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = cfg.blks_per_pl = 16;
    cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    cfg.buffer_size = 8;
    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);
    memset(data, 0x55, sizeof(data));
    g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==, FEMU_MODEL_OK);
    issue.arrival_ns += 1000000;
    memset(data, 0xaa, sizeof(data));
    io.flags = 0;
    g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==, FEMU_MODEL_OK);

    /* A bad trailing range must leave both buffered pages untouched. */
    io.op = FTL_OP_READ;
    io.read_buf = readback;
    io.write_buf = NULL;
    g_assert_cmpuint(ftl_discard(eng, &issue, 1, ranges, 2).status, ==,
                     FEMU_MODEL_ERR_LBA_RANGE);
    g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));

    /* Trim across the page boundary, including both durable preimages. */
    g_assert_cmpuint(ftl_discard(eng, &issue, 1, ranges, 1).status, ==,
                     FEMU_MODEL_OK);
    memset(data + 7 * 512, 0, 1024);
    g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));
    g_assert_true(ftl_power_cut(eng, issue.arrival_ns + 1000000));
    issue.arrival_ns += 2000000;
    memset(data, 0x55, sizeof(data));
    memset(data + 7 * 512, 0, 1024);
    g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));
    g_assert_true(ftl_engine_check_invariants(eng, NULL));
    ftl_engine_destroy(eng);
}

static void test_unconfirmed_group_loss(void)
{
    FemuBlockConfig cfg;
    FemuIssue issue = { .id = 1, .arrival_ns = 1000 };
    uint8_t data[4096], readback[4096];
    FtlIo io = {
        .op = FTL_OP_WRITE, .nsid = 1, .nlb = 8, .write_buf = data,
    };
    FemuBlockEngine *eng;
    FtlEngineStats stats;

    femu_block_config_default(&cfg);
    cfg.devsz_mb = 1;
    cfg.nchs = cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = cfg.blks_per_pl = 16;
    cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    cfg.prog_mode = 3;
    cfg.cell_pages = 3;
    cfg.oneshot_prog_ns = 900000;
    cfg.oneshot_latch_ns = 25000;
    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);
    /* One confirmed group, then two unconfirmed writes to the same LPN. */
    for (int i = 0; i < 5; i++) {
        FtlResult res;

        memset(data, i + 1, sizeof(data));
        io.slba = MIN(i, 3) * 8;
        res = ftl_submit(eng, &issue, &io);
        g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
        issue.arrival_ns = res.completion_ns;
        issue.id++;
    }
    ftl_engine_stats(eng, &stats);
    g_assert_cmpuint(stats.oneshot_groups, ==, 1);
    g_assert_cmpuint(stats.oneshot_pending, ==, 2);
    g_assert_true(ftl_power_cut(eng, issue.arrival_ns));
    ftl_engine_stats(eng, &stats);
    g_assert_cmpuint(stats.oneshot_cut_lost, ==, 1);
    g_assert_cmpuint(stats.oneshot_pending, ==, 0);
    io.op = FTL_OP_READ;
    io.write_buf = NULL;
    io.read_buf = readback;
    for (int i = 0; i < 4; i++) {
        io.slba = i * 8;
        memset(data, i == 3 ? 0 : i + 1, sizeof(data));
        g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==,
                         FEMU_MODEL_OK);
        g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));
    }
    g_assert_true(ftl_engine_check_invariants(eng, NULL));
    ftl_engine_destroy(eng);
}

static void test_failed_fua(void)
{
    FemuBlockConfig cfg;
    FemuIssue issue = { .id = 1, .arrival_ns = 1000 };
    uint8_t data[4096], readback[4096];
    FtlIo io = {
        .op = FTL_OP_WRITE, .nsid = 1, .nlb = 8,
        .flags = FTL_IO_F_FUA, .write_buf = data,
    };
    FemuBlockEngine *eng;
    FtlEngineStats stats;
    FtlResult res;

    /* Use the entire raw medium so there is no spare page for an update. */
    femu_block_config_default(&cfg);
    cfg.devsz_mb = 1;
    cfg.nchs = cfg.luns_per_ch = 1;
    cfg.pgs_per_blk = cfg.blks_per_pl = 16;
    cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    cfg.buffer_size = 8;
    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);
    memset(data, 0x55, sizeof(data));
    for (int i = 0; i < 256; i++) {
        io.slba = i * 8;
        res = ftl_submit(eng, &issue, &io);
        g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
        issue.arrival_ns = res.completion_ns;
        issue.id++;
    }
    io.slba = 0;
    io.flags = 0;
    memset(data, 0xaa, sizeof(data));
    g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==, FEMU_MODEL_OK);
    io.flags = FTL_IO_F_FUA;
    memset(data, 0xcc, sizeof(data));
    res = ftl_submit(eng, &issue, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_CAP_EXCEEDED);
    g_assert_cmpuint(res.durable_ns, ==, UINT64_MAX);
    ftl_engine_stats(eng, &stats);
    g_assert_cmpuint(stats.host_write_pages, ==, 257);
    g_assert_cmpuint(stats.nand_write_pages, ==, 256);
    io.op = FTL_OP_READ;
    io.flags = 0;
    io.read_buf = readback;
    io.write_buf = NULL;
    memset(data, 0xaa, sizeof(data));
    g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));
    g_assert_true(ftl_power_cut(eng, issue.arrival_ns + 1000000));
    issue.arrival_ns += 2000000;
    memset(data, 0x55, sizeof(data));
    g_assert_cmpuint(ftl_submit(eng, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));
    g_assert_true(ftl_engine_check_invariants(eng, NULL));
    ftl_engine_destroy(eng);
}

/* A failed second page must preserve the first page's durability semantics. */
static void test_partial_write_failure(void)
{
    for (int mode = 0; mode < 3; mode++) {
        bool buffered = mode == 1;
        unsigned fill = buffered ? 256 : 255;
        FemuBlockConfig cfg;
        FemuIssue issue = { .id = 1, .arrival_ns = 1000 };
        uint8_t data[8192], readback[8192];
        FtlIo write = {
            .op = FTL_OP_WRITE, .nsid = 1, .nlb = 8,
            .flags = FTL_IO_F_FUA, .write_buf = data,
        };
        FtlIo read = {
            .op = FTL_OP_READ, .nsid = 1, .nlb = 16, .read_buf = readback,
        };
        FemuBlockEngine *eng;
        FtlEngineStats stats;
        FtlResult result;

        /* Leave room for exactly one page in NAND or the write buffer. */
        femu_block_config_default(&cfg);
        cfg.devsz_mb = 1;
        cfg.nchs = cfg.luns_per_ch = 1;
        cfg.pgs_per_blk = cfg.blks_per_pl = 16;
        cfg.payload_mode = FEMU_PAYLOAD_BYTES;
        cfg.buffer_size = mode == 0 ? 0 : 1;
        eng = ftl_engine_create(&cfg, NULL);
        g_assert_nonnull(eng);
        memset(data, 0x55, sizeof(data));
        for (unsigned i = 0; i < fill; i++) {
            write.slba = i * 8;
            result = ftl_submit(eng, &issue, &write);
            g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
            issue.arrival_ns = result.completion_ns;
            issue.id++;
        }

        write.slba = 0;
        write.nlb = 16;
        write.flags = mode == 2 ? FTL_IO_F_FUA : 0;
        memset(data, 0xaa, sizeof(data));
        result = ftl_submit(eng, &issue, &write);
        g_assert_cmpuint(result.status, ==, FEMU_MODEL_ERR_CAP_EXCEEDED);
        ftl_engine_stats(eng, &stats);
        g_assert_cmpuint(stats.host_write_pages, ==, fill + 1);
        memset(data + 4096, 0x55, 4096);
        for (int pass = 0; pass < 2; pass++) {
            issue.arrival_ns += 10000000;
            issue.id++;
            if (pass) {
                g_assert_true(ftl_power_cut(eng, issue.arrival_ns));
                if (buffered) {
                    memset(data, 0x55, 4096);
                }
            }
            memset(readback, 0, sizeof(readback));
            result = ftl_submit(eng, &issue, &read);
            g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
            g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));
            g_assert_true(ftl_engine_check_invariants(eng, NULL));
        }
        ftl_engine_destroy(eng);
    }
}

static void test_bbssd_buffer_admission(void)
{
    FemuBlockConfig cfg;
    FemuIssue issue = { .id = 1, .arrival_ns = 1000 };
    FtlIo write = { .op = FTL_OP_WRITE, .nsid = 1, .nlb = 8 };
    FemuBlockEngine *eng;
    FtlResult result;

    femu_block_config_default(&cfg);
    cfg.buffer_size = 4;
    cfg.buffer_thres_pcent = 50;
    cfg.dram_hit_ns = 500;
    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);

    /* Fill both available slots, then trigger a two-page drain. */
    for (unsigned i = 0; i < 4; i++) {
        write.slba = i * write.nlb;
        result = ftl_submit(eng, &issue, &write);
        g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
        if (i < 2) {
            g_assert_cmpuint(result.latency_ns, ==, cfg.dram_hit_ns);
        } else {
            /* Both admissions wait for release, including the next SQE. */
            g_assert_cmpuint(result.latency_ns, ==,
                             cfg.dram_hit_ns + cfg.pg_wr_lat);
        }
        issue.id++;
    }
    ftl_engine_destroy(eng);
}

static void test_bbssd_overlapping_writes(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *eng;
    FemuIssue issue = { .id = 1, .arrival_ns = 1000 };
    uint8_t data[4096] = { 0x5a }, readback[4096];
    FtlIo write = {
        .op = FTL_OP_WRITE, .nsid = 1, .nlb = 8, .write_buf = data,
    };
    FtlIo read = {
        .op = FTL_OP_READ, .nsid = 1, .nlb = 8, .read_buf = readback,
    };
    FtlResult first, second, result;
    uint64_t latest = 0;

    femu_block_config_default(&cfg);
    cfg.devsz_mb = 2;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 16;
    cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    cfg.buffer_size = 0;
    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);

    /* Five simultaneous writes revisit the first of four dies. */
    for (unsigned i = 0; i < 5; i++) {
        write.slba = i * write.nlb;
        result = ftl_submit(eng, &issue, &write);
        g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
        latest = MAX(latest, result.completion_ns);
        issue.id++;
    }
    result = ftl_flush(eng, &issue, 1);
    g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(result.durable_ns, >=, latest);
    g_assert_cmpuint(result.latency_ns, >=, 2ULL * cfg.pg_wr_lat);
    ftl_engine_destroy(eng);

    cfg.buffer_size = 16;
    cfg.dram_hit_ns = 500;
    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);
    write.slba = 0;
    issue.id++;
    first = ftl_submit(eng, &issue, &write);
    g_assert_cmpuint(first.status, ==, FEMU_MODEL_OK);
    data[0] = 0xa5;
    issue.id++;
    second = ftl_submit(eng, &issue, &write);
    g_assert_cmpuint(second.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(second.visible_ns, >=, first.visible_ns + cfg.dram_hit_ns);
    issue.id++;
    result = ftl_submit(eng, &issue, &read);
    g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(result.visible_ns, >=,
                     second.visible_ns + cfg.dram_hit_ns);
    g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));

    /* FUA supersedes the buffered page. Only its successor is volatile. */
    write.flags = FTL_IO_F_FUA;
    data[0] = 0x3c;
    issue.id++;
    result = ftl_submit(eng, &issue, &write);
    g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(result.durable_ns, ==, result.completion_ns);
    g_assert_cmpuint(result.durable_ns, >=, second.visible_ns + cfg.pg_wr_lat);
    issue.arrival_ns = result.completion_ns;
    issue.id++;
    write.flags = 0;
    data[0] = 0xff;
    result = ftl_submit(eng, &issue, &write);
    g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(result.durable_ns, ==, UINT64_MAX);
    issue.arrival_ns = result.completion_ns;
    g_assert_true(ftl_power_cut(eng, issue.arrival_ns));
    issue.id++;
    result = ftl_submit(eng, &issue, &read);
    g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
    data[0] = 0x3c;
    g_assert_cmpmem(readback, sizeof(readback), data, sizeof(data));
    g_assert_true(ftl_engine_check_invariants(eng, NULL));
    ftl_engine_destroy(eng);
}

static void test_bbssd_payload_buffer_and_power_cut(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *meta_eng;
    FemuBlockEngine *byte_eng;
    uint8_t buf_a[4096];
    uint8_t buf_b[4096];
    uint8_t rd[4096];
    FemuIssue iss;
    FtlIo io;
    FtlResult res;

    memset(buf_a, 0x5a, sizeof(buf_a));
    memset(buf_b, 0xa5, sizeof(buf_b));
    memset(rd, 0, sizeof(rd));

    /* Metadata-only mode explicitly refuses Compare. */
    femu_block_config_default(&cfg);
    cfg.devsz_mb = 2;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 16;
    cfg.payload_mode = FEMU_PAYLOAD_METADATA_ONLY;
    meta_eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(meta_eng);

    memset(&iss, 0, sizeof(iss));
    iss.id = 1;
    iss.arrival_ns = 1000;
    memset(&io, 0, sizeof(io));
    io.op = FTL_OP_COMPARE;
    io.nsid = 1;
    io.slba = 0;
    io.nlb = 8;
    io.write_buf = buf_a;
    res = ftl_submit(meta_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_UNSUPPORTED);
    io.op = FTL_OP_READ;
    io.write_buf = NULL;
    io.read_buf = rd;
    res = ftl_submit(meta_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_UNSUPPORTED);
    io.read_buf = NULL;
    res = ftl_submit(meta_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
    ftl_engine_destroy(meta_eng);

    /* Byte-payload mode with write buffer + Flush + power cut rollback. */
    cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    cfg.buffer_size = 16;
    cfg.dram_hit_ns = 500;
    byte_eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(byte_eng);

    /* Write pattern A and Flush to make it durable on media. */
    iss.id = 10;
    iss.arrival_ns = 2000;
    io.op = FTL_OP_WRITE;
    io.write_buf = buf_a;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(res.durable_ns, ==, UINT64_MAX);

    iss.id = 11;
    iss.arrival_ns = 5000;
    res = ftl_flush(byte_eng, &iss, 1);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(res.latency_ns, >=, (uint64_t)cfg.pg_wr_lat);

    /* Overwrite with pattern B into volatile write buffer (no Flush). */
    iss.id = 12;
    iss.arrival_ns = 300000;
    io.op = FTL_OP_WRITE;
    io.write_buf = buf_b;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);

    /* Before power cut, Compare against B passes and A miscompares. */
    iss.id = 13;
    iss.arrival_ns = 301000;
    io.op = FTL_OP_COMPARE;
    io.write_buf = buf_b;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(res.latency_ns, ==, 500);

    /* Simulate sudden power cut: buffered B rolls back to durable A. */
    g_assert_true(ftl_power_cut(byte_eng, 302000));

    iss.id = 14;
    iss.arrival_ns = 303000;
    io.op = FTL_OP_READ;
    io.read_buf = rd;
    io.write_buf = NULL;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
    g_assert_cmpmem(rd, sizeof(rd), buf_a, sizeof(buf_a));

    io.op = FTL_OP_COMPARE;
    io.write_buf = buf_b;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_COMPARE_MISCOMPARE);

    io.write_buf = NULL;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_UNSUPPORTED);
    io.op = (FtlOp)99;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_UNSUPPORTED);

    char before[65], after[65];
    ftl_engine_mapping_digest(byte_eng, 1, before);
    io.op = FTL_OP_WRITE_ZEROES;
    io.flags = FTL_IO_F_FUA;
    io.slba = 1;
    io.nlb = 1;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
    ftl_engine_mapping_digest(byte_eng, 1, after);
    g_assert_cmpstr(before, !=, after);
    io.op = FTL_OP_READ;
    io.slba = 0;
    io.nlb = 8;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
    memset(buf_a + 512, 0, 512);
    g_assert_cmpmem(rd, sizeof(rd), buf_a, sizeof(buf_a));

    io.op = FTL_OP_WRITE;
    io.flags = 0;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_UNSUPPORTED);
    io.flags = FTL_IO_F_TIMING_ONLY;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
    io.op = FTL_OP_COMPARE;
    io.write_buf = buf_a;
    res = ftl_submit(byte_eng, &iss, &io);
    g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_UNSUPPORTED);
    ftl_engine_destroy(byte_eng);
}

#ifdef __linux__
static void test_checkpoint_contention(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *eng;
    FtlEngineStats stats;
    FemuIssue issue = { .id = 1 };
    FtlIo write_io = { .op = FTL_OP_WRITE, .nsid = 1, .nlb = 8 };
    g_autofree char *dir = g_dir_make_tmp("femu-lock-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "image", NULL);
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    int image_fd, lock_fd;

    g_assert_nonnull(dir);
    femu_block_config_default(&cfg);
    cfg.devsz_mb = 2;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 16;
    cfg.buffer_size = 16;
    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);
    g_assert_cmpuint(ftl_submit(eng, &issue, &write_io).status, ==,
                     FEMU_MODEL_OK);
    image_fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    lock_fd = open(lock, O_RDWR | O_CREAT | O_EXCL, 0600);
    g_assert_cmpint(image_fd, >=, 0);
    g_assert_cmpint(lock_fd, >=, 0);
    g_assert_cmpint(flock(lock_fd, LOCK_EX | LOCK_NB), ==, 0);
    g_assert_false(ftl_engine_save(eng, path, NULL));
    g_assert_cmpint(flock(lock_fd, LOCK_SH | LOCK_NB), ==, 0);
    g_assert_false(ftl_engine_save_checked(eng, path, NULL));
    close(lock_fd);
    if (persist_local_fs(image_fd)) {
        g_assert_cmpint(flock(image_fd, LOCK_SH | LOCK_NB), ==, 0);
        g_assert_false(ftl_engine_save(eng, path, NULL));
    }
    close(image_fd);
    ftl_engine_stats(eng, &stats);
    g_assert_cmpuint(stats.nand_write_pages, ==, 0);
    g_assert_true(ftl_engine_save_checked(eng, path, NULL));
    ftl_engine_stats(eng, &stats);
    g_assert_cmpuint(stats.nand_write_pages, ==, 1);
    g_assert_true(ftl_engine_load_checked(eng, path, NULL));
    ftl_engine_destroy(eng);
    unlink(path);
    unlink(lock);
    rmdir(dir);
}
#endif

/*
 * A rejected restore must keep the destination buffer and its undo copy.
 * A successful one replaces both, including on an already used engine.
 */
static void test_checkpoint_replace(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *source, *used, *fresh;
    FemuIssue issue = { .id = 1, .arrival_ns = 1000 };
    uint8_t bytes[4096];
    FtlIo io = { .op = FTL_OP_WRITE, .nsid = 1, .nlb = 8, .write_buf = bytes };
    FtlEngineStats expected, actual;
    g_autofree char *dir = g_dir_make_tmp("femu-restore-XXXXXX", NULL);
    g_autofree char *path = g_build_filename(dir, "checkpoint", NULL);
    g_autofree char *lock = g_strconcat(path, ".lock", NULL);
    g_autofree char *bad = g_build_filename(dir, "truncated", NULL);

    g_assert_nonnull(dir);
    femu_block_config_default(&cfg);
    cfg.devsz_mb = 3;
    cfg.nchs = cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 20;
    cfg.payload_mode = FEMU_PAYLOAD_BYTES;
    cfg.buffer_size = 8;
    cfg.prog_mode = 3;
    cfg.cell_pages = 3;
    cfg.oneshot_prog_ns = 900000;
    cfg.oneshot_latch_ns = 25000;
    source = ftl_engine_create(&cfg, NULL);
    used = ftl_engine_create(&cfg, NULL);
    fresh = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(source);
    g_assert_nonnull(used);
    g_assert_nonnull(fresh);

    memset(bytes, 0x31, sizeof(bytes));
    g_assert_cmpuint(ftl_submit(source, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_true(ftl_engine_save_checked(source, path, NULL));
    ftl_engine_stats(source, &expected);
    g_assert_cmpuint(expected.oneshot_seals, ==, 1);
    g_assert_cmpuint(expected.oneshot_pending, ==, 0);

    memset(bytes, 0x42, sizeof(bytes));
    g_assert_cmpuint(ftl_submit(used, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_true(g_file_set_contents(bad, "short", 5, NULL));
    g_assert_false(ftl_engine_load_checked(used, bad, NULL));
    io.op = FTL_OP_COMPARE;
    g_assert_cmpuint(ftl_submit(used, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_true(ftl_power_cut(used, 2000000));
    memset(bytes, 0, sizeof(bytes));
    g_assert_cmpuint(ftl_submit(used, &issue, &io).status, ==, FEMU_MODEL_OK);

    io.op = FTL_OP_WRITE;
    issue.arrival_ns = 3000000;
    g_assert_cmpuint(ftl_submit(used, &issue, &io).status, ==, FEMU_MODEL_OK);
    g_assert_true(ftl_engine_load_checked(used, path, NULL));
    g_assert_true(ftl_engine_load_checked(fresh, path, NULL));
    memset(bytes, 0x31, sizeof(bytes));
    io.op = FTL_OP_COMPARE;
    issue.arrival_ns = 5000000;
    g_assert_true(ftl_power_cut(used, issue.arrival_ns));
    g_assert_true(ftl_power_cut(fresh, issue.arrival_ns));
    FtlResult a = ftl_submit(used, &issue, &io);
    FtlResult b = ftl_submit(fresh, &issue, &io);

    g_assert_cmpuint(a.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(b.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(a.completion_ns, ==, b.completion_ns);
    ftl_engine_stats(used, &actual);
    g_assert_cmpuint(actual.oneshot_seals, ==, expected.oneshot_seals);
    g_assert_cmpuint(actual.host_write_pages, ==, expected.host_write_pages);
    ftl_engine_destroy(source);
    ftl_engine_destroy(used);
    ftl_engine_destroy(fresh);
    unlink(path);
    unlink(bad);
#ifdef __linux__
    unlink(lock);
#endif
    rmdir(dir);
}

static void test_bbssd_checkpoint_continuation(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *ref;
    FemuBlockEngine *saved;
    FemuBlockEngine *loaded;
    FtlEngineStats s_ref;
    FtlEngineStats s_load;
    char tmpl[] = "/tmp/femu-eng-ckpt-XXXXXX";
    int fd;

    fd = mkstemp(tmpl);
    g_assert_cmpint(fd, >=, 0);
    close(fd);

    femu_block_config_default(&cfg);
    cfg.devsz_mb = 3;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 20;
    cfg.gc_thres_pcent = 70;
    cfg.gc_thres_pcent_high = 85;

    ref = ftl_engine_create(&cfg, NULL);
    saved = ftl_engine_create(&cfg, NULL);
    loaded = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(ref);
    g_assert_nonnull(saved);
    g_assert_nonnull(loaded);

    for (uint64_t step = 0; step < 1200; step++) {
        uint64_t lpn = (step * 19ULL + 3ULL) % 768ULL;
        FemuIssue iss = {
            .id = step + 1,
            .arrival_ns = step * 500000ULL,
            .sequence = step + 1,
        };
        FtlIo wio = {
            .op = FTL_OP_WRITE,
            .nsid = 1,
            .slba = lpn * 8ULL,
            .nlb = 8,
        };

        g_assert_cmpuint(ftl_submit(ref, &iss, &wio).status, ==,
                         FEMU_MODEL_OK);
        g_assert_cmpuint(ftl_submit(saved, &iss, &wio).status, ==,
                         FEMU_MODEL_OK);
    }

    g_assert_true(ftl_engine_save(saved, tmpl, NULL));
    g_assert_true(ftl_engine_load(loaded, tmpl, NULL));
    unlink(tmpl);
#ifdef __linux__
    g_autofree char *lock = g_strconcat(tmpl, ".lock", NULL);
    unlink(lock);
#endif

    /* Post-checkpoint continuation after quiet gap matches uninterrupted. */
    for (uint64_t step = 1200; step < 2000; step++) {
        uint64_t lpn = (step * 23ULL + 7ULL) % 768ULL;
        FemuIssue iss = {
            .id = step + 1,
            .arrival_ns = 1000000000ULL + step * 500000ULL,
            .sequence = step + 1,
        };
        FtlIo wio = {
            .op = (step % 5 == 0) ? FTL_OP_READ : FTL_OP_WRITE,
            .nsid = 1,
            .slba = lpn * 8ULL,
            .nlb = 8,
        };
        FtlResult r_ref = ftl_submit(ref, &iss, &wio);
        FtlResult r_load = ftl_submit(loaded, &iss, &wio);

        g_assert_cmpuint(r_ref.status, ==, r_load.status);
        g_assert_cmpuint(r_ref.completion_ns, ==, r_load.completion_ns);
    }

    ftl_engine_stats(ref, &s_ref);
    ftl_engine_stats(loaded, &s_load);
    g_assert_true(s_ref.victim_digest == s_load.victim_digest);
    g_assert_cmpuint(s_ref.gc_write_pages, ==, s_load.gc_write_pages);
    g_assert_cmpuint(s_ref.total_erases, ==, s_load.total_erases);

    ftl_engine_destroy(ref);
    ftl_engine_destroy(saved);
    ftl_engine_destroy(loaded);
}

static void test_fdp_multi_ruh_isolation(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *eng;
    FtlEngineStats st;

    femu_block_config_default(&cfg);
    cfg.devsz_mb = 3;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 24;
    cfg.gc_thres_pcent = 70;
    cfg.gc_thres_pcent_high = 85;
    cfg.fdp_enabled = true;
    cfg.fdp_nrg = 1;
    cfg.fdp_nruhs = 2;
    cfg.fdp_lines_per_ru = 1;

    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);

    /* Cold stream on RUH 0 (written once); hot churn on RUH 1 (0% valid). */
    for (uint64_t i = 0; i < 256; i++) {
        FemuIssue iss = { .id = i + 1, .arrival_ns = i * 10000ULL };
        FtlIo io = {
            .op = FTL_OP_WRITE,
            .nsid = 1,
            .slba = i * 8ULL,
            .nlb = 8,
            .placement_id = 0,
        };

        g_assert_cmpuint(ftl_submit(eng, &iss, &io).status, ==, FEMU_MODEL_OK);
    }

    for (uint64_t step = 0; step < 2048; step++) {
        uint64_t lpn = 512ULL + (step % 64ULL);
        FemuIssue iss = {
            .id = 1000 + step,
            .arrival_ns = 10000000ULL + step * 10000ULL,
        };
        FtlIo io = {
            .op = FTL_OP_WRITE,
            .nsid = 1,
            .slba = lpn * 8ULL,
            .nlb = 8,
            .placement_id = 1,
        };

        g_assert_cmpuint(ftl_submit(eng, &iss, &io).status, ==, FEMU_MODEL_OK);
    }

    ftl_engine_stats(eng, &st);
    g_assert_cmpuint(st.total_erases, >, 0);
    /* Hot RUH 1 blocks invalidate completely before reclaim -> low GC copy. */
    g_assert_cmpuint(st.waf_x1000, <, 1250);
    {
        char *inv_err = NULL;

        g_assert_true(ftl_engine_check_invariants(eng, &inv_err));
        g_assert_null(inv_err);
    }

    ftl_engine_destroy(eng);
}

static void test_zns_partial_overrun(void)
{
    FemuZnsConfig cfg;
    FemuIssue issue = { 0 };
    FemuZnsStats stats;
    FemuZnsEngine *engine;
    ZftlIo io = { .op = ZFTL_OP_APPEND, .nsid = 1, .nlb = 1 };
    uint64_t zone_lbas;

    femu_zns_config_default(&cfg);
    cfg.devsz_mb = 64;
    cfg.lba_bytes = 4096;
    cfg.zone_size_bytes = cfg.zone_cap_bytes = 4ULL << 20;
    cfg.num_ch = cfg.num_lun = 2;
    cfg.num_plane = 1;
    cfg.num_blk = 16;
    cfg.num_wc = 1;
    zone_lbas = cfg.zone_size_bytes / cfg.lba_bytes;
    engine = zftl_engine_create(&cfg, NULL);
    g_assert_nonnull(engine);

    /*
     * Alternating zones evicts a partially filled NAND page every time.
     * Neither logical write pointer should reach the end of its zone.
     */
    for (uint64_t i = 0; i < 2 * zone_lbas; i++) {
        ZftlResult result;

        io.slba = (i % 2) * zone_lbas;
        result = zftl_submit(engine, &issue, &io);
        issue.arrival_ns = result.completion_ns;
        if (result.status == FEMU_MODEL_ERR_CAP_EXCEEDED) {
            break;
        }
        g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
    }
    zftl_engine_stats(engine, &stats);
    g_assert_cmpuint(stats.page_overruns, >, 0);
    g_assert_cmpuint(stats.implicit_pages + stats.explicit_pages, <=,
                     2 * zone_lbas);
    uint64_t exhausted = io.slba;
    g_assert_cmpuint(zftl_submit(engine, &issue, &io).status, ==,
                     FEMU_MODEL_ERR_CAP_EXCEEDED);
    io.slba = 2 * zone_lbas;
    g_assert_cmpuint(zftl_submit(engine, &issue, &io).status, ==,
                     FEMU_MODEL_OK);
    io.slba = exhausted;
    io.op = ZFTL_OP_READ;
    g_assert_cmpuint(zftl_submit(engine, &issue, &io).status, ==,
                     FEMU_MODEL_OK);
    zftl_engine_stats(engine, &stats);
    g_assert_cmpuint(stats.mapped_read_pages, ==, 1);
    io.op = ZFTL_OP_RESET_ZONE;
    g_assert_cmpuint(zftl_submit(engine, &issue, &io).status, ==,
                     FEMU_MODEL_OK);
    io.op = ZFTL_OP_READ;
    g_assert_cmpuint(zftl_submit(engine, &issue, &io).status, ==,
                     FEMU_MODEL_OK);
    zftl_engine_stats(engine, &stats);
    g_assert_cmpuint(stats.mapped_read_pages, ==, 1);
    io.op = ZFTL_OP_APPEND;
    g_assert_cmpuint(zftl_submit(engine, &issue, &io).status, ==,
                     FEMU_MODEL_OK);
    zftl_engine_destroy(engine);
}

static void test_zns_engine(void)
{
    FemuZnsConfig zcfg;
    FemuZnsEngine *zeng;
    FemuIssue iss;
    ZftlIo zio;
    ZftlResult zres;

    femu_zns_config_default(&zcfg);
    zcfg.devsz_mb = 256;
    zcfg.lba_bytes = 4096;
    zeng = zftl_engine_create(&zcfg, NULL);
    g_assert_nonnull(zeng);

    /* Out-of-order write past zone WP=0 must fail. */
    memset(&iss, 0, sizeof(iss));
    iss.id = 1;
    iss.arrival_ns = 1000;
    memset(&zio, 0, sizeof(zio));
    zio.op = ZFTL_OP_WRITE;
    zio.nsid = 1;
    zio.slba = 4;
    zio.nlb = 4;
    zres = zftl_submit(zeng, &iss, &zio);
    g_assert_cmpuint(zres.status, ==, FEMU_MODEL_ERR_LBA_RANGE);

    /* Sequential writes and zone appends fill stripe and trigger NAND prog. */
    for (uint64_t i = 0; i < 64; i++) {
        iss.id = 10 + i;
        iss.arrival_ns = 10000ULL + i * 5000ULL;
        zio.op = (i & 1) ? ZFTL_OP_APPEND : ZFTL_OP_WRITE;
        zio.slba = (i & 1) ? 0 : i * 8ULL;
        zio.nlb = 8;
        zres = zftl_submit(zeng, &iss, &zio);
        g_assert_cmpuint(zres.status, ==, FEMU_MODEL_OK);
        g_assert_cmpuint(zres.appended_slba, ==, i * 8ULL);
    }

    /* Read mapped page pays NAND read latency. */
    iss.id = 200;
    iss.arrival_ns = 50000000ULL;
    zio.op = ZFTL_OP_READ;
    zio.slba = 0;
    zio.nlb = 8;
    zres = zftl_submit(zeng, &iss, &zio);
    g_assert_cmpuint(zres.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(zres.latency_ns, >=, (uint64_t)zcfg.pg_rd_lat_ns);

    /* Zone reset erases zone 0 and restores WP to 0. */
    iss.id = 201;
    iss.arrival_ns = 60000000ULL;
    zio.op = ZFTL_OP_RESET_ZONE;
    zio.slba = 0;
    zio.nlb = 0;
    zres = zftl_submit(zeng, &iss, &zio);
    g_assert_cmpuint(zres.status, ==, FEMU_MODEL_OK);
    g_assert_cmpuint(zres.latency_ns, >=, (uint64_t)zcfg.blk_er_lat_ns);

    /* Write at LBA 0 succeeds again after reset. */
    iss.id = 202;
    iss.arrival_ns = 80000000ULL;
    zio.op = ZFTL_OP_WRITE;
    zio.slba = 0;
    zio.nlb = 4;
    zres = zftl_submit(zeng, &iss, &zio);
    g_assert_cmpuint(zres.status, ==, FEMU_MODEL_OK);

    zftl_engine_destroy(zeng);
}

static void test_bbssd_large_sparse_metadata_only(void)
{
#if UINTPTR_MAX > 0xffffffffU
    FemuBlockConfig cfg;
    FemuBlockEngine *eng;
    FtlEngineStats st;
    static const uint64_t probe_lpns[] = {
        0ULL,
        4095ULL,
        (1ULL << 20),
        (1ULL << 26) + 137ULL,
        (268435456ULL - 1ULL),
    };

    femu_block_config_default(&cfg);
    /* 1 TiB logical capacity, 1.25 TiB raw NAND: lazy MAP_NORESERVE tables. */
    cfg.devsz_mb = 1048576ULL;
    cfg.nchs = 8;
    cfg.luns_per_ch = 8;
    cfg.pls_per_lun = 2;
    cfg.pgs_per_blk = 4096;
    cfg.blks_per_pl = 640;
    cfg.payload_mode = FEMU_PAYLOAD_METADATA_ONLY;
    cfg.sparse_maps = true;

    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);

    for (size_t i = 0; i < G_N_ELEMENTS(probe_lpns); i++) {
        FemuIssue iss = {
            .id = i + 1,
            .arrival_ns = (i + 1) * 100000ULL,
            .sequence = i + 1,
        };
        FtlIo wio = {
            .op = FTL_OP_WRITE,
            .nsid = 1,
            .slba = probe_lpns[i] * 8ULL,
            .nlb = 8,
        };
        FtlIo rio = {
            .op = FTL_OP_READ,
            .nsid = 1,
            .slba = probe_lpns[i] * 8ULL,
            .nlb = 8,
        };
        FtlResult wr = ftl_submit(eng, &iss, &wio);
        FtlResult rr;

        g_assert_cmpuint(wr.status, ==, FEMU_MODEL_OK);
        iss.id += 100;
        iss.arrival_ns += 500000ULL;
        rr = ftl_submit(eng, &iss, &rio);
        g_assert_cmpuint(rr.status, ==, FEMU_MODEL_OK);
        g_assert_cmpuint(rr.latency_ns, >=, (uint64_t)cfg.pg_rd_lat);
    }

    {
        FemuIssue iss = { .id = 500, .arrival_ns = 10000000ULL };
        FtlDiscardRange dr = {
            .slba = probe_lpns[2] * 8ULL,
            .nlb = 8,
        };

        g_assert_cmpuint(ftl_discard(eng, &iss, 1, &dr, 1).status, ==,
                         FEMU_MODEL_OK);
    }

    ftl_engine_stats(eng, &st);
    g_assert_cmpuint(st.host_write_pages, ==, G_N_ELEMENTS(probe_lpns));
    {
        char *inv_err = NULL;

        g_assert_true(ftl_engine_check_invariants(eng, &inv_err));
        g_assert_null(inv_err);
    }
    ftl_engine_destroy(eng);
#endif
}

static void test_phase123_physics_parity(void)
{
    FemuBlockConfig cfg;
    FemuBlockEngine *eng;
    FtlEngineStats st;
    FemuZnsConfig zcfg;
    FemuZnsEngine *zeng;
    FemuZnsStats zst;

    /* One-shot latched + DRAM banks + causal FW cores in libfemu-core. */
    femu_block_config_default(&cfg);
    cfg.devsz_mb = 3;
    cfg.nchs = 2;
    cfg.luns_per_ch = 2;
    cfg.pgs_per_blk = 16;
    cfg.blks_per_pl = 20;
    cfg.prog_mode = 3; /* oneshot-latched */
    cfg.cell_pages = 3;
    cfg.oneshot_prog_ns = 900000;
    cfg.oneshot_latch_ns = 25000;
    cfg.dram_banks = 4;
    cfg.dram_mbps = 8000;
    cfg.fw_cores = 2;
    cfg.fw_submit_ns = 1500;
    cfg.fw_complete_ns = 1000;
    cfg.onfi_bus_guards = true;

    eng = ftl_engine_create(&cfg, NULL);
    g_assert_nonnull(eng);

    for (uint64_t i = 0; i < 12; i++) {
        FemuIssue iss = { .id = i + 1, .arrival_ns = i * 5000ULL };
        FtlIo wio = {
            .op = FTL_OP_WRITE,
            .nsid = 1,
            .slba = i * 8ULL,
            .nlb = 8,
        };
        FtlResult r = ftl_submit(eng, &iss, &wio);

        g_assert_cmpuint(r.status, ==, FEMU_MODEL_OK);
        g_assert_cmpuint(r.latency_ns, >=, 25000);
    }
    for (uint64_t i = 0; i < 6; i++) {
        FemuIssue iss = {
            .id = 100 + i,
            .arrival_ns = 2000000ULL + i * 1000ULL,
        };
        FtlIo rio = {
            .op = FTL_OP_READ,
            .nsid = 1,
            .slba = i * 8ULL,
            .nlb = 8,
        };
        g_assert_cmpuint(ftl_submit(eng, &iss, &rio).status, ==, FEMU_MODEL_OK);
    }
    ftl_engine_stats(eng, &st);
    g_assert_cmpuint(st.oneshot_groups, ==, 4);
    g_assert_cmpuint(st.bus_write_pages, ==, 12);
    g_assert_cmpuint(st.dram_row_hits + st.dram_row_conflicts, >, 0);
    g_assert_cmpuint(strlen(st.physical_digest), ==, 64);
    ftl_engine_destroy(eng);

    /* ZNS async reset + wear-level pool remapping in libfemu-core. */
    femu_zns_config_default(&zcfg);
    zcfg.devsz_mb = 64;
    zcfg.lba_bytes = 4096;
    zcfg.zone_size_bytes = 4ULL << 20;
    zcfg.zone_cap_bytes = 4ULL << 20;
    zcfg.num_ch = 2;
    zcfg.num_lun = 2;
    zcfg.num_plane = 1;
    zcfg.num_blk = 16;
    zcfg.async_reset = true;
    zcfg.reset_cmd_ns = 1200;
    zcfg.wear_level = true;
    zeng = zftl_engine_create(&zcfg, NULL);
    g_assert_nonnull(zeng);

    /* Reset-all must skip empty zones, including the command delay. */
    {
        FemuIssue issue = { .arrival_ns = 1234 };
        ZftlIo reset = { .op = ZFTL_OP_RESET_ALL, .nsid = 1 };
        ZftlResult result = zftl_submit(zeng, &issue, &reset);

        g_assert_cmpuint(result.status, ==, FEMU_MODEL_OK);
        g_assert_cmpuint(result.completion_ns, ==, issue.arrival_ns);
        zftl_engine_stats(zeng, &zst);
        g_assert_cmpuint(zst.blocks_erased, ==, 0);
        g_assert_cmpuint(zst.async_resets, ==, 0);
    }

    for (uint64_t r = 0; r < 6; r++) {
        FemuIssue iss = { .id = r + 1, .arrival_ns = r * 5000000ULL };
        /*
         * Wear-level binding is lazy. Fill the zone so the write cache
         * reaches NAND before asking reset to release a physical unit.
         */
        ZftlIo fill = { .op = ZFTL_OP_APPEND, .nsid = 1,
                        .nlb = zcfg.zone_cap_bytes / zcfg.lba_bytes };
        ZftlIo zio = { .op = ZFTL_OP_RESET_ZONE, .nsid = 1, .slba = 0 };
        ZftlResult res = zftl_submit(zeng, &iss, &fill);

        g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
        iss.arrival_ns = res.completion_ns;
        res = zftl_submit(zeng, &iss, &zio);

        g_assert_cmpuint(res.status, ==, FEMU_MODEL_OK);
        g_assert_cmpuint(res.latency_ns, ==, 1200);
    }
    zftl_engine_stats(zeng, &zst);
    g_assert_cmpuint(zst.async_resets, ==, 6);
    g_assert_cmpuint(zst.wear_remaps, >, 0);
    g_assert_cmpuint(strlen(zst.physical_digest), ==, 64);

    /* 64-bit zone_idx must not truncate to 0 on large slba */
    {
        FemuIssue iss = { .id = 99, .arrival_ns = 100000000ULL };
        ZftlIo zio = {
            .op = ZFTL_OP_READ,
            .nsid = 1,
            .slba = (1ULL << 32) * (zcfg.zone_size_bytes / zcfg.lba_bytes),
            .nlb = 1,
        };
        ZftlResult res = zftl_submit(zeng, &iss, &zio);

        g_assert_cmpuint(res.status, ==, FEMU_MODEL_ERR_LBA_RANGE);
    }
    zftl_engine_destroy(zeng);

    /* Reject invalid flash_type before indexing timing tables */
    {
        char *zerr = NULL;

        zcfg.flash_type = 99;
        g_assert_null(zftl_engine_create(&zcfg, &zerr));
        g_assert_nonnull(zerr);
        free(zerr);
    }
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/femu/ftl-engine/geometry-bounds", test_geometry_bounds);
    g_test_add_func("/femu/ftl-engine/bbssd-write-read-gc",
                    test_bbssd_write_read_gc);
    g_test_add_func("/femu/ftl-engine/buffer-admission",
                    test_bbssd_buffer_admission);
    g_test_add_func("/femu/ftl-engine/overlapping-writes",
                    test_bbssd_overlapping_writes);
    g_test_add_func("/femu/ftl-engine/discard-buffered-sectors",
                    test_discard_buffered_sectors);
    g_test_add_func("/femu/ftl-engine/unconfirmed-group-loss",
                    test_unconfirmed_group_loss);
    g_test_add_func("/femu/ftl-engine/partial-write-failure",
                    test_partial_write_failure);
    g_test_add_func("/femu/ftl-engine/failed-fua", test_failed_fua);
    g_test_add_func("/femu/ftl-engine/payload-buffer-power-cut",
                    test_bbssd_payload_buffer_and_power_cut);
#ifdef __linux__
    g_test_add_func("/femu/ftl-engine/checkpoint-contention",
                    test_checkpoint_contention);
#endif
    g_test_add_func("/femu/ftl-engine/checkpoint-replace",
                    test_checkpoint_replace);
    g_test_add_func("/femu/ftl-engine/checkpoint-continuation",
                    test_bbssd_checkpoint_continuation);
    g_test_add_func("/femu/ftl-engine/fdp-multi-ruh",
                    test_fdp_multi_ruh_isolation);
    g_test_add_func("/femu/ftl-engine/zns-partial-overrun",
                    test_zns_partial_overrun);
    g_test_add_func("/femu/ftl-engine/zns-write-append-reset",
                    test_zns_engine);
    g_test_add_func("/femu/ftl-engine/large-sparse-metadata-only",
                    test_bbssd_large_sparse_metadata_only);
    g_test_add_func("/femu/ftl-engine/phase123-physics-parity",
                    test_phase123_physics_parity);
    return g_test_run();
}
