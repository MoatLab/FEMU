/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-bbssd.h"
#include "../../femu-nvme-mig.h"

/*
 * The zone append size limit is derived when the controller starts, by the hook
 * belonging to the mode that needs it. Only the controller's own hook was ever
 * called, so on a controller whose mode is something else the limit stayed at
 * zero -- which Identify reports as no limit at all while the write path
 * rejects anything over one host page.
 */
void femu_test_zoned_append_limit(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd;
    uint64_t buf;
    uint8_t page[64];

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, 4096);
    qtest_memset(femu->dev.bus->qts, buf, 0xff, 4096);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(FEMU_CNS_CS_CTRL);
    cmd.cdw11 = cpu_to_le32(FEMU_CSI_ZONED << 24);
    g_assert_cmpint(femu_admin(&c, &cmd), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, page, sizeof(page));
    g_assert_cmpint(page[0], >, 0);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/* each geometry limit refuses the device and names what to change */
void femu_test_geometry_limits(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    static const struct {
        const char *geo;
        const char *want;
    } cases[] = {
        /* a line of 4096 x 128 x 16 x 256 pages of 256 sectors */
        { "'nchs':4096,'luns_per_ch':128,'pls_per_lun':16,'blks_per_pl':256,"
          "'pgs_per_blk':256,'secs_per_pg':256,'secsz':512",
          "raise blks_per_pl" },
        /* 2^39 blocks, a line of 2^23 sectors */
        { "'nchs':4096,'luns_per_ch':128,'pls_per_lun':16,'blks_per_pl':65536,"
          "'pgs_per_blk':1,'secs_per_pg':1,'secsz':512",
          "raise pgs_per_blk" },
        /* a page of 128 KiB x 256 = 32 MiB */
        { "'nchs':1,'luns_per_ch':1,'pls_per_lun':1,'blks_per_pl':256,"
          "'pgs_per_blk':16,'secs_per_pg':256,'secsz':131072",
          "reduce secsz or secs_per_pg" },
        /* 2^33 sectors of 16 MiB: 2^57 bytes */
        { "'nchs':2,'luns_per_ch':1,'pls_per_lun':1,'blks_per_pl':65536,"
          "'pgs_per_blk':65536,'secs_per_pg':1,'secsz':16777216",
          "bytes of NAND" },
    };
    QTestState *qts = qtest_init("-machine pc -nodefaults");

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *json = g_strdup_printf("{'driver':'femu','id':'lim',"
                                                "'addr':'5','femu_mode':1,"
                                                "'devsz_mb':16,%s}",
                                                cases[i].geo);
        QObject *args = qobject_from_json(json, &error_abort);
        QDict *rsp = qtest_qmp(qts, "{'execute':'device_add',"
                               "'arguments':%p}", args);
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s", desc);
        g_assert_nonnull(strstr(desc, cases[i].want));
        qobject_unref(rsp);
    }
    qtest_quit(qts);
}

/*
 * C0h LE64 counters: copies at 16, user programs at 24, hybrid switches at
 * 88, full merges at 96 and charged merge erases at 104. The merge counters
 * exclude physical line GC, which these short traces never require.
 */
static void femu_hybrid_check(FemuCtrlState *c, uint64_t buf,
                              const HybridOracle *o)
{
    uint8_t stats[512];

    g_assert_cmpint(femu_get_log(c, FEMU_LOG_FEMU_STATS, buf, sizeof(stats),
                                 0), ==, NVME_SUCCESS);
    qtest_memread(c->pdev->bus->qts, buf, stats, sizeof(stats));
    g_assert_cmpuint(ldq_le_p(stats + 24), ==, o->programs);
    g_assert_cmpuint(ldq_le_p(stats + 16), ==, o->copies);
    g_assert_cmpuint(ldq_le_p(stats + 88), ==, o->switches);
    g_assert_cmpuint(ldq_le_p(stats + 96), ==, o->merges);
    g_assert_cmpuint(ldq_le_p(stats + 104), ==, o->erases);
}

void femu_test_hybrid_trim(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    HybridOracle oracle;
    uint64_t buf = guest_alloc(alloc, 4096);
    NvmeCmd cmd = { 0 };
    uint8_t range[16] = { 0 };
    unsigned i;
    uint16_t got;
    bool sequential = GPOINTER_TO_INT(data);

    hybrid_oracle_init(&oracle, 4, 16, 256);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    if (sequential) {
        /* Establish the old data block before opening its replacement log. */
        for (i = 0; i < 4; i++) {
            qtest_memset(c.pdev->bus->qts, buf, 0x5a, 4096);
            g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf), ==,
                            NVME_SUCCESS);
            hybrid_oracle_write(&oracle, i);
        }
    }
    qtest_memset(c.pdev->bus->qts, buf, 0x5a, 4096);
    g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, 0, buf), ==, NVME_SUCCESS);
    hybrid_oracle_write(&oracle, 0);

    stl_le_p(range + 4, 8);
    qtest_memwrite(c.pdev->bus->qts, buf, range, sizeof(range));
    cmd.opcode = NVME_CMD_DSM;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw11 = cpu_to_le32(FEMU_DSM_AD);
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmpint(femu_complete(&c, &c.io, &got, NULL), ==, NVME_SUCCESS);
    hybrid_oracle_trim(&oracle, 0);

    /* The trimmed slot is still programmed: three more writes fill the log. */
    for (i = 1; i < 4; i++) {
        qtest_memset(c.pdev->bus->qts, buf, 0x5a, 4096);
        g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE,
                                 (sequential ? i : 1) * 8, buf), ==,
                        NVME_SUCCESS);
        hybrid_oracle_write(&oracle, sequential ? i : 1);
    }
    femu_hybrid_check(&c, buf, &oracle);
    if (sequential) {
        uint8_t stats[512];

        g_assert_cmpint(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                     sizeof(stats), 0), ==, NVME_SUCCESS);
        qtest_memread(c.pdev->bus->qts, buf, stats, sizeof(stats));
        /* C0h byte 104: LE64 charged hybrid merge erases, excluding line GC. */
        g_assert_cmpuint(ldq_le_p(stats + 104), ==, 2);
    }
    hybrid_oracle_destroy(&oracle);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_hybrid_trace(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    HybridOracle oracle;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t contents[256] = { 0 };
    unsigned kind = GPOINTER_TO_UINT(data);
    uint32_t random = 7;
    unsigned i;

    hybrid_oracle_init(&oracle, 4, 16, 256);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (i = 0; i < 96; i++) {
        unsigned lpn;

        switch (kind) {
        case 0:
            lpn = i % 32;
            break;
        case 1:
            random = random * 1664525U + 1013904223U;
            lpn = (random >> 16) % 96;
            break;
        case 2:
            lpn = 2;
            break;
        default:
            lpn = (i % 24) * 4 + i / 24;
            break;
        }
        contents[lpn] = i + 1;
        qtest_memset(c.pdev->bus->qts, buf, contents[lpn], 4096);
        g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, lpn * 8, buf), ==,
                        NVME_SUCCESS);
        hybrid_oracle_write(&oracle, lpn);
        femu_hybrid_check(&c, buf, &oracle);
    }

    /* Merges must preserve the newest payload at every written offset. */
    for (i = 0; i < G_N_ELEMENTS(contents); i++) {
        uint8_t page[4096];
        unsigned j;

        if (!contents[i]) {
            continue;
        }
        g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, i * 8, buf), ==,
                        NVME_SUCCESS);
        qtest_memread(c.pdev->bus->qts, buf, page, sizeof(page));
        for (j = 0; j < sizeof(page); j++) {
            g_assert_cmphex(page[j], ==, contents[i]);
        }
    }
    g_test_message("programs=%" PRIu64 " copies=%" PRIu64
                   " switches=%" PRIu64 " full-merges=%" PRIu64
                   " erases=%" PRIu64,
                   oracle.programs, oracle.copies, oracle.switches,
                   oracle.merges, oracle.erases);
    hybrid_oracle_destroy(&oracle);
    femu_disable(&c);
    guest_free(alloc, buf);
}

void femu_test_hybrid_batch(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    HybridOracle oracle;
    uint64_t buf = guest_alloc(alloc, 8192);
    bool buffered = GPOINTER_TO_INT(data);
    NvmeRwCmd rw = { 0 };
    uint16_t got;
    unsigned i;

    hybrid_oracle_init(&oracle, 4, 16, 256);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    for (i = 0; i < 3; i++) {
        qtest_memset(c.pdev->bus->qts, buf, 0x5a, 4096);
        g_assert_cmpint(femu_rw(&c, NVME_CMD_WRITE, i * 8, buf), ==,
                        NVME_SUCCESS);
        if (buffered) {
            femu_hybrid_flush(&c);
        }
        hybrid_oracle_write(&oracle, i);
        femu_hybrid_check(&c, buf, &oracle);
    }

    /* The first page fills the log; the second needs a fresh log. */
    qtest_memset(c.pdev->bus->qts, buf, 0xa5, 8192);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.dptr.prp2 = cpu_to_le64(buf + 4096);
    rw.slba = cpu_to_le64(16);
    rw.nlb = cpu_to_le16(15);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_assert_cmpint(femu_complete(&c, &c.io, &got, NULL), ==, NVME_SUCCESS);
    if (buffered) {
        femu_hybrid_flush(&c);
    }
    hybrid_oracle_write(&oracle, 2);
    hybrid_oracle_write(&oracle, 3);
    femu_hybrid_check(&c, buf, &oracle);

    for (i = 0; i < 4; i++) {
        uint8_t page[4096];
        unsigned j;

        g_assert_cmpint(femu_rw(&c, NVME_CMD_READ, i * 8, buf), ==,
                        NVME_SUCCESS);
        qtest_memread(c.pdev->bus->qts, buf, page, sizeof(page));
        for (j = 0; j < sizeof(page); j++) {
            g_assert_cmphex(page[j], ==, i < 2 ? 0x5a : 0xa5);
        }
    }
    hybrid_oracle_destroy(&oracle);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/* Large dword counts must not wrap to a small, successful transfer. */
/*
 * The spare warning is for a spare that has fallen below the threshold, in
 * the SMART log and the Endurance Group log alike. On 100 blocks, @data bad
 * ones leave 100 - @data percent: 80 leaves the threshold itself, which is
 * not below it, and 81 leaves one less.
 */
void femu_test_spare_threshold(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    uint8_t spare = 100 - atoi(data);
    bool below = spare < FEMU_SPARE_THRESHOLD;
    FemuCtrlState c = { 0 };
    uint8_t page[512];
    uint64_t buf;
    NvmeCmd cmd;

    femu_enable(&c, &femu->dev, alloc);
    buf = guest_alloc(alloc, sizeof(page));

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, NVME_LOG_SMART_INFO, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, page, sizeof(page));
    g_assert_cmpuint(page[3], ==, spare);
    g_assert_cmpuint(page[4], ==, FEMU_SPARE_THRESHOLD);
    g_assert_cmpuint(page[0] & NVME_SMART_SPARE, ==,
                     below ? NVME_SMART_SPARE : 0);

    /* Endurance Group 1: critical warning at 0, spare at 3, threshold at 4 */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.nsid = cpu_to_le32(NVME_NSID_BROADCAST);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(NVME_LOG_ENDGRP | ((sizeof(page) / 4 - 1) << 16));
    cmd.cdw11 = cpu_to_le32(1 << 16);
    g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, page, sizeof(page));
    g_assert_cmpuint(page[3], ==, spare);
    g_assert_cmpuint(page[4], ==, FEMU_SPARE_THRESHOLD);
    g_assert_cmpuint(page[0] & NVME_SMART_SPARE, ==,
                     below ? NVME_SMART_SPARE : 0);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * The media counters are the emulator's own numbers, and the vendor page is
 * the only place they are reported. A page that answers with zeroes looks the
 * same as one that answers correctly on a device that has done no work, so
 * this writes first and then requires the counters to have moved -- and
 * requires the amplification factor to be consistent with them, which is what
 * a caller actually reads the page for.
 */
void femu_test_media_counters(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf, pattern;
    uint32_t waf;
    uint64_t host, gc, nand;
    uint8_t page[512];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    buf = guest_alloc(alloc, sizeof(page));
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, page, sizeof(page));
    host = ldq_le_p(page + 8);
    g_assert_cmpint(host, ==, 0);

    /* enough writes that the counter cannot stay where it was */
    pattern = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(femu->dev.bus->qts, pattern, 0x5a, FEMU_DATA_SIZE);
    for (i = 0; i < 16; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        i * (FEMU_DATA_SIZE / c.lba_size),
                                        pattern)), ==, NVME_SUCCESS);
    }
    guest_free(alloc, pattern);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, page, sizeof(page));

    waf  = ldl_le_p(page);
    host = ldq_le_p(page + 8);
    gc   = ldq_le_p(page + 16);
    nand = ldq_le_p(page + 24);

    g_assert_cmpint(host, >, 0);
    g_assert_cmpint(nand, >=, host);
    /* nothing has been rewritten yet, so the device has relocated nothing */
    g_assert_cmpint(gc, ==, 0);
    /* the factor is (programmed + relocated) / host, scaled by a thousand */
    g_assert_cmpint(waf, ==, ((nand + gc) * 1000ull) / host);

    /*
     * This device has no write buffer, so it is the control for the buffered
     * test below: the pages the buffer would have been asked about are still
     * counted, and none of them can be a hit.
     */
    g_assert_cmpint(ldq_le_p(page + 72), ==, host);
    g_assert_cmpint(ldq_le_p(page + 80), ==, 0);
    g_assert_cmpint(ldq_le_p(page + 56), ==, 0);

    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, page, sizeof(page));
    g_assert_cmpint(ldq_le_p(page + 56), >, 0);
    g_assert_cmpint(ldq_le_p(page + 64), ==, 0);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * The same counters on a device that has a write buffer. Rewriting a page the
 * buffer is still holding owes no extra program, and reading it is answered
 * without the media; both show up as hits, which the unbuffered test above
 * requires to stay at zero.
 */
void femu_test_buffer_counters(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf, pattern;
    uint8_t page[512];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    buf = guest_alloc(alloc, sizeof(page));
    pattern = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(femu->dev.bus->qts, pattern, 0xa5, FEMU_DATA_SIZE);

    /* the same page four times: three of them find it already held */
    for (i = 0; i < 4; i++) {
        g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, pattern)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmpint(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, pattern)), ==,
                    NVME_SUCCESS);
    guest_free(alloc, pattern);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(femu->dev.bus->qts, buf, page, sizeof(page));

    g_assert_cmpint(ldq_le_p(page + 72), >, 0);
    g_assert_cmpint(ldq_le_p(page + 80), >, 0);
    g_assert_cmpint(ldq_le_p(page + 80), <=, ldq_le_p(page + 72));
    g_assert_cmpint(ldq_le_p(page + 64), >, 0);
    g_assert_cmpint(ldq_le_p(page + 64), <=, ldq_le_p(page + 56));

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * Collection on a device with few lines. Below twenty lines the forced
 * watermark rounds to zero free lines, so a large write could take the last
 * line part way through, and collection then had nowhere to put what it
 * moved: it erased the pages anyway, leaving their mappings pointing at erased
 * pages, and every later write failed. Collection must never erase what it
 * did not move, and a namespace within its capacity must never run out.
 */
void femu_test_gc_no_destination(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint32_t pages = 256;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t lost, mapped, orphans;
    uint32_t seed = 1;
    uint32_t full = 0;
    uint16_t status;
    QDict *rsp;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);

    for (i = 0; i < pages; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 64, buf, list)), ==,
                        NVME_SUCCESS);
    }
    /* scattered single pages leave every line part valid, then large writes */
    for (i = 0; i < 600; i++) {
        uint32_t npages = i % 4 == 3 ? 64 : 1;
        uint64_t page;

        seed = seed * 1103515245 + 12345;
        page = (seed >> 8) % (pages - npages + 1);
        status = FEMU_SC(femu_write_pages(&c, page, npages, buf, list));
        g_assert_true(status == NVME_SUCCESS || status == NVME_CAP_EXCEEDED);
        full += status == NVME_CAP_EXCEEDED;
    }

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-test',"
                    "'property':'x-ftl-check'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64 " %" SCNu64,
                           &mapped, &lost, &orphans), ==, 3);
    qobject_unref(rsp);
    g_test_message("capacity exceeded %u times, %" PRIu64 " of %" PRIu64
                   " mappings lost, %" PRIu64 " orphans", full, lost, mapped,
                   orphans);
    g_assert_cmpuint(mapped, ==, pages);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    g_assert_cmpuint(full, ==, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

static void femu_ftl_trace_run(void *obj, QGuestAllocator *alloc,
                               const char *want, const FtlTraceMp *mp,
                               const FtlTraceVar *var)
{
    const char *base = mp ? mp->base : NULL;
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint32_t pages = 256;
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint32_t seed = 1;
    uint32_t read_seed = 3;
    bool written[256] = { false };
    int rounds = var && var->trim ? 2 : 1;
    int nw = 0;
    QDict *rsp;
    int round;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);

    for (i = 0; i < pages; i += 64) {
        int pid = var && var->npids ? var->pids[nw++ % var->npids] : -1;

        g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, i, 64, buf, list,
                                                        pid)), ==,
                        NVME_SUCCESS);
    }
    /*
     * Reads long enough to cover the same page on more than one plane. No
     * collection has run yet, so each command finds the media idle and the
     * modelled time so far does not depend on how loaded the host is.
     */
    if (mp) {
        uint32_t rseed = 7;
        uint64_t seq_ns;

        for (i = 0; i < 32; i++) {
            rseed = rseed * 1103515245 + 12345;
            g_assert_cmphex(femu_read_pages(&c, (rseed >> 8) % (pages - 16 + 1),
                                            16, buf, list), ==, NVME_SUCCESS);
        }
        seq_ns = femu_ftl_trace_field(qts, 1);
        g_test_message("model ns before collection %" PRIu64, seq_ns);
        g_assert_cmpuint(seq_ns, ==, mp->seq_ns);
        if (base) {
            g_assert_cmpuint(seq_ns, <, mp->base_seq_ns);
        }
    }
    for (round = 0; round < rounds; round++) {
        if (round) {
            g_assert_cmphex(femu_dealloc_pages(&c, 0, 1, list), ==,
                            NVME_SUCCESS);
            memset(written, 0, sizeof(written));
        }
        for (i = 0; i < 600; i++) {
            uint32_t npages = i % 4 == 3 ? 64 : 1;
            int pid = var && var->npids ? var->pids[nw++ % var->npids] : -1;
            uint64_t page;
            uint32_t j;

            seed = seed * 1103515245 + 12345;
            page = (seed >> 8) % (pages - npages + 1);
            g_assert_cmphex(FEMU_SC(femu_write_pages_placed(&c, page, npages,
                                                            buf, list, pid)),
                            ==, NVME_SUCCESS);
            for (j = 0; j < npages; j++) {
                written[page + j] = true;
            }
            if (var && var->reread) {
                read_seed = read_seed * 1103515245 + 12345;
                g_assert_cmphex(femu_rw(&c, NVME_CMD_READ,
                                        ((read_seed >> 8) % pages) * 8, buf),
                                ==, NVME_SUCCESS);
            }
        }
    }
    for (i = 0; i < 128; i++) {
        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, ((seed >> 8) % pages) * 8,
                                buf), ==, NVME_SUCCESS);
    }

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/trace',"
                    "'property':'x-ftl-trace'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_test_message("x-ftl-trace %s", qdict_get_str(rsp, "return"));
    {
        g_auto(GStrv) gotv = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
        g_auto(GStrv) expv = g_strsplit(want, " ", 0);
        uint64_t got[FTL_TRACE_FIELDS];
        uint64_t exp[FTL_TRACE_FIELDS];

        g_assert_cmpuint(g_strv_length(gotv), ==, FTL_TRACE_FIELDS);
        g_assert_cmpuint(g_strv_length(expv), ==, FTL_TRACE_FIELDS);
        for (i = 0; i < FTL_TRACE_FIELDS; i++) {
            got[i] = g_ascii_strtoull(gotv[i], NULL, 10);
            exp[i] = g_ascii_strtoull(expv[i], NULL, 10);
            g_assert_cmpuint(got[i], ==, exp[i]);
        }
        /*
         * Against the same workload with every page charged on its own:
         * the same commands, pages and erases, and fewer read and program
         * commands. The modelled time is compared above, where it is exact.
         */
        if (base) {
            g_auto(GStrv) basev = g_strsplit(base, " ", 0);
            uint64_t b[FTL_TRACE_FIELDS];

            g_assert_cmpuint(g_strv_length(basev), ==, FTL_TRACE_FIELDS);
            for (i = 0; i < FTL_TRACE_FIELDS; i++) {
                b[i] = g_ascii_strtoull(basev[i], NULL, 10);
            }
            for (i = 0; i < FTL_TRACE_FIELDS; i++) {
                if (i == 1 || i == 6 || i == 7) {
                    continue;
                }
                g_assert_cmpuint(got[i], ==, b[i]);
            }
            g_assert_cmpuint(got[6], <, b[6]);
            g_assert_cmpuint(got[7], <, b[7]);
        }
    }
    qobject_unref(rsp);

    if (var && var->reread) {
        g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, list,
                                             512, 0)), ==, NVME_SUCCESS);
        g_assert_cmpuint(qtest_readq(qts, list + 40), ==, var->read_reclaims);
    }
    if (var && var->trim) {
        uint64_t mapped;
        uint64_t lost;
        uint64_t orphans;
        uint64_t want_mapped = 0;

        for (i = 0; i < pages; i++) {
            want_mapped += written[i];
        }
        rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                        "'path':'/machine/peripheral/trace',"
                        "'property':'x-ftl-check'}}");
        g_assert_true(qdict_haskey(rsp, "return"));
        g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                               "%" SCNu64 " %" SCNu64 " %" SCNu64,
                               &mapped, &lost, &orphans), ==, 3);
        qobject_unref(rsp);
        g_assert_cmpuint(mapped, ==, want_mapped);
        g_assert_cmpuint(lost, ==, 0);
        g_assert_cmpuint(orphans, ==, 0);
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

void femu_test_ftl_trace(void *obj, void *data, QGuestAllocator *alloc)
{
    femu_ftl_trace_run(obj, alloc, data, NULL, NULL);
}

/* the trace under one of the variants above; data is an FtlTraceVar */
void femu_test_ftl_trace_var(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    const FtlTraceVar *var = data;

    femu_ftl_trace_run(obj, alloc, var->want, NULL, var);
}

/* two planes per LUN, with reads of several pages; data is an FtlTraceMp */
void femu_test_ftl_trace_mp(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    const FtlTraceMp *mp = data;

    femu_ftl_trace_run(obj, alloc, mp->want, mp, NULL);
}

/*
 * x-gc-order: victims, early, lun_early, seals of the copy LUNs, seals of
 * the source LUNs (ssd_gc_order_report())
 */
#define GC_ORDER_FIELDS 5

/*
 * The order of collection, from the counts the FTL keeps as it books an
 * erase (x-gc-order). The workload fills the device and overwrites random
 * pages, so forced collection copies pages of most victims. A copy program
 * ends at least tPROG after collection starts, so with gc_erase_order off
 * each victim with a copy books its erase before its copies end: "early"
 * is above 0, the planted control. With the order on, every erase waits
 * for the fence and "early" is 0. The control uses the real clock: it
 * fails only if the FTL thread stops for more than tPROG after the last
 * copy of every one of the victims. The controls set tPROG to 2 ms, ten
 * times the default, to make that very unlikely.
 *
 *   off  LUN s [rd][erase ....]       erase booked at now < copy end
 *        LUN d [copy    ]
 *   on   LUN s [rd]      [erase ....] erase booked at the copy end
 *        LUN d     [copy    ]
 *
 * @data: "on", "off" (the control), "suspend" (on, with pe_suspend and a
 * read after each write, so each copy program is sealed), or "prio" (the
 * same with read_prio, where a read could go ahead of a queued copy).
 */
void femu_test_gc_erase_order(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    bool on = strcmp(mode, "off") != 0;
    bool reads = !strcmp(mode, "suspend") || !strcmp(mode, "prio");
    FemuCtrlState c = { 0 };
    const uint32_t pages = 256;
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[GC_ORDER_FIELDS];
    g_auto(GStrv) f = NULL;
    uint32_t seed = 1;
    QDict *rsp;
    uint32_t i;

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-order',"
                    "'property':'gc_erase_order'}}");
    g_assert_cmpint(qdict_get_bool(rsp, "return"), ==, on);
    qobject_unref(rsp);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 64 * 4096);
    for (i = 0; i < pages; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 64, buf, list)), ==,
                        NVME_SUCCESS);
    }
    for (i = 0; i < 400; i++) {
        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (seed >> 8) % pages, 1,
                                                 buf, list)), ==,
                        NVME_SUCCESS);
        if (reads) {
            seed = seed * 1103515245 + 12345;
            g_assert_cmphex(femu_rw(&c, NVME_CMD_READ,
                                    ((seed >> 8) % pages) * 8, buf), ==,
                            NVME_SUCCESS);
        }
    }

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-order',"
                    "'property':'x-gc-order'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_test_message("x-gc-order %s: %s", mode, qdict_get_str(rsp, "return"));
    f = g_strsplit(qdict_get_str(rsp, "return"), " ", 0);
    qobject_unref(rsp);
    g_assert_cmpuint(g_strv_length(f), ==, GC_ORDER_FIELDS);
    for (i = 0; i < GC_ORDER_FIELDS; i++) {
        v[i] = g_ascii_strtoull(f[i], NULL, 10);
    }

    g_assert_cmpuint(v[0], >, 0);
    if (on) {
        g_assert_cmpuint(v[1], ==, 0);
        g_assert_cmpuint(v[2], ==, 0);
    } else {
        /* the control: the erase is booked before its copies end */
        g_assert_cmpuint(v[1], >, 0);
        g_assert_cmpuint(v[3], ==, 0);
    }
    /* the copy LUNs and the source LUNs are sealed apart */
    if (reads) {
        g_assert_cmpuint(v[3], >, 0);
        g_assert_cmpuint(v[4], >, 0);
    } else {
        g_assert_cmpuint(v[3], ==, 0);
        g_assert_cmpuint(v[4], ==, 0);
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/* set the uint32 test property @prop of device gc-clock */
static void femu_gc_clock_set(QTestState *qts, const char *prop,
                              uint32_t value)
{
    QDict *rsp = qtest_qmp(qts, "{'execute':'qom-set','arguments':{"
                           "'path':'/machine/peripheral/gc-clock',"
                           "'property':%s,'value':%u}}", prop, value);

    g_assert_true(qdict_haskey(rsp, "return"));
    qobject_unref(rsp);
}

/*
 * Host CPU time must not enter the modelled GC chain (x-gc-clock). The
 * FTL thread stalls GC_HOLD_US before each GC read (x-gc-hold-us), as a
 * slow host would. The NAND times are a few us, so the NAND work of a
 * whole forced loop takes well under GC_HOLD_US. A pass books at its start
 * time, so the fence of each erased line passes the start of its pass by
 * NAND time alone. One booking on the host clock moves the fence by at
 * least GC_HOLD_US. Both copy fences and erase starts are measured, so an
 * erase booked on the host clock also fails.
 *
 *   host   |pass start|hold|rd 1|hold|rd 2| ...
 *   model  |[rd 1][prog 1][rd 2][prog 2]...|fence     (pass clock)
 *   leak   |    hold    [rd 1][prog 1]   hold   [rd 2]...|fence
 *
 * @data: "on", or "control": x-gc-pass-off opens no pass, so each booking
 * takes the host clock and the span must reach GC_HOLD_US.
 */
#define GC_HOLD_US 4000

void femu_test_gc_clock(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool control = !strcmp(data, "control");
    FemuCtrlState c = { 0 };
    const uint32_t pages = 256;
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t victims;
    uint64_t span;
    uint32_t seed = 1;
    QDict *rsp;
    uint32_t i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 64 * 4096);
    for (i = 0; i < pages; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 64, buf, list)), ==,
                        NVME_SUCCESS);
    }
    femu_gc_clock_set(qts, "x-gc-pass-off", control);
    femu_gc_clock_set(qts, "x-gc-hold-us", GC_HOLD_US);
    for (i = 0; i < 200; i++) {
        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (seed >> 8) % pages, 1,
                                                 buf, list)), ==,
                        NVME_SUCCESS);
    }
    femu_gc_clock_set(qts, "x-gc-hold-us", 0);

    rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                    "'path':'/machine/peripheral/gc-clock',"
                    "'property':'x-gc-clock'}}");
    g_assert_true(qdict_haskey(rsp, "return"));
    g_test_message("x-gc-clock %s: %s", (const char *)data,
                   qdict_get_str(rsp, "return"));
    g_assert_cmpint(sscanf(qdict_get_str(rsp, "return"),
                           "%" SCNu64 " %" SCNu64, &victims, &span), ==, 2);
    qobject_unref(rsp);

    g_assert_cmpuint(victims, >, 0);
    if (control) {
        g_assert_cmpuint(span, >=, GC_HOLD_US * 1000ULL);
    } else {
        g_assert_cmpuint(span, <, GC_HOLD_US * 1000ULL / 2);
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * A bbssd device of 2^31 sectors, one past the old limit, starts, and
 * query-femu reports its 64-bit totals. 8 x 4 x 256 x 1024 pages of 256
 * sectors is 2^23 pages, 2^31 sectors.
 */
void femu_test_geometry_big(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    QDict *rsp;
    QDict *ns;
    QDict *geo;

    femu_enable(&c, &femu->dev, alloc);
    ns = femu_query_ns(qts, "'path':'/machine/peripheral/big'", &rsp);
    geo = qdict_get_qdict(ns, "geometry");
    g_assert_cmpuint(qdict_get_int(geo, "total-sectors"), ==, 1ULL << 31);
    g_assert_cmpuint(qdict_get_int(geo, "total-pages"), ==, 1ULL << 23);
    g_assert_cmpuint(qdict_get_int(geo, "total-blocks"), ==, 8192);
    qobject_unref(rsp);
}

/*
 * Kind blocks, paged to the end: one record per flash block, in channel,
 * LUN, plane, block order, whose erase counts sum to block-erases.
 */
static void femu_query_check_blocks(QTestState *qts)
{
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, "", &rsp);
    QDict *geo = qdict_get_qdict(ns, "geometry");
    uint64_t bpp = qdict_get_int(geo, "blocks-per-plane");
    uint64_t total = qdict_get_int(geo, "channels") *
                     qdict_get_int(geo, "luns-per-channel") *
                     qdict_get_int(geo, "planes-per-lun") * bpp;
    uint64_t erases = qdict_get_int(qdict_get_qdict(ns, "counters"),
                                    "block-erases");
    uint64_t sum = 0;
    uint64_t seen = 0;
    uint32_t offset = 0;
    bool more = true;

    qobject_unref(rsp);
    while (more) {
        g_autofree char *args = g_strdup_printf(
            "'kind':'blocks','offset':%u,'limit':4096", offset);
        QList *blocks;
        QListEntry *e;

        ns = femu_query_ns(qts, args, &rsp);
        blocks = qdict_get_qlist(ns, "blocks");
        QLIST_FOREACH_ENTRY(blocks, e) {
            QDict *b = qobject_to(QDict, qlist_entry_obj(e));

            g_assert_cmpuint(qdict_get_int(b, "block"), ==, seen % bpp);
            sum += qdict_get_int(b, "erase-count");
            seen++;
        }
        more = qdict_haskey(ns, "next-offset");
        if (more) {
            offset = qdict_get_int(ns, "next-offset");
            g_assert_cmpuint(offset, ==, seen);
        }
        qobject_unref(rsp);
    }
    g_assert_cmpuint(seen, ==, total);
    g_assert_cmpuint(sum, ==, erases);
    g_assert_cmpuint(sum, >, 0);
}

/*
 * Background write-back (buffer_low_pcent=25 of a 64-page buffer, so the
 * low mark is 16 pages, the high one 57). 40 one-page writes stay below
 * the high mark, so no write writes back on its own. Idle, the FTL thread
 * writes 24 pages back and stops at 16, and query-femu counts them as
 * idle-write-back-pages. Without buffer_low_pcent (@data NULL) all 40
 * stay held and the count reads 0.
 */
void femu_test_buffer_bg(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    QDict *rsp;
    QDict *ns;
    QDict *ctr;
    gint64 deadline;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, FEMU_DATA_SIZE);
    for (int i = 0; i < 40; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        i * (FEMU_DATA_SIZE / c.lba_size),
                                        buf)), ==, NVME_SUCCESS);
    }
    /*
     * The idle passes run on their own schedule: poll up to 5 s for the
     * full count, then check the last reply.
     */
    deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
    for (;;) {
        g_usleep(data ? 50 * 1000 : 300 * 1000);
        ns = femu_query_ns(qts, "", &rsp);
        ctr = qdict_get_qdict(ns, "counters");
        g_assert_true(qdict_haskey(ctr, "idle-write-back-pages"));
        if (!data || qdict_get_int(ctr, "idle-write-back-pages") >= 24 ||
            g_get_monotonic_time() > deadline) {
            break;
        }
        qobject_unref(rsp);
    }
    g_assert_cmpuint(qdict_get_int(ctr, "host-write-pages"), ==, 40);
    g_assert_cmpuint(qdict_get_int(ctr, "nand-write-pages"), ==,
                     data ? 24 : 0);
    g_assert_cmpuint(qdict_get_int(ctr, "idle-write-back-pages"), ==,
                     data ? 24 : 0);
    qobject_unref(rsp);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * A Flush waits for the programs of the idle write-back. 1 s programs and
 * a low mark of 0: the idle step takes the one buffered page out and books
 * its program. The buffer is then empty, but a Flush must still take the
 * rest of that program, most of the second.
 */
void femu_test_buffer_flush_fence(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    int64_t nand = 0;
    int64_t t0;
    uint16_t got;
    QDict *rsp;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x4e, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    for (int i = 0; i < 100 && !nand; i++) {
        QDict *ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp),
                                     "counters");

        nand = qdict_get_int(ctr, "nand-write-pages");
        qobject_unref(rsp);
        if (!nand) {
            g_usleep(10 * 1000);
        }
    }
    g_assert_cmpint(nand, ==, 1);
    cmd.opcode = NVME_CMD_FLUSH;
    cmd.nsid = cpu_to_le32(1);
    t0 = g_get_monotonic_time();
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                    NVME_SUCCESS);
    g_test_message("flush after idle write-back: %" PRId64 " us",
                   g_get_monotonic_time() - t0);
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, 300000);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Disabling the volatile write cache drains the buffer (vwc=1, 1 s
 * programs). A held page is programmed before Set Features completes, so a
 * host that only reads after it does not leave the page in DRAM. A Flush
 * right after still waits for that program.
 */
void femu_test_buffer_vwc_drain(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    int64_t t0;
    uint16_t got;
    QDict *rsp;
    QDict *ctr;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5f, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");
    g_assert_cmpint(qdict_get_int(ctr, "nand-write-pages"), ==, 0);
    qobject_unref(rsp);
    g_assert_cmphex(femu_set_feature(&c, 0x06, false, 0, 0, NULL), ==,
                    NVME_SUCCESS);
    ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");
    g_assert_cmpint(qdict_get_int(ctr, "nand-write-pages"), ==, 1);
    qobject_unref(rsp);
    cmd.opcode = NVME_CMD_FLUSH;
    cmd.nsid = cpu_to_le32(1);
    t0 = g_get_monotonic_time();
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                    NVME_SUCCESS);
    g_test_message("flush after cache disable: %" PRId64 " us",
                   g_get_monotonic_time() - t0);
    g_assert_cmpint(g_get_monotonic_time() - t0, >=, 300000);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

static void femu_place_fail(QTestState *qts, uint32_t n)
{
    femu_place_fail_id(qts, "bp", n);
}

/*
 * A buffered page whose program finds no place stays in the buffer. Three
 * pages are held; the first placement fails, so the Flush fails and
 * programs nothing. A second Flush programs all three. Then a held page
 * meets an FUA write whose placement fails: the write fails, and the held
 * page is still owed, so the next Flush programs it.
 */
void femu_test_buffer_place_fail(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeRwCmd rw = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint16_t got;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x2b, 4096);
    for (int i = 0; i < 3; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        i * (4096 / c.lba_size), buf)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmpint(femu_nand_pages(qts), ==, 0);
    femu_place_fail(qts, 1);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_CAP_EXCEEDED);
    g_assert_cmpint(femu_nand_pages(qts), ==, 0);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_nand_pages(qts), ==, 3);

    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, buf)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(femu_nand_pages(qts), ==, 3);
    femu_place_fail(qts, 1);
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(4096 / c.lba_size - 1);
    rw.control = cpu_to_le16(NVME_RW_FUA);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                    NVME_CAP_EXCEEDED);
    g_assert_cmpint(femu_nand_pages(qts), ==, 3);
    g_assert_cmphex(femu_flush_sc(&c), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_nand_pages(qts), ==, 4);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, buf);
}

/*
 * Indirection unit of 4 pages (iu_pages=4): one 16 KiB write fills unit 0
 * and programs 4 pages. A 4 KiB write to page 1 then reads pages 0, 2 and
 * 3 and programs them again with it: 4 more NAND pages for 1 host page.
 * Without iu_pages (@data NULL) it programs 1.
 */
void femu_test_iu_rmw(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    QDict *rsp;
    QDict *ctr;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5d, 4 * 4096);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 4, buf, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 1, 1, buf, list)), ==,
                    NVME_SUCCESS);
    ctr = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "counters");
    g_assert_cmpuint(qdict_get_int(ctr, "host-write-pages"), ==, 5);
    g_assert_cmpuint(qdict_get_int(ctr, "nand-write-pages"), ==,
                     data ? 8 : 5);
    qobject_unref(rsp);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    guest_free(alloc, list);
    guest_free(alloc, buf);
}

/* @lines records from @offset, and where the listing continues (0 = end) */
static void femu_query_window(QTestState *qts, uint32_t offset, uint32_t limit,
                              uint32_t want, uint32_t next)
{
    g_autofree char *args = g_strdup_printf(
        "'kind':'lines','offset':%u,'limit':%u", offset, limit);
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, args, &rsp);
    QList *lines = qdict_get_qlist(ns, "lines");

    g_assert_cmpuint(qlist_size(lines), ==, want);
    g_assert_cmpuint(qdict_get_int(ns, "offset"), ==, offset);
    if (want) {
        QDict *first = qobject_to(QDict, qlist_peek(lines));

        g_assert_cmpuint(qdict_get_int(first, "id"), ==, offset);
    }
    if (next) {
        g_assert_cmpuint(qdict_get_int(ns, "next-offset"), ==, next);
    } else {
        g_assert_false(qdict_haskey(ns, "next-offset"));
    }
    qobject_unref(rsp);
}

/*
 * query-femu on a bbssd namespace of 19 lines of 16 pages: its counters
 * agree with log page C0h before and after writes and after collection, the
 * valid pages of its lines are the FTL's mappings, windows and selectors
 * are checked, and queries made while writes are in flight all return.
 */
void femu_test_query(void *obj, void *data, QGuestAllocator *alloc)
{
    const char *path = "/machine/peripheral/qf";
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint32_t pages = 256;
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint32_t seed = 1;
    int64_t slowest = 0;
    QDict *rsp;
    QDict *ns;
    QDict *geo;
    int i;

    femu_query_fails(qts, "", "not enabled");

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);

    ns = femu_query_ns(qts, "'path':'/machine/peripheral/qf'", &rsp);
    g_assert_cmpstr(qdict_get_str(qdict_get_qdict(rsp, "return"), "path"), ==,
                    path);
    g_assert_cmpstr(qdict_get_str(qdict_get_qdict(rsp, "return"), "mode"), ==,
                    "bbssd");
    g_assert_cmpuint(qdict_get_int(ns, "nsid"), ==, 1);
    g_assert_cmpstr(qdict_get_str(ns, "mode"), ==, "bbssd");
    g_assert_false(qdict_haskey(ns, "lines"));
    geo = qdict_get_qdict(ns, "geometry");
    g_assert_cmpuint(qdict_get_int(geo, "channels"), ==, 2);
    g_assert_cmpuint(qdict_get_int(geo, "luns-per-channel"), ==, 2);
    g_assert_cmpuint(qdict_get_int(geo, "planes-per-lun"), ==, 1);
    g_assert_cmpuint(qdict_get_int(geo, "blocks-per-plane"), ==, 19);
    g_assert_cmpuint(qdict_get_int(geo, "pages-per-block"), ==, 4);
    g_assert_cmpuint(qdict_get_int(geo, "page-size"), ==, 4096);
    g_assert_cmpuint(qdict_get_int(geo, "pages-per-line"), ==, 16);
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(ns, "line-counts"),
                                   "total"), ==, 19);
    qobject_unref(rsp);
    femu_query_matches_c0h(&c, log);
    femu_query_check_lines(qts, path, 0);

    for (i = 0; i < pages; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 64, buf, list)), ==,
                        NVME_SUCCESS);
    }
    femu_query_matches_c0h(&c, log);
    femu_query_check_lines(qts, path, pages);

    for (i = 0; i < 600; i++) {
        uint32_t npages = i % 4 == 3 ? 64 : 1;
        uint64_t page;

        seed = seed * 1103515245 + 12345;
        page = (seed >> 8) % (pages - npages + 1);
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, page, npages, buf, list)),
                        ==, NVME_SUCCESS);
    }
    ns = femu_query_ns(qts, "", &rsp);
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(ns, "counters"),
                                   "gc-write-pages"), >, 0);
    g_assert_cmpuint(qdict_get_int(qdict_get_qdict(ns, "counters"),
                                   "block-erases"), >, 0);
    qobject_unref(rsp);
    femu_query_matches_c0h(&c, log);
    femu_query_check_lines(qts, path, pages);

    /* windows */
    femu_query_window(qts, 0, 5, 5, 5);
    femu_query_window(qts, 5, 5, 5, 10);
    femu_query_window(qts, 15, 10, 4, 0);
    femu_query_window(qts, 18, 1, 1, 0);
    femu_query_window(qts, 0, 4096, 19, 0);
    femu_query_fails(qts, "'kind':'lines','offset':19", "past its last line");
    femu_query_check_blocks(qts);
    femu_query_fails(qts, "'kind':'blocks','offset':4000000",
                     "past its last block");
    femu_query_fails(qts, "'kind':'lines','limit':0", "limit must be");
    femu_query_fails(qts, "'kind':'lines','limit':4097", "limit must be");
    femu_query_fails(qts, "'offset':1", "only to kind");
    femu_query_fails(qts, "'limit':1", "only to kind");

    /* selectors */
    femu_query_fails(qts, "'nsid':2", "not attached");
    femu_query_fails(qts, "'nsid':0", "not attached");
    femu_query_fails(qts, "'kind':'zones'", "only to znssd");
    femu_query_fails(qts, "'kind':'reclaim-units'",
                     "only with flexible data placement");
    femu_query_fails(qts, "'path':'/machine'", "not a femu device");
    femu_query_fails(qts, "'path':'/machine/peripheral/none'",
                     "not a femu device");
    ns = femu_query_ns(qts, "'nsid':1,'kind':'summary'", &rsp);
    g_assert_cmpuint(qdict_get_int(ns, "nsid"), ==, 1);
    qobject_unref(rsp);

    /*
     * Queries while writes are in flight: the queue is filled, every query
     * must return within a second, and every write must then complete.
     */
    for (int round = 0; round < 4; round++) {
        for (i = 0; i < FEMU_QSIZE - 1; i++) {
            NvmeRwCmd rw;

            memset(&rw, 0, sizeof(rw));
            rw.opcode = NVME_CMD_WRITE;
            rw.nsid = cpu_to_le32(1);
            rw.dptr.prp1 = cpu_to_le64(buf);
            rw.slba = cpu_to_le64((uint64_t)((round * 31 + i * 7) % pages) *
                                  (4096 / c.lba_size));
            rw.nlb = cpu_to_le16(4096 / c.lba_size - 1);
            femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        }
        for (i = 0; i < 8; i++) {
            int64_t start = g_get_monotonic_time();

            ns = femu_query_ns(qts, i % 2 ? "'kind':'lines'" : "", &rsp);
            qobject_unref(rsp);
            slowest = MAX(slowest, g_get_monotonic_time() - start);
            g_assert_cmpint(slowest, <, G_USEC_PER_SEC);
        }
        for (i = 0; i < FEMU_QSIZE - 1; i++) {
            g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                            NVME_SUCCESS);
        }
    }
    g_test_message("slowest query with writes in flight: %" PRId64 " us",
                   slowest);
    femu_query_matches_c0h(&c, log);
    femu_query_check_lines(qts, path, pages);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    femu_query_fails(qts, "", "not enabled");
}

/*
 * A controller with a bbssd and a kvssd namespace and the ONFI profile:
 * one reply, both entries with the same media timing, and kind lines
 * refused on the kvssd one.
 */
void femu_test_query_media_mixed(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const FemuMediaWant *kv = femu_media_want("kvssd-m26");
    QDict *rsp;
    QList *nss;

    femu_enable(&c, &femu->dev, alloc);
    rsp = femu_query(qts, "");
    g_assert_true(qdict_haskey(rsp, "return"));
    nss = qdict_get_qlist(qdict_get_qdict(rsp, "return"), "namespaces");
    g_assert_cmpuint(qlist_size(nss), ==, 2);
    femu_media_check(qobject_to(QDict, qlist_entry_obj(qlist_first(nss))),
                     femu_media_want("m26-2lun"));
    femu_media_check(qobject_to(QDict, qlist_entry_obj(
                         qlist_next(qlist_first(nss)))), kv);
    qobject_unref(rsp);
    femu_query_fails(qts, "'nsid':2,'kind':'lines'", "does not apply");
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A worn-out block raises a SMART event when the host enabled its kind in
 * Asynchronous Event Configuration (@data): bit 0, the spare falling below
 * its threshold, reports information 02h; bit 2, reliability, reports 00h.
 * With neither enabled the request stays outstanding. This device crosses
 * both: a line retires, using up the spare, and blocks stay overworn.
 */
void femu_test_wear_aer(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    uint32_t aec = g_ascii_strtoull(data, NULL, 0);
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    NvmeCqe cqe;
    NvmeCmd cmd;
    uint32_t result;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);
    g_assert_cmpint(femu_set_feature(&c, NVME_ASYNCHRONOUS_EVENT_CONF, false,
                                     0, aec, NULL), ==, NVME_SUCCESS);

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_CMD_ASYNC_EV_REQ;
    femu_submit(&c, &c.admin, &cmd);

    femu_wear_workload(&c, buf, list);

    if (!aec) {
        /* the event bottom half has had the whole workload to run */
        qtest_memread(qts, c.admin.cq_addr +
                      c.admin.cq_head * sizeof(NvmeCqe), &cqe, sizeof(cqe));
        g_assert_cmpint(le16_to_cpu(cqe.status) & 1, !=, c.admin.phase);
    } else {
        g_assert_cmpint(femu_complete(&c, &c.admin, NULL, &result), ==,
                        NVME_SUCCESS);
        g_test_message("AER result 0x%x", result);
        g_assert_cmphex(result & 0x7, ==, NVME_AER_TYPE_SMART);
        g_assert_cmphex((result >> 8) & 0xff, ==,
                        aec & NVME_SMART_SPARE ?
                        NVME_AER_INFO_SMART_SPARE_THRESH :
                        NVME_AER_INFO_SMART_RELIABILITY);
        g_assert_cmphex((result >> 16) & 0xff, ==, NVME_LOG_SMART_INFO);
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    /* each warning is raised once: the next test needs a new device */
    qos_invalidate_command_line();
}

/*
 * query-femu names retired and spare lines, counts them, and finds no valid
 * page in them, while every mapped page stays where the map says. This
 * device retires 5 lines and keeps 8 spare lines.
 */
void femu_test_wear_query(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    QDict *rsp;
    QDict *cnt;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);
    femu_wear_workload(&c, buf, list);

    femu_query_check_lines(qts, "/machine/peripheral/gc-test", 256);
    cnt = qdict_get_qdict(femu_query_ns(qts, "", &rsp), "line-counts");
    g_assert_cmpuint(qdict_get_int(cnt, "retired"), ==, 5);
    g_assert_cmpuint(qdict_get_int(cnt, "spare"), ==, 8);
    qobject_unref(rsp);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    /* the device is worn out now: the next test must not inherit it */
    qos_invalidate_command_line();
}

/*
 * Static wear levelling. 16 lines of cold data are written once, then one
 * hot logical line is rewritten 400 times. Without levelling, the lines the
 * hot data cycles through take every erase and the cold lines none. With it,
 * cold lines move into worn free lines and the young ones rejoin the
 * rotation. @data pins the erase spread over lines in service at the end
 * (most erases of any block, less fewest) and the number of moves. Every move
 * copies one full line, levelling copies at most a quarter of the host pages,
 * and the mapping stays exact.
 */
void femu_test_wear_level(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t want_spread, want_moves, moves, pages, host;
    g_autofree char *args = g_strdup(
        "'path':'/machine/peripheral/gc-test','kind':'lines','limit':4096");
    uint8_t page[512];
    uint64_t lo = UINT64_MAX, hi = 0;
    QListEntry *e;
    QDict *rsp;
    QDict *ns;
    int i;

    bool wz = g_str_has_prefix(data, "wz ");
    bool cb = g_str_has_prefix(data, "cb ");

    g_assert_cmpint(sscanf(wz || cb ? data + 3 : data,
                           "%" SCNu64 " %" SCNu64,
                           &want_spread, &want_moves), ==, 2);
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);
    for (i = 0; i < 256; i += 16) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 16, buf, list)), ==,
                        NVME_SUCCESS);
    }
    for (i = 0; i < 400; i++) {
        /* Write Zeroes programs the pages too, so it must level the same */
        g_assert_cmphex(wz ? femu_write_zeroes(&c, 240 * 8, 128) :
                        FEMU_SC(femu_write_pages(&c, 240, 16, buf, list)), ==,
                        NVME_SUCCESS);
    }

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    host = ldq_le_p(page + 8);
    moves = ldq_le_p(page + 136);
    pages = ldq_le_p(page + 144);

    ns = femu_query_ns(qts, args, &rsp);
    QLIST_FOREACH_ENTRY(qdict_get_qlist(ns, "lines"), e) {
        QDict *l = qobject_to(QDict, qlist_entry_obj(e));

        lo = MIN(lo, (uint64_t)qdict_get_int(l, "erase-max"));
        hi = MAX(hi, (uint64_t)qdict_get_int(l, "erase-max"));
    }
    qobject_unref(rsp);
    g_test_message("spread %" PRIu64 ", %" PRIu64 " moves, %" PRIu64
                   " pages, %" PRIu64 " host pages", hi - lo, moves, pages,
                   host);
    g_assert_cmpuint(pages, ==, moves * 16);
    g_assert_cmpuint(pages * 4, <=, host);
    g_assert_cmpuint(hi - lo, ==, want_spread);
    g_assert_cmpuint(moves, ==, want_moves);
    if (cb) {
        /*
         * A full line is valid on every die, so each of its moves matches,
         * and this workload leaves collection nothing else to move.
         */
        g_test_message("%" PRIu64 " pages by copyback", ldq_le_p(page + 248));
        g_assert_cmpuint(ldq_le_p(page + 248), ==, pages);
    }
    femu_query_check_lines(qts, "/machine/peripheral/gc-test", 256);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

static void femu_check_tier(QTestState *qts, int id, int cell, int valid)
{
    g_autofree char *args = g_strdup_printf(
        "'path':'/machine/peripheral/mixed','kind':'lines',"
        "'offset':%d,'limit':1", id);
    QDict *rsp;
    QDict *ns = femu_query_ns(qts, args, &rsp);
    QDict *line = qobject_to(QDict, qlist_peek(qdict_get_qlist(ns, "lines")));

    g_assert_cmpint(qdict_get_int(line, "id"), ==, id);
    g_assert_cmpint(qdict_get_int(line, "cell-bits"), ==, cell);
    g_assert_cmpint(qdict_get_int(line, "vpc"), ==, valid);
    qobject_unref(rsp);
}

void femu_test_nand_tiers(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 4096);
    /* Cold lines consume both QLC lines, then fall back to TLC. */
    g_assert_cmphex(femu_write_pages(&c, 0, 64, buf, list), ==, NVME_SUCCESS);
    femu_check_tier(qts, 30, 4, 16);
    femu_check_tier(qts, 31, 4, 16);
    femu_check_tier(qts, 2, 3, 16);
    femu_check_tier(qts, 0, 1, 0);
    /* Rewrites fill SLC then MLC before taking the next free TLC line. */
    g_assert_cmphex(femu_write_pages(&c, 0, 48, buf, list), ==, NVME_SUCCESS);
    femu_check_tier(qts, 0, 1, 16);
    femu_check_tier(qts, 1, 2, 16);
    femu_check_tier(qts, 5, 3, 16);
    femu_check_tier(qts, 30, 4, 0);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Fill line 0 with 128 pages and deallocate @dealloc of them, write @skew
 * more pages, then fill other lines until collection takes line 0. Returns
 * the state of line 0 then; @lpn is the next unwritten page and @vpc the
 * valid pages left in line 0.
 */
static char *femu_pace_setup(FemuCtrlState *c, const char *path, uint64_t buf,
                             uint64_t list, uint32_t dealloc, uint32_t skew,
                             uint64_t *lpn, uint64_t *vpc)
{
    QTestState *qts = c->pdev->bus->qts;
    char *st = NULL;
    int n;

    qtest_memset(qts, buf, 0x5a, 16 * 4096);
    for (*lpn = 0; *lpn < 128; *lpn += 16) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(c, *lpn, 16, buf, list)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(femu_dealloc_pages(c, 0, dealloc, list), ==,
                    NVME_SUCCESS);
    if (skew) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(c, *lpn, skew, buf, list)),
                        ==, NVME_SUCCESS);
        *lpn += skew;
    }
    /* at most up to the end of the 14 MiB namespace */
    for (n = 0; n < 216; n++) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(c, *lpn, 16, buf, list)), ==,
                        NVME_SUCCESS);
        *lpn += 16;
        g_free(st);
        st = femu_line_state(qts, path, 0, vpc);
        if (strcmp(st, "victim")) {
            break;
        }
    }
    g_test_message("line 0 %s with %" PRIu64 " valid pages after %" PRIu64
                   " host pages", st, *vpc, *lpn);
    return st;
}

/*
 * Paced collection on one LUN with 128-page lines. Line 0 is filled, then
 * half of it is deallocated, so V0 = 64 and it frees R = 64 pages. Other
 * lines fill until the free lines reach the background threshold and line 0
 * is chosen. From then on each 1-page host write copies exactly one of its
 * pages, and the 64th frees it, with no forced pass. "trim" empties the victim
 * with a deallocation instead; "off" is the whole-line pass for contrast.
 * "format" formats the namespace after 5 copies, so the next write finishes
 * the empty victim; "reset" resets the controller after 5 copies, which keeps
 * the FTL, so pacing goes on to 64.
 */
void femu_test_gc_pace(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *path = "/machine/peripheral/gc-test";
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t lpn = 0;
    uint64_t vpc = 0;
    char *st;
    int n;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    st = femu_pace_setup(&c, path, buf, list, 64, 0, &lpn, &vpc);

    if (!strcmp(mode, "off")) {
        /* the background pass moves all 64 pages in one request */
        g_assert_cmpstr(st, ==, "free");
        g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 0);
        g_assert_cmpuint(femu_c0h_field(&c, log, 232), ==, 0);
    } else if (!strcmp(mode, "takeover")) {
        /*
         * Both thresholds are three lines, so the next write starts at the
         * forced threshold: its forced pass finishes the paced line.
         */
        g_assert_cmpstr(st, ==, "reclaiming");
        /* the namespace is full: overwrite a page of another line */
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 1000, 1, buf, list)), ==,
                        NVME_SUCCESS);
        g_free(st);
        st = femu_line_state(qts, path, 0, &vpc);
        g_assert_cmpstr(st, ==, "free");
        g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 0);
        g_assert_cmpuint(femu_c0h_field(&c, log, 232), ==, 0);
        g_assert_cmpuint(femu_c0h_field(&c, log, 240), ==, 1);
        g_assert_cmpuint(femu_c0h_field(&c, log, 200), >=, 1);
    } else if (!strcmp(mode, "format")) {
        g_assert_cmpstr(st, ==, "reclaiming");
        for (n = 1; n <= 5; n++) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn++, 1, buf, list)),
                            ==, NVME_SUCCESS);
        }
        g_assert_cmpint(FEMU_SC(femu_format(&c, 1, 0, 0)), ==, NVME_SUCCESS);
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 1, buf, list)), ==,
                        NVME_SUCCESS);
        g_free(st);
        st = femu_line_state(qts, path, 0, &vpc);
        g_assert_cmpstr(st, ==, "free");
        g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 5);
        g_assert_cmpuint(femu_c0h_field(&c, log, 232), ==, 1);
        /* only the page written after the format is mapped */
        lpn = 1 + 64;
    } else if (!strcmp(mode, "reset")) {
        g_assert_cmpstr(st, ==, "reclaiming");
        for (n = 1; n <= 64; n++) {
            if (n == 6) {
                femu_disable(&c);
                femu_enable(&c, &femu->dev, alloc);
                femu_create_io_queues(&c);
                g_free(st);
                st = femu_line_state(qts, path, 0, &vpc);
                g_assert_cmpstr(st, ==, "reclaiming");
                g_assert_cmpuint(vpc, ==, 59);
            }
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn++, 1, buf, list)),
                            ==, NVME_SUCCESS);
        }
        g_free(st);
        st = femu_line_state(qts, path, 0, &vpc);
        g_assert_cmpstr(st, ==, "free");
        g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 64);
        g_assert_cmpuint(femu_c0h_field(&c, log, 232), ==, 1);
    } else if (!strcmp(mode, "trim")) {
        g_assert_cmpstr(st, ==, "reclaiming");
        g_assert_cmpuint(vpc, ==, 64);
        /* nothing left to copy: the end of this request frees the line */
        g_assert_cmphex(femu_dealloc_pages(&c, 64, 64, list), ==,
                        NVME_SUCCESS);
        g_free(st);
        st = femu_line_state(qts, path, 0, &vpc);
        g_assert_cmpstr(st, ==, "free");
        g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 0);
        g_assert_cmpuint(femu_c0h_field(&c, log, 232), ==, 1);
    } else {
        g_assert_cmpstr(st, ==, "reclaiming");
        g_assert_cmpuint(vpc, ==, 64);
        for (n = 1; n <= 64; n++) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn++, 1, buf, list)),
                            ==, NVME_SUCCESS);
            g_free(st);
            st = femu_line_state(qts, path, 0, &vpc);
            if (n < 64) {
                g_assert_cmpstr(st, ==, "reclaiming");
                g_assert_cmpuint(vpc, ==, 64 - n);
            }
        }
        g_assert_cmpstr(st, ==, "free");
        g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 64);
        g_assert_cmpuint(femu_c0h_field(&c, log, 232), ==, 1);
    }
    g_assert_cmpuint(femu_c0h_field(&c, log, 240), ==,
                     !strcmp(mode, "takeover"));
    /* 64 pages were deallocated, and "trim" deallocates 64 more */
    femu_query_check_lines(qts, path,
                           lpn - 64 - (strcmp(mode, "trim") ? 0 : 64));

    g_free(st);
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * The budget. Line 0 keeps 32 valid pages, so it frees R = 96 and the
 * nominal rate is one copy per three host pages: 96 host pages and 32 copies,
 * 128 allocations. The 8 skew pages leave the data line 8 pages in when the
 * free lines reach the background threshold, which is the forced threshold
 * plus one, so only 120 allocations remain before a forced pass. The budget
 * check copies ceil(8 * 32 / 96) = 3 pages at once, and the line is free
 * before the forced threshold, with no takeover.
 */
void femu_test_gc_pace_budget(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *path = "/machine/peripheral/gc-test";
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t lpn, vpc;
    char *st;
    int n;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    st = femu_pace_setup(&c, path, buf, list, 96, 8, &lpn, &vpc);
    g_assert_cmpstr(st, ==, "reclaiming");
    g_assert_cmpuint(vpc, ==, 29);
    g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 3);

    /* the nominal rate: one copy per three host pages */
    for (n = 1; n <= 3; n++) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn++, 1, buf, list)), ==,
                        NVME_SUCCESS);
    }
    g_free(st);
    st = femu_line_state(qts, path, 0, &vpc);
    g_assert_cmpuint(vpc, ==, 28);

    for (n = 0; n < 200 && strcmp(st, "free"); n++) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn++, 1, buf, list)), ==,
                        NVME_SUCCESS);
        g_free(st);
        st = femu_line_state(qts, path, 0, &vpc);
    }
    g_test_message("line 0 %s after %d more host pages", st, n + 3);
    if (data) {
        /* The fixed budget needs 87 host pages for the remaining copies. */
        g_assert_cmpint(n + 3, <, 87);
    }
    g_assert_cmpstr(st, ==, "free");
    g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 32);
    g_assert_cmpuint(femu_c0h_field(&c, log, 232), ==, 1);
    g_assert_cmpuint(femu_c0h_field(&c, log, 240), ==, 0);
    g_assert_cmpuint(femu_c0h_field(&c, log, 200), ==, 0);
    femu_query_check_lines(qts, path, lpn - 96);

    g_free(st);
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * The latency a whole-line pass puts on the next writes, against paced
 * collection, on one LUN so the copies queue behind each other. With 0.2 ms
 * reads, 4 ms programs and a 1 ms erase, one pass over 64 valid pages books
 * about 270 ms; a paced write waits for one copy, about 4 ms, before its own
 * 4 ms program. The off bound is half the pass, so a host delay of up to
 * 135 ms before the first timed write still leaves it red.
 */
void femu_test_gc_pace_timing(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    const char *path = "/machine/peripheral/gc-test";
    bool on = !strcmp(data, "on");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t lpn, vpc;
    int64_t max_ms = 0;
    char *st;
    int n;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    st = femu_pace_setup(&c, path, buf, list, 64, 0, &lpn, &vpc);
    g_assert_cmpstr(st, ==, on ? "reclaiming" : "free");
    for (n = 0; n < 80; n++) {
        int64_t t0 = g_get_monotonic_time();
        int64_t ms;

        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn++, 1, buf, list)), ==,
                        NVME_SUCCESS);
        ms = (g_get_monotonic_time() - t0) / 1000;
        max_ms = MAX(max_ms, ms);
    }
    g_test_message("gc_pace %s: slowest of 80 writes %" PRId64 " ms",
                   on ? "on" : "off", max_ms);
    if (on) {
        /* the same work was done: every page copied, the line freed */
        g_assert_cmpint(max_ms, <, 60);
        g_assert_cmpuint(femu_c0h_field(&c, log, 224), ==, 64);
        g_assert_cmpuint(femu_c0h_field(&c, log, 232), ==, 1);
    } else {
        g_assert_cmpint(max_ms, >, 135);
    }

    g_free(st);
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Copyback on 2 channels x 2 LUNs, 32-page blocks, so a line is 128 pages and
 * page k of line 0 sits on channel k % 2, LUN (k / 2) % 2. A transfer takes
 * 2 ms and every array step 0.1 ms. Line 0 is filled, then:
 *   "on", "off": pages 0-63 are deallocated, so each die keeps 16 valid
 *     pages. Collection moves 64 pages. Off, each move puts two transfers
 *     on the channels, about 128 ms per channel, and the write that waits
 *     for them is slow. On, every move finds its destination die and goes
 *     by copyback, with no transfer.
 *   "oneddie": only pages with k % 4 == 0 stay, all 32 on channel 0 LUN 0.
 *     The destination steps through the four dies, so a quarter of the 32
 *     moves land on that die and go by copyback; the rest go off-chip.
 *
 * "on" and "off" also time the writes on the device (io_stages=on). The
 * hold stage of a command runs from its return from the FTL to its due
 * time: the model's media wait that remains at the return. A busy host
 * delays the return and the post, so it can shorten hold, not lengthen it:
 *
 *   wall  |submit|  ftl  |======== hold ========|post|
 *                        ^ return               ^ due
 *
 * A host write's own 16 transfers hold it about 16 ms. A move that puts
 * its transfers on the channels adds up to 128 ms to the write behind it.
 * "off" only logs hold: a stall before the return can use up its wait.
 */
void femu_test_gc_copyback(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *path = "/machine/peripheral/gc-test";
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t lpn, vpc = 0, gc0, cb, gc;
    uint64_t mapped, lost, orphans, dealloc;
    int64_t max_ms = 0;
    int64_t hold_ms = 0;
    bool stages = !strcmp(mode, "on") || !strcmp(mode, "off");
    int writes = 0;
    char *st = NULL;
    int n;

    if (femu_cb_page && !strcmp(mode, "parity")) {
        unlink(femu_cb_page);
        g_clear_pointer(&femu_cb_page, g_free);
    }
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 16 * 4096);
    for (lpn = 0; lpn < 128; lpn += 16) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn, 16, buf, list)), ==,
                        NVME_SUCCESS);
    }
    if (!strcmp(mode, "oneddie")) {
        for (n = 0; n < 128; n++) {
            if (n % 4) {
                g_assert_cmphex(femu_dealloc_pages(&c, n, 1, list), ==,
                                NVME_SUCCESS);
            }
        }
    } else {
        g_assert_cmphex(femu_dealloc_pages(&c, 0, 64, list), ==,
                        NVME_SUCCESS);
    }
    /*
     * One more page on each of the 4 LUNs moves every write pointer by
     * one page, so source and destination pages differ in parity.
     */
    if (!strcmp(mode, "parity")) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn, 4, buf, list)), ==,
                        NVME_SUCCESS);
        lpn += 4;
    }
    gc0 = femu_c0h_field(&c, log, 16);
    if (stages) {
        qobject_unref(qtest_qmp(qts, "{'execute':'query-femu-stages',"
                                "'arguments':{'reset':true}}"));
    }
    for (n = 0; n < 216; n++) {
        int64_t t0 = g_get_monotonic_time();

        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn, 16, buf, list)), ==,
                        NVME_SUCCESS);
        max_ms = MAX(max_ms, (g_get_monotonic_time() - t0) / 1000);
        writes++;
        lpn += 16;
        g_free(st);
        st = femu_line_state(qts, path, 0, &vpc);
        if (strcmp(st, "victim")) {
            break;
        }
    }
    /* the write after collection waits for whatever it left on the media */
    {
        int64_t t0 = g_get_monotonic_time();

        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, lpn, 16, buf, list)), ==,
                        NVME_SUCCESS);
        max_ms = MAX(max_ms, (g_get_monotonic_time() - t0) / 1000);
        writes++;
    }
    /* each write of the loop is one command, timed in every stage */
    if (stages) {
        hold_ms = femu_stage_hold_max_ms(qts, writes);
    }
    g_assert_cmpstr(st, ==, "free");
    /* every live page still maps to the one copy that holds it */
    dealloc = strcmp(mode, "oneddie") ? 64 : 96;
    femu_ftl_check(qts, &mapped, &lost, &orphans);
    g_assert_cmpuint(mapped, ==, lpn + 16 - dealloc);
    g_assert_cmpuint(lost, ==, 0);
    g_assert_cmpuint(orphans, ==, 0);
    femu_query_check_lines(qts, path, mapped);
    gc = femu_c0h_field(&c, log, 16) - gc0;
    cb = femu_c0h_field(&c, log, 248);
    g_test_message("gc_copyback %s: %" PRIu64 " moved, %" PRIu64
                   " by copyback, slowest write %" PRId64 " ms, longest "
                   "media wait %" PRId64 " ms", mode, gc, cb, max_ms, hold_ms);
    if (!strcmp(mode, "off")) {
        /* a device that does not ask for copyback has it off */
        QDict *rsp = qtest_qmp(qts, "{'execute':'qom-get','arguments':{"
                               "'path':'/machine/peripheral/gc-test',"
                               "'property':'gc_copyback'}}");

        g_assert_false(qdict_get_bool(rsp, "return"));
        qobject_unref(rsp);
        g_assert_cmpuint(gc, ==, 64);
        g_assert_cmpuint(cb, ==, 0);
        g_assert_cmpint(max_ms, >, 100);
    } else if (!strcmp(mode, "on")) {
        g_assert_cmpuint(gc, ==, 64);
        g_assert_cmpuint(cb, ==, 64);
        /*
         * Each write books about 16 ms of its own transfers, so some of
         * the many writes are expected to keep part of that in hold.
         */
        g_assert_cmpint(hold_ms, >=, 4);
        g_assert_cmpint(hold_ms, <, 60);
    } else if (!strcmp(mode, "pd")) {
        /* pages 16-19 of each block are edge wordlines with an ECC cost */
        g_assert_cmpuint(gc, ==, 64);
        g_assert_cmpuint(cb, ==, 48);
    } else if (!strcmp(mode, "parity")) {
        /*
         * A parameter page without odd to even copyback (bytes 6-7 bit 4):
         * parity-split copyback cursors pair even sources with even
         * destinations and odd with odd, so all 64 moves stay on the die.
         */
        g_assert_cmpuint(gc, ==, 64);
        g_assert_cmpuint(cb, ==, 64);
    } else {
        g_assert_cmpuint(gc, ==, 32);
        g_assert_cmpuint(cb, ==, 8);
    }

    g_free(st);
    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* read_prio refuses the bus phases it would leave behind */
void femu_test_read_prio_refused(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const char *const phases[] = {
        "cmd_addr_lat", "pg_xfer_lat", "ch_xfer_lat", "status_lat",
    };
    int i;

    for (i = 0; i < ARRAY_SIZE(phases); i++) {
        g_autofree char *args = g_strdup_printf(
            "{'driver':'femu','id':'rp-refused','addr':'5','devsz_mb':16,"
            "'femu_mode':1,'read_prio':1,'%s':1000}", phases[i]);
        QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':%p}",
                               qobject_from_json(args, &error_abort));
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", phases[i], desc);
        g_assert_nonnull(strstr(desc, "read_prio needs the plain channel"));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/* prog_pass2_ns refuses the program paths that skip the fine pass */
void femu_test_prog_pass2_refused(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    static const char *const extra[] = {
        "'prog_pass2_ns':-1",
        "'prog_pass2_lag':2",
        "'prog_pass2_ns':1000,'prog_pass2_lag':17",
        "'prog_pass2_ns':1000,'mp_program':1",
        "'prog_pass2_ns':1000,'gc_copyback':true",
        "'prog_pass2_ns':1000,'mapping':'hybrid'",
    };
    int i;

    for (i = 0; i < ARRAY_SIZE(extra); i++) {
        g_autofree char *args = g_strdup_printf(
            "{'driver':'femu','id':'p2-refused','addr':'5','devsz_mb':16,"
            "'femu_mode':1,%s}", extra[i]);
        QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':%p}",
                               qobject_from_json(args, &error_abort));
        const char *desc;

        g_assert_true(qdict_haskey(rsp, "error"));
        desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
        g_test_message("%s: %s", extra[i], desc);
        g_assert_nonnull(strstr(desc, "prog_pass2"));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/*
 * The thermal model on the virtual clock, which only the test moves. With
 * ambient 300 K, 10 K per W and a 1 s time constant:
 *   "idle": 1 W gives T(t) = 300 + 10 (1 - e^-t), so 301 K at 0.1 s, 304 at
 *     0.5 s, 305 at 0.6 s, 306 at 1 s and 309 at 2 s;
 *   "pulse": 1000 plane programs of 1 mJ each are 1 J in the first 0.1 s
 *     step, 10 W, so 300 + 100 (1 - e^-0.1) = 309.5 -> 310 K, then with no
 *     power 300 + 9.516 e^-0.9 = 303.9 -> 304 K at 1 s;
 *   "off": no model, so 300 K whatever the load and the clock.
 */
void femu_test_thermal(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t progs;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    g_assert_cmpuint(femu_smart_temp(&c, log, NULL), ==, 300);

    if (!strcmp(mode, "idle")) {
        qtest_clock_step(qts, 100 * SCALE_MS);
        g_assert_cmpuint(femu_smart_temp(&c, log, NULL), ==, 301);
        qtest_clock_step(qts, 400 * SCALE_MS);
        g_assert_cmpuint(femu_smart_temp(&c, log, NULL), ==, 304);
        qtest_clock_step(qts, 100 * SCALE_MS);
        g_assert_cmpuint(femu_smart_temp(&c, log, NULL), ==, 305);
        qtest_clock_step(qts, 400 * SCALE_MS);
        g_assert_cmpuint(femu_smart_temp(&c, log, NULL), ==, 306);
        qtest_clock_step(qts, 1000 * SCALE_MS);
        g_assert_cmpuint(femu_smart_temp(&c, log, NULL), ==, 309);
    } else {
        /* 1000 pages, each one plane program, with the clock stopped */
        progs = femu_c0h_field(&c, log, 168);
        qtest_memset(qts, buf, 0x6b, 16 * 4096);
        for (i = 0; i < 1000; i += 8) {
            g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 8, buf, list)), ==,
                            NVME_SUCCESS);
        }
        g_assert_cmpuint(femu_c0h_field(&c, log, 168) - progs, ==, 1000);
        qtest_clock_step(qts, 100 * SCALE_MS);
        g_assert_cmpuint(femu_smart_temp(&c, log, NULL), ==,
                         strcmp(mode, "off") ? 310 : 300);
        qtest_clock_step(qts, 900 * SCALE_MS);
        g_assert_cmpuint(femu_smart_temp(&c, log, NULL), ==,
                         strcmp(mode, "off") ? 304 : 300);
    }

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * The temperature event. With the idle trace above and an over threshold of
 * 305 K, the temperature reaches 305 K at the 0.6 s step: an outstanding
 * Asynchronous Event Request completes then (SMART, temperature, log 02h:
 * 0x00020101), not at 0.5 s, and SMART sets critical warning bit 1. After
 * the host reads the log, a device that stays hot raises no second event.
 */
void femu_test_thermal_event(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t log = guest_alloc(alloc, 512);
    uint32_t result;
    uint16_t want, got;
    uint8_t warning;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_ASYNCHRONOUS_EVENT_CONF,
                                             false, 0, NVME_SMART_TEMPERATURE,
                                             NULL)), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_TEMPERATURE_THRESHOLD,
                                             false, 0, 305, NULL)), ==,
                    NVME_SUCCESS);
    want = femu_aer(&c);

    qtest_clock_step(qts, 500 * SCALE_MS);
    g_usleep(50 * 1000);
    g_assert_false(femu_cq_ready(&c, &c.admin));
    qtest_clock_step(qts, 100 * SCALE_MS);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.admin, &got, &result)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(got, ==, want);
    g_assert_cmphex(result, ==, 0x00020101);
    g_assert_cmpuint(femu_smart_temp(&c, log, &warning), ==, 305);
    g_assert_cmphex(warning & NVME_SMART_TEMPERATURE, ==,
                    NVME_SMART_TEMPERATURE);

    /*
     * The log was read; still hot, and the same event setting written again,
     * so the next request stays outstanding.
     */
    g_assert_cmpint(FEMU_SC(femu_set_feature(&c, NVME_ASYNCHRONOUS_EVENT_CONF,
                                             false, 0, NVME_SMART_TEMPERATURE,
                                             NULL)), ==, NVME_SUCCESS);
    femu_aer(&c);
    qtest_clock_step(qts, 1000 * SCALE_MS);
    g_usleep(50 * 1000);
    g_assert_false(femu_cq_ready(&c, &c.admin));

    guest_free(alloc, log);
    femu_disable(&c);
    qos_invalidate_command_line();
}

void femu_test_thermal_refused(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'thermal_tau_ms':1000", "thermal_tau_ms needs thermal_r" },
        { "'thermal_tau_ms':1000,'thermal_r':10,'thermal_step_ms':0",
          "thermal_step_ms must be 1 to 60000" },
        { "'thermal_tau_ms':1000,'thermal_r':10,'thermal_step_ms':60001",
          "thermal_step_ms must be 1 to 60000" },
        { "'thermal_tau_ms':1000,'thermal_r':10,'ns_mgmt':true",
          "namespace management" },
    };
    QDict *rsp;
    int i;

    for (i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'thermal','addr':'5','devsz_mb':1,"
            "'femu_mode':1,%s}}", cases[i].opts);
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
#define FEMU_PM_TS              0x100000000ULL
#define FEMU_PM_MS              ((1ULL << 48) - 1)

/* the Power Measurement log page (Figure 297), 64 bytes */
static void femu_pmeas_read(FemuCtrlState *c, uint64_t log, uint8_t *page)
{
    g_assert_cmphex(FEMU_SC(femu_get_log(c, FEMU_LOG_POWER_MEAS, log, 64, 0)),
                    ==, NVME_SUCCESS);
    qtest_memread(c->pdev->bus->qts, log, page, 64);
}

/* Get Log Page 25h with @nsid */
static uint16_t femu_pmeas_log_ns(FemuCtrlState *c, uint32_t nsid,
                                  uint64_t buf)
{
    NvmeCmd cmd = { 0 };

    cmd.opcode = NVME_ADM_CMD_GET_LOG_PAGE;
    cmd.nsid = cpu_to_le32(nsid);
    cmd.dptr.prp1 = cpu_to_le64(buf);
    cmd.cdw10 = cpu_to_le32(FEMU_LOG_POWER_MEAS | (64 / 4 - 1) << 16);
    return femu_admin(c, &cmd);
}

/*
 * Power Measurement with power_meas=on, idle_mw 500 and 1 mJ per plane
 * program. 1000 programs booked before the first tick give 1 J in that
 * interval: 1.5 W (15000 at 0.0001 W, scale 01b). The next two intervals
 * are 0.5 W, so after 3 s the average is 0.8333 W (8333). Start with SMT 1
 * stops after 60 intervals; the log stays across a controller reset.
 */
void femu_test_pmeas(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 4096);
    uint8_t page[64];
    uint32_t result;
    uint64_t smts;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    /* a host Timestamp, so the log's timestamps have a known floor */
    qtest_writeq(qts, buf, FEMU_PM_TS);
    g_assert_cmphex(femu_timestamp(&c, true, 0, 0, buf), ==, NVME_SUCCESS);

    /* CTRATT.PMS, IPMSR 1 s (SRS 5h, SRV 100), MSMT 0 */
    g_assert_cmphex(femu_identify(&c, 0, 1, 0, log), ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readl(qts, log + 96) & (1u << 21), ==, 1u << 21);
    g_assert_cmphex(qtest_readw(qts, log + 392), ==, 0x0564);
    g_assert_cmphex(qtest_readw(qts, log + 394), ==, 0);

    /* nothing measured yet: MIPWRTS and EPF only */
    femu_pmeas_read(&c, log, page);
    g_assert_cmpuint(page[0], ==, 0);
    g_assert_cmpuint(page[1], ==, 0);
    g_assert_cmphex(lduw_le_p(page + 2), ==, 0x000c);
    g_assert_cmpuint(ldl_le_p(page + 4), ==, 64);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 0);
    g_assert_cmpuint(ldq_le_p(page + 16), ==, 0);
    g_assert_cmpuint(lduw_le_p(page + 24), ==, 8);
    g_assert_cmpuint(lduw_le_p(page + 26), ==, 250);
    g_assert_cmpuint(lduw_le_p(page + 28), ==, 0);
    g_assert_cmphex(ldl_le_p(page + 40), ==, 1u << 16);
    g_assert_cmphex(ldl_le_p(page + 44), ==, 1u << 16);
    g_assert_cmpuint(ldq_le_p(page + 48), ==, 0);
    g_assert_cmpuint(page[56], ==, 255);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FID_POWER_MEAS, 0, 0, 0,
                                             &result)), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0);

    /* only type 0h; only actions 0h and 1h; not saveable */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, false, 0,
                                             0x11, NULL)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, false, 0,
                                             0x2, NULL)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, true, 0,
                                             0x1, NULL)), ==,
                    NVME_FID_NOT_SAVEABLE);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FID_POWER_MEAS, 3, 0, 0,
                                             &result)), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0x4);

    /*
     * Feature 25h takes NSID 0 only, log 25h 0 or FFFFFFFFh; a refused
     * Start changes nothing.
     */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, false, 1,
                                             0x1, NULL)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, false,
                                             NVME_NSID_BROADCAST, 0x1,
                                             NULL)), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FID_POWER_MEAS, 0, 1, 0,
                                             NULL)), ==, NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_pmeas_log_ns(&c, 1, log)), ==,
                    NVME_INVALID_FIELD);
    g_assert_cmphex(FEMU_SC(femu_pmeas_log_ns(&c, 0, log)), ==, NVME_SUCCESS);
    g_assert_cmpuint(qtest_readb(qts, log + 1), ==, 0);
    g_assert_cmpuint(qtest_readw(qts, log + 2), ==, 0x000c);

    /* Start: PMGN 1, PME 1, still no interval */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, false, 0,
                                             0x1, &result)), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0x101);
    femu_pmeas_read(&c, log, page);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 0);
    g_assert_cmphex(ldl_le_p(page + 40), ==, 1u << 16);
    g_assert_cmphex(ldl_le_p(page + 44), ==, 1u << 16);
    qtest_memset(qts, buf, 0x5d, 16 * 4096);
    for (i = 0; i < 1000; i += 8) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 8, buf, list)), ==,
                        NVME_SUCCESS);
    }
    qtest_clock_step(qts, NANOSECONDS_PER_SECOND);
    femu_pmeas_read(&c, log, page);
    g_assert_cmphex(lduw_le_p(page + 2), ==, 0x000d);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 1);
    g_assert_cmphex(ldl_le_p(page + 40), ==, 1u << 16 | 15000);
    g_assert_cmphex(ldl_le_p(page + 44), ==, 1u << 16 | 15000);
    g_assert_cmpuint(ldq_le_p(page + 48) & FEMU_PM_MS, >=, FEMU_PM_TS);

    qtest_clock_step(qts, 2 * NANOSECONDS_PER_SECOND);
    femu_pmeas_read(&c, log, page);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 3);
    g_assert_cmphex(ldl_le_p(page + 40), ==, 1u << 16 | 8333);
    g_assert_cmphex(ldl_le_p(page + 44), ==, 1u << 16 | 15000);

    /* Stop: PME 0, SMTS set, the counts kept */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, false, 0,
                                             0x0, &result)), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0x100);
    qtest_clock_step(qts, 2 * NANOSECONDS_PER_SECOND);
    femu_pmeas_read(&c, log, page);
    g_assert_cmphex(lduw_le_p(page + 2), ==, 0x000c);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 3);
    smts = ldq_le_p(page + 16);
    g_assert_cmpuint(smts & FEMU_PM_MS, >=, FEMU_PM_TS);

    /* a controller reset keeps the log and the feature state */
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    femu_enable(&c, &femu->dev, alloc);
    qtest_writeq(qts, buf, 2 * FEMU_PM_TS);
    g_assert_cmphex(femu_timestamp(&c, true, 0, 0, buf), ==, NVME_SUCCESS);
    femu_pmeas_read(&c, log, page);
    g_assert_cmpuint(page[1], ==, 1);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 3);
    g_assert_cmpuint(ldq_le_p(page + 16), ==, smts);

    /* Start with SMT 1 minute: SMTR 1, then a stop after 60 intervals */
    g_assert_cmphex(FEMU_SC(femu_set_feature(&c, FEMU_FID_POWER_MEAS, false, 0,
                                             1u << 16 | 0x1, &result)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0x10201);
    femu_pmeas_read(&c, log, page);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 0);
    g_assert_cmpuint(lduw_le_p(page + 14), ==, 1);
    qtest_clock_step(qts, 59 * NANOSECONDS_PER_SECOND);
    femu_pmeas_read(&c, log, page);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 59);
    g_assert_cmphex(lduw_le_p(page + 2), ==, 0x000d);
    g_assert_cmpuint(lduw_le_p(page + 14), ==, 1);
    qtest_clock_step(qts, 6 * NANOSECONDS_PER_SECOND);
    femu_pmeas_read(&c, log, page);
    g_assert_cmpuint(ldl_le_p(page + 8), ==, 60);
    g_assert_cmphex(lduw_le_p(page + 2), ==, 0x000c);
    g_assert_cmpuint(lduw_le_p(page + 14), ==, 0);
    g_assert_cmphex(ldl_le_p(page + 40), ==, 1u << 16 | 5000);
    g_assert_cmpuint(ldq_le_p(page + 16) & FEMU_PM_MS, >=, 2 * FEMU_PM_TS);
    g_assert_cmphex(FEMU_SC(femu_get_feature(&c, FEMU_FID_POWER_MEAS, 0, 0, 0,
                                             &result)), ==, NVME_SUCCESS);
    g_assert_cmphex(result, ==, 0x200);

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * power_meas refusals at realize. The main device is in nssub with
 * power_meas on, so a second controller there is refused.
 */
void femu_test_pmeas_refused(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'power_meas':true,'persist_file':'pmeas.img'",
          "power_meas is not supported with persist_file" },
        { "'power_meas':true,'ns_mgmt':true",
          "power_meas is not supported with namespace management" },
        { "'subsys':'nssub'", "a power_meas subsystem takes a single" },
    };
    QDict *rsp;
    int i;

    for (i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'pmeas','addr':'5','devsz_mb':1,"
            "'femu_mode':1,%s}}", cases[i].opts);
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
 * Log page C0h counts the NAND pages a host write covers only in part. With
 * 512-byte blocks and 4 KiB pages: one block inside a page is one; a whole
 * page is none; 16 blocks from the middle of one page end in the middle of
 * the third, two; 4 blocks from the start of a page end inside it, one.
 */
void femu_test_partial_writes(void *obj, void *data,
                              QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        uint64_t slba;
        uint16_t nlb;
        uint64_t partial;
    } cases[] = {
        { 1, 1, 1 }, { 0, 8, 0 }, { 4, 16, 2 }, { 8, 4, 1 },
    };
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 512);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t list = guest_alloc(alloc, 4096);
    uint8_t page[512];
    uint64_t before = 0;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5c, 16 * 512);
    qtest_writeq(qts, list, buf + 4096);
    for (i = 0; i < ARRAY_SIZE(cases); i++) {
        NvmeRwCmd rw;
        uint16_t got;

        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.dptr.prp2 = cpu_to_le64(buf + 4096);
        rw.slba = cpu_to_le64(cases[i].slba);
        rw.nlb = cpu_to_le16(cases[i].nlb - 1);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                        NVME_SUCCESS);

        g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                             sizeof(page), 0)), ==,
                        NVME_SUCCESS);
        qtest_memread(qts, log, page, sizeof(page));
        g_assert_cmpuint(ldq_le_p(page + 152) - before, ==, cases[i].partial);
        before = ldq_le_p(page + 152);
    }

    /* Write Zeroes programs its pages, so a partial one counts the same */
    g_assert_cmpint(femu_write_zeroes(&c, 1, 1), ==, NVME_SUCCESS);
    g_assert_cmpint(femu_write_zeroes(&c, 4, 16), ==, NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_assert_cmpuint(ldq_le_p(page + 152) - before, ==, 3);

    guest_free(alloc, list);
    guest_free(alloc, log);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * Namespaces after the first start wherever the one before ended, which
 * need not be on a NAND page. On a 1 MiB device split in three with 512-byte
 * blocks, namespace 2 starts 1 KiB into a page, so 4 KiB from its block 0
 * covers two pages in part.
 */
void femu_test_partial_writes_ns2(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint8_t page[512];
    NvmeRwCmd rw;
    uint16_t got;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(2);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(7);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    g_assert_cmpint(FEMU_SC(femu_complete(&c, &c.io, &got, NULL)), ==,
                    NVME_SUCCESS);
    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_assert_cmpuint(ldq_le_p(page + 152), ==, 2);

    guest_free(alloc, log);
    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * Log page C0h counts the planes each NAND operation used and prices them
 * with energy_read_nj, energy_prog_nj and energy_erase_nj. On a workload with
 * collection the counts must match the FTL's own: one program per page
 * written or relocated, one erase per block erased. With multi-plane
 * commands on (@data "mp") one command covers several planes, so there are
 * fewer commands than plane programs.
 */
void femu_test_plane_energy(void *obj, void *data,
                            QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool mp = g_str_equal(data, "mp");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint64_t rd, prog, er, uj;
    uint8_t page[512];
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);
    femu_wear_workload(&c, buf, list);
    for (i = 0; i < 16; i++) {
        g_assert_cmphex(femu_read_pages(&c, i * 16, 16, buf, list), ==,
                        NVME_SUCCESS);
    }

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    rd = ldq_le_p(page + 160);
    prog = ldq_le_p(page + 168);
    er = ldq_le_p(page + 176);
    uj = ldq_le_p(page + 184);
    g_test_message("plane reads %" PRIu64 " programs %" PRIu64 " erases %"
                   PRIu64 ", %" PRIu64 " uJ", rd, prog, er, uj);

    g_assert_cmpuint(prog, ==, femu_ftl_trace_field(qts, 3) +
                               femu_ftl_trace_field(qts, 4));
    g_assert_cmpuint(er, ==, femu_ftl_trace_field(qts, 5));
    g_assert_cmpuint(rd, >=, 256);
    g_assert_cmpuint(uj, ==, (rd * 100 + prog * 1000 + er * 10000) / 1000);
    if (mp) {
        g_assert_cmpuint(femu_ftl_trace_field(qts, 7), <, prog);
    } else {
        g_assert_cmpuint(femu_ftl_trace_field(qts, 7), ==, prog);
    }

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A reclaim unit that collection frees and a handle then reopens holds new
 * data, so its age starts again. Three passes over the namespace recycle
 * every unit; eight more pages then sit in an open unit. At age_scale 10^6
 * a stale close time would add the four age tiers (40 ms) to each read.
 * A read can also wait behind a collection pass that reads aged data on
 * the same die, so the check counts the reads that pay no age.
 */
void femu_test_age_fdp_reuse(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t before;
    int fresh = 0;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 64 * 4096);
    for (i = 0; i < 3 * 256; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i % 256, 64, buf, list)),
                        ==, NVME_SUCCESS);
    }
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 8, buf, list)), ==,
                    NVME_SUCCESS);
    g_usleep(10 * 1000);

    for (i = 0; i < 8; i++) {
        before = femu_ftl_trace_field(qts, 1);
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, i * 8, buf), ==,
                        NVME_SUCCESS);
        if (femu_ftl_trace_field(qts, 1) - before < 1000000ULL) {
            fresh++;
        }
    }
    g_test_message("%d of 8 reads of open-unit data paid no age", fresh);
    g_assert_cmpint(fresh, >=, 6);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * @data selects the case; each one names what a broken model would show.
 *   "off":   ECC timing on and every pd_* term off. Open data 20 ms old at
 *            age_scale 10^6 pays nothing, as on master.
 *   "edge":  pd_edge_wls=1, pd_edge_tiers=2 and cell_pages=2: pages 0 and 1
 *            share wordline 0 and pay 2 tiers; page 2 and page 4 pay none.
 *   "cap":   the same block, aged 50 ms at age_scale 10^6: the age alone
 *            reaches the cap of 4 tiers, so page 0 pays no more than page 4.
 *   "open":  two channels, so a line holds two blocks. 31 pages fill the
 *            channel 0 block and leave the channel 1 block one page short:
 *            only a read of the short block pays pd_open_tiers. A 32nd page
 *            fills it and the term goes.
 *   "age":   pd_open_age with one age tier per 100 ms of wall time: data
 *            in an open line reaches the cap of 4 tiers in 500 ms. A read
 *            right after the line closes still pays them; an age that the
 *            close started again would show less than one tier.
 */
void femu_test_pd(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 32 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t t0, t1, t2, t4;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3d, 32 * 4096);

    if (!strcmp(mode, "off")) {
        femu_pd_write_ns(&c, qts, 0, 8, buf, list);
        g_usleep(20 * 1000);
        t0 = femu_pd_read_ns(&c, qts, 0, buf);
        g_test_message("pd off: page 0 of an open block %" PRIu64 " ns", t0);
        g_assert_cmpuint(t0, <, FEMU_PD_STEP_NS);
    } else if (!strcmp(mode, "edge")) {
        femu_pd_write_ns(&c, qts, 0, 16, buf, list);
        g_usleep(10 * 1000);
        t0 = femu_pd_read_ns(&c, qts, 0, buf);
        t1 = femu_pd_read_ns(&c, qts, 1, buf);
        t2 = femu_pd_read_ns(&c, qts, 2, buf);
        t4 = femu_pd_read_ns(&c, qts, 4, buf);
        g_test_message("pd edge: pages 0 1 2 4 took %" PRIu64 " %" PRIu64
                       " %" PRIu64 " %" PRIu64 " ns", t0, t1, t2, t4);
        g_assert_cmpuint(t4, <, FEMU_PD_STEP_NS);
        g_assert_cmpuint(t2, <, FEMU_PD_STEP_NS);
        g_assert_cmpuint(t0 - t4, >=, 2 * FEMU_PD_STEP_NS);
        g_assert_cmpuint(t0 - t4, <, 3 * FEMU_PD_STEP_NS);
        g_assert_cmpuint(t1 - t4, >=, 2 * FEMU_PD_STEP_NS);
        g_assert_cmpuint(t1 - t4, <, 3 * FEMU_PD_STEP_NS);
    } else if (!strcmp(mode, "cap")) {
        femu_pd_write_ns(&c, qts, 0, 16, buf, list);
        g_usleep(50 * 1000);
        t0 = femu_pd_read_ns(&c, qts, 0, buf);
        t4 = femu_pd_read_ns(&c, qts, 4, buf);
        g_test_message("pd cap: pages 0 4 took %" PRIu64 " %" PRIu64 " ns",
                       t0, t4);
        g_assert_cmpuint(t4, >=, 4 * FEMU_PD_STEP_NS);
        g_assert_cmpuint(t0, <, 5 * FEMU_PD_STEP_NS);
    } else if (!strcmp(mode, "open")) {
        femu_pd_write_ns(&c, qts, 0, 31, buf, list);
        g_usleep(10 * 1000);
        t0 = femu_pd_read_ns(&c, qts, 0, buf);
        t1 = femu_pd_read_ns(&c, qts, 1, buf);
        femu_pd_write_ns(&c, qts, 31, 1, buf, list);
        g_usleep(10 * 1000);
        t2 = femu_pd_read_ns(&c, qts, 1, buf);
        g_test_message("pd open: full block %" PRIu64 ", short block %" PRIu64
                       ", then full %" PRIu64 " ns", t0, t1, t2);
        g_assert_cmpuint(t0, <, FEMU_PD_STEP_NS);
        g_assert_cmpuint(t1, >=, FEMU_PD_STEP_NS);
        g_assert_cmpuint(t1, <, 2 * FEMU_PD_STEP_NS);
        g_assert_cmpuint(t2, <, FEMU_PD_STEP_NS);
    } else if (!strcmp(mode, "age")) {
        femu_pd_write_ns(&c, qts, 0, 8, buf, list);
        g_usleep(500 * 1000);
        t0 = femu_pd_read_ns(&c, qts, 0, buf);
        femu_pd_write_ns(&c, qts, 8, 8, buf, list);
        t1 = femu_pd_read_ns(&c, qts, 0, buf);
        g_test_message("pd age: open %" PRIu64 ", just closed %" PRIu64 " ns",
                       t0, t1);
        g_assert_cmpuint(t0, >=, 4 * FEMU_PD_STEP_NS);
        g_assert_cmpuint(t1, >=, 4 * FEMU_PD_STEP_NS);
    } else {
        g_assert_not_reached();
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Releasing a stream seals the free pages of its line as invalid, with no
 * program. The block stays part programmed, so its reads still pay
 * pd_open_tiers.
 */
void femu_test_pd_stream(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t t0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x4e, 4096);
    g_assert_cmphex(femu_directive(&c, false, 0xffffffff, 1, 0x101,
                                   0, 0, NULL), ==, NVME_SUCCESS);
    for (int i = 0; i < 4; i++) {
        g_assert_cmphex(femu_stream_write(&c, 1, i * (4096 / c.lba_size),
                                          buf, 1, 7), ==, NVME_SUCCESS);
    }
    /* release stream 7: DSPEC 7, DTYPE 1 (Streams), DOPER 1 */
    g_assert_cmphex(femu_directive(&c, false, 1, 0x070101, 0, 0, 0, NULL),
                    ==, NVME_SUCCESS);
    g_usleep(10 * 1000);
    t0 = femu_pd_read_ns(&c, qts, 0, buf);
    g_test_message("pd stream: sealed block read %" PRIu64 " ns", t0);
    g_assert_cmpuint(t0, >=, FEMU_PD_STEP_NS);
    g_assert_cmpuint(t0, <, 2 * FEMU_PD_STEP_NS);

    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * FDP, two cases. A Reclaim Unit Handle Update retires the unit part
 * written, and neither term may change at that point.
 *   "open": pd_open_tiers only. Two pages leave the unit's blocks part
 *           programmed, so a read pays 1 tier before and after the update.
 *   "age":  pd_open_age only, one age tier per 100 ms of wall time. 500 ms
 *           after the first program a read pays the cap of 4 tiers, and it
 *           still does right after the update.
 */
void femu_test_pd_fdp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool age = g_str_equal(data, "age");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t t0, t1;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5e, 4096);
    femu_pd_write_ns(&c, qts, 0, 1, buf, list);
    femu_pd_write_ns(&c, qts, 1, 1, buf, list);
    g_usleep((age ? 500 : 10) * 1000);
    t0 = femu_pd_read_ns(&c, qts, 0, buf);
    qtest_writew(qts, list, 0);
    g_assert_cmphex(femu_ruh_update(&c, list, 1), ==, NVME_SUCCESS);
    t1 = femu_pd_read_ns(&c, qts, 0, buf);
    g_test_message("pd fdp %s: before %" PRIu64 ", after handle update %"
                   PRIu64 " ns", age ? "age" : "open", t0, t1);
    if (age) {
        g_assert_cmpuint(t0, >=, 4 * FEMU_PD_STEP_NS);
        g_assert_cmpuint(t1, >=, 4 * FEMU_PD_STEP_NS);
    } else {
        g_assert_cmpuint(t0, >=, FEMU_PD_STEP_NS);
        g_assert_cmpuint(t0, <, 2 * FEMU_PD_STEP_NS);
        g_assert_cmpuint(t1, >=, FEMU_PD_STEP_NS);
        g_assert_cmpuint(t1, <, 2 * FEMU_PD_STEP_NS);
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A translation page (TP) read with every pd_* term on, one age tier per
 * 0.1 ms. The CMT holds one TP, and a TP holds 512 pages.
 *   - Pages 0 to 2 load TP 0. A write of page 600 loads TP 1 and evicts
 *     TP 0 to page 0 of an open TP line: an edge wordline of an open block.
 *   - 50 ms later a write of page 3 reads TP 0 back. A TP is a real page:
 *     the edge, open and open-age terms reach the cap of 4 tiers. A
 *     placeholder read, as under FDP, would pay none.
 */
void femu_test_pd_map(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 16 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t t;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x7a, 16 * 4096);
    femu_pd_write_ns(&c, qts, 0, 3, buf, list);
    femu_pd_write_ns(&c, qts, 600, 1, buf, list);
    g_usleep(50 * 1000);
    t = femu_pd_write_ns(&c, qts, 3, 1, buf, list);
    g_test_message("pd map: a TP read from an open TP line %" PRIu64 " ns",
                   t);
    g_assert_cmpuint(t, >=, 4 * FEMU_PD_STEP_NS);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A reused line: three passes over the namespace recycle every line, then
 * eight pages open a recycled one and everything else is deallocated, so
 * collection only erases. Age is one tier per 500 ms of wall time, and the
 * new line opens 2.5 s after the passes. A fresh line pays pd_open_tiers and
 * no age (10 ms) for the 500 ms after its first program; a block count left
 * from the last generation drops the open term, and a first-program time
 * left from it adds the 4 age tiers. A read can also wait behind an erase,
 * so the check counts reads.
 */
void femu_test_pd_reuse(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    int fresh = 0;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x2c, 64 * 4096);
    for (i = 0; i < 3 * 256; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i % 256, 64, buf, list)),
                        ==, NVME_SUCCESS);
    }
    g_usleep(2500 * 1000);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 8, buf, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(femu_dealloc_pages(&c, 8, 248, list), ==, NVME_SUCCESS);
    g_usleep(20 * 1000);
    for (i = 0; i < 8; i++) {
        uint64_t t = femu_pd_read_ns(&c, qts, i, buf);

        g_test_message("pd reuse: page %d took %" PRIu64 " ns", i, t);
        if (t >= FEMU_PD_STEP_NS && t < 2 * FEMU_PD_STEP_NS) {
            fresh++;
        }
    }
    g_assert_cmpint(fresh, >=, 6);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * mp_read with two planes: page k goes to plane k % 2. After 31 pages the
 * plane 0 block is full and the plane 1 block one page short, so a two-page
 * read of pages 0 and 1 pays one open tier, the larger of the two planes.
 * After a 32nd page it pays none.
 */
void femu_test_pd_mp(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 32 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t before, a, b;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x1d, 32 * 4096);
    femu_pd_write_ns(&c, qts, 0, 31, buf, list);
    g_usleep(10 * 1000);
    before = femu_ftl_trace_field(qts, 1);
    g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 2, buf, list)), ==,
                    NVME_SUCCESS);
    a = femu_ftl_trace_field(qts, 1) - before;
    femu_pd_write_ns(&c, qts, 31, 1, buf, list);
    g_usleep(10 * 1000);
    before = femu_ftl_trace_field(qts, 1);
    g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 2, buf, list)), ==,
                    NVME_SUCCESS);
    b = femu_ftl_trace_field(qts, 1) - before;
    g_test_message("pd mp: short plane %" PRIu64 ", full %" PRIu64 " ns",
                   a, b);
    g_assert_cmpuint(b, <, FEMU_PD_STEP_NS);
    g_assert_cmpuint(a - b, >=, FEMU_PD_STEP_NS);
    g_assert_cmpuint(a - b, <, 2 * FEMU_PD_STEP_NS);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * The ONFI profile sets the channel bus phases from a timing mode. A read or
 * a write of one 4 KiB page on an idle device pays, in ns (Tables 4-34,
 * 4-36 and 4-38; tR 40000 and tPROG 200000, the defaults):
 *   "m26":      one LUN, mode 26: read 275 + 40000 + 246 + (50 + 855 + 115),
 *               write 562 + (57 + 855 + 125) + 200000 + 246; a read sends
 *               its status before its data out, and a write ends at its
 *               status
 *   "m26-2lun": two LUNs, mode 26: read 275 + 40000 + 321 + (200 + 855 + 115),
 *               write ends at a 78h status of 321
 *   "m0":       one LUN, mode 0: read 275 + 40000 + (50 + 61440 + 115) + 275
 *   "mts":      one LUN, mode 26 at 3200 MT/s: page 1280, read 41966
 *   "spare":    one LUN, mode 26, 512 spare bytes: page 961, read 41647
 *   "sca-2lun": two LUNs, mode 26, SCA: read 184 + 40000 + 277 + 84 +
 *               (168 + 855); write 84 + 313 + (149 + 855) + 112 + 200000 +
 *               277
 *   "off":      the profile off with cmd_addr_lat 1000, pg_xfer_lat 10000
 *               and status_lat 500: read 51500, write 211000, as on master
 */
void femu_test_onfi(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *mode = data;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t rd, wr, want_rd, want_wr = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x0f, 4096);
    wr = femu_pd_write_ns(&c, qts, 0, 1, buf, list);
    g_usleep(10 * 1000);
    rd = femu_pd_read_ns(&c, qts, 0, buf);
    g_test_message("onfi %s: write %" PRIu64 ", read %" PRIu64 " ns", mode,
                   wr, rd);

    if (!strcmp(mode, "m26")) {
        want_rd = 275 + 40000 + 50 + 855 + 115 + 246;
        want_wr = 562 + 57 + 855 + 125 + 200000 + 246;
    } else if (!strcmp(mode, "m26-2lun")) {
        want_rd = 275 + 40000 + 200 + 855 + 115 + 321;
        want_wr = 562 + 57 + 855 + 125 + 200000 + 321;
    } else if (!strcmp(mode, "m0")) {
        want_rd = 275 + 40000 + 50 + 61440 + 115 + 275;
        want_wr = 562 + 57 + 61440 + 125 + 200000 + 275;
    } else if (!strcmp(mode, "mts")) {
        want_rd = 275 + 40000 + 50 + 1280 + 115 + 246;
        want_wr = 562 + 57 + 1280 + 125 + 200000 + 246;
    } else if (!strcmp(mode, "spare")) {
        want_rd = 275 + 40000 + 50 + 961 + 115 + 246;
        want_wr = 562 + 57 + 961 + 125 + 200000 + 246;
    } else if (!strcmp(mode, "sca-2lun")) {
        want_rd = 184 + 40000 + 277 + 84 + 168 + 855;
        want_wr = 84 + 313 + 149 + 855 + 112 + 200000 + 277;
    } else if (!strcmp(mode, "off")) {
        want_rd = 1000 + 40000 + 10000 + 500;
        want_wr = 1000 + 10000 + 200000;
    } else {
        g_assert_not_reached();
    }
    g_assert_cmpuint(rd, ==, want_rd);
    if (want_wr) {
        g_assert_cmpuint(wr, ==, want_wr);
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * onfi_cache_read: one command reads 8 pages that a fresh one-LUN device
 * put on pages 0 to 7 of one block. Mode 0, 4 KiB: a plain read is
 * 275 + 40000 + 275 + (50 + 61440 + 115) = 102155, and the held page
 * register makes 8 of them 817240. As a cache sequence the bus paces it:
 * page 0 ends at 105555, then one page per 3Fh/31h 125 + tRCBSY 3000 +
 * status 275 + data out 61605 = 65005, so page 7 ends at 560590.
 * Mode 26 ("m26"): a plain read is 41541, and a sequence would take
 * 345912 for the 8 pages, so the FTL reads them plain, 332328, with the
 * cache read on or off.
 */
void femu_test_onfi_cache(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool on = g_str_has_prefix(data, "on");
    bool m26 = g_str_has_suffix(data, "m26");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t before, rd;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 4096);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 8, buf, list)), ==,
                    NVME_SUCCESS);
    g_usleep(50 * 1000);
    before = femu_ftl_trace_field(qts, 1);
    g_assert_cmphex(FEMU_SC(femu_read_pages(&c, 0, 8, buf, list)), ==,
                    NVME_SUCCESS);
    rd = femu_ftl_trace_field(qts, 1) - before;
    g_test_message("onfi cache %s: 8-page read %" PRIu64 " ns",
                   (const char *)data, rd);
    g_assert_cmpuint(rd, ==, m26 ? 332328 : on ? 560590 : 817240);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/* onfi_cache_read is refused with settings that delay or serve a page */
void femu_test_onfi_cache_refused(void *obj, void *data,
                                  QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const struct {
        const char *opts;
        const char *msg;
    } cases[] = {
        { "'pls_per_lun':2,'blks_per_pl':40,'mp_read':1",
          "refused with mp_read" },
        { "'pls_per_lun':1,'blks_per_pl':80,'mapping':'dftl'",
          "refused with mapping=dftl" },
        { "'pls_per_lun':1,'blks_per_pl':80,'read_cache_mb':1",
          "refused with read_cache_mb" },
        { "'pls_per_lun':1,'blks_per_pl':80,'trcbsy':-1",
          "trcbsy must not be negative" },
    };
    QDict *rsp;

    for (int i = 0; i < ARRAY_SIZE(cases); i++) {
        g_autofree char *cmd = g_strdup_printf(
            "{'execute':'device_add','arguments':{"
            "'driver':'femu','id':'onfi-cache','addr':'5','devsz_mb':4,"
            "'femu_mode':1,'secsz':512,'secs_per_pg':8,'pgs_per_blk':16,"
            "'luns_per_ch':1,'nchs':1,'onfi_mode':26,'onfi_cache_read':1,"
            "%s}}", cases[i].opts);

        rsp = qtest_qmp(qts, "%p", qobject_from_json(cmd, NULL));
        g_assert_true(qdict_haskey(rsp, "error"));
        g_test_message("onfi cache refused %s: %s", cases[i].opts,
                       qdict_get_str(qdict_get_qdict(rsp, "error"), "desc"));
        g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(rsp, "error"),
                                              "desc"), cases[i].msg));
        qobject_unref(rsp);
    }
    qos_invalidate_command_line();
}

/*
 * trim_lat_ns charges each Deallocate range, with or without FDP. One
 * Deallocate with three ranges of 1, 2 and 3 pages, at 1 ms a range, adds
 * 3 ms of modelled time: a charge per command or per page gives 1 or 6 ms.
 * @data "off" leaves the knob unset and adds none.
 */
void femu_test_trim_cost(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool on = !g_str_equal(data, "off");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 8 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint8_t ranges[3 * 16] = { 0 };
    NvmeCmd cmd = { 0 };
    uint64_t before, spent;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x5a, 8 * 4096);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 8, buf, list)), ==,
                    NVME_SUCCESS);

    for (i = 0; i < 3; i++) {
        /* range i: i + 1 pages from page 3 * i */
        stl_le_p(ranges + 16 * i + 4, (i + 1) * (4096 / c.lba_size));
        stq_le_p(ranges + 16 * i + 8, 3 * i * (4096 / c.lba_size));
    }
    qtest_memwrite(qts, list, ranges, sizeof(ranges));
    cmd.opcode = NVME_CMD_DSM;
    cmd.nsid = cpu_to_le32(1);
    cmd.dptr.prp1 = cpu_to_le64(list);
    cmd.cdw10 = cpu_to_le32(2);                 /* NR is 0's based */
    cmd.cdw11 = cpu_to_le32(FEMU_DSM_AD);

    before = femu_ftl_trace_field(qts, 1);
    femu_submit(&c, &c.io, &cmd);
    g_assert_cmphex(FEMU_SC(femu_complete(&c, &c.io, NULL, NULL)), ==,
                    NVME_SUCCESS);
    spent = femu_ftl_trace_field(qts, 1) - before;
    g_test_message("a 3-range deallocate took %" PRIu64 " ns", spent);
    if (on) {
        g_assert_cmpuint(spent, >=, 3 * 1000000ULL);
        g_assert_cmpuint(spent, <, 4 * 1000000ULL);
    } else {
        g_assert_cmpuint(spent, <, 1000000ULL);
    }

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * age_scale ages data faster than wall time, for the two models of charge
 * leaking out over time and for nothing else. Lines filled and then left
 * 50 ms: with @data "warp" (age_scale 10^6) that is 50000 s of age, so a read
 * pays the four ECC tiers age can add (1 ms each here) and the read queues a
 * retention refresh, which the next write performs. Without it the same reads
 * pay no age tier and nothing is refreshed. With @data "fdp" the units of a
 * placement handle age the same way, but FDP refuses the refresh knob.
 */
void femu_test_age_scale(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool fdp = g_str_equal(data, "fdp");
    bool warp = fdp || g_str_equal(data, "warp");
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t log = guest_alloc(alloc, 512);
    uint8_t page[512];
    uint64_t before, spent, refreshes;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x3c, 64 * 4096);
    for (i = 0; i < 256; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 64, buf, list)), ==,
                        NVME_SUCCESS);
    }
    g_usleep(50 * 1000);

    before = femu_ftl_trace_field(qts, 1);
    for (i = 0; i < 10; i++) {
        g_assert_cmphex(femu_rw(&c, NVME_CMD_READ, i * 8, buf), ==,
                        NVME_SUCCESS);
    }
    spent = femu_ftl_trace_field(qts, 1) - before;
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 1, buf, list)), ==,
                    NVME_SUCCESS);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    refreshes = ldq_le_p(page + 48);
    g_test_message("10 reads took %" PRIu64 " ns, %" PRIu64 " refreshes",
                   spent, refreshes);
    if (fdp) {
        /* FDP has no retention refresh, so only the read tiers show */
        g_assert_cmpuint(spent, >=, 10 * 4 * 1000000ULL);
        g_assert_cmpuint(refreshes, ==, 0);
    } else if (warp) {
        g_assert_cmpuint(spent, >=, 10 * 4 * 1000000ULL);
        g_assert_cmpuint(refreshes, >=, 1);
    } else {
        g_assert_cmpuint(spent, <, 10 * 1000000ULL);
        g_assert_cmpuint(refreshes, ==, 0);
    }

    guest_free(alloc, log);
    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Flush drains the write buffer whether or not a volatile write cache is
 * advertised: vwc only decides whether the host can turn the buffer off.
 */
void femu_test_flush_without_vwc(void *obj, void *data,
                                 QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    NvmeCmd flush = { .opcode = NVME_CMD_FLUSH, .nsid = cpu_to_le32(1) };
    uint64_t buf = guest_alloc(alloc, 4096);
    uint8_t page[512];
    uint16_t got;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 4096);
    for (i = 0; i < 4; i++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE,
                                        i * (4096 / c.lba_size), buf)), ==,
                        NVME_SUCCESS);
    }
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, page, sizeof(page));
    /* held in the buffer, not yet programmed */
    g_assert_cmpuint(ldq_le_p(page + 24), ==, 0);

    femu_submit(&c, &c.io, &flush);
    g_assert_cmphex(femu_complete(&c, &c.io, &got, NULL), ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, buf,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, buf, page, sizeof(page));
    g_assert_cmpuint(ldq_le_p(page + 24), ==, 4);

    guest_free(alloc, buf);
    femu_disable(&c);
}

/*
 * The two submission queues share one completion queue. Hold both requests
 * at the poller, delete SQ2, then reuse its ID before releasing SQ1.
 * A stale or missing completion changes the sequence of command IDs.
 */
void femu_test_shared_cq_reuse(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue other = { 0 };
    uint64_t buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    NvmeRwCmd rw = {
        .opcode = NVME_CMD_WRITE,
        .nsid = cpu_to_le32(1),
        .dptr.prp1 = cpu_to_le64(buf),
        .nlb = cpu_to_le16(FEMU_DATA_SIZE / 512 - 1),
    };

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_share_cq(&c, &other);
    qtest_memset(qts, buf, 0x5a, FEMU_DATA_SIZE);
    for (int i = 0; i < FEMU_QSIZE + 1; i++) {
        uint16_t want, got;

        femu_cancel_hook(qts, "reuse", "x-cpl-hold", 1);
        rw.slba = cpu_to_le64(8);
        femu_submit(&c, &other, (NvmeCmd *)&rw);
        rw.slba = 0;
        want = c.cid;
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
        femu_cancel_wait_cpl(qts, "reuse", 2);
        g_assert_cmpint(femu_delete_sq(&c, other.qid), ==, NVME_SUCCESS);
        femu_cancel_wait_cpl(qts, "reuse", 1);
        femu_queue_free(&c, &other);
        femu_share_cq(&c, &other);
        femu_cancel_hook(qts, "reuse", "x-cpl-hold", 0);
        g_assert_cmpint(femu_complete(&c, &c.io, &got, NULL), ==, NVME_SUCCESS);
        g_assert_cmpuint(got, ==, want);

        want = c.cid;
        femu_submit(&c, &other, (NvmeCmd *)&rw);
        g_assert_cmpint(femu_complete(&c, &c.io, &got, NULL), ==, NVME_SUCCESS);
        g_assert_cmpuint(got, ==, want);
    }

    /* Reset with both queues pending and issue fresh I/O after enabling. */
    femu_cancel_hook(qts, "reuse", "x-cpl-hold", 1);
    femu_submit(&c, &other, (NvmeCmd *)&rw);
    femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    femu_cancel_wait_cpl(qts, "reuse", 2);
    femu_disable(&c);
    femu_queue_free(&c, &other);
    femu_queue_free(&c, &c.io);
    femu_cancel_hook(qts, "reuse", "x-cpl-hold", 0);
    memset(&c, 0, sizeof(c));
    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_cancel_wait_cpl(qts, "reuse", 0);
    femu_round_trip(&c, 37);
    femu_disable(&c);
    femu_queue_free(&c, &c.io);
    guest_free(alloc, buf);
}

/*
 * Delete a submission queue while its commands are still in flight.
 *
 * The controller frees the queue's request array as part of the delete. A
 * request from that queue can still be sitting in a poller's completion
 * priority queue or in the ring between the poller and the FTL, so the next
 * sweep pops a pointer into freed memory. The test does not assert on the
 * outcome of the outstanding commands -- they are allowed to be lost -- only
 * that the controller survives, which under a sanitizer build means the freed
 * memory was never touched again.
 */
void femu_test_delete_sq_in_flight(void *obj, void *data,
                                   QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    FemuCtrlState c = { 0 };
    uint64_t buf;
    NvmeRwCmd rw;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(c.pdev->bus->qts, buf, 0x5a, FEMU_DATA_SIZE);

    /*
     * Fill the queue without collecting any completion, so the commands are
     * still outstanding when the delete arrives.
     */
    for (i = 0; i < FEMU_QSIZE - 2; i++) {
        memset(&rw, 0, sizeof(rw));
        rw.opcode = NVME_CMD_WRITE;
        rw.nsid = cpu_to_le32(1);
        rw.dptr.prp1 = cpu_to_le64(buf);
        rw.slba = cpu_to_le64(8 * i);
        rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c.lba_size - 1);
        femu_submit(&c, &c.io, (NvmeCmd *)&rw);
    }

    g_assert_cmpint(FEMU_SC(femu_delete_sq(&c, c.io.qid)), ==, NVME_SUCCESS);

    /*
     * Give the pollers a chance to sweep after the free. Without the drain
     * this is where the freed request array is read.
     */
    g_usleep(200000);

    /* the controller is still answering, which is the whole point */
    {
        NvmeCmd cmd;
        uint64_t idbuf = guest_alloc(alloc, 4096);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = NVME_ADM_CMD_IDENTIFY;
        cmd.dptr.prp1 = cpu_to_le64(idbuf);
        cmd.cdw10 = cpu_to_le32(NVME_ID_CNS_CTRL);
        g_assert_cmpint(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
        guest_free(alloc, idbuf);
    }

    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

void femu_test_wide_lba(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const FemuWideLba *w = data;
    FemuCtrlState c = { 0 };
    uint64_t buf, log;
    uint64_t ruamw = 0;
    uint32_t nlb = 8192 >> w->lbads;
    uint8_t page[512];

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);

    buf = guest_alloc(alloc, 2 * 4096);
    log = guest_alloc(alloc, sizeof(page));
    if (w->fdp) {
        ruamw = femu_ruh0_ruamw(&c, log);
        /* a unit is one superblock: 16 LUNs of 16 pages of 4 KiB */
        g_assert_cmpint(ruamw, ==, (16ull * 16 * 4096) >> w->lbads);
    }

    /* 8 KiB at block 1, so the first page of the device is not touched */
    qtest_memset(qts, buf, 0x5a, 2 * 4096);
    g_assert_cmpint(femu_write_8k(&c, buf, 1, nlb), ==, NVME_SUCCESS);

    g_assert_cmpint(FEMU_SC(femu_get_log(&c, FEMU_LOG_FEMU_STATS, log,
                                         sizeof(page), 0)), ==, NVME_SUCCESS);
    qtest_memread(qts, log, page, sizeof(page));
    g_assert_cmpint(ldq_le_p(page + 8), ==, 2);
    g_assert_cmpint(ldq_le_p(page + 24), ==, 2);

    if (w->fdp) {
        g_assert_cmpint(femu_ruh0_ruamw(&c, log), ==, ruamw - nlb);
    }

    guest_free(alloc, log);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
}

/*
 * mapping=dftl keeps lines for its translation pages: the TPs of the
 * namespace rounded up to whole lines, the TP pointer's line, and at least
 * two forced free lines. 9 MiB is 72 lines of 32 pages. With 77 lines page
 * mapping keeps 3 + 1 and fits; dftl keeps 3 + 1 + 2 and is refused.
 */
void femu_test_dftl_capacity(void *obj, void *data,
                             QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    QDict *rsp = qtest_qmp(qts, "{'execute':'device_add','arguments':{"
                           "'driver':'femu','id':'cap','addr':'5',"
                           "'devsz_mb':9,'secsz':512,'secs_per_pg':8,"
                           "'pgs_per_blk':8,'blks_per_pl':77,'luns_per_ch':2,"
                           "'nchs':2,'femu_mode':1,'mapping':'dftl'}}");
    const char *desc;

    g_assert_true(qdict_haskey(rsp, "error"));
    desc = qdict_get_str(qdict_get_qdict(rsp, "error"), "desc");
    g_test_message("%s", desc);
    g_assert_nonnull(strstr(desc, "translation pages"));
    g_assert_nonnull(strstr(desc, "expose at most 8 MiB"));
    qobject_unref(rsp);
}

/*
 * The smallest geometry dftl accepts for 9 MiB (78 lines), a CMT of one
 * TP, and five passes of random single-page writes: every write succeeds,
 * and the mapping, the TPs and the GTD agree at the end.
 */
void femu_test_dftl_tp_min(void *obj, void *data,
                           QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    const uint32_t pages = 9 * 256;
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t v[7];
    uint32_t seed = 11;
    uint32_t i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x6b, 64 * 4096);
    for (i = 0; i < pages; i += 64) {
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, i, 64, buf, list)), ==,
                        NVME_SUCCESS);
    }
    for (i = 0; i < 5 * pages; i++) {
        seed = seed * 1103515245 + 12345;
        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, (seed >> 8) % pages, 1,
                                                 buf, list)), ==,
                        NVME_SUCCESS);
    }
    femu_tp_check(qts, "/machine/peripheral/tp", v);
    g_assert_cmpuint(v[0], ==, pages);
    g_assert_cmpuint(v[1] + v[2] + v[4], ==, 0);
    g_assert_cmpuint(v[5], >, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Forced collection keeps 2 free lines with dftl, and only the move of a
 * TP line may take them (tp_wp_ready()). After the set-up above, with 5
 * free lines:
 *   - The hold ends, and a deallocate publishes the 47 TPs. They want 12
 *     lines, and the TP pointer stops at the 2 lines of the reserve.
 *   - Overwrites need collection. Its first victims are the old TP lines,
 *     and each moves its one valid TP into the reserve.
 * Every write succeeds, and the map, the TPs and the GTD agree. If TP
 * traffic could take the reserve, the publication would leave no free
 * line, no victim could move its TP, and the overwrites would fail.
 */
void femu_test_dftl_tp_reserve(void *obj, void *data,
                               QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    const char *id = "/machine/peripheral/tp";
    FemuCtrlState c = { 0 };
    const uint32_t pages = 64 * 64 / 8;
    g_autofree bool *rewritten = g_new0(bool, pages);
    uint64_t buf = guest_alloc(alloc, 4 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t want = 64 * 64;
    uint64_t v[7];
    uint32_t free_lines, tp, i;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    femu_dftl_tp_pending(&c, id, buf, list, 5);

    femu_tp_hold(qts, id, false);
    /* block 64 has no mapping now: the deallocate only publishes */
    g_assert_cmphex(femu_dealloc_lba(&c, 64, list), ==, NVME_SUCCESS);
    free_lines = femu_free_lines(qts);
    femu_tp_check(qts, id, v);
    g_test_message("published: %u free lines, %" PRIu64 " TPs pending",
                   free_lines, v[6]);

    for (i = 0; i < 400; i++) {
        uint32_t page = i * 37 % pages;

        g_assert_cmphex(FEMU_SC(femu_write_pages(&c, page, 1, buf, list)), ==,
                        NVME_SUCCESS);
        rewritten[page] = true;
    }
    g_assert_cmpuint(free_lines, ==, 2);
    g_assert_cmpuint(v[6], >, 0);

    for (tp = 1; tp < 63; tp++) {
        want -= tp % 4 && !rewritten[tp * 8];
    }
    femu_tp_check(qts, id, v);
    g_assert_cmpuint(v[0], ==, want);
    g_assert_cmpuint(v[1] + v[2] + v[4], ==, 0);
    g_assert_cmpuint(v[5], >, 0);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A read waits for its translation. Pages 0 to 63 are in TP 0 and pages
 * 512 to 575 in TP 1; the CMT holds one TP, so writing TP 1 evicts TP 0
 * to page 0 of a TP line, on channel 0 LUN 0. Once the media is idle, a
 * read of page 2 (channel 0 LUN 1) misses: it reads TP 0 (40 us), then
 * the page (40 us) on the other LUN. The eviction of TP 1 that the miss
 * makes goes to channel 1 LUN 0 and adds nothing. A read of page 3 then
 * hits the CMT and pays the page read alone.
 */
void femu_test_dftl_ready(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    uint64_t buf = guest_alloc(alloc, 64 * 4096);
    uint64_t list = guest_alloc(alloc, 4096);
    uint64_t miss, hit;

    femu_enable(&c, &femu->dev, alloc);
    femu_create_io_queues(&c);
    qtest_memset(qts, buf, 0x4e, 64 * 4096);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 0, 64, buf, list)), ==,
                    NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_write_pages(&c, 512, 64, buf, list)), ==,
                    NVME_SUCCESS);
    g_usleep(100 * 1000);
    miss = femu_pd_read_ns(&c, qts, 2, buf);
    g_usleep(100 * 1000);
    hit = femu_pd_read_ns(&c, qts, 3, buf);
    g_test_message("read with a TP miss %" PRIu64 " ns, with a hit %" PRIu64
                   " ns", miss, hit);
    g_assert_cmpuint(miss, >=, 80000);
    g_assert_cmpuint(miss, <, 120000);
    g_assert_cmpuint(hit, >=, 40000);
    g_assert_cmpuint(hit, <, 60000);

    guest_free(alloc, list);
    guest_free(alloc, buf);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A Flush with pe_suspend and a write buffer: its data is on the media
 * when it completes. One LUN, a 200 ms program, a 20 ms read, 10 us to
 * suspend. Page 0 goes to the media by a first Flush. Page 1 then waits in
 * the buffer. One doorbell ring sends a second Flush and a read of page 0.
 * The Flush has time T and books the program of page 1 from T to C = T +
 * 200 ms. The read has time t, with T < t < C.
 *
 *   no seal  [p][rd][prog page 1   ]    the program ends at C + 20.01 ms:
 *            read: t + 10 us to t + 20.01 ms; the Flush completed at C
 *   seal     [prog page 1   ]|[rd]      the program ends at C; the read
 *            runs from C to C + 20 ms; the Flush completes first
 *
 * x-flush-check gives the end of the newest program and of the newest
 * Flush in model time, so a slow host does not change them. A host that
 * stalls 200 ms between the two commands makes the read arrive after C:
 * the order and the times then hold too. @data is "on" when the device
 * has suspend turned on; "off" is the control, with no seal and no state.
 */
void femu_test_pe_suspend_flush(void *obj, void *data,
                                QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool on = g_str_equal(data, "on");
    FemuCtrlState c = { 0 };
    FemuQueue q;
    NvmeCmd flush;
    NvmeRwCmd rw;
    uint64_t v[FLUSH_FIELDS];
    uint64_t done0;
    uint64_t buf;
    uint16_t cid[2];
    uint16_t first;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q, 1);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);

    memset(&rw, 0, sizeof(rw));
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c.lba_size - 1);
    memset(&flush, 0, sizeof(flush));
    flush.opcode = NVME_CMD_FLUSH;
    flush.nsid = cpu_to_le32(1);

    /* page 0: into the buffer, then to the media */
    femu_pe_suspend_rw(&c, &q, &rw, false, NVME_CMD_WRITE, 0);
    femu_zap_ring(&c, &q);
    g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);
    femu_flush_check(qts, v);
    g_assert_cmpuint(v[FLUSH_SEALS], ==, 0);
    g_assert_cmpuint(v[FLUSH_PE_END], ==, 0);
    femu_zap_queue(&c, &q, &flush);
    femu_zap_ring(&c, &q);
    g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);
    femu_flush_check(qts, v);
    g_assert_cmpuint(v[FLUSH_SEALS], ==, on ? 1 : 0);
    g_assert_cmpuint(v[FLUSH_PE_END] != 0, ==, on);
    g_assert_cmpuint(v[FLUSH_PE_END], <=, v[FLUSH_DONE]);
    g_assert_cmpuint(v[FLUSH_SEAL_WAITS], ==, 0);
    done0 = v[FLUSH_DONE];

    /* page 1 waits in the buffer; the Flush and the read go in one ring */
    femu_pe_suspend_rw(&c, &q, &rw, false, NVME_CMD_WRITE, 1);
    femu_zap_ring(&c, &q);
    g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);
    first = c.cid;
    femu_zap_queue(&c, &q, &flush);
    femu_pe_suspend_rw(&c, &q, &rw, false, NVME_CMD_READ, 0);
    femu_zap_ring(&c, &q);
    for (i = 0; i < 2; i++) {
        uint64_t slot = q.cq_addr + q.cq_head * sizeof(NvmeCqe);
        NvmeCqe cqe;

        g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);
        qtest_memread(qts, slot, &cqe, sizeof(cqe));
        cid[i] = le16_to_cpu(cqe.cid);
    }
    g_test_message("flush, suspend %s: cid %u completed before cid %u",
                   on ? "on" : "off", cid[0], cid[1]);
    /* the read waits for the program of page 1, sealed or not suspended */
    g_assert_cmpuint(cid[0], ==, first);
    g_assert_cmpuint(cid[1], ==, (uint16_t)(first + 1));

    femu_flush_check(qts, v);
    g_assert_cmpuint(v[FLUSH_SEALS], ==, on ? 2 : 0);
    /* no read moved the program past the time the Flush completed */
    g_assert_cmpuint(v[FLUSH_PE_END], <=, v[FLUSH_DONE]);
    if (on) {
        g_assert_cmpuint(v[FLUSH_DONE], >, done0);
        g_assert_cmpuint(v[FLUSH_SEAL_WAITS], <=, 1);
    } else {
        g_assert_cmpuint(v[FLUSH_DONE], ==, 0);
        g_assert_cmpuint(v[FLUSH_SEAL_WAITS], ==, 0);
    }

    guest_free(alloc, buf);
    femu_queue_free(&c, &q);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * A direct program that takes a buffered page. One LBA of page 0 waits in
 * the buffer. An FUA write of the next LBA programs page 0 at once, with
 * both LBAs, and drops the buffered entry. The next Flush finds an empty
 * buffer. A read can still move that program, so the Flush must seal it:
 * one seal, and no program ends after the Flush. Without the mark on the
 * direct program the Flush seals nothing.
 */
void femu_test_pe_suspend_flush_fua(void *obj, void *data,
                                    QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    FemuCtrlState c = { 0 };
    FemuQueue q;
    NvmeCmd flush;
    NvmeRwCmd rw;
    uint64_t v[FLUSH_FIELDS];
    uint64_t buf;

    femu_enable(&c, &femu->dev, alloc);
    g_assert_cmpuint(c.lba_size, <, FEMU_DATA_SIZE);
    femu_zap_create_queue(&c, &q, 1);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);

    memset(&rw, 0, sizeof(rw));
    rw.opcode = NVME_CMD_WRITE;
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    femu_zap_queue(&c, &q, (NvmeCmd *)&rw);
    femu_zap_ring(&c, &q);
    g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);
    femu_flush_check(qts, v);
    g_assert_cmpuint(v[FLUSH_PE_END], ==, 0);

    rw.slba = cpu_to_le64(1);
    rw.control = cpu_to_le16(NVME_RW_FUA);
    femu_zap_queue(&c, &q, (NvmeCmd *)&rw);
    femu_zap_ring(&c, &q);
    g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);
    femu_flush_check(qts, v);
    g_assert_cmpuint(v[FLUSH_SEALS], ==, 0);
    g_assert_cmpuint(v[FLUSH_PE_END], >, 0);

    memset(&flush, 0, sizeof(flush));
    flush.opcode = NVME_CMD_FLUSH;
    flush.nsid = cpu_to_le32(1);
    femu_zap_queue(&c, &q, &flush);
    femu_zap_ring(&c, &q);
    g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);
    femu_flush_check(qts, v);
    g_assert_cmpuint(v[FLUSH_SEALS], ==, 1);
    g_assert_cmpuint(v[FLUSH_PE_END], <=, v[FLUSH_DONE]);

    guest_free(alloc, buf);
    femu_queue_free(&c, &q);
    femu_disable(&c);
    qos_invalidate_command_line();
}

/*
 * Read priority, end to end. On one LUN, two writes that each program NAND
 * and a read of a page written before go in one doorbell ring. Off, the
 * read waits for both programs and completes last; on, it waits only for
 * the program that runs and completes between the two writes. @data is
 * "on" when the device has read_prio turned on.
 */
void femu_test_read_prio(void *obj, void *data, QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool on = g_str_equal(data, "on");
    FemuCtrlState c = { 0 };
    FemuQueue q;
    NvmeRwCmd rw;
    uint64_t buf;
    uint16_t cid[3];
    uint16_t first;
    int i;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q, 1);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);

    memset(&rw, 0, sizeof(rw));
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c.lba_size - 1);

    femu_pe_suspend_rw(&c, &q, &rw, false, NVME_CMD_WRITE, 0);
    femu_zap_ring(&c, &q);
    g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);

    first = c.cid;
    femu_pe_suspend_rw(&c, &q, &rw, false, NVME_CMD_WRITE, 1);
    femu_pe_suspend_rw(&c, &q, &rw, false, NVME_CMD_WRITE, 2);
    femu_pe_suspend_rw(&c, &q, &rw, false, NVME_CMD_READ, 0);
    femu_zap_ring(&c, &q);
    for (i = 0; i < 3; i++) {
        uint64_t slot = q.cq_addr + q.cq_head * sizeof(NvmeCqe);
        NvmeCqe cqe;

        g_assert_cmpint(femu_zap_complete(&c, &q, NULL), ==, NVME_SUCCESS);
        qtest_memread(qts, slot, &cqe, sizeof(cqe));
        cid[i] = le16_to_cpu(cqe.cid);
    }
    g_test_message("read_prio %s: cids %u %u %u", on ? "on" : "off",
                   cid[0], cid[1], cid[2]);
    /* the writes took cids first and first + 1, the read first + 2 */
    g_assert_cmpuint(cid[0], ==, first);
    g_assert_cmpuint(cid[1], ==, on ? first + 2 : first + 1);
    g_assert_cmpuint(cid[2], ==, on ? first + 1 : first + 2);

    guest_free(alloc, buf);
    femu_queue_free(&c, &q);
    femu_disable(&c);
}

/* one command on @q, and how long it took in microseconds */
static int64_t femu_timed_rw(FemuCtrlState *c, FemuQueue *q, NvmeRwCmd *rw,
                             uint8_t opcode, uint64_t page)
{
    int64_t t0 = g_get_monotonic_time();

    femu_pe_suspend_rw(c, q, rw, false, opcode, page);
    femu_zap_ring(c, q);
    g_assert_cmpint(femu_zap_complete(c, q, NULL), ==, NVME_SUCCESS);
    return g_get_monotonic_time() - t0;
}

/*
 * Two-pass program, end to end, one LUN, one page per wordline, 1 ms
 * programs, 50 ms fine passes and a 100 ms page read.
 *
 *   lag 1:  w0 w1 [f0] w2 waits for f0      lag 2:  w0 w1 w2 [f0] w3 waits
 *
 * An untimed first write takes wordline 0, so host page pg is wordline
 * pg + 1.
 * The first write whose program queues behind a fine pass takes 50 ms;
 * the writes before it do not. With lag 1, a read of page 0 before its
 * fine pass comes from the buffer at once and after it pays the array
 * read. Off, no write waits and every read pays the array read.
 *
 * The program of write lag - 1 books the fine pass when it ends, before
 * that write completes to the host. So the 50 ms run from inside write
 * lag - 1, and host time between the two writes hides part of them. The
 * wait is thus measured from the start of write lag - 1 to the end of
 * write lag:
 *
 *   host   |-- write lag-1 --|  gap  |------ write lag ------|
 *   LUN      [prog][======= fine pass 50 ms =======][prog]
 *            ^ span start                                  ^ span end
 */
void femu_test_prog_pass2(void *obj, void *data,
                          QGuestAllocator *alloc)
{
    QFemu *femu = obj;
    QTestState *qts = femu->dev.bus->qts;
    bool off = g_str_equal(data, "off");
    int lag = g_str_equal(data, "lag2") ? 2 : 1;
    FemuCtrlState c = { 0 };
    FemuQueue q;
    NvmeRwCmd rw;
    uint64_t buf;
    int64_t us;
    int64_t t_pre = 0;

    femu_enable(&c, &femu->dev, alloc);
    femu_zap_create_queue(&c, &q, 1);
    buf = guest_alloc(alloc, FEMU_DATA_SIZE);
    qtest_memset(qts, buf, 0x6b, FEMU_DATA_SIZE);

    memset(&rw, 0, sizeof(rw));
    rw.nsid = cpu_to_le32(1);
    rw.dptr.prp1 = cpu_to_le64(buf);
    rw.nlb = cpu_to_le16(FEMU_DATA_SIZE / c.lba_size - 1);

    /* the first I/O pays a start cost: an untimed write takes wordline 0 */
    femu_timed_rw(&c, &q, &rw, NVME_CMD_WRITE, 7);
    for (int pg = 0; pg <= 3; pg++) {
        int64_t t_w = g_get_monotonic_time();

        us = femu_timed_rw(&c, &q, &rw, NVME_CMD_WRITE, pg);
        g_test_message("prog_pass2 %s: write %d took %" PRId64 " us",
                       (char *)data, pg, us);
        /* page pg sits on wordline pg + 1; wordline lag completes first */
        if (!off && pg == lag) {
            int64_t span = g_get_monotonic_time() - t_pre;

            g_test_message("prog_pass2 %s: write %d to the end of write %d "
                           "%" PRId64 " us", (char *)data, lag - 1, lag,
                           span);
            g_assert_cmpint(span, >=, 40000);
        } else if (off || pg < lag) {
            g_assert_cmpint(us, <, 40000);
        }
        if (pg == lag - 1) {
            t_pre = t_w;
        }
        if (pg == 0 && lag == 1) {
            us = femu_timed_rw(&c, &q, &rw, NVME_CMD_READ, 0);
            g_test_message("prog_pass2 %s: read before the fine pass %"
                           PRId64 " us", (char *)data, us);
            if (off) {
                g_assert_cmpint(us, >=, 100000);
            } else {
                g_assert_cmpint(us, <, 50000);
            }
        }
    }
    us = femu_timed_rw(&c, &q, &rw, NVME_CMD_READ, 0);
    g_test_message("prog_pass2 %s: read after the fine pass %" PRId64 " us",
                   (char *)data, us);
    g_assert_cmpint(us, >=, 100000);

    guest_free(alloc, buf);
    femu_queue_free(&c, &q);
    femu_disable(&c);
}
