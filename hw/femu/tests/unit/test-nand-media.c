/*
 * Unit tests for the uniform NAND media timing layer.
 *
 * These cover the arithmetic only -- contention rules, ECC tiers and multi-plane
 * batching -- which is the part that is otherwise measurable solely by booting
 * a guest and timing it. Two bugs in 2026 were mis-diagnosed because a slow
 * end-to-end measurement was the only evidence available: an ECC adder that
 * could never run, and a multi-plane rule that read state its caller leaves
 * unset. Both are asserted below.
 *
 * Output is TAP, so the same binary runs under meson (make check-unit) and
 * from hw/femu/tests/Makefile, which builds it in milliseconds against a stub
 * osdep.h before the QEMU build exists.
 */
#include "qemu/osdep.h"
#include <errno.h>
#include "hw/femu/nand/nand-media.h"

/* sizes for this test's fake timelines; the media layer has no opinion */
#define NAND_TEST_CHS  8
#define NAND_TEST_LUNS 64

static uint64_t ch_avail[NAND_TEST_CHS];
static uint64_t lun_avail[NAND_TEST_LUNS];
static uint64_t pl_avail[NAND_TEST_LUNS];

static uint64_t *t_ch(void *o, uint32_t ch) { (void)o; return &ch_avail[ch % NAND_TEST_CHS]; }
static uint64_t *t_lun(void *o, const NandLoc *l) { (void)o; return &lun_avail[(l->ch * 8 + l->lun) % NAND_TEST_LUNS]; }
static uint64_t *t_pl(void *o, const NandLoc *l) { (void)o; return &pl_avail[(l->ch * 8 + l->lun) % NAND_TEST_LUNS]; }
static const NandTimelineOps timeline = {
    .ch_avail = t_ch, .lun_avail = t_lun, .plane_avail = t_pl,
};

/* what bbssd actually registers: no plane_avail, because its rule is LUN-only */
static const NandTimelineOps lun_only_timeline = {
    .ch_avail = t_ch, .lun_avail = t_lun,
};

static int failures;
static int ntests;

static void reset_timelines(void)
{
    memset(ch_avail, 0, sizeof(ch_avail));
    memset(lun_avail, 0, sizeof(lun_avail));
    memset(pl_avail, 0, sizeof(pl_avail));
}

static void check(const char *what, uint64_t got, uint64_t want)
{
    ntests++;
    if (got == want) {
        printf("ok %d - %s (%llu)\n", ntests, what, (unsigned long long)got);
    } else {
        printf("not ok %d - %s: got %llu want %llu\n", ntests, what,
               (unsigned long long)got, (unsigned long long)want);
        failures++;
    }
}

static void check_lt(const char *what, uint64_t got, uint64_t bound)
{
    ntests++;
    if (got < bound) {
        printf("ok %d - %s (%llu < %llu)\n", ntests, what,
               (unsigned long long)got, (unsigned long long)bound);
    } else {
        printf("not ok %d - %s: %llu not < %llu\n", ntests, what,
               (unsigned long long)got, (unsigned long long)bound);
        failures++;
    }
}

/* the configuration bb_nand_media_init() builds, so the tests match bbssd */
static void bb_config(NandMediaConfig *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    reset_timelines();
    cfg->nchs = 8;
    cfg->luns_per_ch = 8;
    cfg->planes_per_lun = 1;
    cfg->timing.rd_ns = 10000;
    cfg->timing.wr_ns = 40000;
    cfg->timing.er_ns = 2000000;
    cfg->timing.ecc_pe_per_tier = 750;
    cfg->timing.ecc_max_tiers = 4;
    cfg->policy.use_flat_timing = true;
    cfg->policy.ecc_on_read = true;
    cfg->policy.array_contend = NAND_CONTEND_LUN_ONLY;
    cfg->policy.channel_mode = NAND_CH_OFF;
    cfg->timeline = &timeline;
    cfg->timeline_opaque = NULL;
}

/*
 * Each call starts from an idle array. Without this the LUN rule carries the
 * previous op's completion forward and every latency after the first is the
 * sum of those before it.
 */
static uint64_t read_lat_x(const NandMediaConfig *cfg, uint32_t pe,
                           uint32_t age, uint8_t extra)
{
    NandMedia m;
    NandLoc loc;

    reset_timelines();
    nand_media_init(&m, cfg);
    memset(&loc, 0, sizeof(loc));
    loc.pe_cycles = pe;
    loc.age_sec = age;
    loc.extra_tiers = extra;
    {
        uint64_t lat = nand_media_op(&m, &loc, NAND_MEDIA_READ,
                                     1000000000ULL).latency_ns;
        nand_media_destroy(&m);
        return lat;
    }
}

static uint64_t read_lat(const NandMediaConfig *cfg, uint32_t pe, uint32_t age)
{
    return read_lat_x(cfg, pe, age, 0);
}

static void test_wear_dependency(void)
{
    NandMediaConfig cfg = {0};

    check("fixed latency skips wear", nand_media_needs_pe_cycles(&cfg), 0);
    cfg.timing.ecc_step_ns = 1;
    check("ECC needs wear", nand_media_needs_pe_cycles(&cfg), 1);
    cfg.timing.ecc_step_ns = 0;
    cfg.wear_ppm_per_pe = 1;
    check("wear scaling needs wear", nand_media_needs_pe_cycles(&cfg), 1);
    cfg.wear_ppm_per_pe = 0;
    cfg.jitter_ppm = 1;
    check("jitter seed needs wear", nand_media_needs_pe_cycles(&cfg), 1);
    cfg.jitter_ppm = 0;
    cfg.tail_ppm = 1;
    check("tail seed needs wear", nand_media_needs_pe_cycles(&cfg), 1);
}

static void test_ecc(void)
{
    NandMediaConfig cfg;

    printf("# ECC read adder\n");
    bb_config(&cfg);
    check("fresh, unworn read is just the array latency", read_lat(&cfg, 0, 0), 10000);

    /* ecc_step_ns unset: the adder must contribute nothing */
    bb_config(&cfg);
    cfg.timing.ecc_retention_per_tier_sec = 10;
    check("ecc_step_ns=0 disables the adder", read_lat(&cfg, 3000, 100), 10000);

    /*
     * policy.ecc_on_read false must also disable it. This is the bug that made
     * ecc_step_ns inert: nothing ever set the flag.
     */
    bb_config(&cfg);
    cfg.policy.ecc_on_read = false;
    cfg.timing.ecc_step_ns = 200000;
    cfg.timing.ecc_retention_per_tier_sec = 10;
    check("ecc_on_read=false disables the adder", read_lat(&cfg, 3000, 100), 10000);

    bb_config(&cfg);
    cfg.timing.ecc_step_ns = 200000;
    check("wear: 1500 P/E = 2 tiers", read_lat(&cfg, 1500, 0), 10000 + 2 * 200000);
    check("wear is capped at ecc_max_tiers", read_lat(&cfg, 100000, 0), 10000 + 4 * 200000);

    bb_config(&cfg);
    cfg.timing.ecc_step_ns = 200000;
    cfg.timing.ecc_retention_per_tier_sec = 10;
    check("age below one tier adds nothing", read_lat(&cfg, 0, 9), 10000);
    check("age: 30s at 10s per tier = 3 tiers", read_lat(&cfg, 0, 30), 10000 + 3 * 200000);
    check("age is capped at ecc_max_tiers", read_lat(&cfg, 0, 6000), 10000 + 4 * 200000);
    check("wear and age tiers add", read_lat(&cfg, 750, 20), 10000 + 3 * 200000);
    check("their sum shares one cap", read_lat(&cfg, 2250, 30), 10000 + 4 * 200000);

    /* the caller's extra tiers (program disturb) add under the same cap */
    check("extra tiers add", read_lat_x(&cfg, 0, 0, 2), 10000 + 2 * 200000);
    check("extra, wear and age tiers add", read_lat_x(&cfg, 750, 10, 1),
          10000 + 3 * 200000);
    check("extra tiers share the cap", read_lat_x(&cfg, 1500, 20, 2),
          10000 + 4 * 200000);
    bb_config(&cfg);
    check("extra tiers cost nothing without ecc_step_ns",
          read_lat_x(&cfg, 0, 0, 3), 10000);
}

/* one op on an idle array and bus, latency only */
static uint64_t staged_lat(const NandMediaConfig *cfg, NandMediaOp op)
{
    NandMedia m;
    NandLoc loc;

    reset_timelines();
    nand_media_init(&m, cfg);
    memset(&loc, 0, sizeof(loc));
    {
        uint64_t lat = nand_media_op(&m, &loc, op, 1000000000ULL).latency_ns;
        nand_media_destroy(&m);
        return lat;
    }
}

/* Distinct arrays on the same bus book non-overlapping read transfers. */
static void test_shared_bus(void)
{
    NandMediaConfig cfg;
    NandMedia owner, peer;
    NandLoc a = { 0 }, b = { .lun = 1 };
    uint64_t now = 1000000000ULL;

    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.page_xfer_ns = 20000;
    nand_media_init(&owner, &cfg);
    cfg.shared_bus = &owner;
    nand_media_init(&peer, &cfg);
    check("shared bus allocated once", nand_media_bytes(&peer), 0);
    check("shared bus budget", nand_media_cfg_bytes(&cfg), 0);
    check("first namespace transfer",
          nand_media_op(&owner, &a, NAND_MEDIA_READ, now).latency_ns, 30000);
    check("second namespace waits for transfer",
          nand_media_op(&peer, &b, NAND_MEDIA_READ, now).latency_ns, 50000);
    nand_media_destroy(&peer);
    check("owner retains peer booking", nand_media_last_end(&owner),
          now + 50000);
    nand_media_destroy(&owner);
}

static void test_staged_channel(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a, b;
    uint64_t first, second;

    printf("# staged channel bus\n");
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.cmd_addr_ns = 300;
    cfg.timing.page_xfer_ns = 20000;
    cfg.timing.status_ns = 100;
    check("read = command + array + transfer + status",
          staged_lat(&cfg, NAND_MEDIA_READ), 300 + 10000 + 20000 + 100);
    check("program = command + transfer + array",
          staged_lat(&cfg, NAND_MEDIA_PROGRAM), 300 + 20000 + 40000);
    check("erase = command + array + status",
          staged_lat(&cfg, NAND_MEDIA_ERASE), 300 + 2000000 + 100);

    /* two reads on one channel but different LUNs share the bus, not the array */
    reset_timelines();
    nand_media_init(&m, &cfg);
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    b.lun = 1;
    first = nand_media_op(&m, &a, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    second = nand_media_op(&m, &b, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    /*
     * The second read's command goes out while the first is still in its
     * array time (the bus is idle then); only its data-out queues behind the
     * first's transfer and status, which end at 30400: 300 cmd, 10000 array,
     * wait until 30400, 20000 transfer, 100 status.
     */
    check("the second read queues only its transfer behind the first",
          second, 300 + 10000 + (30400 - 10300) + 20000 + 100);

    /* with the phases unset the plain rule is used and the bus never queues */
    bb_config(&cfg);
    reset_timelines();
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    first = nand_media_op(&m, &a, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    second = nand_media_op(&m, &b, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    check("channel off: another LUN's read costs the same", second, first);
    nand_media_destroy(&m);
}

/* the configuration zns_nand_media_init() builds once a bus phase is set */
static void zns_config(NandMediaConfig *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    reset_timelines();
    cfg->nchs = 8;
    cfg->luns_per_ch = 4;
    cfg->planes_per_lun = 2;
    cfg->timing.rd_table_ns[0][0] = 65000;
    cfg->timing.wr_table_ns[0][0] = 450000;
    cfg->timing.er_table_ns[0] = 2000000;
    cfg->policy.use_flat_timing = false;
    cfg->policy.array_contend = NAND_CONTEND_PLANE_ONLY;
    cfg->policy.channel_mode = NAND_CH_STAGED;
    cfg->timing.page_xfer_ns = 25000;
    cfg->timeline = &timeline;
    cfg->timeline_opaque = NULL;
}

typedef struct PoolTest {
    uint64_t avail[NAND_TEST_CHS];
    int depth;
    int calls;
} PoolTest;

static void pool_lock(void *opaque, uint32_t ch)
{
    PoolTest *p = opaque;

    (void)ch;
    p->depth++;
    p->calls++;
}

static void pool_unlock(void *opaque, uint32_t ch)
{
    PoolTest *p = opaque;

    (void)ch;
    p->depth--;
}

static uint64_t *pool_avail(void *opaque, uint32_t ch)
{
    PoolTest *p = opaque;

    if (p->depth != 1) {
        failures++;
    }
    return &p->avail[ch];
}

static void test_mixed_channels(void)
{
    PoolTest p = { 0 };
    NandTimelineOps ops = {
        .ch_avail = pool_avail,
        .lock_channel = pool_lock,
        .unlock_channel = pool_unlock,
    };
    NandMediaConfig cfg = { 0 };
    NandMedia pool, bb, zns;
    NandLoc a = { 0 }, b = { .ch = 1 };
    uint64_t now = 1000000000ULL;

    cfg.nchs = 2;
    cfg.timeline = &ops;
    cfg.timeline_opaque = &p;
    cfg.policy.channel_mode = NAND_CH_STAGED;
    nand_media_init(&pool, &cfg);
    bb_config(&cfg);
    cfg.shared_bus = &pool;
    cfg.nchs = 2;
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.page_xfer_ns = 20000;
    nand_media_init(&bb, &cfg);
    zns_config(&cfg);
    cfg.shared_bus = &pool;
    cfg.nchs = 1;
    nand_media_init(&zns, &cfg);

    check("BB books channel zero",
          nand_media_op(&bb, &a, NAND_MEDIA_PROGRAM, now).latency_ns, 60000);
    check("ZNS waits for BB data but uses its own plane",
          nand_media_op(&zns, &a, NAND_MEDIA_PROGRAM, now).latency_ns, 495000);
    check("second channel independent",
          nand_media_op(&bb, &b, NAND_MEDIA_PROGRAM, now).latency_ns, 60000);
    check("owner timeline includes both transfers",
          nand_media_last_end(&bb), now + 45000);
    check("three reservations and two snapshots", p.calls, 5);
    check("balanced channel locks", p.depth, 0);
    nand_media_destroy(&bb);
    nand_media_destroy(&zns);
    nand_media_destroy(&pool);
}

static void test_plane_contend_with_channel(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a, b;
    uint64_t first, second;

    printf("# plane rule with the channel bus (ZNS)\n");
    zns_config(&cfg);
    check("read = array + transfer",
          staged_lat(&cfg, NAND_MEDIA_READ), 65000 + 25000);
    check("program = transfer + array",
          staged_lat(&cfg, NAND_MEDIA_PROGRAM), 25000 + 450000);
    check("erase is array only when no command phase is set",
          staged_lat(&cfg, NAND_MEDIA_ERASE), 2000000);

    /* two reads on different planes of one channel share the bus, not the array */
    reset_timelines();
    nand_media_init(&m, &cfg);
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    b.lun = 1;
    first = nand_media_op(&m, &a, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    second = nand_media_op(&m, &b, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    check_lt("the first read pays no bus wait", first, 65000 + 25000 + 1);
    check("the second read waits only for the first transfer",
          second, first + 25000);

    /* a program on the same channel uses the bus while the read's array is busy */
    reset_timelines();
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    b.lun = 1;
    first = nand_media_op(&m, &a, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    second = nand_media_op(&m, &b, NAND_MEDIA_PROGRAM, 1000000000ULL).latency_ns;
    check("a program backfills the bus during the read's tR",
          second, 25000 + 450000);

    /* eight reads on one plane pipeline their transfers behind the array */
    reset_timelines();
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    {
        uint64_t last = 0;
        int i;
        for (i = 0; i < 8; i++) {
            last = nand_media_op(&m, &a, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
        }
        check("eight same-plane reads = 8 x tR + one transfer",
              last, 8 * 65000 + 25000);
        /* more reads than the window list holds: past windows are pruned */
        for (; i < 3 * NAND_BUS_RES_MAX; i++) {
            last = nand_media_op(&m, &a, NAND_MEDIA_READ,
                                 1000000000ULL + i * 65000ULL).latency_ns;
        }
        check("a long stream of reads keeps pipelining", last,
              (uint64_t)65000 + 25000);
    }

    /* the same two reads on different channels do not interact */
    reset_timelines();
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    b.lun = 0;
    b.ch = 1;
    first = nand_media_op(&m, &a, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    second = nand_media_op(&m, &b, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    check("another channel's read costs the same", second, first);

    /* all phases zero: CH_OFF, and the plane rule alone decides */
    zns_config(&cfg);
    cfg.timing.page_xfer_ns = 0;
    cfg.policy.channel_mode = NAND_CH_OFF;
    reset_timelines();
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    b.ch = 0;
    b.lun = 1;
    first = nand_media_op(&m, &a, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    second = nand_media_op(&m, &b, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    check("channel off: reads on one channel cost the same", second, first);
    check("channel off: a read is the array time alone", first, 65000);
    nand_media_destroy(&m);
}

static void test_multiplane_erase(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc locs[4];
    uint64_t one, batched, serial;
    int i;

    printf("# multi-plane erase\n");

    /*
     * One plane must be identical to the single-op path. A commit claimed this
     * and only a guest run could check it until now.
     */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    memset(locs, 0, sizeof(locs));
    one = nand_media_op(&m, &locs[0], NAND_MEDIA_ERASE, 0).latency_ns;
    bb_config(&cfg);
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    memset(locs, 0, sizeof(locs));
    batched = nand_media_multiplane(&m, locs, 1, NAND_MEDIA_ERASE, 0).latency_ns;
    check("one plane matches the single-op path", batched, one);

    /*
     * Two planes of a LUN erase as one array operation, so the batch must beat
     * two serial erases. It must also not read plane state: the bbssd rule is
     * LUN-only and leaves plane_avail unset, which used to be dereferenced.
     */
    bb_config(&cfg);
    cfg.planes_per_lun = 2;
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    memset(locs, 0, sizeof(locs));
    locs[1].pl = 1;
    batched = nand_media_multiplane(&m, locs, 2, NAND_MEDIA_ERASE, 0).latency_ns;

    bb_config(&cfg);
    cfg.planes_per_lun = 2;
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    memset(locs, 0, sizeof(locs));
    locs[1].pl = 1;
    serial = 0;
    for (i = 0; i < 2; i++) {
        serial = nand_media_op(&m, &locs[i], NAND_MEDIA_ERASE, 0).done_ns;
    }
    check_lt("two planes batch cheaper than two serial erases", batched, serial);
    check("the batch is one erase, not two", batched, cfg.timing.er_ns);
    nand_media_destroy(&m);
}

/*
 * Program and read of the same page on two planes, as bbssd issues them with
 * mp_program and mp_read: the per-plane bus phases and the inter-plane busy
 * time are serial, the array time is paid once.
 */
static uint64_t mp_lat(NandMediaConfig *cfg, NandMediaOp op)
{
    NandMedia m;
    NandLoc locs[2];
    uint64_t lat;

    reset_timelines();
    nand_media_init(&m, cfg);
    memset(locs, 0, sizeof(locs));
    locs[1].pl = 1;
    lat = nand_media_multiplane(&m, locs, 2, op, 0).latency_ns;
    nand_media_destroy(&m);
    return lat;
}

static void test_multiplane_program_read(void)
{
    NandMediaConfig cfg;

    printf("# multi-plane program and read\n");

    /* no bus phases: the busy time between planes, then one array op */
    bb_config(&cfg);
    cfg.planes_per_lun = 2;
    cfg.timeline = &lun_only_timeline;
    cfg.timing.tplpbsy_ns = 500;
    cfg.timing.tplrbsy_ns = 300;
    check("program: one array time plus tPLPBSY",
          mp_lat(&cfg, NAND_MEDIA_PROGRAM), 500 + 40000);
    check("the LUN is busy for one program", lun_avail[0], 500 + 40000);
    check("read: one array time plus tPLRBSY",
          mp_lat(&cfg, NAND_MEDIA_READ), 300 + 10000);

    /*
     * Staged bus. Program: command, address and data in per plane, with the
     * busy time between them, then the array, then status. Read: command and
     * address per plane, the array, status, then each plane's data out.
     */
    cfg.timing.cmd_addr_ns = 100;
    cfg.timing.page_xfer_ns = 1000;
    cfg.timing.status_ns = 50;
    cfg.policy.channel_mode = NAND_CH_STAGED;
    check("staged program",
          mp_lat(&cfg, NAND_MEDIA_PROGRAM), 1100 + 500 + 1100 + 40000 + 50);
    check("staged read",
          mp_lat(&cfg, NAND_MEDIA_READ),
          100 + 300 + 100 + 10000 + 50 + 2 * (100 + 1000));
}

static void test_copyback(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc src, dst;
    NandOpCompletion c;

    printf("# on-chip copyback\n");

    /*
     * A LUN-only caller (bbssd) leaves plane_avail unset. Reading it would be a
     * NULL call, which is what kept the multi-plane path unusable; copyback had
     * the same defect. Reaching the check below at all is the regression guard.
     */
    bb_config(&cfg);
    cfg.timeline = &lun_only_timeline;
    nand_media_init(&m, &cfg);
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    dst.lun = 1;
    c = nand_media_copyback(&m, &src, &dst, 1000000000ULL);
    check("LUN-only rule does not touch plane state",
          c.done_ns, 1000000000ULL + 10000 + 40000);

    /*
     * An op cannot start before it was requested. With idle resources whose
     * timestamps sit in the past, the old code started at the resource time and
     * returned a completion earlier than stime.
     */
    bb_config(&cfg);
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    dst.lun = 1;
    c = nand_media_copyback(&m, &src, &dst, 5000000000ULL);
    check("idle array still starts at stime, not in the past",
          c.done_ns, 5000000000ULL + 10000 + 40000);

    /* a busy destination LUN pushes the program out */
    bb_config(&cfg);
    nand_media_destroy(&m);
    nand_media_init(&m, &cfg);
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    dst.lun = 1;
    lun_avail[1] = 5000000000ULL + 500000;
    c = nand_media_copyback(&m, &src, &dst, 5000000000ULL);
    check("a busy destination LUN delays the program",
          c.done_ns, 5000000000ULL + 500000 + 40000);
    nand_media_destroy(&m);

    /*
     * Staged channel: the read books command/address and status, the program
     * command/address, and neither books data. cmd 100, status 50, transfer
     * 1000 (never booked): 100 + 10000 + 50 + 100 + 40000. Two transfers
     * would add 2000.
     */
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.cmd_addr_ns = 100;
    cfg.timing.status_ns = 50;
    cfg.timing.page_xfer_ns = 1000;
    nand_media_init(&m, &cfg);
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    dst.blk = 1;
    c = nand_media_copyback(&m, &src, &dst, 1000000000ULL);
    check("staged copyback: command and status phases only",
          c.done_ns, 1000000000ULL + 100 + 10000 + 50 + 100 + 40000);

    /* the read skips the ECC adder: the controller never decodes it */
    bb_config(&cfg);
    nand_media_destroy(&m);
    cfg.timing.ecc_step_ns = 7000;
    nand_media_init(&m, &cfg);
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.pe_cycles = 3000;
    dst.blk = 1;
    check("copyback read has no ECC adder",
          nand_media_copyback(&m, &src, &dst, 1000000000ULL).done_ns,
          1000000000ULL + 10000 + 40000);
    check("the same read off-chip has one",
          nand_media_read_ecc_ns(&m, &src), 4 * 7000);
    nand_media_destroy(&m);

    /*
     * A whole collection burst on one channel: two LUNs, 64 moves. The later
     * phases share a bounded booking queue, and when it fills the channel is
     * held to the end of a phase. Copyback books one window per move where an
     * off-chip move books two and holds the channel for its data-in, so a
     * read on a third LUN after the burst never waits longer than after the
     * same burst moved off-chip.
     */
    {
        NandLoc other = { .lun = 2 };
        uint64_t after_cb = 0;
        uint64_t after_off = 0;

        for (int pass = 0; pass < 2; pass++) {
            bb_config(&cfg);
            cfg.policy.channel_mode = NAND_CH_STAGED;
            cfg.timing.cmd_addr_ns = 100;
            cfg.timing.status_ns = 50;
            cfg.timing.page_xfer_ns = 1000;
            nand_media_init(&m, &cfg);
            for (int i = 0; i < 64; i++) {
                memset(&src, 0, sizeof(src));
                memset(&dst, 0, sizeof(dst));
                src.lun = dst.lun = i % 2;
                dst.blk = 1;
                if (pass == 0) {
                    nand_media_copyback(&m, &src, &dst, 1000000000ULL);
                } else {
                    nand_media_op(&m, &src, NAND_MEDIA_READ, 1000000000ULL);
                    nand_media_op(&m, &dst, NAND_MEDIA_PROGRAM,
                                  1000000000ULL);
                }
            }
            c = nand_media_op(&m, &other, NAND_MEDIA_READ, 1000000000ULL);
            if (pass == 0) {
                after_cb = c.done_ns;
            } else {
                after_off = c.done_ns;
            }
            nand_media_destroy(&m);
        }
        printf("# read after the burst: copyback %llu ns, off-chip %llu ns\n",
               (unsigned long long)(after_cb - 1000000000ULL),
               (unsigned long long)(after_off - 1000000000ULL));
        check_lt("a read beside a copyback burst waits no longer than "
                 "beside an off-chip one", after_cb, after_off + 1);
    }
}

/*
 * Program/erase suspend. Off (the default) a read queues behind whatever the
 * LUN or plane is doing; on, it starts after tsusp and the suspended
 * operation resumes after it, so the LUN frees that much later. The same
 * rule has to hold on the lock-free LUN rule (bbssd), the plane rule (ZNS)
 * and the staged channel path, which is why each is checked.
 */
/*
 * Suspend limits: max_suspends caps the suspensions of one program, and
 * tresume_ns adds a resume cost each time the program goes on. tR 10 us,
 * tPROG 40 us, tsusp 5 us, tresume 2 us, one suspension allowed.
 */
static void test_pe_suspend_limits(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a;
    NandLoc rd;
    const uint64_t t0 = 1000000000ULL;
    uint64_t lat;

    printf("# program/erase suspend limits\n");
    memset(&a, 0, sizeof(a));
    /* reads of another block: no program here writes their page */
    rd = a;
    rd.blk = 7;

    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    cfg.timing.tresume_ns = 2000;
    cfg.policy.max_suspends = 1;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("limit 1: the first read suspends", lat, 5000 + 10000);
    /* the program now ends at t0 + 40 + 10 + 5 + 2 us */
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 20000).latency_ns;
    check("limit 1: the second read waits the program out",
          lat, (57000 - 20000) + 10000);
    nand_media_destroy(&m);

    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    cfg.suspend_floor_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 35000).latency_ns;
    check("at floor: no entry overhead", lat, 15000);
    check("at floor: no suspension", m.susp[0].nsusp, 0);
    nand_media_destroy(&m);

    /* a program queued behind the suspended one does not refill the budget */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    cfg.timing.tresume_ns = 2000;
    cfg.policy.max_suspends = 1;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 2000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 20000).latency_ns;
    check("limit 1: a queued program keeps the budget spent",
          lat, (57000 + 40000 - 20000) + 10000);
    nand_media_destroy(&m);

    /* without a limit the second read suspends too */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    cfg.timing.tresume_ns = 2000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 20000).latency_ns;
    check("no limit: the second read suspends", lat, 5000 + 10000);
    /* each suspension cost the program 17 us; a new program queues behind */
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 20000).latency_ns;
    check("two resumes: the program ends 34 us late",
          lat, (40000 + 2 * 17000 - 20000) + 40000);
    nand_media_destroy(&m);
}

/*
 * The seal of pe_suspend: work booked up to the seal time stays where it
 * is. A read that reaches the array before the seal starts at the seal, and
 * may then suspend only the work after it. tR 10 us, tPROG 40 us, tsusp
 * 5 us.
 *
 *   LUN   [prog A][prog C]         seal at the end of A
 *   read at 1 us: no seal -> runs at 6 us, A and C slide
 *                 seal    -> arrives at 40 us, suspends C only
 */
static void seal_config(NandMediaConfig *cfg)
{
    bb_config(cfg);
    cfg->policy.pe_suspend = true;
    cfg->timing.tsusp_ns = 5000;
}

static void test_pe_seal(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a;
    NandLoc b;
    NandLoc rd;
    const uint64_t t0 = 1000000000ULL;
    uint64_t lat;

    printf("# program/erase suspend: the seal\n");
    memset(&a, 0, sizeof(a));
    /* reads of another block: no program here writes their page */
    rd = a;
    rd.blk = 7;

    /* a read before the seal waits for the sealed program and pays no tsusp */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    check("seal: returns the seal time",
          nand_media_seal(&m, &a, t0 + 40000), t0 + 40000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal: a read before it starts at the seal",
          lat, (40000 - 1000) + 10000);
    check("seal: the read is counted", m.seal_waits, 1);
    /* the sealed program did not slide: the next one starts at the read end */
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 1000).latency_ns;
    check("seal: the sealed program kept its end",
          lat, (40000 + 10000 - 1000) + 40000);
    nand_media_destroy(&m);

    /* work booked after the seal is still suspended, at the seal time */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_seal(&m, &a, t0 + 40000);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 1000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal: an old read suspends the program after the seal",
          lat, (40000 - 1000) + 5000 + 10000);
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 1000).latency_ns;
    check("seal: only the program after the seal slides",
          lat, (80000 + 5000 + 10000 - 1000) + 40000);
    nand_media_destroy(&m);

    /* a read at the seal time is not moved, and suspends as before */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_seal(&m, &a, t0 + 40000);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 1000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 40000).latency_ns;
    check("seal: a read at the seal time suspends", lat, 5000 + 10000);
    check("seal: a read at the seal time is not counted", m.seal_waits, 0);
    nand_media_destroy(&m);

    /* the seal never falls */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_seal(&m, &a, t0 + 40000);
    check("seal: a lower time keeps the seal",
          nand_media_seal(&m, &a, t0 + 10000), t0 + 40000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal: a lower second seal moves no read",
          lat, (40000 - 1000) + 10000);
    nand_media_destroy(&m);

    /*
     * A suspension is open: the first read ends at 16 us and the program at
     * 55 us. Sealed there, a second read does not join the suspension.
     */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000);
    nand_media_seal(&m, &a, lun_avail[0]);
    check("seal: the seal takes the slid end", lun_avail[0], t0 + 55000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 2000).latency_ns;
    check("seal: a read does not join a sealed suspension",
          lat, (55000 - 2000) + 10000);
    nand_media_destroy(&m);

    /*
     * One suspension allowed, tresume 2 us. The first read spends the
     * budget of program A, which then ends at 57 us. A read clamped to
     * the seal finds A over, so program C behind it has a new budget.
     */
    seal_config(&cfg);
    cfg.timing.tresume_ns = 2000;
    cfg.policy.max_suspends = 1;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000);
    nand_media_seal(&m, &a, lun_avail[0]);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 2000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 20000).latency_ns;
    check("seal: a clamped read gets the budget of the next program",
          lat, (57000 - 20000) + 5000 + 10000);
    nand_media_destroy(&m);

    /* a seal holds its own LUN only */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    b = a;
    b.lun = 1;
    nand_media_op(&m, &b, NAND_MEDIA_PROGRAM, t0);
    nand_media_seal(&m, &a, t0 + 40000);
    rd.lun = 1;
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal: a read on another LUN still suspends", lat, 5000 + 10000);
    check("seal: a read on another LUN is not counted", m.seal_waits, 0);
    rd.lun = 0;
    nand_media_destroy(&m);

    /* the LUN rule: a seal by one plane holds a read on another plane */
    seal_config(&cfg);
    cfg.planes_per_lun = 2;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    b = a;
    b.pl = 1;
    nand_media_seal(&m, &b, t0 + 40000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal: planes of a LUN share the seal",
          lat, (40000 - 1000) + 10000);
    nand_media_destroy(&m);

    /*
     * Staged channel: the command phase runs at the request time, and the
     * array sees the read at the seal. Erase: command 300, array 2 ms.
     */
    seal_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.cmd_addr_ns = 300;
    cfg.timing.page_xfer_ns = 20000;
    cfg.timing.status_ns = 100;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_ERASE, t0);
    check("seal, staged: the erase ends at cmd + array",
          lun_avail[0], t0 + 300 + 2000000);
    nand_media_seal(&m, &a, lun_avail[0]);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal, staged: read = erase end + array + xfer + status",
          lat, (300 + 2000000 - 1000) + 10000 + 20000 + 100);
    nand_media_destroy(&m);

    /* suspend off: the seal does nothing */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    check("seal, suspend off: no seal", nand_media_seal(&m, &a, t0 + 90000), 0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal, suspend off: the read is as before",
          lat, (40000 - 1000) + 10000);
    nand_media_destroy(&m);

    /* read_prio alone keeps suspend state too: still no seal */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    check("seal, read_prio alone: no seal",
          nand_media_seal(&m, &a, t0 + 80000), 0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal, read_prio alone: the read goes ahead of the queued program",
          lat, (40000 - 1000) + 10000);
    check("seal, read_prio alone: no read is counted", m.seal_waits, 0);
    nand_media_destroy(&m);

    /* read_prio alone: seal_any keeps the queued programs ahead of a read */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    check("seal any, read_prio alone: the seal is set",
          nand_media_seal_any(&m, &a, t0 + 80000), t0 + 80000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("seal any, read_prio alone: the read waits for both programs",
          lat, (80000 - 1000) + 10000);
    nand_media_destroy(&m);

    /* neither policy: seal_any does nothing */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    check("seal any, no policy: no seal",
          nand_media_seal_any(&m, &a, t0 + 40000), 0);
    nand_media_destroy(&m);
}

/*
 * The wait of a Flush under pe_suspend. bbssd books the write-back programs
 * and completes the Flush at their booked end. A read can still move them.
 * So the Flush seals each LUN at its live end. tR 10 us, tPROG 40 us, tsusp
 * 5 us; a suspension moves the work by tR + tsusp = 15 us.
 *
 *   booked  [prog 1][prog 2]            the Flush completes at 80 us
 *   read at 1 us, no seal:
 *           [p][rd][prog 1 ][prog 2]    the programs end at 95 us
 *   read at 1 us, LUN sealed at 80 us:
 *           [prog 1][prog 2][rd]        the programs end at 80 us
 */
static void test_pe_flush(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a;
    NandLoc b;
    NandLoc rd;
    NandLoc rdb;
    const uint64_t t0 = 1000000000ULL;
    uint64_t fence;
    uint64_t lat;

    printf("# program/erase suspend: the wait of a Flush\n");
    memset(&a, 0, sizeof(a));
    b = a;
    b.lun = 1;
    /* reads of another block: no program here writes their page */
    rd = a;
    rd.blk = 7;
    rdb = b;
    rdb.blk = 7;

    /*
     * No seal: programs end at 40 and 80 us. The read arrives at 1 us,
     * starts at 1 + 5, ends at 16 us, and both programs slide by 15 us.
     */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    fence = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0).done_ns;
    check("flush: two programs end at 80 us", fence, t0 + 80000);
    check("flush: pe_end is the booked end", nand_media_pe_end(&m), fence);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("flush, no seal: the read suspends", lat, 5000 + 10000);
    check("flush, no seal: the programs end after the booked end",
          nand_media_pe_end(&m), fence + 15000);
    nand_media_destroy(&m);

    /* sealed at the LUN end: the read starts at 80 us and ends at 90 us */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    fence = nand_media_seal(&m, &a, lun_avail[0]);
    check("flush: the seal is the end of the programs", fence, t0 + 80000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("flush: a read waits for the sealed programs",
          lat, (80000 - 1000) + 10000);
    check("flush: the programs end at the time the Flush waited for",
          nand_media_pe_end(&m), fence);
    check("flush: the read is counted", m.seal_waits, 1);
    nand_media_destroy(&m);

    /*
     * A program that a read moved before the Flush: booked end 40 us, live
     * end 55 us. A Flush at 45 us seals at 55 us, so it waits 10 us more.
     * A read with the old time 20 us then starts at 55 us, ends at 65 us.
     */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000);
    fence = nand_media_seal(&m, &a, lun_avail[0]);
    check("flush: the seal takes the moved end", fence, t0 + 55000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 20000).latency_ns;
    check("flush: an old read does not move the program again",
          lat, (55000 - 20000) + 10000);
    check("flush: the moved program ends at the seal",
          nand_media_pe_end(&m), fence);
    nand_media_destroy(&m);

    /*
     * Two LUNs: one program on LUN 0 (40 us), two on LUN 1 (80 us). Each
     * LUN gets its own seal, and the Flush waits for the larger one.
     */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &b, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &b, NAND_MEDIA_PROGRAM, t0);
    check("flush, 2 LUNs: the seal of LUN 0",
          nand_media_seal(&m, &a, lun_avail[0]), t0 + 40000);
    check("flush, 2 LUNs: the seal of LUN 1",
          nand_media_seal(&m, &b, lun_avail[1]), t0 + 80000);
    lat = nand_media_op(&m, &rdb, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("flush, 2 LUNs: a read on LUN 1 waits for its seal",
          lat, (80000 - 1000) + 10000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("flush, 2 LUNs: a read on LUN 0 waits for its seal",
          lat, (40000 - 1000) + 10000);
    check("flush, 2 LUNs: pe_end is the end of the newest program",
          nand_media_pe_end(&m), t0 + 80000);
    nand_media_destroy(&m);

    /* suspend off: no state, and the read waits as it always did */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("flush, suspend off: the read is as before",
          lat, (40000 - 1000) + 10000);
    check("flush, suspend off: no pe_end", nand_media_pe_end(&m), 0);
    nand_media_destroy(&m);

    /* read_prio alone keeps suspend state too: still no pe_end */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    check("flush, read_prio alone: no pe_end", nand_media_pe_end(&m), 0);
    nand_media_destroy(&m);
}

/*
 * The order of one collection copy, as bbssd books it: read the valid page
 * on LUN 0, program the copy on LUN 1, erase the victim block on LUN 0.
 * tR 10 us, tPROG 40 us, tBERS 2 ms, tsusp 5 us.
 *
 *   old order   LUN 0 [rd][erase ...]      erase starts at 10 us
 *               LUN 1 [copy    ]           copy ends at 40 us
 *   new order   LUN 0 [rd]      [erase ...] erase starts at the copy end
 *               LUN 1     [copy    ]        copy starts at the read end
 */
static void test_gc_order(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc src;
    NandLoc dst;
    NandLoc host;
    const uint64_t t0 = 1000000000ULL;
    uint64_t ready;
    uint64_t fence;
    uint64_t done;
    uint64_t lat;

    printf("# collection order: read, copy program, erase\n");
    memset(&src, 0, sizeof(src));
    src.blk = 3;
    dst = src;
    dst.lun = 1;
    dst.blk = 5;
    /* a host read of another block on the copy LUN */
    host = dst;
    host.blk = 7;

    /* every step at now: the erase starts before the copy ends */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &src, NAND_MEDIA_READ, t0);
    fence = nand_media_op(&m, &dst, NAND_MEDIA_PROGRAM, t0).done_ns;
    check("gc order off: the copy ends at 40 us", fence, t0 + 40000);
    done = nand_media_op(&m, &src, NAND_MEDIA_ERASE, t0).done_ns;
    check("gc order off: the erase starts after the read only",
          done - 2000000, t0 + 10000);
    check_lt("gc order off: the erase starts before the copy ends",
             done - 2000000, fence);
    nand_media_destroy(&m);

    /* the copy at the read end, the erase at the fence */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    ready = nand_media_op(&m, &src, NAND_MEDIA_READ, t0).done_ns;
    check("gc order: the data is in DRAM at 10 us", ready, t0 + 10000);
    fence = nand_media_op(&m, &dst, NAND_MEDIA_PROGRAM, ready).done_ns;
    check("gc order: the copy starts at the read end", fence, t0 + 50000);
    done = nand_media_op(&m, &src, NAND_MEDIA_ERASE, fence).done_ns;
    check("gc order: the erase starts at the copy end",
          done - 2000000, fence);
    nand_media_destroy(&m);

    /*
     * pe_suspend, no seal: a host read at 20 us suspends the copy, which
     * then ends 15 us later, after the erase on LUN 0 started.
     */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    ready = nand_media_op(&m, &src, NAND_MEDIA_READ, t0).done_ns;
    fence = nand_media_op(&m, &dst, NAND_MEDIA_PROGRAM, ready).done_ns;
    nand_media_op(&m, &src, NAND_MEDIA_ERASE, fence);
    lat = nand_media_op(&m, &host, NAND_MEDIA_READ, t0 + 20000).latency_ns;
    check("gc order, no seal: the read suspends the copy", lat, 5000 + 10000);
    check("gc order, no seal: the copy ends after the erase start",
          lun_avail[1], fence + 15000);
    check("gc order, no seal: the copy LUN records the moved end",
          m.susp[dst.ch * cfg.luns_per_ch + dst.lun].pe_end, fence + 15000);
    nand_media_destroy(&m);

    /* sealed at the copy end: the read waits, and the copy stays put */
    seal_config(&cfg);
    nand_media_init(&m, &cfg);
    ready = nand_media_op(&m, &src, NAND_MEDIA_READ, t0).done_ns;
    fence = nand_media_op(&m, &dst, NAND_MEDIA_PROGRAM, ready).done_ns;
    check("gc order, seal: the seal is the copy end",
          nand_media_seal(&m, &dst, lun_avail[1]), fence);
    done = nand_media_op(&m, &src, NAND_MEDIA_ERASE, fence).done_ns;
    lat = nand_media_op(&m, &host, NAND_MEDIA_READ, t0 + 20000).latency_ns;
    check("gc order, seal: the read waits for the copy",
          lat, (50000 - 20000) + 10000);
    check("gc order, seal: the read is counted", m.seal_waits, 1);
    /* the copy LUN, read after the booking: the program did not move */
    check("gc order, seal: the copy still ends at the fence",
          m.susp[dst.ch * cfg.luns_per_ch + dst.lun].pe_end, fence);
    check("gc order, seal: the erase keeps its start", done - 2000000, fence);
    nand_media_destroy(&m);
}

static void test_pe_suspend(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a;
    NandLoc rd;
    const uint64_t t0 = 1000000000ULL;
    uint64_t lat;

    printf("# program/erase suspend\n");
    memset(&a, 0, sizeof(a));
    /* reads of another block: no program here writes their page */
    rd = a;
    rd.blk = 7;

    /* lun-only rule, suspend off: the read waits out the program */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("suspend off: read queues behind the program", lat, (40000 - 1000) + 10000);
    nand_media_destroy(&m);

    /* lun-only rule, suspend on: read after tsusp, program resumes after it */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("suspend on: read = tsusp + array", lat, 5000 + 10000);
    /* the program now ends at t0 + 40000 + 10000 + 5000; a second program
     * issued right after the read queues behind that */
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 1000).latency_ns;
    check("suspended program resumes after the read",
          lat, (40000 + 10000 + 5000 - 1000) + 40000);
    nand_media_destroy(&m);

    /* an idle LUN pays no suspend overhead */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0).latency_ns;
    check("suspend on, idle LUN: plain read", lat, 10000);
    nand_media_destroy(&m);

    /* only reads preempt: a program behind an erase still waits */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_ERASE, t0);
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 1000).latency_ns;
    check("suspend on: a program does not preempt", lat, (2000000 - 1000) + 40000);
    nand_media_destroy(&m);

    /* plane rule without a channel (ZNS default): a read preempts an erase */
    zns_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_OFF;
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_ERASE, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("plane rule: read preempts the erase", lat, 5000 + 65000);
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 1000).latency_ns;
    check("plane rule: erase resumes after the read",
          lat, (2000000 + 65000 + 5000 - 1000) + 450000);
    nand_media_destroy(&m);

    /*
     * Only a program or erase is suspended. A read that finds the LUN busy with
     * another read queues behind it: two reads cannot hold one array at once.
     */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("suspend on: a read queues behind a read",
          lat, (10000 - 1000) + 10000);
    nand_media_destroy(&m);

    /*
     * Two reads inside one suspension: the second waits for the first and pays
     * no second overhead, and the program slides by both reads.
     */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("first read in a suspension: tsusp + array", lat, 5000 + 10000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 2000).latency_ns;
    check("second read in the same suspension: behind the first",
          lat, (1000 + 5000 + 10000 - 2000) + 10000);
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 2000).latency_ns;
    check("the program slides by the overhead and both reads",
          lat, (40000 + 5000 + 10000 + 10000 - 2000) + 40000);
    nand_media_destroy(&m);

    /*
     * A read that arrives after an earlier read but before a program queued
     * behind it goes after the read and ahead of the program.
     */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, t0);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 500);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("read between a read and a queued program: after the read",
          lat, (10000 - 1000) + 10000);
    nand_media_destroy(&m);

    /* a multi-plane erase is suspended the same way (the collector's erase) */
    bb_config(&cfg);
    cfg.planes_per_lun = 2;
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    {
        NandLoc pls[2];

        memset(pls, 0, sizeof(pls));
        pls[1].pl = 1;
        nand_media_multiplane(&m, pls, 2, NAND_MEDIA_ERASE, t0);
        pls[1].blk = 7;
        lat = nand_media_op(&m, &pls[1], NAND_MEDIA_READ, t0 + 1000).latency_ns;
        check("read preempts a multi-plane erase", lat, 5000 + 10000);
    }
    nand_media_destroy(&m);

    /* staged channel: the existing suspend branch, now reachable */
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.cmd_addr_ns = 300;
    cfg.timing.page_xfer_ns = 20000;
    cfg.timing.status_ns = 100;
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_ERASE, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    /* command 300, then suspend 5000 + array 10000, then data-out 20000
     * (the bus is idle: the erase moved no data) and status 100 */
    check("staged: read = cmd + tsusp + array + xfer + status",
          lat, 300 + 5000 + 10000 + 20000 + 100);
    nand_media_destroy(&m);
}

/* one op on an idle array, moving @xfer_secs sectors of the page */
static uint64_t partial_lat(const NandMediaConfig *cfg, NandMediaOp op,
                            uint32_t xfer_secs)
{
    NandMedia m;
    NandLoc loc;
    uint64_t lat;

    reset_timelines();
    nand_media_init(&m, cfg);
    memset(&loc, 0, sizeof(loc));
    loc.xfer_secs = xfer_secs;
    lat = nand_media_op(&m, &loc, op, 1000000000ULL).latency_ns;
    nand_media_destroy(&m);
    return lat;
}

/*
 * A partial page pays its share of the page transfer, rounded up: OC 1.2
 * charged one 512-byte sector of a four-sector page 52433 / 4 -> 13109 ns.
 */
static void test_partial_xfer(void)
{
    NandMediaConfig cfg;

    printf("# data phase for part of a page\n");
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.page_xfer_ns = 52433;
    cfg.secs_per_page = 4;
    check("read of one sector rounds the transfer up",
          partial_lat(&cfg, NAND_MEDIA_READ, 1), 10000 + 13109);
    check("program of one sector rounds the transfer up",
          partial_lat(&cfg, NAND_MEDIA_PROGRAM, 1), 13109 + 40000);
    check("two pages of sectors pay two transfers",
          partial_lat(&cfg, NAND_MEDIA_READ, 8), 10000 + 2 * 52433);
    check("no sector count is a whole page",
          partial_lat(&cfg, NAND_MEDIA_READ, 0), 10000 + 52433);
    cfg.secs_per_page = 0;
    check("no sectors per page is a whole page",
          partial_lat(&cfg, NAND_MEDIA_READ, 1), 10000 + 52433);
}

static void count_growth(void *opaque, uint64_t bytes)
{
    uint64_t *added = opaque;

    *added += bytes;
}

/*
 * 40 reads queued on one LUN book 40 data-out windows in the future. The
 * capped list holds 32 and books the rest from busy-until, which then holds
 * another LUN's read off the bus; the unbounded list keeps every window.
 */
static uint64_t forty_windows(bool unbounded, int *booked)
{
    NandTimelineOps ops;
    uint64_t added = 0;
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a;
    NandLoc b;
    uint64_t last = 0;
    uint64_t other;
    int i;

    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.policy.ecc_on_read = false;
    cfg.timing.page_xfer_ns = 1000;
    cfg.policy.bus_res_unbounded = unbounded;
    ops = *cfg.timeline;
    ops.bus_grow = count_growth;
    cfg.timeline = &ops;
    cfg.timeline_opaque = &added;
    reset_timelines();
    nand_media_init(&m, &cfg);
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    b.lun = 1;
    for (i = 0; i < 40; i++) {
        last = nand_media_op(&m, &a, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    }
    check(unbounded ? "unbounded: the 40th read is 40 x tR + transfer" :
                      "capped: the 40th read is 40 x tR + transfer",
          last, 40 * 10000 + 1000);
    check("charge only extra windows", added,
          unbounded ? NAND_BUS_RES_MAX * sizeof(NandBusRes) : 0);
    check("allocation matches charges", nand_media_bytes(&m),
          nand_media_cfg_bytes(&cfg) + added);
    *booked = m.bus_res[0].n;
    other = nand_media_op(&m, &b, NAND_MEDIA_READ, 1000000000ULL).latency_ns;
    nand_media_destroy(&m);
    return other;
}

static void test_unbounded_windows(void)
{
    int booked;

    printf("# more future read windows than the capped list holds\n");
    check("capped: another LUN's read waits for the unbooked windows",
          forty_windows(false, &booked), 40 * 10000 + 1000 + 1000);
    check("capped: 32 windows booked", booked, NAND_BUS_RES_MAX);
    check("unbounded: another LUN's read fits after the first window",
          forty_windows(true, &booked), 10000 + 1000 + 1000);
    check("unbounded: 40 windows booked", booked, 40);
}

/*
 * A GC program can advance the submission clock before an earlier host
 * operation on another LUN is scheduled. A pruned transfer still owns
 * its interval, even with zero command time and an idle channel clock.
 */
static void test_staged_out_of_order(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc loc = { 0 };
    uint64_t t = 1000000;
    NandOpCompletion c;

    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.page_xfer_ns = 1000;
    nand_media_init(&m, &cfg);

    /* Data out at [10000, 11000), then [22000, 23000) after pruning. */
    nand_media_op(&m, &loc, NAND_MEDIA_READ, t);
    loc.lun = 1;
    nand_media_op(&m, &loc, NAND_MEDIA_READ, t + 12000);
    loc.lun = 2;
    c = nand_media_op(&m, &loc, NAND_MEDIA_READ, t + 500);
    check("late submission cannot overlap pruned data", c.done_ns, t + 12000);
    check("earlier insertion keeps latest window", nand_media_last_end(&m),
          t + 23000);
    nand_media_destroy(&m);
}

/* plane_reads: a real timeline per plane, 4 planes per LUN */
static uint64_t pr_pl[NAND_TEST_LUNS][4];
static uint64_t *t_prpl(void *o, const NandLoc *l)
{
    (void)o;
    return &pr_pl[(l->ch * 8 + l->lun) % NAND_TEST_LUNS][l->pl % 4];
}
static const NandTimelineOps plane_read_timeline = {
    .ch_avail = t_ch, .lun_avail = t_lun, .plane_avail = t_prpl,
};

static NandLoc pr_loc(uint32_t lun, uint32_t pl)
{
    NandLoc l;

    memset(&l, 0, sizeof(l));
    l.lun = lun;
    l.pl = pl;
    return l;
}

/*
 * NAND_CONTEND_LUN_PE_PLANE_READ, tR 10 us: reads on different planes of a
 * die overlap, on one plane they queue; a program or erase waits for every
 * read on its die, and reads after it wait for it; a multi-plane read books
 * only its planes; another LUN is free.
 */
static void test_plane_reads(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a, b, c;
    const uint64_t t0 = 1000000;

    bb_config(&cfg);
    memset(pr_pl, 0, sizeof(pr_pl));
    cfg.planes_per_lun = 4;
    cfg.policy.ecc_on_read = false;
    cfg.policy.array_contend = NAND_CONTEND_LUN_PE_PLANE_READ;
    cfg.timeline = &plane_read_timeline;
    nand_media_init(&m, &cfg);

    a = pr_loc(0, 0);
    b = pr_loc(0, 1);
    check("plane reads: P0 at t0", nand_media_op(&m, &a, NAND_MEDIA_READ,
          t0).done_ns, t0 + 10000);
    check("plane reads: P1 overlaps P0", nand_media_op(&m, &b,
          NAND_MEDIA_READ, t0).done_ns, t0 + 10000);
    check("plane reads: P0 again queues", nand_media_op(&m, &a,
          NAND_MEDIA_READ, t0).done_ns, t0 + 20000);
    /* the program waits for the later of the two planes (P0 at +20 us) */
    c = pr_loc(0, 2);
    check("plane reads: program waits for every plane",
          nand_media_op(&m, &c, NAND_MEDIA_PROGRAM, t0).done_ns,
          t0 + 20000 + 40000);
    check("plane reads: read after program waits", nand_media_op(&m, &b,
          NAND_MEDIA_READ, t0).done_ns, t0 + 60000 + 10000);
    /* an erase waits for that read too */
    check("plane reads: erase waits for the read",
          nand_media_op(&m, &a, NAND_MEDIA_ERASE, t0).done_ns,
          t0 + 70000 + 2000000);
    /* another LUN is free */
    c = pr_loc(1, 3);
    check("plane reads: another LUN is free", nand_media_op(&m, &c,
          NAND_MEDIA_READ, t0).done_ns, t0 + 10000);
    nand_media_destroy(&m);

    /* a two-plane read books P0 and P1 only; P2 stays free */
    memset(pr_pl, 0, sizeof(pr_pl));
    reset_timelines();
    nand_media_init(&m, &cfg);
    {
        NandLoc g[2] = { pr_loc(0, 0), pr_loc(0, 1) };

        g[1].blk = g[0].blk;
        nand_media_multiplane(&m, g, 2, NAND_MEDIA_READ, t0);
    }
    a = pr_loc(0, 1);
    check("plane reads: P1 is booked by the group", nand_media_op(&m, &a,
          NAND_MEDIA_READ, t0).done_ns, t0 + 20000);
    c = pr_loc(0, 2);
    check("plane reads: a multi-plane read leaves P2 free",
          nand_media_op(&m, &c, NAND_MEDIA_READ, t0).done_ns, t0 + 10000);
    a = pr_loc(0, 0);
    check("plane reads: P0 is booked by the group", nand_media_op(&m, &a,
          NAND_MEDIA_READ, t0).done_ns, t0 + 20000);
    nand_media_destroy(&m);

    /* a busy P2 does not delay a P0 and P1 group */
    memset(pr_pl, 0, sizeof(pr_pl));
    reset_timelines();
    nand_media_init(&m, &cfg);
    c = pr_loc(0, 2);
    nand_media_op(&m, &c, NAND_MEDIA_READ, t0);
    nand_media_op(&m, &c, NAND_MEDIA_READ, t0);
    {
        NandLoc g[2] = { pr_loc(0, 0), pr_loc(0, 1) };

        check("plane reads: a busy P2 does not delay the group",
              nand_media_multiplane(&m, g, 2, NAND_MEDIA_READ, t0).done_ns,
              t0 + 10000);
    }
    nand_media_destroy(&m);

    /* copyback waits for a read on another plane: 20 + 10 + 40 us */
    memset(pr_pl, 0, sizeof(pr_pl));
    reset_timelines();
    nand_media_init(&m, &cfg);
    c = pr_loc(0, 3);
    nand_media_op(&m, &c, NAND_MEDIA_READ, t0);
    nand_media_op(&m, &c, NAND_MEDIA_READ, t0);
    {
        NandLoc src = pr_loc(0, 0), dst = pr_loc(0, 0);

        dst.pg = 1;
        check("plane reads: copyback waits for the die",
              nand_media_copyback(&m, &src, &dst, t0).done_ns, t0 + 70000);
    }
    nand_media_destroy(&m);

    /* copyback holds the whole die, so a read on another plane waits */
    memset(pr_pl, 0, sizeof(pr_pl));
    reset_timelines();
    nand_media_init(&m, &cfg);
    {
        NandLoc src = pr_loc(0, 0), dst = pr_loc(0, 0);
        uint64_t end;

        dst.pg = 1;
        end = nand_media_copyback(&m, &src, &dst, t0).done_ns;
        c = pr_loc(0, 3);
        check("plane reads: copyback holds the die",
              nand_media_op(&m, &c, NAND_MEDIA_READ, t0).done_ns,
              end + 10000);
    }
    nand_media_destroy(&m);
}

/*
 * Read priority over queued programs. tR 10 us, tPROG 40 us. Three programs
 * queue on one LUN at t0; a read at t0 + 1 us waits for the first only, and
 * the other two slide by tR.
 */
static void test_read_prio(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a;
    NandLoc rd;
    const uint64_t t0 = 1000000000ULL;
    uint64_t lat;
    int i;

    printf("# read priority over queued programs\n");
    memset(&a, 0, sizeof(a));
    /* reads of another block: no program here writes their page */
    rd = a;
    rd.blk = 7;

    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    for (i = 0; i < 3; i++) {
        nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    }
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("off: the read waits for three programs",
          lat, (120000 - 1000) + 10000);
    nand_media_destroy(&m);

    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    for (i = 0; i < 3; i++) {
        nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    }
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("on: the read waits for the running program", lat,
          (40000 - 1000) + 10000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 2000).latency_ns;
    check("on: a second read follows the first", lat,
          (50000 - 2000) + 10000);
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 3000).latency_ns;
    check("on: a new program queues after the slid backlog", lat,
          (140000 - 3000) + 40000);
    nand_media_destroy(&m);

    /* an idle gap before a queued program: the read starts at once */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 50000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0).latency_ns;
    check("on: a read in an idle gap starts at once", lat, 10000);
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0).latency_ns;
    check("on: the gap absorbs the read; the program stays",
          lat, 90000 + 40000);
    nand_media_destroy(&m);

    /* a gap after the read's push stops the slide */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 40000);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 200000);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000);
    lat = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0 + 1000).latency_ns;
    check("on: a window past a gap does not move",
          lat, (240000 - 1000) + 40000);
    nand_media_destroy(&m);

    /* more windows than the list holds: a read never enters a dropped one */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    for (i = 0; i < NAND_PRIO_WINDOWS + 2; i++) {
        nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    }
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    /* two windows dropped: the read waits for both, then skips the rest */
    check("on: overflow keeps the dropped windows as a floor",
          lat, (2 * 40000 - 1000) + 10000);
    nand_media_destroy(&m);

    /* a read never goes ahead of the program of its own page */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    {
        NandLoc p1 = a, p2 = a;

        p1.pg = 1;
        p2.pg = 5;
        nand_media_op(&m, &p1, NAND_MEDIA_PROGRAM, t0);
        nand_media_op(&m, &p2, NAND_MEDIA_PROGRAM, t0);
        nand_media_op(&m, &p1, NAND_MEDIA_PROGRAM, t0);
        lat = nand_media_op(&m, &p2, NAND_MEDIA_READ, t0 + 1000).latency_ns;
        check("on: a read waits for the program of its page", lat,
              (80000 - 1000) + 10000);
    }
    nand_media_destroy(&m);

    /* with a spent suspend budget the next read still skips the queue */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.policy.read_prio = true;
    cfg.timing.tsusp_ns = 5000;
    cfg.policy.max_suspends = 1;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("both: the first read suspends", lat, 5000 + 10000);
    /* P1 now ends at t0 + 55 us, P2 at t0 + 95 us */
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 20000).latency_ns;
    check("both: the second read waits for P1 only", lat,
          (55000 - 20000) + 10000);
    nand_media_destroy(&m);
}

/* a held pass books array time only, and read_prio sees it as queued */
static void test_media_hold(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a;
    NandLoc rd;
    const uint64_t t0 = 1000000000ULL;
    uint64_t done, lat;

    printf("# second program pass\n");
    memset(&a, 0, sizeof(a));
    /* reads of another block: no program here writes their page */
    rd = a;
    rd.blk = 7;

    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    done = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0).done_ns;
    done = nand_media_hold(&m, &a, 0, 1, done, 30000);
    check("hold: ends a pass after the program", done - t0, 70000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0).latency_ns;
    check("hold: a read waits for both", lat, 80000);
    nand_media_destroy(&m);

    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    done = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0).done_ns;
    nand_media_hold(&m, &a, 0, 1, done, 30000);
    lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
    check("hold + read_prio: a read goes ahead of the queued pass", lat,
          (40000 - 1000) + 10000);
    nand_media_destroy(&m);

    /* the pass of wordline 2 holds pages 2, 3 only; page 0 goes ahead */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    nand_media_init(&m, &cfg);
    {
        NandLoc p0 = a;

        done = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0).done_ns;
        nand_media_hold(&m, &a, 2, 2, done, 30000);
        lat = nand_media_op(&m, &p0, NAND_MEDIA_READ, t0 + 1000).latency_ns;
        check("hold + read_prio: another wordline goes ahead of the pass",
              lat, (40000 - 1000) + 10000);
        p0.pg = 3;
        lat = nand_media_op(&m, &p0, NAND_MEDIA_READ, t0 + 2000).latency_ns;
        check("hold + read_prio: its own wordline waits for the pass",
              lat, (80000 - 2000) + 10000);
    }
    nand_media_destroy(&m);

    /* past a full window list, a read of any page waits: it may depend */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.policy.page_deps = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    {
        NandLoc p = a;

        for (int k = 0; k <= NAND_PRIO_WINDOWS; k++) {
            p.pg = k;
            nand_media_op(&m, &p, NAND_MEDIA_PROGRAM, t0);
        }
        p.pg = 0;
        lat = nand_media_op(&m, &p, NAND_MEDIA_READ, t0 + 1000).latency_ns;
        check_lt("overflow: a read does not suspend past a dropped window",
                 15000, lat);
    }
    nand_media_destroy(&m);

    /* pe_suspend: a read never suspends the pass of its own wordline */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.policy.page_deps = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    {
        NandLoc p2 = a;

        p2.pg = 2;
        nand_media_hold(&m, &a, 2, 2, t0, 30000);
        lat = nand_media_op(&m, &rd, NAND_MEDIA_READ, t0 + 1000).latency_ns;
        check("hold + pe_suspend: another block's read suspends", lat,
              5000 + 10000);
        /* the pass now ends at t0 + 45 us; its own wordline waits for it */
        lat = nand_media_op(&m, &p2, NAND_MEDIA_READ, t0 + 1000).latency_ns;
        check("hold + pe_suspend: a read of the wordline waits", lat,
              (45000 - 1000) + 10000);
    }
    nand_media_destroy(&m);
}

/*
 * die_slow: a LUN at 500% takes 5x the array time, booked one op after
 * another on that LUN; another LUN keeps its time. A table of all 100
 * gives the same times as none, and a factor change keeps booked work.
 */
static void test_die_slow(void)
{
    static uint32_t pct[8 * 8];
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a = { 0 };
    NandLoc b = { .ch = 1 };

    printf("# die_slow: per-LUN array time\n");
    for (int i = 0; i < 8 * 8; i++) {
        pct[i] = 100;
    }
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    m.lun_pct = pct;
    check("all 100: a read is nominal",
          nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns, 10000);
    nand_media_destroy(&m);

    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    m.lun_pct = pct;
    pct[0] = 500;
    check("500%: the first read takes 5x",
          nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns, 50000);
    check("500%: the next read on the LUN waits for it",
          nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns, 100000);
    check("another LUN keeps its time",
          nand_media_op(&m, &b, NAND_MEDIA_READ, 0).done_ns, 10000);
    check("500%: a program takes 5x",
          nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, 100000).done_ns,
          100000 + 200000);
    pct[0] = 100;
    check("back to 100: a new op is nominal again, after the booked work",
          nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns, 300000 + 10000);
    nand_media_destroy(&m);

    /*
     * 2 channels x 4 LUNs: the index is ch * luns_per_ch + lun. Slow
     * (ch 1, lun 2), index 6; its neighbours on the same channel and
     * the same LUN on channel 0 keep their time.
     */
    for (int i = 0; i < 8 * 8; i++) {
        pct[i] = 100;
    }
    bb_config(&cfg);
    cfg.nchs = 2;
    cfg.luns_per_ch = 4;
    nand_media_init(&m, &cfg);
    m.lun_pct = pct;
    pct[1 * 4 + 2] = 300;
    {
        NandLoc s = { .ch = 1, .lun = 2 };
        NandLoc l1 = { .ch = 1, .lun = 1 };
        NandLoc l3 = { .ch = 1, .lun = 3 };
        NandLoc c0 = { .ch = 0, .lun = 2 };

        check("2x4: the slow LUN takes 3x",
              nand_media_op(&m, &s, NAND_MEDIA_READ, 0).done_ns, 30000);
        check("2x4: the LUN below on its channel is nominal",
              nand_media_op(&m, &l1, NAND_MEDIA_READ, 0).done_ns, 10000);
        check("2x4: the LUN above on its channel is nominal",
              nand_media_op(&m, &l3, NAND_MEDIA_READ, 0).done_ns, 10000);
        check("2x4: the same LUN on channel 0 is nominal",
              nand_media_op(&m, &c0, NAND_MEDIA_READ, 0).done_ns, 10000);
    }
    nand_media_destroy(&m);
}

/* the four counters of one LUN, checked as one tuple */
static void check_die(const char *what, const NandDieStat *d, uint64_t ops,
                      uint64_t waits, uint64_t wait_ns, uint64_t array_ns)
{
    char buf[160];

    snprintf(buf, sizeof(buf), "%s: ops", what);
    check(buf, d->ops, ops);
    snprintf(buf, sizeof(buf), "%s: waits", what);
    check(buf, d->waits, waits);
    snprintf(buf, sizeof(buf), "%s: wait ns", what);
    check(buf, d->wait_ns, wait_ns);
    snprintf(buf, sizeof(buf), "%s: array ns", what);
    check(buf, d->array_ns, array_ns);
}

/*
 * die_stats on the bbssd paths: tR 10 us, tPROG 40 us, flat timing. A
 * booking counts once: a multi-plane group once, a copyback twice (its
 * program follows its read, which is no wait). Completions do not change
 * with the counters on.
 */
static void test_channel_power(void)
{
    NandDieStat st[64] = { 0 };
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a = { 0 }, b = { .lun = 1 }, c = { .ch = 1 };

    bb_config(&cfg);
    cfg.channel_mw = 100;
    cfg.die_energy_nj[NAND_MEDIA_READ] = 2000;
    cfg.channel_hot_k = 310;
    cfg.die_ambient_k = 300;
    cfg.die_tau_ns = 100000000;
    st[0].rise_uk = 10000000;
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    check("hot first grant", nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns,
          10000);
    check("other channel", nand_media_op(&m, &c, NAND_MEDIA_READ, 0).done_ns,
          10000);
    check("hot interval", nand_media_op(&m, &b, NAND_MEDIA_READ, 0).done_ns,
          50000);
    check("cool interval", nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns,
          70000);
    nand_media_destroy(&m);

    /* Staged channel bus also enforces channel_mw power admission */
    memset(st, 0, sizeof(st));
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.cmd_addr_ns = 100;
    cfg.timing.page_xfer_ns = 500;
    cfg.timing.status_ns = 50;
    cfg.channel_mw = 100;
    cfg.die_energy_nj[NAND_MEDIA_READ] = 2000;
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    /* LUN 0: cmd [0,100), array [100,10100), dout+status [10100,10650) */
    check("staged power first read",
          nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns, 10650);
    /* Power window holds channel_ready = 100 + 20000 = 20100; LUN 1 waits */
    check("staged power second read waits for power budget",
          nand_media_op(&m, &b, NAND_MEDIA_READ, 0).done_ns, 30650);
    nand_media_destroy(&m);
}

static void test_die_stats(void)
{
    static NandDieStat st[8 * 8];
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a = { 0 };
    NandLoc b = { .ch = 1 };
    uint64_t on[3];
    uint64_t off[3];

    printf("# die_stats: per-LUN waits\n");
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    memset(st, 0, sizeof(st));
    on[0] = nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns;
    on[1] = nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns;
    on[2] = nand_media_op(&m, &b, NAND_MEDIA_READ, 0).done_ns;
    check_die("A A B at 0, A", &st[0], 2, 1, 10000, 20000);
    check_die("A A B at 0, B", &st[8], 1, 0, 0, 10000);
    nand_media_destroy(&m);

    /* the same ops with the counters off end at the same times */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    off[0] = nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns;
    off[1] = nand_media_op(&m, &a, NAND_MEDIA_READ, 0).done_ns;
    off[2] = nand_media_op(&m, &b, NAND_MEDIA_READ, 0).done_ns;
    for (int i = 0; i < 3; i++) {
        check("die_stats off: same completion", off[i], on[i]);
    }
    nand_media_destroy(&m);

    /* an idle gap is no wait */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    memset(st, 0, sizeof(st));
    lun_avail[0] = 1000;
    nand_media_op(&m, &a, NAND_MEDIA_READ, 5000);
    check_die("idle gap", &st[0], 1, 0, 0, 10000);
    nand_media_destroy(&m);

    /* a busy LUN: the wait is from the request to the start */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    memset(st, 0, sizeof(st));
    lun_avail[0] = 3000;
    nand_media_op(&m, &a, NAND_MEDIA_READ, 0);
    check_die("busy LUN", &st[0], 1, 1, 3000, 10000);
    nand_media_destroy(&m);

    /* A 10 us burst at 1 W per plane and a 10 us time constant. */
    bb_config(&cfg);
    cfg.die_tau_ns = 10000;
    cfg.die_r = 10;
    cfg.die_energy_nj[NAND_MEDIA_READ] = 10000;
    cfg.planes_per_lun = 2;
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    memset(st, 0, sizeof(st));
    lun_avail[0] = 3000;
    {
        NandLoc locs[2] = { { 0 }, { .pl = 1 } };

        nand_media_multiplane(&m, locs, 2, NAND_MEDIA_READ, 0);
    }
    check_die("two-plane read", &st[0], 1, 1, 3000, 10000);
    check("both planes spend energy", st[0].energy_nj, 20000);
    check("booking heated die", st[0].rise_uk, 10000000);
    check("independent cold die", st[8].rise_uk, 0);
    check("query cools without mutation", nand_die_rise_uk(&st[0], 23000,
                                                            cfg.die_tau_ns),
          5000000);
    check("sample leaves die alone", st[0].rise_uk, 10000000);
    nand_media_op(&m, &a, NAND_MEDIA_READ, 23000);
    check("next phase uses cooled die", st[0].rise_uk, 7500000);
    check("peak survives idle", st[0].peak_uk, 10000000);
    nand_media_destroy(&m);

    /* a copyback: a read that waits, then a program that does not */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    memset(st, 0, sizeof(st));
    lun_avail[0] = 3000;
    {
        NandLoc dst = { .blk = 1 };

        check("copyback ends after both phases",
              nand_media_copyback(&m, &a, &dst, 0).done_ns,
              3000 + 10000 + 40000);
    }
    check_die("copyback", &st[0], 2, 1, 3000, 50000);
    nand_media_destroy(&m);

    /* the second pass of a two-pass program */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    memset(st, 0, sizeof(st));
    lun_avail[0] = 3000;
    check("hold ends after the busy time",
          nand_media_hold(&m, &a, 0, 1, 0, 500), 3500);
    check_die("hold", &st[0], 1, 1, 3000, 500);
    nand_media_destroy(&m);

    /* N reads at once: N - 1 wait, 0 + 1 + ... + N - 1 reads long */
    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    memset(st, 0, sizeof(st));
    for (int i = 0; i < 5; i++) {
        nand_media_op(&m, &a, NAND_MEDIA_READ, 0);
    }
    check_die("5 reads at once", &st[0], 5, 4, 10000 * 10, 50000);
    nand_media_destroy(&m);
}

/* three ops at @t0: a read, a program on the same LUN, a read on another */
static void idle_ops(NandMedia *m, uint64_t t0, uint64_t out[3])
{
    NandLoc a = { 0 };
    NandLoc b = { .lun = 1 };

    out[0] = nand_media_op(m, &a, NAND_MEDIA_READ, t0).latency_ns;
    out[1] = nand_media_op(m, &a, NAND_MEDIA_PROGRAM, t0).latency_ns;
    out[2] = nand_media_op(m, &b, NAND_MEDIA_READ, t0).latency_ns;
}

/*
 * nand_media_idle: after much booked work and a reset of the caller's
 * timelines, the media times new ops as a new media does.
 */
static void test_media_idle(void)
{
    static NandDieStat st[8 * 8];
    static const NandDieStat zero[8 * 8];
    const uint64_t t0 = 1000000000ULL;
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc a = { 0 };
    NandLoc b = { .lun = 1 };
    uint64_t fresh[3];
    uint64_t after[3];

    printf("# nand_media_idle\n");
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.policy.bus_res_unbounded = true;
    cfg.policy.pe_suspend = true;
    cfg.timing.tsusp_ns = 5000;
    cfg.timing.cmd_addr_ns = 300;
    cfg.timing.page_xfer_ns = 20000;
    cfg.timing.status_ns = 100;

    nand_media_init(&m, &cfg);
    idle_ops(&m, t0, fresh);
    nand_media_destroy(&m);

    reset_timelines();
    nand_media_init(&m, &cfg);
    m.die_stat = st;
    for (int i = 0; i < 64; i++) {
        nand_media_op(&m, &a, NAND_MEDIA_READ, t0);
        nand_media_op(&m, &b, NAND_MEDIA_READ, t0);
        nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0);
    }
    check_lt("work booked past t0", t0, nand_media_last_end(&m));
    nand_media_idle(&m);
    reset_timelines();
    check("no window after idle", nand_media_last_end(&m), 0);
    check("die_stats zero after idle", !memcmp(st, zero, sizeof(st)), 1);
    m.die_stat = NULL;
    idle_ops(&m, t0, after);
    for (int i = 0; i < 3; i++) {
        check("idle media: the latency of a new media", after[i], fresh[i]);
    }
    nand_media_destroy(&m);
}

/* nand_media_bytes(): what each configuration holds right after init */
static void test_media_bytes(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    uint64_t list = 8 * sizeof(NandBusResList);
    uint64_t windows = 8 * NAND_BUS_RES_MAX * sizeof(NandBusRes);

    bb_config(&cfg);
    nand_media_init(&m, &cfg);
    check("bytes: channel model off", nand_media_bytes(&m), 0);
    nand_media_destroy(&m);

    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    nand_media_init(&m, &cfg);
    check("bytes: staged, bounded lists", nand_media_bytes(&m), list + windows);
    nand_media_destroy(&m);

    cfg.policy.bus_res_unbounded = true;
    nand_media_init(&m, &cfg);
    check("bytes: staged, grown lists", nand_media_bytes(&m),
          list + windows);
    nand_media_destroy(&m);

    cfg.policy.bus_res_unbounded = false;
    cfg.policy.ca_separate = true;
    nand_media_init(&m, &cfg);
    check("bytes: separate command bus", nand_media_bytes(&m),
          2 * (list + windows));
    nand_media_destroy(&m);

    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    nand_media_init(&m, &cfg);
    check("bytes: suspend state", nand_media_bytes(&m),
          8 * 8 * 1 * sizeof(*m.susp));
    nand_media_destroy(&m);
}

/*
 * nand_media_try_init(): allocation k of each build fails in turn. Each
 * failure returns -ENOMEM and leaves no list behind, and a second destroy
 * is safe. The sweep stops at the first k that builds.
 */
static void media_fail_sweep(const char *what, const NandMediaConfig *cfg,
                             uint32_t want)
{
    NandMedia m;
    uint32_t k;
    char name[96];

    for (k = 1; k < 100; k++) {
        int rc;

        memset(&m, 0xa5, sizeof(m));
        nand_media_test_fail(k);
        rc = nand_media_try_init(&m, cfg);
        nand_media_test_fail(0);
        if (!rc) {
            nand_media_destroy(&m);
            break;
        }
        snprintf(name, sizeof(name), "fail: %s, allocation %u is undone",
                 what, k);
        check(name, rc == -ENOMEM && !m.bus_res && !m.ca_res && !m.susp, 1);
        nand_media_destroy(&m);
    }
    snprintf(name, sizeof(name), "fail: %s, allocations", what);
    check(name, k - 1, want);
}

static void test_media_fail(void)
{
    NandMediaConfig cfg;
    NandMedia m;

    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    media_fail_sweep("bounded lists", &cfg, 1);
    cfg.policy.bus_res_unbounded = true;
    media_fail_sweep("grown lists", &cfg, 1 + 8);
    cfg.policy.bus_res_unbounded = false;
    cfg.policy.ca_separate = true;
    media_fail_sweep("separate command bus", &cfg, 2 * (1 + 8));
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    media_fail_sweep("suspend state", &cfg, 1);
    bb_config(&cfg);
    media_fail_sweep("channel model off", &cfg, 0);

    /* nand_media_init() keeps the two fallbacks of the old code */
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    nand_media_test_fail(1);
    nand_media_init(&m, &cfg);
    nand_media_test_fail(0);
    check("fail: bounded lists fall back", m.bus_res == NULL, 1);
    nand_media_destroy(&m);
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    nand_media_test_fail(1);
    nand_media_init(&m, &cfg);
    nand_media_test_fail(0);
    check("fail: suspend state falls back", m.susp == NULL, 1);
    nand_media_destroy(&m);
}

/* flash rows of nand.h: SLC = 1, TLC = 3 */
#define T_SLC 1
#define T_TLC 3

static void cap_rows(NandMediaTiming *t, int64_t rd, int64_t wr, int64_t er)
{
    memset(t, 0, sizeof(*t));
    t->rd_table_ns[T_SLC][0] = 4000;
    t->wr_table_ns[T_SLC][0] = 75000;
    t->er_table_ns[T_SLC] = 2000000;
    t->rd_table_ns[T_TLC][0] = rd;
    t->wr_table_ns[T_TLC][0] = wr;
    t->er_table_ns[T_TLC] = er;
}

/*
 * zns_slc_zones: an SLC row is capped at the native row of the same NAND,
 * so a user who lowers the native times never gets slower SLC zones.
 */
static void test_cap_row(void)
{
    NandMediaTiming t;

    /* the built-in figures: SLC is faster already, nothing changes */
    cap_rows(&t, 32000, 937500, 3000000);
    check("cap: built-in rows lower nothing",
          nand_media_cap_row(&t, T_SLC, T_TLC, 1), 0);
    check("cap: built-in SLC read", t.rd_table_ns[T_SLC][0], 4000);
    check("cap: built-in SLC program", t.wr_table_ns[T_SLC][0], 75000);
    check("cap: built-in SLC erase", t.er_table_ns[T_SLC], 2000000);

    /* all three native times below SLC: SLC takes the native times */
    cap_rows(&t, 1000, 50000, 1500000);
    check("cap: three lowered", nand_media_cap_row(&t, T_SLC, T_TLC, 1), 3);
    check("cap: SLC read = native", t.rd_table_ns[T_SLC][0], 1000);
    check("cap: SLC program = native", t.wr_table_ns[T_SLC][0], 50000);
    check("cap: SLC erase = native", t.er_table_ns[T_SLC], 1500000);

    /* only the read is lower: the program and erase stay */
    cap_rows(&t, 2000, 937500, 3000000);
    check("cap: one lowered", nand_media_cap_row(&t, T_SLC, T_TLC, 1), 1);
    check("cap: SLC read = 2000", t.rd_table_ns[T_SLC][0], 2000);
    check("cap: SLC program kept", t.wr_table_ns[T_SLC][0], 75000);

    /* page types: the fastest native page type is the bound */
    cap_rows(&t, 3000, 937500, 3000000);
    t.rd_table_ns[T_TLC][1] = 1500;
    t.rd_table_ns[T_TLC][2] = 6000;
    check("cap: page types", nand_media_cap_row(&t, T_SLC, T_TLC, 3), 1);
    check("cap: SLC read = fastest page type", t.rd_table_ns[T_SLC][0], 1500);
    cap_rows(&t, 5000, 937500, 3000000);
    t.rd_table_ns[T_TLC][1] = 1500;
    check("cap: one page type reads only page type 0",
          nand_media_cap_row(&t, T_SLC, T_TLC, 1), 0);
    check("cap: SLC read kept", t.rd_table_ns[T_SLC][0], 4000);

    /* a row without times, and the row itself, lower nothing */
    cap_rows(&t, 0, 0, 0);
    check("cap: empty native row", nand_media_cap_row(&t, T_SLC, T_TLC, 3), 0);
    check("cap: SLC read kept with an empty row", t.rd_table_ns[T_SLC][0],
          4000);
    cap_rows(&t, 1000, 50000, 1500000);
    check("cap: SLC device", nand_media_cap_row(&t, T_SLC, T_SLC, 1), 0);
}

/*
 * Wait causes. Tracking must not move any booked time: the same op
 * sequence with and without it gives the same ends and the same timeline
 * words, under the three array rules that tracking covers.
 */
#define WC_OPS 12

static NandLoc wc_loc(uint32_t lun, uint32_t pl, uint8_t origin)
{
    NandLoc l = pr_loc(lun, pl);

    l.origin = origin;
    return l;
}

static void wc_run(NandArrayContend rule, bool track, uint64_t *done,
                   uint64_t *lun, uint64_t *pl)
{
    static const uint32_t slow = 150;
    static uint32_t lun_pct[64];
    NandMediaConfig cfg;
    NandMedia m;
    const uint64_t t0 = 1000000;
    NandLoc a = wc_loc(0, 0, NAND_ORIGIN_HOST);
    NandLoc b = wc_loc(0, 1, NAND_ORIGIN_GC);
    NandLoc c = wc_loc(1, 2, NAND_ORIGIN_HOST);
    NandLoc g[2] = { wc_loc(0, 2, NAND_ORIGIN_HOST),
                     wc_loc(0, 3, NAND_ORIGIN_HOST) };
    int i = 0;

    bb_config(&cfg);
    memset(pr_pl, 0, sizeof(pr_pl));
    cfg.planes_per_lun = 4;
    cfg.timing.ecc_step_ns = 5000;
    cfg.policy.array_contend = rule;
    cfg.timeline = &plane_read_timeline;
    nand_media_init(&m, &cfg);
    for (int k = 0; k < 64; k++) {
        lun_pct[k] = k == 1 ? 200 : 100;
    }
    m.throttle_pct = &slow;
    m.lun_pct = lun_pct;
    if (track) {
        check("causes: tracking allocates", nand_media_track(&m), 0);
    }
    b.pe_cycles = 1500;
    g[1].pe_cycles = 2250;
    done[i++] = nand_media_op(&m, &a, NAND_MEDIA_PROGRAM, t0).done_ns;
    done[i++] = nand_media_op(&m, &b, NAND_MEDIA_READ, t0).done_ns;
    done[i++] = nand_media_hold(&m, &a, 0, 1, t0, 30000);
    done[i++] = nand_media_op(&m, &c, NAND_MEDIA_READ, t0).done_ns;
    done[i++] = nand_media_op(&m, &a, NAND_MEDIA_READ, t0 + 5000).done_ns;
    done[i++] = nand_media_multiplane(&m, g, 2, NAND_MEDIA_READ,
                                      t0).done_ns;
    done[i++] = nand_media_copyback(&m, &a, &b, t0).done_ns;
    done[i++] = nand_media_op(&m, &c, NAND_MEDIA_ERASE, t0).done_ns;
    done[i++] = nand_media_op(&m, &c, NAND_MEDIA_PROGRAM, t0).done_ns;
    done[i++] = nand_media_multiplane(&m, g, 2, NAND_MEDIA_ERASE,
                                      t0).done_ns;
    done[i++] = nand_media_op(&m, &b, NAND_MEDIA_READ, t0).done_ns;
    /* a probe after all of them */
    done[i++] = nand_media_op(&m, &a, NAND_MEDIA_READ, t0).done_ns;
    check("causes: op count", i, WC_OPS);
    memcpy(lun, lun_avail, sizeof(lun_avail));
    memcpy(pl, pr_pl, sizeof(pr_pl));
    nand_media_destroy(&m);
}

static void test_read_timelines(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc loc = { 0 };

    for (unsigned both = 0; both < 2; both++) {
        bb_config(&cfg);
        cfg.policy.array_contend = both ? NAND_CONTEND_LUN_AND_PLANE :
                                          NAND_CONTEND_PLANE_ONLY;
        nand_media_init(&m, &cfg);
        lun_avail[0] = 5000;
        pl_avail[0] = 2000;
        check("read: LUN ahead of plane",
              nand_media_op(&m, &loc, NAND_MEDIA_READ, 1000).latency_ns,
              both ? 14000 : 11000);
        check("read: LUN commitment", lun_avail[0], both ? 15000 : 5000);
        check("read: plane commitment", pl_avail[0], both ? 15000 : 12000);
        pl_avail[0] = 22000;
        check("read: plane ahead of LUN",
              nand_media_op(&m, &loc, NAND_MEDIA_READ, 20000).done_ns, 32000);
        check("read: idle array",
              nand_media_op(&m, &loc, NAND_MEDIA_READ, 40000).done_ns, 50000);
        nand_media_destroy(&m);
    }
}

static void test_wait_causes_same_time(void)
{
    static const NandArrayContend rules[] = {
        NAND_CONTEND_LUN_ONLY, NAND_CONTEND_LUN_AND_PLANE,
        NAND_CONTEND_PLANE_ONLY,
        NAND_CONTEND_LUN_PE_PLANE_READ,
    };
    uint64_t d0[WC_OPS], d1[WC_OPS];
    uint64_t l0[NAND_TEST_LUNS], l1[NAND_TEST_LUNS];
    uint64_t p0[NAND_TEST_LUNS * 4], p1[NAND_TEST_LUNS * 4];

    printf("# wait causes: tracking keeps every booked time\n");
    for (size_t r = 0; r < sizeof(rules) / sizeof(rules[0]); r++) {
        int same = 1;

        reset_timelines();
        wc_run(rules[r], false, d0, l0, p0);
        reset_timelines();
        wc_run(rules[r], true, d1, l1, p1);
        for (int i = 0; i < WC_OPS; i++) {
            if (d0[i] != d1[i]) {
                printf("# rule %zu op %d: %llu vs %llu\n", r, i,
                       (unsigned long long)d0[i], (unsigned long long)d1[i]);
                same = 0;
            }
        }
        check("causes: same ends", same, 1);
        check("causes: same LUN words", !memcmp(l0, l1, sizeof(l0)), 1);
        check("causes: same plane words", !memcmp(p0, p1, sizeof(p0)), 1);
    }
}

/* LUN rule: who owns the word, and what each booking waited for */
static void test_wait_causes_owner(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandOpCause w;
    const uint64_t t0 = 1000000;
    NandLoc h = wc_loc(0, 0, NAND_ORIGIN_HOST);
    NandLoc gc = wc_loc(0, 0, NAND_ORIGIN_GC);
    NandLoc e = wc_loc(2, 0, NAND_ORIGIN_GC);
    NandLoc r2 = wc_loc(2, 0, NAND_ORIGIN_HOST);
    NandLoc idle = wc_loc(1, 0, NAND_ORIGIN_HOST);
    uint64_t before;

    printf("# wait causes: owners under the LUN rule\n");
    bb_config(&cfg);
    cfg.timing.ecc_step_ns = 5000;
    cfg.timeline = &lun_only_timeline;
    nand_media_init(&m, &cfg);
    before = nand_media_bytes(&m);
    check("causes: track", nand_media_track(&m), 0);
    check("causes: bytes count the owners", nand_media_bytes(&m) - before,
          8 * 8 * 2);

    nand_media_op_cause(&m, &h, NAND_MEDIA_PROGRAM, t0, &w);
    check("causes: free LUN, no wait", w.wait_ns, 0);
    check("causes: free LUN, no owner", w.by, 0);
    check("causes: the program owns the LUN", nand_media_owner(&m, &h, -1),
          NAND_BY(NAND_ORIGIN_HOST, NAND_MEDIA_PROGRAM));
    nand_media_op_cause(&m, &gc, NAND_MEDIA_PROGRAM, t0, &w);
    check("causes: GC waits for the host program", w.wait_ns, 40000);
    check("causes: GC names the host program", w.by,
          NAND_BY(NAND_ORIGIN_HOST, NAND_MEDIA_PROGRAM));
    h.pe_cycles = 1500;
    nand_media_op_cause(&m, &h, NAND_MEDIA_READ, t0 + 1000, &w);
    check("causes: read waits for the GC program", w.wait_ns, 79000);
    check("causes: read names the GC program", w.by,
          NAND_BY(NAND_ORIGIN_GC, NAND_MEDIA_PROGRAM));
    check("causes: read ECC tiers", w.ecc_ns, 10000);

    nand_media_op_cause(&m, &idle, NAND_MEDIA_READ, t0, &w);
    check("causes: another LUN, no wait", w.wait_ns + w.by, 0);
    /* the LUN is idle again: its owner stays, but nothing waits on it */
    nand_media_op_cause(&m, &h, NAND_MEDIA_READ, t0 + 10000000, &w);
    check("causes: stale owner, no wait", w.wait_ns, 0);
    check("causes: stale owner, no name", w.by, 0);

    nand_media_op(&m, &e, NAND_MEDIA_ERASE, t0);
    nand_media_op_cause(&m, &r2, NAND_MEDIA_READ, t0, &w);
    check("causes: read waits for the erase", w.wait_ns, 2000000);
    check("causes: the erase is named as an erase", NAND_BY_OP(w.by),
          NAND_MEDIA_ERASE);
    check("causes: the erase keeps its origin", NAND_BY_ORIGIN(w.by),
          NAND_ORIGIN_GC);

    nand_media_hold(&m, &idle, 0, 1, t0 + 20000000, 30000);
    check("causes: a hold owns the LUN as a program of no origin",
          nand_media_owner(&m, &idle, -1),
          NAND_BY(NAND_ORIGIN_OTHER, NAND_MEDIA_PROGRAM));
    nand_media_copyback(&m, &h, &e, t0 + 30000000);
    check("causes: copyback owns its target as a GC program",
          nand_media_owner(&m, &e, -1),
          NAND_BY(NAND_ORIGIN_GC, NAND_MEDIA_PROGRAM));

    nand_media_idle(&m);
    check("causes: idle clears the owners",
          nand_media_owner(&m, &h, -1) + nand_media_owner(&m, &e, -1), 0);
    nand_media_destroy(&m);

    check("causes: NandLoc size", sizeof(NandLoc), 40);
    check("causes: origin in the padding", offsetof(NandLoc, origin), 22);
    check("causes: pe_cycles stays", offsetof(NandLoc, pe_cycles), 24);
}

/* plane reads: word order, ties and multi-plane groups */
static void test_wait_causes_planes(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandOpCause w;
    const uint64_t t0 = 1000000;
    const uint64_t host = NAND_BY(NAND_ORIGIN_HOST, NAND_MEDIA_PROGRAM);
    const uint64_t gcr = NAND_BY(NAND_ORIGIN_GC, NAND_MEDIA_READ);
    NandLoc p0 = wc_loc(0, 0, NAND_ORIGIN_HOST);
    NandLoc p1 = wc_loc(0, 1, NAND_ORIGIN_GC);
    NandLoc p2 = wc_loc(0, 2, NAND_ORIGIN_HOST);
    uint64_t *lun = &lun_avail[0];
    uint64_t *pl = pr_pl[0];

    printf("# wait causes: plane reads\n");
    for (int order = 0; order < 3; order++) {
        bb_config(&cfg);
        memset(pr_pl, 0, sizeof(pr_pl));
        cfg.planes_per_lun = 4;
        cfg.timing.ecc_step_ns = 5000;
        cfg.policy.array_contend = NAND_CONTEND_LUN_PE_PLANE_READ;
        cfg.timeline = &plane_read_timeline;
        nand_media_init(&m, &cfg);
        nand_media_track(&m);
        /* LUN and planes: host program; then plane 1: GC read */
        nand_media_op(&m, &p0, NAND_MEDIA_PROGRAM, t0);
        nand_media_op(&m, &p1, NAND_MEDIA_READ, t0);
        check("causes: plane read owns its plane only",
              nand_media_owner(&m, &p1, 1), gcr);
        check("causes: the LUN keeps the program",
              nand_media_owner(&m, &p1, -1), host);
        if (order == 0) {
            /* equal ends: the LUN word comes first and keeps the name */
            *lun = pl[1];
            nand_media_op_cause(&m, &p1, NAND_MEDIA_READ, t0, &w);
            check("causes: tie keeps the earlier word", w.by, host);
        } else {
            /* planes 1 and 2 end together, after the LUN */
            NandLoc ga[2] = { p1, p2 };
            NandLoc gb[2] = { p2, p1 };

            pl[2] = pl[1];
            ga[1].pe_cycles = 750;
            ga[0].pe_cycles = 2250;
            gb[0].pe_cycles = 750;
            gb[1].pe_cycles = 2250;
            nand_media_multiplane_cause(&m, order == 1 ? ga : gb, 2,
                                        NAND_MEDIA_READ, t0, &w);
            check("causes: group tie goes to the first location", w.by,
                  order == 1 ? gcr : host);
            check("causes: group wait", w.wait_ns, 40000 + 10000);
            check("causes: group takes the largest ECC", w.ecc_ns, 15000);
        }
        nand_media_destroy(&m);
    }
}

static void test_array_environment(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc l[2] = { { 0 }, { .pl = 1, .pe_cycles = 1000 } };
    uint16_t temp = 290;

    bb_config(&cfg);
    cfg.planes_per_lun = 2;
    cfg.temperature_k = &temp;
    cfg.temp_ppm_per_k = 10000;
    cfg.wear_ppm_per_pe = 500;
    cfg.timing.ecc_step_ns = 2000;
    cfg.tail_ppm = 1000000;
    cfg.tail_pct = 150;
    check("tail before ECC", read_lat(&cfg, 1000, 0), 39500);
    cfg.tail_ppm = 0;
    cfg.jitter_ppm = 200000;
    for (unsigned i = 0; i < 64; i++) {
        uint64_t sample;

        cfg.timing_seed = i;
        sample = read_lat(&cfg, 0, 0);
        check("repeatable variation", read_lat(&cfg, 0, 0), sample);
        check("bounded variation", sample >= 8000 && sample <= 12000, 1);
    }
    cfg.jitter_ppm = 0;
    cfg.block_ppm = 200000;
    cfg.wear_ppm_per_pe = 0;
    check("block bias survives erase", read_lat(&cfg, 1, 0),
          read_lat(&cfg, 2, 0));
    check("block bias is active", read_lat(&cfg, 1, 0) != 10000, 1);
    cfg.block_ppm = 0;
    cfg.wear_ppm_per_pe = 500;
    check("below reference", read_lat(&cfg, 0, 0), 10000);
    temp = 320;
    check("temperature only", read_lat(&cfg, 0, 0), 12000);
    check("wear and temperature before ECC", read_lat(&cfg, 1000, 0), 19000);
    check("slope cap before ECC", read_lat(&cfg, 4000, 0), 28000);
    reset_timelines();
    nand_media_init(&m, &cfg);
    check("worn plane sets erase time",
          nand_media_multiplane(&m, l, 2, NAND_MEDIA_ERASE, 0).latency_ns,
          3400000);
    temp = 300;
    check("new temperature leaves previous booking intact",
          nand_media_op(&m, l, NAND_MEDIA_PROGRAM, 0).done_ns, 3440000);
    nand_media_destroy(&m);
}

static void test_pe_suspend_asymmetric(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc l = { .ch = 0, .lun = 0, .pl = 0 };
    NandLoc rd = { .ch = 0, .lun = 0, .pl = 0, .blk = 7 };
    NandOpCompletion er, r1, r2, r3, pr, rp;

    bb_config(&cfg);
    cfg.timing.rd_ns = 40;
    cfg.timing.wr_ns = 500;
    cfg.timing.er_ns = 2000;
    cfg.timing.tsusp_ns = 10;
    cfg.timing.tresume_ns = 5;
    cfg.timing.tsusp_erase_ns = 30;
    cfg.timing.tresume_erase_ns = 20;
    cfg.timing.min_susp_gap_ns = 50;
    cfg.policy.pe_suspend = true;
    nand_media_init(&m, &cfg);

    /* Erase [0, 2000): first read at t=100 pays erase suspend (30) + rd (40) */
    er = nand_media_op(&m, &l, NAND_MEDIA_ERASE, 0);
    check("asym erase done", er.done_ns, 2000);
    r1 = nand_media_op(&m, &rd, NAND_MEDIA_READ, 100);
    check("asym erase read1 done", r1.done_ns, 170);
    /* Shift = 40 + 30 + 20 = 90 -> erase ends at 2090 */
    check("asym erase shifted", nand_media_pe_end(&m), 2090);

    /* Read at t=200 is inside min_susp_gap_ns (170 + 50 = 220): must wait */
    r2 = nand_media_op(&m, &rd, NAND_MEDIA_READ, 200);
    check("min_susp_gap blocks read2", r2.done_ns, 2130);

    /* Reset and verify read at t=220 (after gap) suspends normally */
    reset_timelines();
    nand_media_idle(&m);
    nand_media_op(&m, &l, NAND_MEDIA_ERASE, 0);
    nand_media_op(&m, &rd, NAND_MEDIA_READ, 100);
    r3 = nand_media_op(&m, &rd, NAND_MEDIA_READ, 220);
    check("read after min_susp_gap suspends", r3.done_ns, 290);

    /* Program [0, 500): read at t=100 pays program suspend (10) + rd (40) */
    reset_timelines();
    nand_media_idle(&m);
    pr = nand_media_op(&m, &l, NAND_MEDIA_PROGRAM, 0);
    check("asym prog done", pr.done_ns, 500);
    rp = nand_media_op(&m, &rd, NAND_MEDIA_READ, 100);
    check("asym prog read done", rp.done_ns, 150);
    /* Shift = 40 + 10 + 5 = 55 -> program ends at 555 */
    check("asym prog shifted", nand_media_pe_end(&m), 555);
    nand_media_destroy(&m);
}

static void test_pe_suspend_active_floor_and_deps(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc p0 = { 0 };
    NandLoc p1 = { .blk = 0, .pg = 1 };
    NandLoc rd_other = { .blk = 7, .pg = 0 };
    NandLoc rd_same = { .blk = 0, .pg = 0 };
    const uint64_t t0 = 1000000000ULL;
    uint64_t lat;

    printf("# active-window suspend_floor_ns and page_deps\n");

    /*
     * Two queued 40 us programs: P0 [t0, t0+40us), P1 [t0+40us, t0+80us).
     * A read at t0+37us sees only 3 us left on the active P0 window (<= 5 us
     * floor) even though st->pe_end - t is 43 us, so P0 must not be suspended.
     * With read_prio also enabled, the read finishes P0's remaining 3 us and
     * overtakes queued P1 (13 us total instead of 53 us).
     */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.policy.read_prio = true;
    cfg.policy.page_deps = true;
    cfg.timing.tsusp_ns = 5000;
    cfg.timing.tresume_ns = 2000;
    cfg.suspend_floor_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &p0, NAND_MEDIA_PROGRAM, t0);
    nand_media_op(&m, &p1, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd_other, NAND_MEDIA_READ,
                        t0 + 37000).latency_ns;
    check("active floor: no suspend of P0, overtakes queued P1", lat,
          3000 + 10000);
    check("active floor: nsusp stays 0", m.susp[0].nsusp, 0);
    nand_media_destroy(&m);

    /*
     * With page_deps=true and pe_suspend=true, a read of the page P0 is
     * currently programming waits for P0 to finish, while a read of pg=1
     * suspends P0.
     */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.policy.page_deps = true;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    nand_media_op(&m, &p0, NAND_MEDIA_PROGRAM, t0);
    lat = nand_media_op(&m, &rd_same, NAND_MEDIA_READ,
                        t0 + 5000).latency_ns;
    check("page_deps + pe_suspend: RAW read waits for P0", lat,
          (40000 - 5000) + 10000);
    check("page_deps + pe_suspend: RAW read did not suspend",
          m.susp[0].nsusp, 0);
    nand_media_op(&m, &p0, NAND_MEDIA_PROGRAM, t0 + 100000);
    lat = nand_media_op(&m, &p1, NAND_MEDIA_READ,
                        t0 + 105000).latency_ns;
    check("page_deps + pe_suspend: non-RAW read suspends", lat,
          5000 + 10000);
    nand_media_destroy(&m);
}

static void test_preempt_policies_and_bounds(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    const uint64_t t0 = 1000000000ULL;
    uint64_t lat, done;

    printf("# pairwise preemption policies, bounds, and one-shot RAW\n");

    /*
     * 1. NAND_PREEMPT_HOST:
     *    - Host read suspends active GC erase, but does NOT suspend active
     *      Host program (susp_rej_policy++), while still bypassing a queued
     *      GC program behind it.
     *    - GC read does NOT suspend active GC program and does NOT bypass a
     *      queued Host program (prio_rej_policy++), but CAN bypass a queued
     *      GC program.
     */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.policy.read_prio = true;
    cfg.policy.page_deps = true;
    cfg.policy.preempt_policy = NAND_PREEMPT_HOST;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    {
        NandLoc gc_er = { .blk = 1, .origin = NAND_ORIGIN_GC };
        NandLoc host_p = { .blk = 2, .pg = 0, .origin = NAND_ORIGIN_HOST };
        NandLoc gc_p = { .blk = 3, .pg = 0, .origin = NAND_ORIGIN_GC };
        NandLoc host_r = { .blk = 7, .pg = 0, .origin = NAND_ORIGIN_HOST };
        NandLoc gc_r = { .blk = 8, .pg = 0, .origin = NAND_ORIGIN_GC };

        nand_media_op(&m, &gc_er, NAND_MEDIA_ERASE, t0);
        lat = nand_media_op(&m, &host_r, NAND_MEDIA_READ,
                            t0 + 10000).latency_ns;
        check("host policy: host read suspends active GC erase", lat,
              5000 + 10000);

        reset_timelines();
        nand_media_idle(&m);
        nand_media_op(&m, &host_p, NAND_MEDIA_PROGRAM, t0);
        nand_media_op(&m, &gc_p, NAND_MEDIA_PROGRAM, t0);
        lat = nand_media_op(&m, &host_r, NAND_MEDIA_READ,
                            t0 + 5000).latency_ns;
        check("host policy: host read waits on host P0, bypasses GC P1",
              lat, (40000 - 5000) + 10000);
        check("host policy: susp_rej_policy counted", m.susp_rej_policy, 1);

        reset_timelines();
        nand_media_idle(&m);
        nand_media_op(&m, &gc_p, NAND_MEDIA_PROGRAM, t0);
        nand_media_op(&m, &host_p, NAND_MEDIA_PROGRAM, t0);
        lat = nand_media_op(&m, &gc_r, NAND_MEDIA_READ,
                            t0 + 5000).latency_ns;
        check("host policy: GC read waits on GC P0 and queued host P1",
              lat, (80000 - 5000) + 10000);
        check("host policy: GC read suspend rejected", m.susp_rej_policy, 1);
        check("host policy: GC read bypass of host P1 rejected",
              m.prio_rej_policy, 1);
    }
    nand_media_destroy(&m);

    /*
     * 2. NAND_PREEMPT_SQ_PRIO:
     *    - Active prio=2 Host P0 + queued prio=2 Host P1:
     *      * prio=2 read cannot suspend (> required), CAN bypass (>= allowed)
     *      * prio=3 read suspends active prio=2 P0
     *      * prio=1 read neither suspends nor bypasses prio=2
     */
    bb_config(&cfg);
    cfg.policy.pe_suspend = true;
    cfg.policy.read_prio = true;
    cfg.policy.page_deps = true;
    cfg.policy.preempt_policy = NAND_PREEMPT_SQ_PRIO;
    cfg.timing.tsusp_ns = 5000;
    nand_media_init(&m, &cfg);
    {
        NandLoc p_med0 = { .blk = 1, .pg = 0, .origin = NAND_ORIGIN_HOST,
                           .prio = 2 };
        NandLoc p_med1 = { .blk = 1, .pg = 1, .origin = NAND_ORIGIN_HOST,
                           .prio = 2 };
        NandLoc r_med = { .blk = 7, .pg = 0, .origin = NAND_ORIGIN_HOST,
                          .prio = 2 };
        NandLoc r_hi = { .blk = 7, .pg = 1, .origin = NAND_ORIGIN_HOST,
                         .prio = 3 };
        NandLoc r_lo = { .blk = 7, .pg = 2, .origin = NAND_ORIGIN_HOST,
                         .prio = 1 };

        nand_media_op(&m, &p_med0, NAND_MEDIA_PROGRAM, t0);
        nand_media_op(&m, &p_med1, NAND_MEDIA_PROGRAM, t0);
        lat = nand_media_op(&m, &r_med, NAND_MEDIA_READ,
                            t0 + 5000).latency_ns;
        check("sq-prio: equal prio waits on P0, bypasses queued P1", lat,
              (40000 - 5000) + 10000);
        check("sq-prio: equal prio suspend rejected", m.susp_rej_policy, 1);

        lat = nand_media_op(&m, &r_hi, NAND_MEDIA_READ,
                            t0 + 10000).latency_ns;
        check("sq-prio: higher prio suspends active P0", lat, 5000 + 10000);

        reset_timelines();
        nand_media_idle(&m);
        nand_media_op(&m, &p_med0, NAND_MEDIA_PROGRAM, t0);
        nand_media_op(&m, &p_med1, NAND_MEDIA_PROGRAM, t0);
        lat = nand_media_op(&m, &r_lo, NAND_MEDIA_READ,
                            t0 + 5000).latency_ns;
        check("sq-prio: lower prio waits behind both P0 and P1", lat,
              (80000 - 5000) + 10000);
        check("sq-prio: lower prio bypass rejected", m.prio_rej_policy, 1);
    }
    nand_media_destroy(&m);

    /*
     * 3. suspend_max_shift_ns:
     *    wr_ns=200us, rd_ns=10us, tsusp=5us, tresume=3us (18us per new
     *    suspend; +10us to join active read window). Cap = 30us.
     */
    bb_config(&cfg);
    cfg.timing.wr_ns = 200000;
    cfg.timing.rd_ns = 10000;
    cfg.timing.tsusp_ns = 5000;
    cfg.timing.tresume_ns = 3000;
    cfg.policy.pe_suspend = true;
    cfg.suspend_max_shift_ns = 30000;
    nand_media_init(&m, &cfg);
    {
        NandLoc p = { .blk = 1, .pg = 0 };
        NandLoc r = { .blk = 7, .pg = 0 };

        nand_media_op(&m, &p, NAND_MEDIA_PROGRAM, 0);
        /* Read 1 at 10us: shift 18us <= 30us -> done at 25us */
        done = nand_media_op(&m, &r, NAND_MEDIA_READ, 10000).done_ns;
        check("shift cap: read 1 suspends (18us)", done, 25000);
        /* Read 2 at 12us joins read window: 18us + 10us = 28us <= 30us */
        done = nand_media_op(&m, &r, NAND_MEDIA_READ, 12000).done_ns;
        check("shift cap: read 2 joins window (28us)", done, 35000);
        /* Read 3 at 14us: 28us + 10us = 38us > 30us -> rejected! */
        done = nand_media_op(&m, &r, NAND_MEDIA_READ, 14000).done_ns;
        check("shift cap: read 3 join rejected, waits for P0", done,
              228000 + 10000);
        check("shift cap: susp_rej_shift == 1", m.susp_rej_shift, 1);
        /* Read 4 at 50us: 28us + 18us = 46us > 30us -> rejected! */
        done = nand_media_op(&m, &r, NAND_MEDIA_READ, 50000).done_ns;
        check("shift cap: read 4 new suspend rejected", done,
              238000 + 10000);
        check("shift cap: susp_rej_shift == 2", m.susp_rej_shift, 2);
        /* Next program after P0 gets a fresh shift budget */
        nand_media_op(&m, &p, NAND_MEDIA_PROGRAM, 300000);
        done = nand_media_op(&m, &r, NAND_MEDIA_READ, 310000).done_ns;
        check("shift cap: next program gets fresh budget", done, 325000);
    }
    nand_media_destroy(&m);

    /*
     * 4. read_bypass_max:
     *    P0 [t0, t0+40us), P1 [t0+40us, t0+80us), read_bypass_max = 2.
     *    Reads 1 and 2 overtake P1; Read 3 yields to P1.
     */
    bb_config(&cfg);
    cfg.policy.read_prio = true;
    cfg.policy.read_bypass_max = 2;
    nand_media_init(&m, &cfg);
    {
        NandLoc p0 = { .blk = 1, .pg = 0 };
        NandLoc p1 = { .blk = 1, .pg = 1 };
        NandLoc r = { .blk = 7, .pg = 0 };

        nand_media_op(&m, &p0, NAND_MEDIA_PROGRAM, t0);
        nand_media_op(&m, &p1, NAND_MEDIA_PROGRAM, t0);
        done = nand_media_op(&m, &r, NAND_MEDIA_READ, t0 + 1000).done_ns;
        check("bypass cap: read 1 bypasses P1", done, t0 + 50000);
        done = nand_media_op(&m, &r, NAND_MEDIA_READ, t0 + 2000).done_ns;
        check("bypass cap: read 2 bypasses P1", done, t0 + 60000);
        done = nand_media_op(&m, &r, NAND_MEDIA_READ, t0 + 3000).done_ns;
        check("bypass cap: read 3 yields to P1 (t0+60us..100us)", done,
              t0 + 110000);
        check("bypass cap: prio_rej_bypass == 1", m.prio_rej_bypass, 1);
    }
    nand_media_destroy(&m);

    /*
     * 5. Multi-page one-shot wordline group (prog_npg=3, oneshot=1) +
     *    oneshot_wr_ns=90us RAW protection across all 3 component pages.
     */
    bb_config(&cfg);
    cfg.timing.oneshot_wr_ns = 90000;
    cfg.timing.tsusp_ns = 5000;
    cfg.policy.pe_suspend = true;
    cfg.policy.page_deps = true;
    nand_media_init(&m, &cfg);
    {
        NandLoc grp = { .blk = 2, .pg = 6, .prog_npg = 3, .oneshot = 1 };
        NandLoc r = { .blk = 2, .pg = 6 };

        done = nand_media_op(&m, &grp, NAND_MEDIA_PROGRAM, t0).done_ns;
        check("oneshot group: uses oneshot_wr_ns (90us)", done - t0, 90000);
        for (uint32_t k = 0; k < 3; k++) {
            r.pg = 6 + k;
            done = nand_media_op(&m, &r, NAND_MEDIA_READ,
                                 t0 + 5000 + k * 1000).done_ns;
            check("oneshot group: component read waits for group RAW",
                  done >= t0 + 100000, 1);
        }
        check("oneshot group: 3 RAW rejections counted", m.susp_rej_raw, 3);
        r.pg = 9;
        reset_timelines();
        nand_media_idle(&m);
        check("oneshot group: idle resets counters", m.susp_rej_raw, 0);
        nand_media_op(&m, &grp, NAND_MEDIA_PROGRAM, t0);
        lat = nand_media_op(&m, &r, NAND_MEDIA_READ, t0 + 5000).latency_ns;
        check("oneshot group: non-member page 9 suspends", lat,
              5000 + 10000);
    }
    nand_media_destroy(&m);
}

static void test_latch_din_and_confirm(void)
{
    NandMedia m;
    NandMediaConfig cfg;
    NandLoc l0 = { .ch = 0, .lun = 0, .pl = 0, .blk = 0, .pg = 0 };
    NandLoc grp = {
        .ch = 0, .lun = 0, .pl = 0, .blk = 0, .pg = 0,
        .prog_npg = 3, .oneshot = 1, .latch_confirm = 1,
    };
    uint64_t t1, t2, t3, done;

    /* 1. Staged channel: 3 latched data-ins + 1 confirm-only group tPROG */
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.timing.cmd_addr_ns = 200;
    cfg.timing.page_xfer_ns = 4000;
    cfg.timing.status_ns = 150;
    cfg.timing.oneshot_wr_ns = 60000;
    nand_media_init(&m, &cfg);

    t1 = nand_media_latch_din(&m, &l0, 0);
    l0.pg = 1;
    t2 = nand_media_latch_din(&m, &l0, 0);
    l0.pg = 2;
    t3 = nand_media_latch_din(&m, &l0, 0);
    check("latch staged: comp 0 cmd+din", t1, 4200);
    check("latch staged: comp 1 serializes on ch bus", t2, 8400);
    check("latch staged: comp 2 serializes on ch bus", t3, 12600);
    check("latch staged: LUN array stayed idle during latch", lun_avail[0], 0);
    done = nand_media_op(&m, &grp, NAND_MEDIA_PROGRAM, t3).done_ns;
    check("latch staged: confirm skips redundant data-in", done,
          12600 + 60000);
    nand_media_destroy(&m);

    /* 2. Conventional ONFI with bus_guards */
    bb_config(&cfg);
    cfg.policy.channel_mode = NAND_CH_STAGED;
    cfg.policy.onfi_order = true;
    cfg.policy.bus_res_unbounded = true;
    cfg.policy.bus_guards = true;
    cfg.timing.wr_cmd_ns = 180;
    cfg.timing.wr_post_ns = 90;
    cfg.timing.page_xfer_ns = 3000;
    cfg.timing.din_burst_ns = 100;
    cfg.timing.status_ns = 200;
    cfg.timing.tcs_ns = 20;
    cfg.timing.oneshot_wr_ns = 50000;
    reset_timelines();
    nand_media_init(&m, &cfg);

    l0.pg = 0;
    t1 = nand_media_latch_din(&m, &l0, 0);
    check("latch onfi: comp 0 cmd+din+burst on idle bus", t1,
          180 + 3000 + 100);
    done = nand_media_op(&m, &grp, NAND_MEDIA_PROGRAM, t1).done_ns;
    check("latch onfi: confirm charges wr_post + tPROG + status only",
          done, t1 + 90 + 50000 + 200);
    nand_media_destroy(&m);

    /* 3. ONFI SCA decoupled CA/DQ buses (SCT extends 40-30=10ns past DQ) */
    cfg.policy.ca_separate = true;
    cfg.timing.ca_turn_ns = 15;
    cfg.timing.sca_packet_ns = 40;
    cfg.timing.sca_tail_ns = 30;
    cfg.timing.sca_tcdl_ns = 100;
    cfg.timing.sca_tscd_min_ns = 25;
    cfg.timing.sca_twpre2_ns = 10;
    reset_timelines();
    nand_media_init(&m, &cfg);

    t1 = nand_media_latch_din(&m, &l0, 0);
    check("latch sca: comp 0 transfers on DQ", t1 > 3000, 1);
    done = nand_media_op(&m, &grp, NAND_MEDIA_PROGRAM, t1).done_ns;
    check("latch sca: confirm waits 10ns SCT tail then wr_post+tPROG+status",
          done, t1 + 10 + 90 + 50000 + 200);
    nand_media_destroy(&m);
}

/*
 * 6/8-plane IMPR constraints and die peak-current (Icc) droop staggering:
 *  1) impr_max_planes=2 on an 8-plane die allows 2 concurrent plane reads and
 *     staggers the 3rd behind the earliest finisher.
 *  2) die_icc_max_ma=100, plane_read_ma=40 caps concurrency to floor(100/40)=2
 *     even when impr_max_planes is unset.
 *  3) impr_same_pgtype=true staggers a MSB read on plane 1 behind an active
 *     LSB read on plane 0, while allowing a matching LSB read on plane 2.
 */
static uint64_t impr_pl[NAND_TEST_LUNS][8];
static uint64_t *t_impr_pl(void *o, const NandLoc *l)
{
    (void)o;
    return &impr_pl[(l->ch * 8 + l->lun) % NAND_TEST_LUNS][l->pl % 8];
}
static const NandTimelineOps impr_timeline = {
    .ch_avail = t_ch, .lun_avail = t_lun, .plane_avail = t_impr_pl,
};

static void test_impr_and_icc_droop(void)
{
    NandMediaConfig cfg;
    NandMedia m;
    NandLoc l0, l1, l2;
    const uint64_t t0 = 500000;
    NandOpCompletion c0, c1, c2;

    bb_config(&cfg);
    memset(impr_pl, 0, sizeof(impr_pl));
    reset_timelines();
    cfg.planes_per_lun = 8;
    cfg.policy.ecc_on_read = false;
    cfg.policy.array_contend = NAND_CONTEND_LUN_PE_PLANE_READ;
    cfg.policy.impr_max_planes = 2;
    cfg.timeline = &impr_timeline;
    nand_media_init(&m, &cfg);

    l0 = pr_loc(0, 0);
    l1 = pr_loc(0, 1);
    l2 = pr_loc(0, 2);
    c0 = nand_media_op(&m, &l0, NAND_MEDIA_READ, t0);
    c1 = nand_media_op(&m, &l1, NAND_MEDIA_READ, t0 + 100);
    c2 = nand_media_op(&m, &l2, NAND_MEDIA_READ, t0 + 200);
    check("impr max_planes=2: p0 overlaps p1", c1.done_ns, t0 + 100 + 10000);
    check("impr max_planes=2: p2 staggered behind p0", c2.done_ns,
          c0.done_ns + 10000);
    check("impr max_planes=2: stagger count", m.impr_staggers, 1);
    nand_media_destroy(&m);

    bb_config(&cfg);
    memset(impr_pl, 0, sizeof(impr_pl));
    reset_timelines();
    cfg.planes_per_lun = 8;
    cfg.policy.ecc_on_read = false;
    cfg.policy.array_contend = NAND_CONTEND_LUN_PE_PLANE_READ;
    cfg.policy.die_icc_max_ma = 100;
    cfg.policy.plane_read_ma = 40;
    cfg.timeline = &impr_timeline;
    nand_media_init(&m, &cfg);

    c0 = nand_media_op(&m, &l0, NAND_MEDIA_READ, t0);
    c1 = nand_media_op(&m, &l1, NAND_MEDIA_READ, t0 + 50);
    c2 = nand_media_op(&m, &l2, NAND_MEDIA_READ, t0 + 100);
    check("impr icc droop: p2 staggered behind p0", c2.done_ns,
          c0.done_ns + 10000);
    check("impr icc droop: stagger count", m.impr_staggers, 1);
    nand_media_destroy(&m);

    bb_config(&cfg);
    memset(impr_pl, 0, sizeof(impr_pl));
    reset_timelines();
    cfg.planes_per_lun = 4;
    cfg.policy.ecc_on_read = false;
    cfg.policy.array_contend = NAND_CONTEND_LUN_PE_PLANE_READ;
    cfg.policy.impr_same_pgtype = true;
    cfg.timeline = &impr_timeline;
    nand_media_init(&m, &cfg);

    l0.page_type = 0;
    l1.page_type = 2;
    l2.page_type = 0;
    c0 = nand_media_op(&m, &l0, NAND_MEDIA_READ, t0);
    c2 = nand_media_op(&m, &l2, NAND_MEDIA_READ, t0 + 100);
    c1 = nand_media_op(&m, &l1, NAND_MEDIA_READ, t0 + 200);
    check("impr same_pgtype: matching LSB overlaps", c2.done_ns,
          t0 + 100 + 10000);
    check("impr same_pgtype: differing MSB waits for both LSBs",
          c1.done_ns, c2.done_ns + 10000);
    check("impr same_pgtype: stagger count", m.impr_staggers, 1);
    nand_media_destroy(&m);
}

int main(void)
{
    /*
     * Under meson the output goes through a pipe, so stdout is fully buffered
     * and an abort -- an armed assertion, a sanitizer report -- would discard
     * every TAP line written so far, leaving an empty log for the failure that
     * matters most. Line buffering costs nothing here and keeps the record.
     */
    setvbuf(stdout, NULL, _IOLBF, 0);

    test_wear_dependency();
    test_ecc();
    test_mixed_channels();
    test_shared_bus();
    test_staged_channel();
    test_plane_contend_with_channel();
    test_multiplane_erase();
    test_multiplane_program_read();
    test_copyback();
    test_pe_suspend();
    test_pe_suspend_limits();
    test_pe_suspend_asymmetric();
    test_pe_suspend_active_floor_and_deps();
    test_preempt_policies_and_bounds();
    test_latch_din_and_confirm();
    test_pe_seal();
    test_pe_flush();
    test_gc_order();
    test_read_prio();
    test_media_hold();
    test_partial_xfer();
    test_unbounded_windows();
    test_staged_out_of_order();
    test_plane_reads();
    test_impr_and_icc_droop();
    test_die_slow();
    test_channel_power();
    test_die_stats();
    test_media_idle();
    test_media_bytes();
    test_media_fail();
    test_cap_row();
    test_array_environment();
    test_read_timelines();
    test_wait_causes_same_time();
    test_wait_causes_owner();
    test_wait_causes_planes();
    printf("1..%d\n", ntests);
    return failures ? 1 : 0;
}
