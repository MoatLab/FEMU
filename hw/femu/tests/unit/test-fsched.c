/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Unit test for the command lines of events_file (femu-fsched.c): the
 * grammar and its refusals, the view checks, the matcher, and the fault
 * record ring (femu-frec.c) with a producer thread against a reader. Each
 * refusal has an accepted twin that differs in one value, so a check that
 * refuses everything fails here too. The seeds come from a search for
 * first draws of 0 and 999999, the two ends of the odds comparison.
 */
#include "qemu/osdep.h"
#include <inttypes.h>
#include <stdarg.h>
#include <pthread.h>
#include <sched.h>

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#endif

#include "hw/femu/femu-fsched.c"
#define FEMU_FR_TEST_HOOKS
#include "hw/femu/femu-frec.c"

/* TAP output, as meson runs this test with the TAP protocol */
static int ntests;
static int failures;

#define CHECK(cond) do {                                                \
    ntests++;                                                           \
    if (cond) {                                                         \
        printf("ok %d - line %d\n", ntests, __LINE__);                  \
    } else {                                                            \
        printf("not ok %d - line %d: %s\n", ntests, __LINE__, #cond);   \
        failures++;                                                     \
    }                                                                   \
} while (0)

/* first draws: 0 for SEED_ZERO, 999999 for SEED_TOP */
#define SEED_ZERO   1147169
#define SEED_TOP    221237

static const uint64_t nsze2[2] = { 1024, 512 };

/* bbssd with every option the actions need */
static FemuFsDev dev_full(void)
{
    FemuFsDev d = {
        .bbssd = true, .power_loss = true, .vwc = true, .sdc = true,
        .nr_ns = 2, .nsze = nsze2,
    };

    return d;
}

static bool parse(const FemuFsDev *d, const char *s, FemuFsLine *l,
                  char *err)
{
    err[0] = '\0';
    return femu_fs_parse(d, s, 7, l, err, FEMU_FS_ERR_LEN);
}

/* @s is refused on @d, with @msg in the reason */
static void refused(const FemuFsDev *d, const char *s, const char *msg)
{
    FemuFsLine l;
    char err[FEMU_FS_ERR_LEN];
    bool ok = parse(d, s, &l, err);

    if (ok || !strstr(err, msg)) {
        printf("# refused '%s': ok %d reason '%s'\n", s, ok, err);
    }
    CHECK(!ok && strstr(err, msg));
}

static void accepted(const FemuFsDev *d, const char *s)
{
    FemuFsLine l;
    char err[FEMU_FS_ERR_LEN];
    bool ok = parse(d, s, &l, err);

    if (!ok) {
        printf("# accepted '%s': reason '%s'\n", s, err);
    }
    CHECK(ok && l.line == 7);
}

static void test_grammar(void)
{
    FemuFsDev d = dev_full();
    FemuFsLine l;
    char err[FEMU_FS_ERR_LEN];

    /* each pair: an accepted line, then its twin past one limit */
    accepted(&d, "@write#1 write-fail");
    refused(&d, "@write#0 write-fail", "#N takes N from 1");
    accepted(&d, "@write#18446744073709551615 write-fail");
    refused(&d, "@write#18446744073709551616 write-fail", "#N takes N");
    refused(&d, "@write#99999999999999999999999 write-fail", "#N takes N");
    refused(&d, "@write#3x write-fail", "#N takes N");
    accepted(&d, "@write%1000000~0 write-fail");
    refused(&d, "@write%1000001~0 write-fail", "%PPM~SEED takes");
    accepted(&d, "@write%0~9223372036854775807 write-fail");
    refused(&d, "@write%0~9223372036854775808 write-fail", "%PPM~SEED");
    refused(&d, "@write%5 write-fail", "%PPM~SEED");
    refused(&d, "@write write-fail", "ends in #N or %PPM~SEED");
    accepted(&d, "@any#1 delay ms=600000");
    refused(&d, "@any#1 delay ms=600001", "ms= takes 1 to 600000");
    refused(&d, "@any#1 delay ms=0", "ms= takes 1");
    refused(&d, "@any#1 delay", "needs ms=");
    accepted(&d, "@any#1 power-loss keep=1000000 seed=5 grain=lba at=pre");
    refused(&d, "@any#1 power-loss keep=1000001", "keep= takes 0 to");
    refused(&d, "@any#1 power-loss at=post", "at= takes pre");
    refused(&d, "@any#1 power-loss grain=block", "grain= takes page");

    /* duplicates and unknown names */
    refused(&d, "@write,ns=1,ns=1#1 write-fail", "ns= given twice");
    refused(&d, "@write,lba=0-1,lba=0-1#1 write-fail", "lba= given twice");
    refused(&d, "@write#1 wb-fail mode=unc mode=old", "mode= given twice");
    refused(&d, "@write,zone=1#1 write-fail", "unknown match key");
    refused(&d, "@write#1 write-fail mode=unc", "takes no option 'mode'");
    refused(&d, "@write#1 wb-fail frob", "takes no option 'frob'");
    refused(&d, "@write#1 frob", "unknown action 'frob'");
    refused(&d, "@trim#1 hang", "unknown op '@trim'");
    refused(&d, "@dsm#1 hang", "are not matchable");
    refused(&d, "@copy#1 hang", "are not matchable");
    refused(&d, "@write#1", "a command line is");
    refused(&d, "@any#1 ana=1:2 extra", "takes no option 'extra'");

    /* the trigger an action takes */
    accepted(&d, "@wzero#1 write-fail");
    accepted(&d, "@fua#1 write-fail");
    refused(&d, "@read#1 write-fail", "write-fail takes @write, @fua or");
    refused(&d, "@any#1 write-fail", "write-fail takes");
    accepted(&d, "@write#1 wb-fail mode=old report=once aer=on");
    refused(&d, "@fua#1 wb-fail", "wb-fail takes @write only");
    accepted(&d, "@fua#1 fua-lie");
    refused(&d, "@write#1 fua-lie", "fua-lie takes @fua only");
    accepted(&d, "@read#1 read-unc");
    refused(&d, "@write#1 read-unc", "read-unc takes @read only");
    accepted(&d, "@flush#1 flush-lie");
    refused(&d, "@any#1 flush-lie", "flush-lie takes @flush only");
    accepted(&d, "@write#1 sdc kind=misdirect lba=1023");
    refused(&d, "@write#1 sdc kind=misdirect lba=1024", "lba= of sdc");
    refused(&d, "@write#1 sdc", "needs kind=");
    refused(&d, "@read#1 sdc kind=flip", "sdc takes @write only");

    /* the match keys against the namespaces */
    accepted(&d, "@write,ns=2,lba=0-511#1 hang");
    refused(&d, "@write,ns=2,lba=0-512#1 hang", "is past the namespace");
    accepted(&d, "@write,lba=0-1023#1 hang");
    refused(&d, "@write,lba=0-1024#1 hang", "is past the namespace");
    refused(&d, "@write,lba=5-4#1 hang", "first <= last");
    refused(&d, "@write,ns=3#1 hang", "ns= names no namespace");
    refused(&d, "@write,ns=0#1 hang", "ns= names no namespace");
    accepted(&d, "@flush,ns=1#1 hang");
    refused(&d, "@flush,lba=0-1#1 hang", "@flush has no LBA range");

    /* the parse keeps the values */
    CHECK(parse(&d, "@write,ns=1,lba=8-15%250000~42 delay ms=9", &l, err));
    CHECK(l.op == FEMU_FS_OP_WRITE && l.has_ns && l.nsid == 1 &&
          l.lba_lo == 8 && l.lba_hi == 15 && l.ppm_trigger &&
          l.ppm == 250000 && l.seed == 42 && l.rng == 42 &&
          l.act == FEMU_FS_ACT_DELAY && l.grp == FEMU_FS_GRP_TIMING &&
          l.delay_ms == 9);
    CHECK(parse(&d, "@any#4 slow=0:1:500", &l, err));
    CHECK(l.act == FEMU_FS_ACT_SLOW && !strcmp(l.action, "slow=0:1:500") &&
          l.grp == FEMU_FS_GRP_NONE && l.nth == 4);
}

/* parse @s on @d, which must succeed, into @l */
static void parse_ok(const FemuFsDev *d, const char *s, FemuFsLine *l)
{
    char err[FEMU_FS_ERR_LEN];
    bool ok = parse(d, s, l, err);

    if (!ok) {
        printf("# '%s': %s\n", s, err);
    }
    CHECK(ok && l->line == 7);
}

/* every option keeps its value, and an absent one its default */
static void test_options(void)
{
    FemuFsDev dev = dev_full();
    const FemuFsDev *d = &dev;
    FemuFsLine l;

    parse_ok(d, "@any#1 power-loss", &l);
    CHECK(!l.has_keep && l.keep == 0 && l.grain == FEMU_FS_GRAIN_PAGE &&
          l.keep_seed == 0 && l.grp == FEMU_FS_GRP_TERMINAL);
    parse_ok(d, "@any#1 power-loss at=pre keep=250000 grain=lba seed=77",
             &l);
    CHECK(l.has_keep && l.keep == 250000 && l.grain == FEMU_FS_GRAIN_LBA &&
          l.keep_seed == 77);
    parse_ok(d, "@any#1 power-loss keep=0", &l);
    CHECK(l.has_keep && l.keep == 0);
    parse_ok(d, "@write#1 wb-fail", &l);
    CHECK(l.wb_mode == FEMU_FS_WB_UNC &&
          l.wb_report == FEMU_FS_REPORT_STICKY && !l.wb_aer &&
          l.act == FEMU_FS_ACT_WB_FAIL && l.grp == FEMU_FS_GRP_DATA);
    parse_ok(d, "@write#1 wb-fail mode=old report=once aer=on", &l);
    CHECK(l.wb_mode == FEMU_FS_WB_OLD &&
          l.wb_report == FEMU_FS_REPORT_ONCE && l.wb_aer);
    parse_ok(d, "@write#1 wb-fail mode=unc report=sticky aer=off", &l);
    CHECK(l.wb_mode == FEMU_FS_WB_UNC &&
          l.wb_report == FEMU_FS_REPORT_STICKY && !l.wb_aer);
    parse_ok(d, "@write#1 sdc kind=flip", &l);
    CHECK(l.sdc_kind == FEMU_FS_SDC_FLIP && !l.has_sdc_lba &&
          l.sdc_lba == 0 && l.grp == FEMU_FS_GRP_SDC);
    parse_ok(d, "@write#1 sdc kind=lost lba=5", &l);
    CHECK(l.sdc_kind == FEMU_FS_SDC_LOST && l.has_sdc_lba && l.sdc_lba == 5);
    parse_ok(d, "@write#1 sdc kind=misdirect lba=0", &l);
    CHECK(l.sdc_kind == FEMU_FS_SDC_MISDIRECT && l.has_sdc_lba &&
          l.sdc_lba == 0);
    parse_ok(d, "@any#1 delay ms=600000", &l);
    CHECK(l.delay_ms == 600000);
    parse_ok(d, "@any#1 cfs at=pre", &l);
    CHECK(l.act == FEMU_FS_ACT_CFS && l.grp == FEMU_FS_GRP_TERMINAL);
    parse_ok(d, "@write#18446744073709551615 hang", &l);
    CHECK(!l.ppm_trigger && l.nth == UINT64_MAX && !l.has_ns &&
          !l.has_lba && l.op == FEMU_FS_OP_WRITE);
    parse_ok(d, "@fua,ns=2,lba=0-511%0~9223372036854775807 fua-lie", &l);
    CHECK(l.ppm_trigger && l.ppm == 0 && l.seed == INT64_MAX &&
          l.op == FEMU_FS_OP_FUA && l.has_ns && l.nsid == 2 &&
          l.has_lba && l.lba_lo == 0 && l.lba_hi == 511);
}

static void test_device(void)
{
    FemuFsDev d = dev_full();
    FemuFsDev x;

    x = d;
    x.bbssd = false;
    refused(&x, "@any#1 hang", "not supported with a mode other than bbssd");
    x = d;
    x.ns_mgmt = true;
    refused(&x, "@any#1 hang", "not supported with ns_mgmt");
    x = d;
    x.namespace_modes = true;
    refused(&x, "@any#1 hang", "with namespace_modes");
    x = d;
    x.subsys = true;
    refused(&x, "@any#1 hang", "with subsys");
    x = d;
    x.shared_ftl = true;
    refused(&x, "@any#1 hang", "with shared_ftl");
    x = d;
    x.cxl_ssd = true;
    refused(&x, "@any#1 hang", "with cxl_ssd");

    /* power_loss off: the faults with no model there */
    x = d;
    x.power_loss = false;
    x.sdc = false;
    refused(&x, "@any#1 power-loss", "power-loss needs power_loss=on");
    refused(&x, "@any#1 cfs", "cfs needs power_loss=on");
    refused(&x, "@write#1 wb-fail", "wb-fail needs power_loss=on");
    refused(&x, "@fua#1 fua-lie", "fua-lie needs power_loss=on");
    refused(&x, "@flush#1 flush-lie", "flush-lie needs power_loss=on");
    refused(&x, "@write#1 sdc kind=flip", "sdc needs sdc=on");
    accepted(&x, "@any#1 hang");
    accepted(&x, "@any#1 delay ms=5");
    accepted(&x, "@read#1 read-unc");
    accepted(&x, "@write#1 write-fail");

    x = d;
    x.vwc = false;
    refused(&x, "@write#1 wb-fail", "wb-fail needs vwc=1");
    refused(&x, "@flush#1 flush-lie", "flush-lie needs vwc=1");
    accepted(&x, "@fua#1 fua-lie");

    x = d;
    x.durable_at_done = true;
    refused(&x, "@any#1 power-loss", "power-loss is not supported with "
            "durable_at_done");
    refused(&x, "@write#1 wb-fail", "wb-fail is not supported with durable");
    refused(&x, "@fua#1 fua-lie", "fua-lie is not supported with durable");
    refused(&x, "@flush#1 flush-lie", "flush-lie is not supported");
    accepted(&x, "@any#1 cfs");

    x = d;
    x.buffer_low = true;
    refused(&x, "@write#1 wb-fail", "not supported with buffer_low_pcent");
    x = d;
    x.fdp = true;
    refused(&x, "@write#1 wb-fail", "not supported with FDP");
    /* the FDP destage could program a page the draw rolled back */
    refused(&x, "@any#1 power-loss keep=1", "keep= is not supported with FDP");
    accepted(&x, "@any#1 power-loss keep=0 seed=3");
    accepted(&x, "@any#1 power-loss");
    x.fdp = false;
    accepted(&x, "@any#1 power-loss keep=1");

    x = d;
    x.awupf_lbas = 2;
    refused(&x, "@any#1 power-loss keep=5 grain=lba", "grain=lba needs");
    accepted(&x, "@any#1 power-loss keep=5 grain=page");
    x.awupf_lbas = 1;
    accepted(&x, "@any#1 power-loss keep=5 grain=lba");
}

static FemuFsView view(uint8_t opc, uint64_t slba, uint32_t nlb, bool fua)
{
    FemuFsView v = { .opc = opc, .nsid = 1, .slba = slba, .nlb = nlb,
                     .fua = fua };

    return v;
}

static void test_view(void)
{
    FemuFsView v;

    v = view(FEMU_FS_OPC_WRITE, 1023, 1, false);
    CHECK(femu_fs_view_ok(&v, 1024, 9, 0, 0));
    v = view(FEMU_FS_OPC_WRITE, 1023, 2, false);
    CHECK(!femu_fs_view_ok(&v, 1024, 9, 0, 0));
    v = view(FEMU_FS_OPC_READ, 1024, 1, false);
    CHECK(!femu_fs_view_ok(&v, 1024, 9, 0, 0));
    /* slba + nlb wraps past 2^64: still out of range */
    v = view(FEMU_FS_OPC_READ, UINT64_MAX - 1, 2, false);
    CHECK(!femu_fs_view_ok(&v, UINT64_MAX, 9, 0, 0));
    v = view(FEMU_FS_OPC_READ, UINT64_MAX - 1, 1, false);
    CHECK(femu_fs_view_ok(&v, UINT64_MAX, 9, 0, 0));
    v = view(FEMU_FS_OPC_READ, 0, 0, false);
    CHECK(!femu_fs_view_ok(&v, 1024, 9, 0, 0));
    /* MDTS of 4 KiB with 512-byte blocks: 8 blocks fit, 9 do not */
    v = view(FEMU_FS_OPC_READ, 0, 8, false);
    CHECK(femu_fs_view_ok(&v, 1024, 9, 0, 12));
    v = view(FEMU_FS_OPC_READ, 0, 9, false);
    CHECK(!femu_fs_view_ok(&v, 1024, 9, 0, 12));
    v = view(FEMU_FS_OPC_WZERO, 0, 9, false);
    CHECK(femu_fs_view_ok(&v, 1024, 9, 0, 12));
    v = view(FEMU_FS_OPC_FLUSH, 0, 0, false);
    CHECK(femu_fs_view_ok(&v, 0, 0, 0, 12));
    /*
     * 8 bytes of extended metadata count: 512-byte blocks and an MDTS of
     * 8 KiB take 15 blocks (7800 bytes), not 16 (8320). Write Zeroes
     * moves nothing, so its 16 still pass.
     */
    v = view(FEMU_FS_OPC_READ, 0, 15, false);
    CHECK(femu_fs_view_ok(&v, 1024, 9, 8, 13));
    v = view(FEMU_FS_OPC_READ, 0, 16, false);
    CHECK(femu_fs_view_ok(&v, 1024, 9, 0, 13));
    CHECK(!femu_fs_view_ok(&v, 1024, 9, 8, 13));
    v = view(FEMU_FS_OPC_WZERO, 0, 16, false);
    CHECK(femu_fs_view_ok(&v, 1024, 9, 8, 13));
    /* which metadata counts: extended only, and not a PRACT tuple */
    CHECK(femu_fs_xfer_ms(8, true, 0, 8, false) == 8);
    CHECK(femu_fs_xfer_ms(8, false, 0, 8, false) == 0);
    CHECK(femu_fs_xfer_ms(0, true, 0, 8, false) == 0);
    CHECK(femu_fs_xfer_ms(8, true, 1, 8, true) == 0);
    CHECK(femu_fs_xfer_ms(8, true, 1, 8, false) == 8);
    CHECK(femu_fs_xfer_ms(16, true, 1, 8, true) == 16);
    CHECK(femu_fs_xfer_ms(8, true, 0, 8, true) == 8);
    /* Dataset Management: not in the set */
    v = view(0x09, 0, 1, false);
    CHECK(!femu_fs_view_ok(&v, 1024, 9, 0, 0));
}

/* lines from text, as realize compiles them */
static int lines(FemuFsLine *l, const char *const *text, int nr)
{
    FemuFsDev d = dev_full();
    char err[FEMU_FS_ERR_LEN];

    for (int i = 0; i < nr; i++) {
        if (!femu_fs_parse(&d, text[i], i + 1, &l[i], err, sizeof(err))) {
            printf("# line '%s': %s\n", text[i], err);
            CHECK(0);
        }
    }
    return nr;
}

static void run(FemuFsLine *l, int nr, FemuFsView v, uint8_t *out)
{
    FemuFsView eff;

    femu_fs_match(l, nr, &v, out, NULL, &eff);
}

static void test_nth(void)
{
    static const char *const t[] = { "@write#3 write-fail" };
    FemuFsLine l[1];
    uint8_t out[1];
    int sel = 0;

    lines(l, t, 1);
    for (int i = 1; i <= 5; i++) {
        /* a read between the writes counts for no write line */
        run(l, 1, view(FEMU_FS_OPC_READ, 0, 8, false), out);
        CHECK(out[0] == FEMU_FS_OUT_NONE);
        run(l, 1, view(FEMU_FS_OPC_WRITE, 0, 8, false), out);
        if (out[0] == FEMU_FS_OUT_APPLIED) {
            CHECK(i == 3);
            sel++;
        }
        CHECK(femu_fs_done(l, 1) == (i >= 3));
    }
    CHECK(sel == 1);
    CHECK(l[0].matched == 5 && l[0].selected == 1 && l[0].applied == 1);
}

/*
 * The match count wraps, the one selection stays done: #2 does not come
 * round again after 2^64 matches, and #UINT64_MAX selects once.
 */
static void test_wrap(void)
{
    static const char *const t[] = {
        "@write#2 hang", "@write#18446744073709551615 write-fail",
    };
    FemuFsLine l[2];
    uint8_t out[2];
    int sel[2] = { 0, 0 };

    lines(l, t, 2);
    l[1].matched = UINT64_MAX - 3;
    for (int i = 0; i < 8; i++) {
        run(l, 2, view(FEMU_FS_OPC_WRITE, 0, 1, false), out);
        for (int k = 0; k < 2; k++) {
            sel[k] += out[k] != FEMU_FS_OUT_NONE;
        }
        if (i == 2) {
            /* #UINT64_MAX had its match; #2 jumps near the wrap */
            CHECK(l[1].matched == UINT64_MAX && sel[1] == 1);
            l[0].matched = UINT64_MAX - 1;
        }
    }
    /* both wrapped; #2 met its count 2 a second time */
    CHECK(l[0].matched == 3 && l[1].matched == 4);
    CHECK(sel[0] == 1 && sel[1] == 1);
    CHECK(l[0].selected == 1 && l[1].selected == 1);
    CHECK(femu_fs_done(l, 2));
}

static void test_ppm(void)
{
    uint64_t r;
    FemuFsLine l[1];
    uint8_t out[1];
    static const struct {
        const char *text;
        bool sel;
    } ends[] = {
        { "@write%0~1147169 hang", false },        /* draw 0, PPM 0 */
        { "@write%1~1147169 hang", true },         /* draw 0, PPM 1 */
        { "@write%999999~221237 hang", false },    /* draw 999999 */
        { "@write%1000000~221237 hang", true },
    };

    r = SEED_ZERO;
    CHECK(femu_fs_draw(&r) == 0);
    r = SEED_TOP;
    CHECK(femu_fs_draw(&r) == 999999);
    for (size_t i = 0; i < ARRAY_SIZE(ends); i++) {
        lines(l, &ends[i].text, 1);
        run(l, 1, view(FEMU_FS_OPC_WRITE, 0, 8, false), out);
        CHECK((out[0] == FEMU_FS_OUT_APPLIED) == ends[i].sel);
        CHECK(l[0].matched == 1 && l[0].selected == ends[i].sel);
    }

    /* a seed gives a literal mask; another seed gives another */
    for (uint64_t s = 1; s <= 2; s++) {
        char text[64];
        const char *p = text;
        uint64_t mask = 0;

        snprintf(text, sizeof(text), "@write%%500000~%" PRIu64 " hang", s);
        lines(l, &p, 1);
        for (int i = 0; i < 64; i++) {
            run(l, 1, view(FEMU_FS_OPC_WRITE, 0, 8, false), out);
            if (out[0] == FEMU_FS_OUT_APPLIED) {
                mask |= UINT64_C(1) << i;
            }
        }
        CHECK(mask == (s == 1 ? UINT64_C(0xdc7631c660aa7582) :
                                UINT64_C(0xfabb7a286a7d1755)));
        CHECK(!femu_fs_done(l, 1));
    }
}

static void test_overlap(void)
{
    static const char *const t[] = {
        "@any,lba=8-15%1000000~1 hang",
        "@any,ns=2%1000000~1 delay ms=1",
    };
    static const struct {
        uint64_t slba;
        uint32_t nlb;
        bool hit;
    } w[] = {
        { 0, 8, false }, { 16, 8, false }, { 4, 8, true }, { 15, 1, true },
        { 8, 1, true }, { 0, 24, true }, { 7, 1, false },
    };
    FemuFsLine l[2];
    uint8_t out[2];

    lines(l, t, 2);
    for (size_t i = 0; i < ARRAY_SIZE(w); i++) {
        run(l, 2, view(FEMU_FS_OPC_WRITE, w[i].slba, w[i].nlb, false), out);
        CHECK((out[0] == FEMU_FS_OUT_APPLIED) == w[i].hit);
        CHECK(out[1] == FEMU_FS_OUT_NONE);
    }
    /* a Flush has no blocks, so lba= never matches it, even with @any */
    run(l, 2, view(FEMU_FS_OPC_FLUSH, 0, 0, false), out);
    CHECK(out[0] == FEMU_FS_OUT_NONE);
    CHECK(l[0].matched == 4);
    /* a command on namespace 2 matches ns=2, and lba= of any namespace */
    {
        FemuFsView v2 = view(FEMU_FS_OPC_READ, 0, 1, false);

        v2.nsid = 2;
        run(l, 2, v2, out);
        CHECK(out[0] == FEMU_FS_OUT_NONE && out[1] == FEMU_FS_OUT_APPLIED);
        v2.slba = 9;
        run(l, 2, v2, out);
        CHECK(out[0] == FEMU_FS_OUT_APPLIED && out[1] == FEMU_FS_OUT_NO_EFFECT);
        v2.opc = FEMU_FS_OPC_FLUSH;
        v2.slba = 0;
        v2.nlb = 0;
        run(l, 2, v2, out);
        CHECK(out[0] == FEMU_FS_OUT_NONE && out[1] == FEMU_FS_OUT_APPLIED);
    }
    CHECK(l[0].matched == 5 && l[1].matched == 3);
}

/* the outcomes of one command on @t */
static void outcomes(const char *const *t, int nr, FemuFsView v,
                     const uint8_t *want, FemuFsView *eff)
{
    FemuFsLine l[8];
    uint8_t out[8];
    FemuFsView e;

    lines(l, t, nr);
    femu_fs_match(l, nr, &v, out, NULL, &e);
    for (int i = 0; i < nr; i++) {
        if (out[i] != want[i]) {
            printf("# '%s': outcome %d, want %d\n", t[i], out[i], want[i]);
        }
        CHECK(out[i] == want[i]);
        CHECK(l[i].selected == l[i].applied + l[i].superseded +
              l[i].no_effect);
    }
    if (eff) {
        *eff = e;
    }
}

enum { N = FEMU_FS_OUT_NONE, A = FEMU_FS_OUT_APPLIED,
       S = FEMU_FS_OUT_SUPERSEDED, X = FEMU_FS_OUT_NO_EFFECT };

static void test_groups(void)
{
    FemuFsView wr = view(FEMU_FS_OPC_WRITE, 0, 8, false);
    FemuFsView fua = view(FEMU_FS_OPC_WRITE, 0, 8, true);
    FemuFsView eff;
    FemuFsLine l[1];
    uint8_t out[1];

    /* the examples of the conflict rules, and each in reverse order */
    outcomes((const char *const[]) { "@write#1 write-fail",
                                     "@write#1 wb-fail" },
             2, wr, (const uint8_t[]) { A, S }, NULL);
    outcomes((const char *const[]) { "@write#1 wb-fail",
                                     "@write#1 write-fail" },
             2, wr, (const uint8_t[]) { A, S }, NULL);
    outcomes((const char *const[]) { "@write#1 wb-fail mode=unc",
                                     "@write#1 wb-fail mode=old" },
             2, wr, (const uint8_t[]) { A, S }, NULL);
    outcomes((const char *const[]) { "@fua#1 fua-lie", "@write#1 wb-fail" },
             2, fua, (const uint8_t[]) { A, S }, NULL);
    outcomes((const char *const[]) { "@write#1 wb-fail" },
             1, fua, (const uint8_t[]) { X }, NULL);
    outcomes((const char *const[]) { "@write#1 sdc kind=flip",
                                     "@write#1 sdc kind=lost" },
             2, wr, (const uint8_t[]) { A, S }, NULL);

    /* a cut at pre leaves no other effect; groups apart still select */
    outcomes((const char *const[]) { "@write#1 power-loss", "@write#1 hang",
                                     "@write#1 write-fail",
                                     "@write#1 delay ms=1",
                                     "@any#1 slow=0:0:200" },
             5, wr, (const uint8_t[]) { A, S, X, X, X }, NULL);
    outcomes((const char *const[]) { "@write#1 hang", "@write#1 power-loss" },
             2, wr, (const uint8_t[]) { A, S }, NULL);
    /* hang lets the data winner apply; a delay then has no effect */
    outcomes((const char *const[]) { "@write#1 hang", "@write#1 write-fail",
                                     "@write#1 delay ms=1" },
             3, wr, (const uint8_t[]) { A, A, X }, NULL);
    /*
     * Lines with no group each select. ana= and slow= act on time lines
     * only, so on a command line each has no effect.
     */
    outcomes((const char *const[]) { "@any#1 slow=0:0:200",
                                     "@any#1 slow=0:1:200" },
             2, wr, (const uint8_t[]) { X, X }, NULL);
    /* a line that matches but is not selected takes no group */
    outcomes((const char *const[]) { "@write#2 write-fail",
                                     "@write#1 wb-fail" },
             2, wr, (const uint8_t[]) { N, A }, NULL);

    /*
     * Eligibility uses the original command. After an applied fua-lie,
     * a later @fua line still matches, though the command it leaves has
     * no FUA, and against that command the line would not match.
     */
    outcomes((const char *const[]) { "@fua#1 fua-lie", "@fua#1 delay ms=1",
                                     "@write#1 wb-fail" },
             3, fua, (const uint8_t[]) { A, A, S }, &eff);
    CHECK(!eff.fua);
    lines(l, (const char *const[]) { "@fua#1 delay ms=1" }, 1);
    run(l, 1, eff, out);
    CHECK(out[0] == N);
    /* control: a plain Write matches neither @fua line */
    outcomes((const char *const[]) { "@fua#1 fua-lie", "@fua#1 delay ms=1",
                                     "@write#1 wb-fail" },
             3, wr, (const uint8_t[]) { N, N, A }, &eff);
    CHECK(!eff.fua);
}

/* why a winner has no effect: the original FUA, a cut at pre, a hang */
static void test_why(void)
{
    static const char *const t[] = {
        "@write#1 wb-fail", "@write#1 write-fail", "@write#1 delay ms=1",
        "@write#1 hang",
    };
    static const char *const cut[] = {
        "@write#1 power-loss", "@write#1 write-fail", "@write#1 hang",
    };
    FemuFsLine l[4];
    uint8_t out[4];
    uint8_t why[4];
    FemuFsView v = view(FEMU_FS_OPC_WRITE, 0, 8, true);
    FemuFsView eff;

    /* FUA Write: wb-fail wins its group with no effect, as it needs a page */
    lines(l, t, 4);
    memset(why, 0xff, sizeof(why));
    femu_fs_match(l, 4, &v, out, why, &eff);
    CHECK(out[0] == X && why[0] == FEMU_FS_WHY_FUA);
    CHECK(out[1] == S && why[1] == FEMU_FS_WHY_NONE);
    CHECK(out[2] == X && why[2] == FEMU_FS_WHY_HANG);
    CHECK(out[3] == A && why[3] == FEMU_FS_WHY_NONE);

    v.fua = false;
    lines(l, cut, 3);
    femu_fs_match(l, 3, &v, out, why, &eff);
    CHECK(out[0] == A && why[0] == FEMU_FS_WHY_NONE);
    CHECK(out[1] == X && why[1] == FEMU_FS_WHY_PRE);
    CHECK(out[2] == S && why[2] == FEMU_FS_WHY_NONE);

    CHECK(!strcmp(femu_fs_act_name(FEMU_FS_ACT_WB_FAIL), "wb-fail"));
    CHECK(!strcmp(femu_fs_act_name(FEMU_FS_ACT_ANA), "ana"));
    CHECK(!strcmp(femu_fs_act_name(FEMU_FS_ACT_SLOW), "slow"));
    CHECK(!strcmp(femu_fs_act_name(FEMU_FS_ACT_DELAY), "delay"));
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_FUA), "fua"));
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_PRE), "pre"));
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_HANG), "hang"));
}

/*
 * What came of a lie, in the order of the checks: a failed command, then
 * working plp, then no buffer, then (fua-lie only) a transaction, then
 * no page left volatile. Each case changes one fact of a lie that applies.
 */
static void test_lie_why(void)
{
    const FemuFsLie fua = {
        .act = FEMU_FS_ACT_FUA_LIE, .buffer = true, .pages = 2,
    };
    const FemuFsLie flush = {
        .act = FEMU_FS_ACT_FLUSH_LIE, .buffer = true, .pages = 3,
    };
    FemuFsLie s;

    CHECK(femu_fs_lie_why(&fua) == FEMU_FS_WHY_NONE);
    CHECK(femu_fs_lie_why(&flush) == FEMU_FS_WHY_NONE);

    s = fua;
    s.failed = true;
    s.plp = true;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_CMD_FAILED);
    s = flush;
    s.failed = true;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_CMD_FAILED);

    s = fua;
    s.plp = true;
    s.buffer = false;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_PLP);
    s = flush;
    s.plp = true;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_PLP);

    s = fua;
    s.buffer = false;
    s.atomic = true;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_NO_BUFFER);
    s = flush;
    s.buffer = false;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_NO_BUFFER);

    s = fua;
    s.atomic = true;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_ATOMIC);
    s = fua;
    s.pages = 0;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_DURABLE);

    /* an empty buffer leaves nothing volatile; atomic is a FUA fact */
    s = flush;
    s.pages = 0;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_DURABLE);
    s = flush;
    s.atomic = true;
    CHECK(femu_fs_lie_why(&s) == FEMU_FS_WHY_NONE);

    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_PLP), "plp"));
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_ATOMIC), "atomic"));
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_NO_BUFFER), "no-buffer"));
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_CMD_FAILED), "cmd-failed"));
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_DURABLE), "durable"));
    CHECK(!strcmp(femu_fr_name_phase(FEMU_FR_PHASE_APPLY), "apply"));
    CHECK(!strcmp(femu_fr_name_outcome(FEMU_FR_OUT_DONE), "done"));
}

/* a record whose fields all follow from @k, so a reader can check it */
static FemuFrRec rec_of(uint64_t k)
{
    return (FemuFrRec) {
        .step = k * 3, .match = k + 7, .slba = k << 20, .nlb = k + 1,
        .nsid = 1, .line = k & 0xffff, .sqid = 1, .cid = k & 0xffff,
        .origin = FEMU_FR_ORIGIN_SCHED_CMD, .phase = FEMU_FR_PHASE_SELECT,
        .act = FEMU_FS_ACT_HANG, .outcome = FEMU_FR_OUT_SELECTED,
        .opc = FEMU_FS_OPC_WRITE,
    };
}

/* @r matches rec_of(@k) in every field, with id @id */
static bool rec_is(const FemuFrRec *r, uint64_t k, uint64_t id)
{
    FemuFrRec w = rec_of(k);

    w.id = id;
    return !memcmp(r, &w, sizeof(w));
}

/* with no consumer the ring keeps the newest records and counts the rest */
static void test_ring_window(void)
{
    FemuFrSlot slot[4] = { 0 };
    FemuFrRec out[8];
    FemuFrRing r;
    uint32_t n;

    femu_fr_init(&r, slot, 4, true);
    CHECK(femu_fr_read(&r, out, 8) == 0);
    for (uint64_t k = 1; k <= 3; k++) {
        FemuFrRec x = rec_of(k);

        CHECK(femu_fr_put(&r, &x) == k && x.id == k);
    }
    n = femu_fr_read(&r, out, 8);
    CHECK(n == 3 && rec_is(&out[0], 1, 1) && rec_is(&out[2], 3, 3));
    CHECK(r.overwritten == 0);
    for (uint64_t k = 4; k <= 10; k++) {
        FemuFrRec x = rec_of(k);

        femu_fr_put(&r, &x);
    }
    /* the last 4 of 10, oldest first; 6 pushed out, none dropped */
    n = femu_fr_read(&r, out, 8);
    CHECK(n == 4);
    for (uint32_t i = 0; i < n; i++) {
        CHECK(rec_is(&out[i], 7 + i, 7 + i));
    }
    CHECK(r.overwritten == 6 && r.dropped == 0 && r.next_id == 10);
    /* a short read keeps the newest */
    n = femu_fr_read(&r, out, 2);
    CHECK(n == 2 && out[0].id == 9 && out[1].id == 10);
    /* a slot caught mid-write is left out, never returned torn */
    slot[(9 - 1) % 4].seq |= 1;
    n = femu_fr_read(&r, out, 8);
    CHECK(n == 3 && out[0].id == 7 && out[1].id == 8 && out[2].id == 10);
}

/* with a consumer a full ring drops the new record and notes its id */
static void test_ring_drop(void)
{
    FemuFrSlot slot[4] = { 0 };
    FemuFrIdRange d[FEMU_FR_DROP_RANGES];
    FemuFrRec out[8];
    FemuFrRec x;
    FemuFrRing r;
    uint32_t n;

    femu_fr_init(&r, slot, 4, false);
    CHECK(!femu_fr_pop(&r, &x));
    for (uint64_t k = 1; k <= 10; k++) {
        x = rec_of(k);
        /* ids keep counting for the dropped records */
        CHECK(femu_fr_put(&r, &x) == k);
    }
    CHECK(r.dropped == 6 && r.overwritten == 0 && r.next_id == 10);
    n = femu_fr_read(&r, out, 8);
    CHECK(n == 4 && rec_is(&out[0], 1, 1) && rec_is(&out[3], 4, 4));
    CHECK(femu_fr_dropped_ids(&r, d) == 1 && d[0].lo == 5 && d[0].hi == 10);

    /* the consumer frees two: ids 11 and 12 fit, 13 does not */
    CHECK(femu_fr_pop(&r, &x) && rec_is(&x, 1, 1));
    CHECK(femu_fr_pop(&r, &x) && rec_is(&x, 2, 2));
    for (uint64_t k = 11; k <= 13; k++) {
        x = rec_of(k);
        femu_fr_put(&r, &x);
    }
    n = femu_fr_read(&r, out, 8);
    CHECK(n == 4 && out[0].id == 3 && out[1].id == 4 &&
          rec_is(&out[2], 11, 11) && rec_is(&out[3], 12, 12));
    CHECK(femu_fr_dropped_ids(&r, d) == 2 && d[1].lo == 13 && d[1].hi == 13);
    CHECK(r.dropped == 7);
    /* the consumer takes them in id order, then finds the ring empty */
    for (uint64_t id = 3; id <= 12; id++) {
        if (id == 5) {
            id = 11;
        }
        CHECK(femu_fr_pop(&r, &x) && x.id == id);
    }
    CHECK(!femu_fr_pop(&r, &x));
    CHECK(femu_fr_read(&r, out, 8) == 0);
}

/* only the first FEMU_FR_DROP_RANGES ranges are kept; the count goes on */
static void test_ring_drop_ranges(void)
{
    FemuFrSlot slot[1] = { 0 };
    FemuFrIdRange d[FEMU_FR_DROP_RANGES];
    FemuFrRec x;
    FemuFrRing r;
    uint32_t n;

    femu_fr_init(&r, slot, 1, false);
    x = rec_of(0);
    femu_fr_put(&r, &x);
    /* each round: one dropped, then one stored after a pop */
    for (int i = 0; i < 20; i++) {
        x = rec_of(0);
        femu_fr_put(&r, &x);
        CHECK(femu_fr_pop(&r, &x));
        x = rec_of(0);
        femu_fr_put(&r, &x);
    }
    n = femu_fr_dropped_ids(&r, d);
    CHECK(n == FEMU_FR_DROP_RANGES && r.dropped == 20);
    for (uint32_t i = 0; i < n; i++) {
        CHECK(d[i].lo == 2 + 2 * i && d[i].hi == d[i].lo);
    }
}

static void test_ring_json(void)
{
    FemuFrRec x = rec_of(5);
    char buf[FEMU_FR_JSON_MAX];
    int n;

    x.id = 9;
    n = femu_fr_json(&x, buf, sizeof(buf));
    CHECK(n == (int)strlen(buf));
    CHECK(!strcmp(buf, "{\"id\":9,\"origin\":\"sched-cmd\",\"line\":5,"
                  "\"match\":12,\"action\":\"hang\",\"phase\":\"select\","
                  "\"step\":15,\"nsid\":1,\"sqid\":1,\"cid\":5,\"opc\":1,"
                  "\"fua\":false,\"slba\":5242880,\"nlb\":6,"
                  "\"outcome\":\"selected\"}\n"));
    x.outcome = FEMU_FR_OUT_NO_EFFECT;
    x.why = FEMU_FS_WHY_FUA;
    x.fua = 1;
    x.cause = 3;
    x.status = 0x280;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "{\"id\":9,\"cause\":3,\"origin\"") == buf);
    CHECK(strstr(buf, "\"fua\":true,"));
    CHECK(strstr(buf, "\"outcome\":\"no-effect\",\"reason\":\"fua\","
                  "\"status\":640}\n"));
    x.outcome = FEMU_FR_OUT_SUPERSEDED;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"outcome\":\"superseded\",\"status\""));

    /* an apply record of a lie: its pages, under the name of its action */
    x = rec_of(5);
    x.id = 10;
    x.cause = 9;
    x.phase = FEMU_FR_PHASE_APPLY;
    x.act = FEMU_FS_ACT_FLUSH_LIE;
    x.opc = FEMU_FS_OPC_FLUSH;
    x.outcome = FEMU_FR_OUT_DONE;
    x.pages = 4;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"action\":\"flush-lie\",\"phase\":\"apply\","));
    CHECK(strstr(buf, "\"outcome\":\"done\",\"buffered_at_flush_lie\":4}"
                  "\n"));
    x.act = FEMU_FS_ACT_FUA_LIE;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"outcome\":\"done\",\"lie_pages\":4}\n"));
    CHECK(!strstr(buf, "buffered_at_flush_lie"));
    /* no pages without the effect, and none on a select record */
    x.outcome = FEMU_FR_OUT_NO_EFFECT;
    x.why = FEMU_FS_WHY_PLP;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"outcome\":\"no-effect\",\"reason\":\"plp\"}\n"));
    x.why = FEMU_FS_WHY_CMD_FAILED;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"reason\":\"cmd-failed\"}\n"));
    x.phase = FEMU_FR_PHASE_SELECT;
    x.outcome = FEMU_FR_OUT_DONE;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(!strstr(buf, "lie_pages") && strstr(buf, "\"phase\":\"select\""));
}

/*
 * A reuse between the words of a copy and its second look at the
 * sequence word: the copy holds record 1, the slot now holds record 2.
 * The read must leave record 1 out, though its first look passed.
 */
static FemuFrRing *mid_ring;

static void mid_put(void)
{
    FemuFrRec x = rec_of(2);

    fr_test_mid_copy = NULL;
    femu_fr_put(mid_ring, &x);
}

static void test_ring_mid_copy(void)
{
    FemuFrSlot slot[1] = { 0 };
    FemuFrRec out[2];
    FemuFrRec x = rec_of(1);
    FemuFrRing r;

    femu_fr_init(&r, slot, 1, true);
    femu_fr_put(&r, &x);
    mid_ring = &r;
    fr_test_mid_copy = mid_put;
    CHECK(femu_fr_read(&r, out, 2) == 0);
    CHECK(!fr_test_mid_copy);
    /* control: with no reuse in the copy, the next read keeps record 2 */
    CHECK(femu_fr_read(&r, out, 2) == 1 && rec_is(&out[0], 2, 2));
}

/*
 * A consumer frees slots while the reader copies them: the pending count
 * follows, and a read sees only what the consumer has not taken.
 */
static void test_ring_pending(void)
{
    FemuFrSlot slot[4] = { 0 };
    FemuFrRec out[4];
    FemuFrRec x;
    FemuFrRing r;

    femu_fr_init(&r, slot, 4, false);
    CHECK(femu_fr_pending(&r) == 0);
    for (uint64_t k = 1; k <= 3; k++) {
        x = rec_of(k);
        femu_fr_put(&r, &x);
    }
    CHECK(femu_fr_pending(&r) == 3);
    CHECK(femu_fr_pop(&r, &x) && rec_is(&x, 1, 1));
    CHECK(femu_fr_pending(&r) == 2);
    CHECK(femu_fr_read(&r, out, 4) == 2 && out[0].id == 2);
    /* a peek keeps the slot until the release */
    CHECK(femu_fr_peek(&r, &x) && rec_is(&x, 2, 2));
    CHECK(femu_fr_pending(&r) == 2 && femu_fr_peek(&r, &x) && x.id == 2);
    femu_fr_release(&r);
    CHECK(femu_fr_pending(&r) == 1 && femu_fr_peek(&r, &x) && x.id == 3);
}

/*
 * The consumer frees records between the tail load and the head load of
 * a read and of femu_fr_pending(): it takes the 3 records, the producer
 * adds 2, and it takes those too. With the head loaded first, the tail
 * passes it and head - tail wraps: the read returns nothing and the
 * count is huge. Tail first gives a read of ids 2 to 5, whose slots still
 * hold them, and a count that is old but at most the ring size.
 */
static FemuFrRing *ends_ring;

static void ends_consume(const FemuFrRing *r)
{
    FemuFrRec x;

    CHECK(r == ends_ring);
    fr_test_mid_ends = NULL;
    while (femu_fr_pop(ends_ring, &x)) {
        /* free them */
    }
    for (uint64_t k = 4; k <= 5; k++) {
        x = rec_of(k);
        femu_fr_put(ends_ring, &x);
    }
    while (femu_fr_pop(ends_ring, &x)) {
        /* free them */
    }
}

static void test_ring_ends(void)
{
    FemuFrSlot slot[4] = { 0 };
    FemuFrRec out[8];
    FemuFrRec x;
    FemuFrRing r;
    uint32_t n;

    femu_fr_init(&r, slot, 4, false);
    ends_ring = &r;
    for (uint64_t k = 1; k <= 3; k++) {
        x = rec_of(k);
        femu_fr_put(&r, &x);
    }
    fr_test_mid_ends = ends_consume;
    n = femu_fr_read(&r, out, 8);
    CHECK(fr_test_mid_ends == NULL);
    CHECK(n == 4 && out[0].id == 2 && out[3].id == 5);

    /* the control: nothing moves between the loads */
    CHECK(femu_fr_read(&r, out, 8) == 0);
    CHECK(femu_fr_pending(&r) == 0);

    x = rec_of(6);
    femu_fr_put(&r, &x);
    CHECK(femu_fr_pending(&r) == 1);
    /* tail 5 seen, then 3 more taken and 2 added: a stale count, no wrap */
    fr_test_mid_ends = ends_consume;
    CHECK(femu_fr_pending(&r) == 3);
    CHECK(fr_test_mid_ends == NULL);
}

/*
 * A producer thread fills a small window while the main thread reads it.
 * Each read must be in id order, with no torn record. The producer starts
 * only once the reader is in its loop, and the reader reads once more
 * after the producer ends, so the test never depends on the scheduler.
 * On x86 a load is never moved before an earlier load, and a store never
 * before an earlier store, so this test cannot catch a missing fence
 * there; the forced copy of test_ring_mid_copy() covers the sequence
 * checks.
 */
#define STRESS_PUTS     2000000

static int stress_go;

static void *stress_put(void *arg)
{
    FemuFrRing *r = arg;

    while (!__atomic_load_n(&stress_go, __ATOMIC_ACQUIRE)) {
        sched_yield();
    }
    for (uint64_t k = 1; k <= STRESS_PUTS; k++) {
        FemuFrRec x = rec_of(k);

        femu_fr_put(r, &x);
    }
    return NULL;
}

static void test_ring_threads(void)
{
    static FemuFrSlot slot[16];
    FemuFrRec out[16];
    FemuFrRing r;
    pthread_t th;
    uint64_t reads = 0;
    uint64_t seen = 0;
    bool ok = true;

    bool more;

    femu_fr_init(&r, slot, 16, true);
    __atomic_store_n(&stress_go, 0, __ATOMIC_RELEASE);
    if (pthread_create(&th, NULL, stress_put, &r)) {
        CHECK(0);
        return;
    }
    __atomic_store_n(&stress_go, 1, __ATOMIC_RELEASE);
    do {
        uint32_t n;
        uint64_t last = 0;

        /* the last pass reads after the producer is done */
        more = __atomic_load_n(&r.head, __ATOMIC_ACQUIRE) < STRESS_PUTS;
        n = femu_fr_read(&r, out, 16);

        for (uint32_t i = 0; i < n; i++) {
            /* the producer gives record k the id k */
            ok = ok && out[i].id > last && rec_is(&out[i], out[i].id,
                                                  out[i].id);
            last = out[i].id;
        }
        reads++;
        seen += n;
    } while (more);
    CHECK(pthread_join(th, NULL) == 0);
    printf("# %" PRIu64 " reads, %" PRIu64 " records\n", reads, seen);
    /* the final read holds the last 16, after the producer ended */
    CHECK(ok && seen >= 16 && out[15].id == STRESS_PUTS);
    CHECK(r.overwritten == STRESS_PUTS - 16);
}

/*
 * wb-fail fault slots: 256 at most, freed by the last reference. The
 * slot the 257th selection asks for is refused, and a freed slot comes
 * back zeroed.
 */
static void test_wb_slots(void)
{
    static FemuWbTab t;
    bool ok = true;
    int s;

    memset(&t, 0, sizeof(t));
    for (int i = 0; i < FEMU_WB_SLOTS; i++) {
        ok = ok && femu_wb_slot_get(&t) == i;
    }
    CHECK(ok);
    CHECK(femu_wb_slot_get(&t) == -1);
    /* a mark adds a reference: one put keeps the slot */
    t.slot[7].refs++;
    t.slot[7].marked = 3;
    femu_wb_slot_put(&t, 7);
    CHECK(femu_wb_slot_get(&t) == -1);
    femu_wb_slot_put(&t, 7);
    s = femu_wb_slot_get(&t);
    CHECK(s == 7 && t.slot[7].refs == 1 && t.slot[7].marked == 0);
    /* a put of a free or bad slot does nothing */
    femu_wb_slot_put(&t, -1);
    femu_wb_slot_put(&t, FEMU_WB_SLOTS);
    t.slot[9].refs = 0;
    femu_wb_slot_put(&t, 9);
    CHECK(t.slot[9].refs == 0);
}

static FemuWbFail wb_fail_of(int slot, uint8_t report, uint32_t nsid,
                             uint64_t slba)
{
    FemuWbFail f = {
        .slot = slot, .report = report, .nsid = nsid, .page_slba = slba,
        .lbas = 8, .fail_id = slba + 100,
    };

    return f;
}

static int wb_state(const FemuWbTab *t, uint64_t slba)
{
    for (uint32_t i = 0; i < t->nr; i++) {
        if (t->fail[i].page_slba == slba) {
            return t->fail[i].state;
        }
    }
    return 0;
}

/*
 * The life of a failure: pending, reserved by the completion that
 * reports it, consumed when that CQE posts, pending again when it never
 * does. sticky never leaves pending and sets DNR.
 */
static void test_wb_collect(void)
{
    static FemuWbTab t;
    FemuWbFail fail[8];
    bool held;
    int a;
    int b;

    memset(&t, 0, sizeof(t));
    t.fail = fail;
    t.cap = 8;
    a = femu_wb_slot_get(&t);
    b = femu_wb_slot_get(&t);
    t.slot[a].report = FEMU_FS_REPORT_ONCE;
    t.slot[b].report = FEMU_FS_REPORT_STICKY;
    /* each mark holds a reference; the failures take them over */
    t.slot[a].refs += 2;
    t.slot[b].refs += 1;
    femu_wb_slot_put(&t, a);
    femu_wb_slot_put(&t, b);

    CHECK(!femu_wb_pending(&t, 0));
    CHECK(femu_wb_collect(&t, 0, 1, false, &held) == 0 && !held);
    femu_wb_fail_add(&t, &(FemuWbFail){ .slot = a, .report = 1, .nsid = 1,
                                        .page_slba = 8, .tok = 77 });
    CHECK(t.nr == 1 && t.fail[0].state == FEMU_WB_PENDING &&
          t.fail[0].tok == 0);
    t.nr = 0;
    {
        FemuWbFail x = wb_fail_of(a, FEMU_FS_REPORT_ONCE, 1, 8);

        femu_wb_fail_add(&t, &x);
    }

    /* scope: another namespace sees nothing, 0 sees all */
    CHECK(femu_wb_pending(&t, 1) && !femu_wb_pending(&t, 2) &&
          femu_wb_pending(&t, 0));
    CHECK(femu_wb_collect(&t, 2, 5, false, &held) == 0 && !held);

    /* I/O: Write Fault, no DNR for once; the failure is reserved */
    CHECK(femu_wb_collect(&t, 1, 5, false, &held) == FEMU_WB_SC_WF);
    CHECK(held && wb_state(&t, 8) == FEMU_WB_RESERVED);
    /* reserved: no other completion reports it */
    CHECK(!femu_wb_pending(&t, 0));
    CHECK(femu_wb_collect(&t, 0, 6, false, &held) == 0 && !held);
    /* the CQE never posts: pending again, for the next drain */
    CHECK(femu_wb_publish(&t, 6) == 0);
    CHECK(femu_wb_unreserve(&t, 5) == 1);
    CHECK(wb_state(&t, 8) == FEMU_WB_PENDING);
    CHECK(femu_wb_unreserve(&t, 5) == 0);
    /* Admin: Internal Error */
    CHECK(femu_wb_collect(&t, 0, 7, true, &held) == FEMU_WB_SC_INTERNAL);
    CHECK(held && femu_wb_publish(&t, 7) == 1 && t.nr == 0);
    CHECK(!femu_wb_pending(&t, 0));
    /* the last reference went with it */
    CHECK(t.slot[a].refs == 1);

    /* sticky: DNR, never reserved, never consumed */
    {
        FemuWbFail x = wb_fail_of(b, FEMU_FS_REPORT_STICKY, 2, 16);

        femu_wb_fail_add(&t, &x);
    }
    for (uint64_t tok = 10; tok < 13; tok++) {
        CHECK(femu_wb_collect(&t, 2, tok, false, &held) ==
              (FEMU_WB_SC_WF | FEMU_WB_SC_DNR) && !held);
        CHECK(femu_wb_publish(&t, tok) == 0 && t.nr == 1);
        CHECK(t.fail[0].tok == tok);
    }
    CHECK(femu_wb_collect(&t, 0, 13, true, &held) ==
          (FEMU_WB_SC_INTERNAL | FEMU_WB_SC_DNR));

    /* a once next to a sticky: DNR, and the once one is held */
    {
        FemuWbFail x = wb_fail_of(a, FEMU_FS_REPORT_ONCE, 2, 24);

        t.slot[a].refs++;
        femu_wb_fail_add(&t, &x);
    }
    CHECK(femu_wb_collect(&t, 2, 20, false, &held) ==
          (FEMU_WB_SC_WF | FEMU_WB_SC_DNR) && held);
    CHECK(femu_wb_publish(&t, 20) == 1 && t.nr == 1 &&
          t.fail[0].page_slba == 16);

    /* reset: every failure goes, slots that marks hold stay */
    femu_wb_clear(&t, false);
    CHECK(t.nr == 0 && t.slot[a].refs == 1 && t.slot[b].refs == 0);
    /* cut: the slots go too */
    femu_wb_clear(&t, true);
    CHECK(t.slot[a].refs == 0);
}

/* lost blocks: a byte or a state that differs from the media copy */
static void test_wb_lost(void)
{
    uint8_t now[4 * 16];
    uint8_t undo[4 * 16];
    uint8_t st_now[4] = { 1, 1, 0, 3 };
    uint8_t st_undo[4] = { 1, 1, 0, 1 };

    memset(now, 0xa5, sizeof(now));
    memset(undo, 0xa5, sizeof(undo));
    now[16 + 15] ^= 1;
    CHECK(!femu_wb_lba_lost(now, undo, st_now, st_undo, 0, 16));
    CHECK(femu_wb_lba_lost(now, undo, st_now, st_undo, 1, 16));
    CHECK(!femu_wb_lba_lost(now, undo, st_now, st_undo, 2, 16));
    /* same bytes, but the buffered write made it uncorrectable */
    CHECK(femu_wb_lba_lost(now, undo, st_now, st_undo, 3, 16));
}

/* why an apply marked nothing, first match wins */
static void test_wb_apply_why(void)
{
    CHECK(femu_wb_apply_why(false, false, true, false, false, 0) ==
          FEMU_FS_WHY_SLOTS_FULL);
    CHECK(femu_wb_apply_why(true, false, true, false, false, 2) ==
          FEMU_FS_WHY_NONE);
    /* a mark is a mark, whatever the status says */
    CHECK(femu_wb_apply_why(true, true, true, false, false, 1) ==
          FEMU_FS_WHY_NONE);
    CHECK(femu_wb_apply_why(true, true, true, false, false, 0) ==
          FEMU_FS_WHY_CMD_FAILED);
    CHECK(femu_wb_apply_why(true, false, false, false, false, 0) ==
          FEMU_FS_WHY_NO_BUFFER);
    CHECK(femu_wb_apply_why(true, false, true, true, false, 0) ==
          FEMU_FS_WHY_ATOMIC);
    CHECK(femu_wb_apply_why(true, false, true, false, true, 0) ==
          FEMU_FS_WHY_MARKED);
    CHECK(femu_wb_apply_why(true, false, true, false, false, 0) ==
          FEMU_FS_WHY_DURABLE);
}

/* the JSON of each wb-fail phase */
static void test_wb_json(void)
{
    FemuFrRec x = rec_of(5);
    char buf[FEMU_FR_JSON_MAX];

    CHECK(sizeof(FemuFrRec) == 208 && sizeof(FemuFrSlot) == 216);
    x.act = FEMU_FS_ACT_WB_FAIL;
    x.phase = FEMU_FR_PHASE_APPLY;
    x.outcome = FEMU_FR_OUT_MARKED;
    x.pages = 3;
    x.fslot = 2;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"outcome\":\"marked\",\"slot\":2,\"pages\":3}\n"));
    x.phase = FEMU_FR_PHASE_FAIL;
    x.outcome = FEMU_FR_OUT_UNC;
    x.found = FEMU_FR_FOUND_BG;
    x.lba_mask = 0xf0;
    x.lost = 4;
    x.status = 0x280;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"phase\":\"fail\","));
    CHECK(strstr(buf, "\"outcome\":\"unc\",\"slot\":2,\"lba_mask\":240,"
                  "\"lost\":4,\"found\":\"background\",\"status\":640}\n"));
    x.outcome = FEMU_FR_OUT_OLD;
    x.found = FEMU_FR_FOUND_CMD;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"outcome\":\"old\",") &&
          strstr(buf, "\"found\":\"command\""));
    x.phase = FEMU_FR_PHASE_REPORT;
    x.outcome = FEMU_FR_OUT_REPORTED;
    x.found = FEMU_FR_FOUND_PENDING;
    x.status = 0x4280;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"phase\":\"report\","));
    CHECK(strstr(buf, "\"outcome\":\"reported\",\"slot\":2,"
                  "\"found\":\"pending\",\"status\":17024}\n"));
    x.found = FEMU_FR_FOUND_SELF;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"found\":\"self\""));
    x.phase = FEMU_FR_PHASE_SUPERSEDE;
    x.outcome = FEMU_FR_OUT_SUPERSEDED;
    x.status = 0;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"phase\":\"supersede\",") &&
          strstr(buf, "\"outcome\":\"superseded\",\"slot\":2}\n"));
    x.outcome = FEMU_FR_OUT_NO_EFFECT;
    x.phase = FEMU_FR_PHASE_APPLY;
    x.why = FEMU_FS_WHY_SLOTS_FULL;
    x.fslot = 0;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"reason\":\"slots-full\"}\n") &&
          !strstr(buf, "slot\":"));
    x.why = FEMU_FS_WHY_MARKED;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"reason\":\"marked\"}\n"));
}

/* the terminal action that a command runs: hang, cfs or power-loss */
static uint8_t terminal_of(const char *const *t, int nr, FemuFsView v)
{
    FemuFsLine l[8];
    uint8_t out[8];

    lines(l, t, nr);
    run(l, nr, v, out);
    return femu_fs_terminal(l, nr, out);
}

static void test_terminal(void)
{
    FemuFsView wr = view(FEMU_FS_OPC_WRITE, 0, 8, false);
    FemuFsView fl = view(FEMU_FS_OPC_FLUSH, 0, 0, false);
    FemuFsLine l[3];
    uint8_t out[3];

    /* the first selected line of the group wins, in file order */
    CHECK(terminal_of((const char *const[]) { "@write#1 cfs",
                                              "@write#1 hang" }, 2, wr) ==
          FEMU_FS_ACT_CFS);
    CHECK(terminal_of((const char *const[]) { "@write#1 hang",
                                              "@write#1 cfs" }, 2, wr) ==
          FEMU_FS_ACT_HANG);
    CHECK(terminal_of((const char *const[]) { "@write#1 power-loss",
                                              "@write#1 hang" }, 2, wr) ==
          FEMU_FS_ACT_POWER_LOSS);
    /* a line that is not selected takes no part */
    CHECK(terminal_of((const char *const[]) { "@write#2 cfs",
                                              "@write#1 hang" }, 2, wr) ==
          FEMU_FS_ACT_HANG);
    CHECK(terminal_of((const char *const[]) { "@read#1 hang",
                                              "@flush#1 cfs" }, 2, fl) ==
          FEMU_FS_ACT_CFS);
    /* no terminal line, or one that does not match */
    CHECK(terminal_of((const char *const[]) { "@write#1 write-fail" }, 1,
                      wr) == FEMU_FS_ACT_NR);
    CHECK(terminal_of((const char *const[]) { "@fua#1 cfs" }, 1, wr) ==
          FEMU_FS_ACT_NR);
    CHECK(terminal_of((const char *const[]) { "@any#1 hang" }, 1, fl) ==
          FEMU_FS_ACT_HANG);
    /* a superseded or no-effect terminal line does not count */
    lines(l, (const char *const[]) { "@write#1 hang", "@write#1 cfs",
                                     "@write#1 power-loss" }, 3);
    out[0] = FEMU_FS_OUT_SUPERSEDED;
    out[1] = FEMU_FS_OUT_NO_EFFECT;
    out[2] = FEMU_FS_OUT_APPLIED;
    CHECK(femu_fs_terminal(l, 3, out) == FEMU_FS_ACT_POWER_LOSS);
    out[2] = FEMU_FS_OUT_NONE;
    CHECK(femu_fs_terminal(l, 3, out) == FEMU_FS_ACT_NR);
    /* an applied line of another group is not terminal */
    lines(l, (const char *const[]) { "@write#1 write-fail" }, 1);
    out[0] = FEMU_FS_OUT_APPLIED;
    CHECK(femu_fs_terminal(l, 1, out) == FEMU_FS_ACT_NR);
    /* a cfs leaves a wb-fail with no effect, reason pre */
    outcomes((const char *const[]) { "@write#1 cfs", "@write#1 wb-fail" },
             2, wr, (const uint8_t[]) { A, X }, NULL);
}

/*
 * A hang and a cfs write an apply record, and a reclaim record when the
 * command goes back: its reason is the path. Neither names lie pages.
 */
static void test_reclaim_json(void)
{
    static const struct {
        uint8_t why;
        const char *name;
    } path[] = {
        { FEMU_FS_WHY_SQ_DELETED, "sq-deleted" },
        { FEMU_FS_WHY_RESET, "reset" },
        { FEMU_FS_WHY_SHUTDOWN, "shutdown" },
        { FEMU_FS_WHY_POWER_CUT, "power-cut" },
        { FEMU_FS_WHY_UNPLUG, "unplug" },
    };
    FemuFrRec x = rec_of(5);
    char buf[FEMU_FR_JSON_MAX];

    x.phase = FEMU_FR_PHASE_APPLY;
    x.outcome = FEMU_FR_OUT_DONE;
    x.pages = 7;
    x.status = 0x281;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"action\":\"hang\",\"phase\":\"apply\","));
    CHECK(strstr(buf, "\"outcome\":\"done\",\"status\":641}\n"));
    CHECK(!strstr(buf, "lie") && !strstr(buf, "reason"));
    x.act = FEMU_FS_ACT_CFS;
    x.status = 0;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"action\":\"cfs\",") &&
          strstr(buf, "\"outcome\":\"done\"}\n"));
    /* control: a lie with the same fields names its pages */
    x.act = FEMU_FS_ACT_FUA_LIE;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"lie_pages\":7}\n"));
    x.act = FEMU_FS_ACT_FLUSH_LIE;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"buffered_at_flush_lie\":7}\n"));

    x.act = FEMU_FS_ACT_HANG;
    x.phase = FEMU_FR_PHASE_RECLAIM;
    x.outcome = FEMU_FR_OUT_RECLAIMED;
    for (size_t i = 0; i < ARRAY_SIZE(path); i++) {
        char want[64];

        x.why = path[i].why;
        snprintf(want, sizeof(want), "\"reason\":\"%s\"}\n", path[i].name);
        femu_fr_json(&x, buf, sizeof(buf));
        CHECK(strstr(buf, "\"phase\":\"reclaim\","));
        CHECK(strstr(buf, "\"outcome\":\"reclaimed\",") &&
              strstr(buf, want));
        CHECK(!strcmp(femu_fr_name_why(path[i].why), path[i].name));
    }
    CHECK(!strcmp(femu_fr_name_phase(FEMU_FR_PHASE_RECLAIM), "reclaim"));
    CHECK(!strcmp(femu_fr_name_outcome(FEMU_FR_OUT_RECLAIMED),
                  "reclaimed"));
    /* control: a done record names no reason, though why is set */
    x.outcome = FEMU_FR_OUT_DONE;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(!strstr(buf, "reason"));
}

/*
 * The start and stop of a schedule. A stop of 400 ns moves the epoch by
 * 400, so a time 100 after the first start is due at 500 + 100 + 400 in
 * the clock. A start that runs and a stop that waits or is stopped
 * change nothing.
 */
static void test_run(void)
{
    FemuFsRun r = { 0 };

    CHECK(femu_fs_run_stop(&r, 10) == FEMU_FS_RUN_WAITING);
    CHECK(!r.started && !r.stopped);
    CHECK(femu_fs_run_start(&r, 500) == FEMU_FS_RUN_OK);
    CHECK(r.started && !r.stopped && r.epoch == 500);
    CHECK(femu_fs_run_start(&r, 520) == FEMU_FS_RUN_RUNNING);
    CHECK(r.epoch == 500);
    CHECK(femu_fs_run_stop(&r, 550) == FEMU_FS_RUN_OK);
    CHECK(r.stopped && r.stop_at == 550);
    CHECK(femu_fs_run_stop(&r, 600) == FEMU_FS_RUN_STOPPED);
    CHECK(r.stop_at == 550);
    CHECK(femu_fs_run_start(&r, 950) == FEMU_FS_RUN_OK);
    CHECK(!r.stopped && r.epoch == 900);
    /* the time after the epoch leaves the stop out */
    CHECK(1000 - r.epoch == 100);
    /* a second stop adds its own time only */
    CHECK(femu_fs_run_stop(&r, 1000) == FEMU_FS_RUN_OK);
    CHECK(femu_fs_run_start(&r, 1030) == FEMU_FS_RUN_OK);
    CHECK(r.epoch == 930);
}

/* the keep mask of 8 pages (grain=page) or 8 blocks (grain=lba) */
static uint32_t cut_mask(uint8_t grain, uint32_t keep, uint64_t seed)
{
    uint64_t rng = seed;
    FemuFsCut c = { .keep = keep, .grain = grain, .rng = &rng };
    uint8_t k[8];
    uint32_t mask = 0;

    if (grain == FEMU_FS_GRAIN_LBA) {
        CHECK(femu_fs_cut_draw(&c, k, 8) == (uint32_t)__builtin_popcount(
                  cut_mask(FEMU_FS_GRAIN_PAGE, keep, seed)));
        for (int i = 0; i < 8; i++) {
            mask |= (uint32_t)k[i] << i;
        }
        return mask;
    }
    for (int i = 0; i < 8; i++) {
        femu_fs_cut_draw(&c, k, 1);
        mask |= (uint32_t)k[0] << i;
    }
    return mask;
}

/*
 * keep=PPM draws. Seed 4 with keep=500000 keeps pages 1, 4, 5 and 6 of
 * 8: 0x72, whose reverse is 0x4e, so a reversed draw order fails. Seed 3
 * gives 0x4b. grain=lba gives the same mask over the blocks of one page,
 * and grain=page gives one draw for each page, the same for its blocks.
 * The ends use the seeds whose first draw is 0 and 999999.
 */
static void test_cut_draw(void)
{
    uint64_t rng;
    FemuFsCut c = { .rng = &rng };
    uint8_t k[8];

    CHECK(cut_mask(FEMU_FS_GRAIN_PAGE, 500000, 4) == 0x72);
    CHECK(cut_mask(FEMU_FS_GRAIN_PAGE, 500000, 4) == 0x72);
    CHECK(cut_mask(FEMU_FS_GRAIN_PAGE, 500000, 3) == 0x4b);
    CHECK(cut_mask(FEMU_FS_GRAIN_LBA, 500000, 4) == 0x72);
    CHECK(cut_mask(FEMU_FS_GRAIN_PAGE, 0, 4) == 0);
    CHECK(cut_mask(FEMU_FS_GRAIN_PAGE, FEMU_FS_PPM_ONE, 4) == 0xff);

    /* grain=page: one draw, its fate for every block */
    rng = 4;
    c.keep = 500000;
    c.grain = FEMU_FS_GRAIN_PAGE;
    CHECK(femu_fs_cut_draw(&c, k, 8) == 0);
    CHECK(femu_fs_cut_draw(&c, k, 8) == 8);
    CHECK(k[0] && k[7]);
    /* the state moves on by one draw a page */
    rng = 4;
    femu_fs_cut_draw(&c, k, 8);
    femu_fs_cut_draw(&c, k, 8);
    CHECK(femu_fs_cut_draw(&c, k, 4) == 0);

    /* the ends: draw 0 and 999999 */
    c.grain = FEMU_FS_GRAIN_PAGE;
    rng = SEED_ZERO;
    c.keep = 1;
    CHECK(femu_fs_cut_draw(&c, k, 1) == 1);
    rng = SEED_ZERO;
    c.keep = 0;
    CHECK(femu_fs_cut_draw(&c, k, 1) == 0);
    rng = SEED_TOP;
    c.keep = 999999;
    CHECK(femu_fs_cut_draw(&c, k, 1) == 0);
    rng = SEED_TOP;
    c.keep = FEMU_FS_PPM_ONE;
    CHECK(femu_fs_cut_draw(&c, k, 1) == 1);

    /* a time line or QMP cut: no draw state, nothing kept at any keep */
    c.rng = NULL;
    c.grain = FEMU_FS_GRAIN_LBA;
    memset(k, 1, sizeof(k));
    CHECK(femu_fs_cut_draw(&c, k, 8) == 0);
    CHECK(!k[0] && !k[7]);
}

/* range @i of chunk @ch is @nsid, @slba, @nlb */
static bool cut_is(const FemuFsCut *c, uint32_t ch, uint32_t i, uint16_t nsid,
                   uint64_t slba, uint32_t nlb, uint8_t kind)
{
    FemuFsRange r[FEMU_FS_CUT_RANGES];
    uint32_t nr = femu_fs_cut_chunk(c, ch, r);

    return i < nr && r[i].nsid == nsid && r[i].slba == slba &&
           r[i].nlb == nlb && r[i].kind == kind;
}

/*
 * The evidence of a cut. Pages of 8 blocks in buffer order:
 *   0 K, 8 R, 16 K, 24 R, 32 K: kept 0+8, 16+8, 32+8; rolled 8+8, 24+8
 *   40 K, 48 K in a row: one kept range 40+16
 *   ns 2 page 56 K, a lie: no merge with ns 1, and no lie lost
 *   page 64 with blocks 11001000b kept, lie: kept 64+2, 67+1 ... as runs
 * Rolled-back chunks come first, each chunk one kind, and the ranges of
 * a kind go by (nsid, slba).
 */
static void test_cut_ranges(void)
{
    static const uint8_t mixed[8] = { 1, 1, 0, 0, 1, 0, 0, 0 };
    static const uint8_t all[8] = { 1, 1, 1, 1, 1, 1, 1, 1 };
    FemuFsCut *c = calloc(1, sizeof(*c));
    FemuFsRange r[FEMU_FS_CUT_RANGES];
    bool trunc = true;

    for (int p = 0; p < 7; p++) {
        bool kept = !(p & 1) || p > 4;

        femu_fs_cut_page(c, 1, p * 8, kept ? all : NULL, 8, p == 3);
    }
    /* a lie page kept whole is no lie page rolled back */
    femu_fs_cut_page(c, 2, 56, all, 8, true);
    femu_fs_cut_page(c, 1, 64, mixed, 8, true);
    CHECK(femu_fs_cut_end(c, &trunc) == 2);
    CHECK(!trunc);
    CHECK(c->kept_pages == 7 && c->rolled_back_pages == 3);
    CHECK(c->rolled_back_lie_pages == 2);
    /* rolled back: 8+8, 24+8, 66+2, 69+3 */
    CHECK(c->ranges == 4 + 6);
    CHECK(femu_fs_cut_chunk(c, 0, r) == 4);
    CHECK(cut_is(c, 0, 0, 1, 8, 8, FEMU_FS_KIND_ROLLED_BACK));
    CHECK(cut_is(c, 0, 1, 1, 24, 8, FEMU_FS_KIND_ROLLED_BACK));
    CHECK(cut_is(c, 0, 2, 1, 66, 2, FEMU_FS_KIND_ROLLED_BACK));
    CHECK(cut_is(c, 0, 3, 1, 69, 3, FEMU_FS_KIND_ROLLED_BACK));
    /* kept: 0+8, 16+8, 32+24 (32, 40, 48), 64+2, 68+1, then ns 2 56+8 */
    CHECK(femu_fs_cut_chunk(c, 1, r) == 6);
    CHECK(cut_is(c, 1, 0, 1, 0, 8, FEMU_FS_KIND_KEPT));
    CHECK(cut_is(c, 1, 1, 1, 16, 8, FEMU_FS_KIND_KEPT));
    CHECK(cut_is(c, 1, 2, 1, 32, 24, FEMU_FS_KIND_KEPT));
    CHECK(cut_is(c, 1, 3, 1, 64, 2, FEMU_FS_KIND_KEPT));
    CHECK(cut_is(c, 1, 4, 1, 68, 1, FEMU_FS_KIND_KEPT));
    CHECK(cut_is(c, 1, 5, 2, 56, 8, FEMU_FS_KIND_KEPT));
    CHECK(femu_fs_cut_chunk(c, 2, r) == 0);
    free(c);
}

/*
 * Truncation. 64 ranges of one kind fill 8 chunks; a 65th sets
 * truncated and is counted, not stored. 1 rolled-back range and 57 kept
 * ones want 9 chunks: the last kept ones are cut off.
 */
static void test_cut_truncate(void)
{
    FemuFsCut *c = calloc(1, sizeof(*c));
    FemuFsRange r[FEMU_FS_CUT_RANGES];
    bool trunc;

    for (int i = 0; i < FEMU_FS_CUT_MAX; i++) {
        femu_fs_cut_page(c, 1, i * 16, NULL, 8, false);
    }
    CHECK(femu_fs_cut_end(c, &trunc) == FEMU_FS_CUT_CHUNKS);
    CHECK(!trunc && c->ranges == FEMU_FS_CUT_MAX);
    CHECK(femu_fs_cut_chunk(c, 7, r) == FEMU_FS_CUT_RANGES);
    CHECK(r[7].slba == 63 * 16);

    memset(c, 0, sizeof(*c));
    for (int i = 0; i <= FEMU_FS_CUT_MAX; i++) {
        femu_fs_cut_page(c, 1, i * 16, NULL, 8, false);
    }
    CHECK(femu_fs_cut_end(c, &trunc) == FEMU_FS_CUT_CHUNKS);
    CHECK(trunc && c->ranges == FEMU_FS_CUT_MAX + 1 && c->dropped == 1);
    CHECK(c->nr[FEMU_FS_KIND_ROLLED_BACK] == FEMU_FS_CUT_MAX);
    CHECK(c->nr[FEMU_FS_KIND_KEPT] == 0);
    CHECK(c->rolled_back_pages == FEMU_FS_CUT_MAX + 1);
    CHECK(femu_fs_cut_chunk(c, 7, r) == FEMU_FS_CUT_RANGES);
    CHECK(r[7].slba == 63 * 16);

    memset(c, 0, sizeof(*c));
    femu_fs_cut_page(c, 1, 0, NULL, 8, false);
    for (int i = 1; i <= 57; i++) {
        static const uint8_t all[8] = { 1, 1, 1, 1, 1, 1, 1, 1 };

        femu_fs_cut_page(c, 1, i * 16, all, 8, false);
    }
    CHECK(femu_fs_cut_end(c, &trunc) == FEMU_FS_CUT_CHUNKS);
    CHECK(trunc && c->ranges == 58);
    CHECK(femu_fs_cut_chunk(c, 0, r) == 1 &&
          r[0].kind == FEMU_FS_KIND_ROLLED_BACK);
    CHECK(femu_fs_cut_chunk(c, 7, r) == FEMU_FS_CUT_RANGES &&
          r[0].kind == FEMU_FS_KIND_KEPT && r[0].slba == 49 * 16);

    /* durable_at_done gave back pages the ranges miss: not whole */
    memset(c, 0, sizeof(*c));
    femu_fs_cut_page(c, 1, 0, NULL, 8, false);
    CHECK(femu_fs_cut_end(c, &trunc) == 1 && !trunc);
    memset(c, 0, sizeof(*c));
    femu_fs_cut_page(c, 1, 0, NULL, 8, false);
    c->partial = true;
    CHECK(femu_fs_cut_end(c, &trunc) == 1 && trunc);
    free(c);
}

/*
 * Merges at the cut. Pages leave the buffer interleaved, so touching
 * pages of one extent arrive apart, as in a QMP cut of two files:
 *   1000+8, 100000+32, 1008+8, 100032+32, ...   40 of each, 80 ranges
 * The store fills at 64, merges to 2, and keeps the rest: 2 ranges.
 */
static void test_cut_merge(void)
{
    static const uint8_t all[8] = { 1, 1, 1, 1, 1, 1, 1, 1 };
    FemuFsCut *c = calloc(1, sizeof(*c));
    bool trunc;

    for (int i = 0; i < 40; i++) {
        femu_fs_cut_page(c, 1, 1000 + i * 8, NULL, 8, true);
        femu_fs_cut_page(c, 1, 100000 + i * 32, NULL, 32, true);
    }
    CHECK(c->nr[FEMU_FS_KIND_ROLLED_BACK] < FEMU_FS_CUT_MAX);
    CHECK(femu_fs_cut_end(c, &trunc) == 1 && !trunc);
    CHECK(c->ranges == 2 && !c->dropped);
    CHECK(c->rolled_back_lie_pages == 80);
    CHECK(cut_is(c, 0, 0, 1, 1000, 320, FEMU_FS_KIND_ROLLED_BACK));
    CHECK(cut_is(c, 0, 1, 1, 100000, 1280, FEMU_FS_KIND_ROLLED_BACK));

    /* overlap and a range inside another: one range, the union */
    memset(c, 0, sizeof(*c));
    femu_fs_cut_page(c, 1, 0, NULL, 8, false);
    femu_fs_cut_page(c, 1, 4, NULL, 8, false);
    femu_fs_cut_page(c, 1, 2, NULL, 2, false);
    CHECK(femu_fs_cut_end(c, &trunc) == 1 && !trunc && c->ranges == 1);
    CHECK(cut_is(c, 0, 0, 1, 0, 12, FEMU_FS_KIND_ROLLED_BACK));

    /* ns 1 0+8 touches ns 2 8+8 by block, never by namespace */
    memset(c, 0, sizeof(*c));
    femu_fs_cut_page(c, 2, 8, NULL, 8, false);
    femu_fs_cut_page(c, 1, 0, NULL, 8, false);
    femu_fs_cut_page(c, 2, 0, NULL, 8, false);
    CHECK(femu_fs_cut_end(c, &trunc) == 1 && c->ranges == 2);
    CHECK(cut_is(c, 0, 0, 1, 0, 8, FEMU_FS_KIND_ROLLED_BACK));
    CHECK(cut_is(c, 0, 1, 2, 0, 16, FEMU_FS_KIND_ROLLED_BACK));

    /* a kept page between two rolled-back ones: no merge across kinds */
    memset(c, 0, sizeof(*c));
    femu_fs_cut_page(c, 1, 16, NULL, 8, false);
    femu_fs_cut_page(c, 1, 8, all, 8, false);
    femu_fs_cut_page(c, 1, 0, NULL, 8, false);
    CHECK(femu_fs_cut_end(c, &trunc) == 2 && !trunc && c->ranges == 3);
    CHECK(cut_is(c, 0, 0, 1, 0, 8, FEMU_FS_KIND_ROLLED_BACK));
    CHECK(cut_is(c, 0, 1, 1, 16, 8, FEMU_FS_KIND_ROLLED_BACK));
    CHECK(cut_is(c, 1, 0, 1, 8, 8, FEMU_FS_KIND_KEPT));

    /*
     * A full store of 64 fragments of two extents: the 65th range, apart
     * from both, would drop without the merge. It stays, nothing drops.
     */
    memset(c, 0, sizeof(*c));
    for (int i = 0; i < FEMU_FS_CUT_MAX; i++) {
        femu_fs_cut_page(c, 1, (i & 1 ? 1000 : 0) + (i / 2) * 8, all, 8,
                         false);
    }
    femu_fs_cut_page(c, 1, 5000, all, 8, false);
    CHECK(femu_fs_cut_end(c, &trunc) == 1 && !trunc && !c->dropped);
    CHECK(c->ranges == 3);
    CHECK(cut_is(c, 0, 0, 1, 0, 256, FEMU_FS_KIND_KEPT));
    CHECK(cut_is(c, 0, 1, 1, 1000, 256, FEMU_FS_KIND_KEPT));
    CHECK(cut_is(c, 0, 2, 1, 5000, 8, FEMU_FS_KIND_KEPT));

    /*
     * 64 ranges apart fill the store and no merge frees room: the 65th
     * drops, though it touches a stored range, and truncated stays.
     */
    memset(c, 0, sizeof(*c));
    for (int i = 0; i < FEMU_FS_CUT_MAX; i++) {
        femu_fs_cut_page(c, 1, i * 16, NULL, 8, false);
    }
    femu_fs_cut_page(c, 1, 8 + 16 * 10, NULL, 4, false);
    CHECK(femu_fs_cut_end(c, &trunc) == FEMU_FS_CUT_CHUNKS && trunc);
    CHECK(c->dropped == 1 && c->ranges == FEMU_FS_CUT_MAX + 1);
    free(c);
}

/* the JSON of the cut summary and of a chunk */
static void test_cut_json(void)
{
    FemuFrRec x = rec_of(12);
    char buf[FEMU_FR_JSON_MAX];

    x.act = FEMU_FS_ACT_POWER_LOSS;
    x.phase = FEMU_FR_PHASE_APPLY;
    x.outcome = FEMU_FR_OUT_DONE;
    x.cut.rolled_back_pages = 5;
    x.cut.rolled_back_lie_pages = 2;
    x.cut.kept_pages = 1;
    x.cut.ranges = 11;
    x.cut.chunks = 2;
    x.cut.cqe_boundary = 118;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, ",\"at\":\"pre\",\"rolled_back_pages\":5,"
                 "\"rolled_back_lie_pages\":2,\"kept_pages\":1,"
                 "\"ranges\":11,\"chunks\":2,\"truncated\":false,"
                 "\"cqe_publish_boundary\":118}\n"));
    x.cut.truncated = true;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"truncated\":true"));
    /* a time line or QMP cut: the same fields, no point of a command */
    x.origin = FEMU_FR_ORIGIN_SCHED_TIME;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"origin\":\"sched-time\","));
    CHECK(strstr(buf, "\"outcome\":\"done\",\"rolled_back_pages\":5,"));
    CHECK(!strstr(buf, "\"at\""));
    x.origin = FEMU_FR_ORIGIN_QMP;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"origin\":\"qmp\","));
    CHECK(strstr(buf, "\"cqe_publish_boundary\":118}\n"));
    CHECK(!strstr(buf, "\"at\""));
    x.origin = FEMU_FR_ORIGIN_SCHED_CMD;

    memset(&x.chunk, 0, sizeof(x.chunk));
    x.phase = FEMU_FR_PHASE_EVIDENCE;
    x.cause = 12;
    x.chunk.idx = 1;
    x.chunk.total = 2;
    x.chunk.kind = FEMU_FS_KIND_KEPT;
    x.chunk.nr = 2;
    x.chunk.r[0] = (FemuFsRange) { .nsid = 1, .slba = 4096, .nlb = 8 };
    x.chunk.r[1] = (FemuFsRange) { .nsid = 2, .slba = 8192, .nlb = 16 };
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"cause\":12,"));
    CHECK(strstr(buf, "\"phase\":\"evidence\","));
    CHECK(strstr(buf, ",\"chunk\":1,\"chunks\":2,\"kind\":\"kept\","
                 "\"r\":[[1,4096,8],[2,8192,16]]}\n"));
    CHECK(!strstr(buf, "rolled_back_pages"));
    /* a full chunk of the largest values fits one line */
    x.chunk.nr = FEMU_FS_CUT_RANGES;
    x.chunk.kind = FEMU_FS_KIND_ROLLED_BACK;
    for (int i = 0; i < FEMU_FS_CUT_RANGES; i++) {
        x.chunk.r[i] = (FemuFsRange) { .nsid = UINT16_MAX,
                                       .slba = UINT64_MAX,
                                       .nlb = UINT32_MAX };
    }
    x.id = UINT64_MAX;
    x.step = UINT64_MAX;
    x.match = UINT64_MAX;
    x.chunk.idx = UINT8_MAX;
    x.chunk.total = UINT8_MAX;
    CHECK(femu_fr_json(&x, buf, sizeof(buf)) < FEMU_FR_JSON_MAX);
    CHECK(strstr(buf, "\"kind\":\"rolled_back\""));
    /* all 8 ranges, the last one whole */
    CHECK(strstr(buf, "[65535,18446744073709551615,4294967295]]}\n"));
    CHECK(strstr(buf, "\"chunk\":255,\"chunks\":255,"));
    /* control: another action names no cut field */
    x.act = FEMU_FS_ACT_CFS;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(!strstr(buf, "\"chunk\""));
}

/*
 * ana= and slow= on a command line: selected with no effect, reason
 * not-modelled, also beside a terminal. The control is a delay line in
 * the same file, which applies.
 */
static void test_not_modelled(void)
{
    static const char *const t[] = {
        "@any#1 ana=1:2", "@write#1 slow=0:0:200", "@write#1 delay ms=5",
    };
    FemuFsView v = view(FEMU_FS_OPC_WRITE, 0, 8, false);
    FemuFsLine l[3];
    uint8_t out[3];
    uint8_t why[3];
    FemuFsView eff;

    lines(l, t, 3);
    femu_fs_match(l, 3, &v, out, why, &eff);
    CHECK(out[0] == X && why[0] == FEMU_FS_WHY_NOT_MODELLED);
    CHECK(out[1] == X && why[1] == FEMU_FS_WHY_NOT_MODELLED);
    CHECK(out[2] == A && why[2] == FEMU_FS_WHY_NONE);
    CHECK(l[0].no_effect == 1 && l[0].applied == 0);
    CHECK(l[2].applied == 1 && l[2].delay_ms == 5);
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_NOT_MODELLED),
                  "not-modelled"));
}

/* the apply record of a delay names its ms; no other record does */
static void test_delay_json(void)
{
    FemuFrRec x = rec_of(4);
    char buf[FEMU_FR_JSON_MAX];

    x.act = FEMU_FS_ACT_DELAY;
    x.phase = FEMU_FR_PHASE_APPLY;
    x.outcome = FEMU_FR_OUT_DONE;
    x.delay_ms = 2000;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"action\":\"delay\",\"phase\":\"apply\","));
    CHECK(strstr(buf, "\"outcome\":\"done\",\"ms\":2000}\n"));
    x.outcome = FEMU_FR_OUT_NO_EFFECT;
    x.why = FEMU_FS_WHY_CMD_FAILED;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"reason\":\"cmd-failed\",\"ms\":2000}\n"));
    /* control: the select record and another action have no ms */
    x.phase = FEMU_FR_PHASE_SELECT;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(!strstr(buf, "\"ms\""));
    x.phase = FEMU_FR_PHASE_APPLY;
    x.act = FEMU_FS_ACT_HANG;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(!strstr(buf, "\"ms\""));
}

/* the apply record of read-unc or write-fail carries the status it gave */
static void test_fail_json(void)
{
    FemuFrRec x = rec_of(6);
    char buf[FEMU_FR_JSON_MAX];

    x.act = FEMU_FS_ACT_READ_UNC;
    x.phase = FEMU_FR_PHASE_APPLY;
    x.outcome = FEMU_FR_OUT_DONE;
    x.status = 0x4281;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"action\":\"read-unc\",\"phase\":\"apply\","));
    CHECK(strstr(buf, "\"outcome\":\"done\",\"status\":17025}\n"));
    x.act = FEMU_FS_ACT_WRITE_FAIL;
    x.outcome = FEMU_FR_OUT_NO_EFFECT;
    x.why = FEMU_FS_WHY_CMD_FAILED;
    x.status = 0;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"action\":\"write-fail\","));
    CHECK(strstr(buf, "\"outcome\":\"no-effect\",\"reason\":"
                  "\"cmd-failed\"}\n"));
}

/* sdc needs sdc=on, and FDP power loss excludes the scheduler */
static void test_sdc_device(void)
{
    FemuFsDev d = dev_full();

    accepted(&d, "@write#1 sdc kind=flip lba=1023");
    refused(&d, "@write#1 sdc kind=flip lba=1024", "lba= of sdc names no");
    accepted(&d, "@write,ns=2#1 sdc kind=lost lba=511");
    refused(&d, "@write,ns=2#1 sdc kind=lost lba=512", "lba= of sdc");
    refused(&d, "@write#1 sdc", "action sdc needs kind=");
    d.fdp = true;
    refused(&d, "@write#1 sdc kind=flip", "sdc is not supported with FDP");
    d.fdp = false;
    d.durable_at_done = true;
    accepted(&d, "@write#1 sdc kind=flip");
    accepted(&d, "@write#1 sdc kind=lost");
    refused(&d, "@write#1 sdc kind=misdirect", "misdirect cannot use");
    d.sdc = false;
    refused(&d, "@write#1 sdc kind=flip", "sdc needs sdc=on");
}

/*
 * An sdc line with lba= has no effect, reason outside, on a Write that
 * does not hold the block. Each end of the Write holds it; one block
 * past either end does not. With no lba= the first block of the Write
 * takes it.
 */
static void test_sdc_outside(void)
{
    static const struct {
        uint64_t lba;
        bool in;
    } k[] = {
        { 99, false }, { 100, true }, { 107, true }, { 108, false },
    };
    FemuFsView v = view(FEMU_FS_OPC_WRITE, 100, 8, false);
    FemuFsLine l[1];
    uint8_t out[1];
    uint8_t why[1];
    FemuFsView eff;
    FemuFsSdc o;
    int dummy = 0;

    for (size_t i = 0; i < ARRAY_SIZE(k); i++) {
        char t[64];
        const char *const p[] = { t };

        snprintf(t, sizeof(t), "@write#1 sdc kind=flip lba=%" PRIu64,
                 k[i].lba);
        lines(l, p, 1);
        femu_fs_match(l, 1, &v, out, why, &eff);
        CHECK(out[0] == (k[i].in ? A : X));
        CHECK(why[0] == (k[i].in ? FEMU_FS_WHY_NONE : FEMU_FS_WHY_OUTSIDE));
    }
    lines(l, (const char *const[]) { "@write#1 sdc kind=lost" }, 1);
    femu_fs_match(l, 1, &v, out, why, &eff);
    CHECK(out[0] == A);
    femu_fs_sdc_set(&o, &l[0], &v, &dummy);
    CHECK(o.lba == 100 && o.kind == FEMU_FS_SDC_LOST && o.req == &dummy);
    CHECK(!o.hit && !o.was_kind);
    lines(l, (const char *const[]) { "@write#1 sdc kind=flip lba=105" }, 1);
    femu_fs_sdc_set(&o, &l[0], &v, &dummy);
    CHECK(o.lba == 105 && o.kind == FEMU_FS_SDC_FLIP);
    CHECK(!strcmp(femu_fr_name_why(FEMU_FS_WHY_OUTSIDE), "outside"));
}

/*
 * The install that holds the block takes the override, once, and keeps
 * what the draws gave it as the replaced fault. Installs before and
 * after it keep their own result; [s, e) holds s, not e.
 */
static void test_sdc_take(void)
{
    FemuFsSdc o = { .kind = FEMU_FS_SDC_MISDIRECT, .lba = 16 };
    uint64_t lba = 9;
    int kind = FEMU_FS_SDC_FLIP;

    /* [8, 16) ends before the block: the draw stays */
    CHECK(!femu_fs_sdc_take(&o, 8, 16, &kind, &lba));
    CHECK(kind == FEMU_FS_SDC_FLIP && lba == 9 && !o.hit);
    /* [17, 24) starts past it */
    CHECK(!femu_fs_sdc_take(&o, 17, 24, &kind, &lba));
    CHECK(kind == FEMU_FS_SDC_FLIP && !o.hit);
    /* [16, 24) holds it: the override replaces the flip at 9 */
    CHECK(femu_fs_sdc_take(&o, 16, 24, &kind, &lba));
    CHECK(kind == FEMU_FS_SDC_MISDIRECT && lba == 16 && o.hit);
    CHECK(o.was_kind == FEMU_FS_SDC_FLIP && o.was_lba == 9);
    /* once: a second install of the block keeps its own result */
    kind = 0;
    lba = 16;
    CHECK(!femu_fs_sdc_take(&o, 16, 24, &kind, &lba));
    CHECK(kind == 0 && o.was_kind == FEMU_FS_SDC_FLIP);
    /* no draw: nothing replaced */
    o = (FemuFsSdc) { .kind = FEMU_FS_SDC_LOST, .lba = 23 };
    kind = 0;
    lba = 16;
    CHECK(femu_fs_sdc_take(&o, 16, 24, &kind, &lba));
    CHECK(kind == FEMU_FS_SDC_LOST && lba == 23 && o.was_kind == 0);
}

/* the sdc apply record and the prop record of a replaced draw */
static void test_sdc_json(void)
{
    FemuFrRec x = rec_of(8);
    char buf[FEMU_FR_JSON_MAX];

    x.act = FEMU_FS_ACT_SDC;
    x.phase = FEMU_FR_PHASE_APPLY;
    x.outcome = FEMU_FR_OUT_DONE;
    x.sdc.kind = FEMU_FS_SDC_MISDIRECT;
    x.sdc.lba = 4100;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"outcome\":\"done\",\"sdc_kind\":\"misdirect\","
                  "\"sdc_lba\":4100}\n"));
    x.origin = FEMU_FR_ORIGIN_PROP;
    x.outcome = FEMU_FR_OUT_SUPERSEDED;
    x.sdc.kind = FEMU_FS_SDC_FLIP;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(strstr(buf, "\"origin\":\"prop\","));
    CHECK(strstr(buf, "\"outcome\":\"superseded\",\"sdc_kind\":\"flip\","));
    CHECK(!strcmp(femu_fr_name_sdc(FEMU_FS_SDC_LOST), "lost"));
    /* control: a select record names no fault */
    x.phase = FEMU_FR_PHASE_SELECT;
    femu_fr_json(&x, buf, sizeof(buf));
    CHECK(!strstr(buf, "sdc_kind"));
}

int main(void)
{
    test_grammar();
    test_options();
    test_device();
    test_view();
    test_nth();
    test_wrap();
    test_ppm();
    test_overlap();
    test_groups();
    test_why();
    test_lie_why();
    test_ring_window();
    test_ring_drop();
    test_ring_drop_ranges();
    test_ring_json();
    test_ring_mid_copy();
    test_ring_pending();
    test_ring_ends();
    test_ring_threads();
    test_wb_slots();
    test_wb_collect();
    test_wb_lost();
    test_wb_apply_why();
    test_wb_json();
    test_terminal();
    test_reclaim_json();
    test_run();
    test_cut_draw();
    test_cut_ranges();
    test_cut_truncate();
    test_cut_merge();
    test_cut_json();
    test_not_modelled();
    test_delay_json();
    test_fail_json();
    test_sdc_device();
    test_sdc_outside();
    test_sdc_take();
    test_sdc_json();
    printf("1..%d\n", ntests);
    return failures ? 1 : 0;
}
