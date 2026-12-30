/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QTest testcase for the FEMU SSD emulator
 *
 * Drives the controller the way a host without the shadow doorbell buffer
 * does: queues are created through admin commands, commands are submitted by
 * writing the doorbell registers, and completions are found by polling the
 * completion queue in guest memory. No interrupt is enabled, so the test
 * depends on nothing but the memory-mapped register interface.
 */

#include "qemu/osdep.h"
#include "femu-test-reg.h"

static void *femu_get_driver(void *obj, const char *interface)
{
    QFemu *femu = obj;

    if (!g_strcmp0(interface, "pci-device")) {
        return &femu->dev;
    }

    fprintf(stderr, "%s not present in femu\n", interface);
    g_assert_not_reached();
}

void *femu_create(void *pci_bus, QGuestAllocator *alloc, void *addr)
{
    QFemu *femu = g_new0(QFemu, 1);
    QPCIBus *bus = pci_bus;

    qpci_device_init(&femu->dev, bus, addr);
    femu->obj.get_driver = femu_get_driver;

    return &femu->obj;
}

#define FTL_TRACE_MP_OFF \
    "764 4709280000 10306 10306 12181 11112 12821 22487 5556 " \
    "15238286681531891579"
#define FTL_TRACE_MP_OFF_SEQ_NS 17920000
const FtlTraceMp ftl_trace_mp_off = {
    .want = FTL_TRACE_MP_OFF,
    .seq_ns = FTL_TRACE_MP_OFF_SEQ_NS,
};
const FtlTraceMp ftl_trace_mp_fdp = {
    .want = "764 2911920000 10306 10306 4593 7320 5233 14899 3660 "
            "683895796762672279",
    .seq_ns = 17920000,
};
const FtlTraceMp ftl_trace_mp_on = {
    .want = "764 4511720000 10306 10306 12181 11112 12619 18495 5556 "
            "15238286681531891579",
    .base = FTL_TRACE_MP_OFF,
    .seq_ns = 10040000,
    .base_seq_ns = FTL_TRACE_MP_OFF_SEQ_NS,
};

/* two private collection frontiers */
const FtlTraceVar ftl_trace_fdp_placement = {
    .want = "732 2988520000 10306 10306 4925 3740 5053 15231 3740 "
            "1716280681544815548",
    .pids = { 0, 1 },
    .npids = 2,
};
/* handle 3 is initially isolated and has no heap of its own */
const FtlTraceVar ftl_trace_fdp_placement_ii = {
    .want = "732 2785720000 10306 10306 4107 3536 4235 14413 3536 "
            "10562025474109316346",
    .pids = { 0, 3 },
    .npids = 2,
};
/* two handles, so the per-handle heaps compare their tops */
const FtlTraceVar ftl_trace_fdp_noisy = {
    .want = "732 2979560000 10306 10306 4892 3732 5020 15198 3732 "
            "18370040710023928802",
    .pids = { 0, 1 },
    .npids = 2,
};
/* handle 3 is initially isolated and has no heap of its own */
const FtlTraceVar ftl_trace_fdp_noisy_ii = {
    .want = "732 2779720000 10306 10306 4077 3528 4205 14383 3528 "
            "4801098223349791737",
    .pids = { 0, 3 },
    .npids = 2,
};
/* a whole-device reset while both kinds of heap hold victims */
const FtlTraceVar ftl_trace_fdp_trim = {
    .want = "1333 5792360000 20356 20356 9148 7332 9276 29504 7332 "
            "6162714646788561405",
    .pids = { 0, 1 },
    .npids = 2,
    .trim = true,
};
/*
 * Each command runs one background collection pass, and a greedy placement
 * pass that refuses its victim pops it and inserts it back, which moves the
 * order of units with equal valid counts. The reads add enough refusals for
 * that order to change what later collections relocate.
 */
const FtlTraceVar ftl_trace_fdp_reread = {
    .want = "1332 4024520000 10306 10306 9360 4852 10088 19666 4852 "
            "6214949802370350338",
    .reread = true,
};
const FtlTraceVar ftl_trace_read_reclaim = {
    .want = "1332 2169520000 10306 10306 1399 2836 2127 11705 2836 "
            "9709285251358799837",
    .reread = true,
    .read_reclaims = 83,
};

void *femu_cb_page_before(GString *cmd_line, void *arg)
{
    const char *mark = strstr(cmd_line->str, "@ONFI@");

    g_assert_nonnull(mark);
    femu_cb_page = femu_onfi_page_file(3, true);
    g_string_erase(cmd_line, mark - cmd_line->str, strlen("@ONFI@"));
    g_string_insert(cmd_line, mark - cmd_line->str, femu_cb_page);
    return arg;
}

FemuWideLba femu_wide_4k = { .lbads = 12 };
FemuWideLba femu_wide_8k = { .lbads = 13 };
FemuWideLba femu_wide_fdp = { .lbads = 12, .fdp = true };

bool femu_zoned = true;

bool femu_vwc = true;

const FemuIoFuzz femu_io_fuzz_conv = { 8, false, 0 };
const FemuIoFuzz femu_io_fuzz_zoned = { 5, true, 0 };
const FemuIoFuzz femu_io_fuzz_fdp = { 8, false, 4 };

/*
 * The command count, then the opcode and modelled time in ns of each command,
 * as the OC 1.2 timing model computed them when this test was written. A
 * change to that model must leave them exact.
 */
static const uint64_t femu_oc12_trace_on[] = {
    156,
    0x91, 925366, 0x91, 2566366, 0x91, 4207366, 0x91, 5027866, 0x91, 6668866,
    0x91, 9714366, 0x91, 11939366, 0x91, 14984866, 0x91, 16625866,
    0x91, 17446366, 0x91, 21896366, 0x91, 29855366, 0x91, 35589366,
    0x91, 42143866, 0x91, 925366, 0x91, 1745866, 0x91, 2566366, 0x91, 3386866,
    0x91, 4207366, 0x91, 5027866, 0x91, 7252866, 0x91, 9477866, 0x91, 10298366,
    0x91, 11118866, 0x91, 13343866, 0x91, 15568866, 0x91, 21302866,
    0x91, 27036866, 0x92, 69609, 0x92, 139217, 0x92, 208825, 0x92, 278433,
    0x92, 348042, 0x92, 426692, 0x92, 518450, 0x92, 623316, 0x92, 636425,
    0x92, 662642, 0x92, 723825, 0x92, 814433, 0x92, 933542, 0x92, 1052650,
    0x90, 6000000, 0x90, 6000000, 0x92, 69609, 0x92, 82718, 0x92, 95827,
    0x92, 126109, 0x92, 139218, 0x92, 152327, 0x92, 203609, 0x92, 216718,
    0x92, 182609, 0x92, 260109, 0x92, 281109, 0x92, 294218, 0x92, 366109,
    0x92, 387109, 0x92, 316609, 0x92, 422609, 0x92, 443609, 0x92, 400218,
    0x92, 479109, 0x92, 500109, 0x92, 456718, 0x92, 556609, 0x92, 569718,
    0x92, 513218, 0x92, 634109, 0x92, 647218, 0x92, 613109, 0x92, 740109,
    0x92, 690609, 0x92, 669609, 0x92, 796609, 0x92, 753218, 0x92, 726109,
    0x92, 108936, 0x92, 165436, 0x92, 229827, 0x92, 329718, 0x92, 342827,
    0x92, 526327, 0x92, 539436, 0x91, 1721975, 0x92, 69609, 0x91, 1815475,
    0x92, 213801, 0x91, 2647341, 0x92, 226910, 0x91, 1972776, 0x92, 423535,
    0x92, 65002, 0x92, 130003, 0x92, 195004, 0x92, 260005, 0x92, 335007,
    0x92, 425009, 0x92, 530011, 0x92, 650013, 0x92, 665014, 0x92, 695015,
    0x92, 740016, 0x92, 800017, 0x92, 875019, 0x92, 980012, 0x90, 5000002,
    0x90, 5000002, 0x92, 65002, 0x92, 80003, 0x92, 95004, 0x92, 115003,
    0x92, 130004, 0x92, 145005, 0x92, 192503, 0x92, 207504, 0x92, 165004,
    0x92, 242504, 0x92, 270003, 0x92, 285004, 0x92, 332505, 0x92, 360004,
    0x92, 300005, 0x92, 382506, 0x92, 410005, 0x92, 425006, 0x92, 440007,
    0x92, 460006, 0x92, 475007, 0x92, 510007, 0x92, 525008, 0x92, 490008,
    0x92, 587507, 0x92, 602508, 0x92, 560008, 0x92, 677508, 0x92, 637508,
    0x92, 617509, 0x92, 727509, 0x92, 692509, 0x92, 660010, 0x92, 222505,
    0x92, 315006, 0x92, 540009, 0x92, 707510, 0x92, 742510, 0x92, 757511,
    0x92, 772512, 0x91, 1592515, 0x92, 65002, 0x91, 1585006, 0x92, 230006,
    0x91, 2412518, 0x92, 245007, 0x91, 1765011, 0x92, 470012,
};

static const uint64_t femu_oc12_trace_off[] = {
    156,
    0x91, 820500, 0x91, 2461500, 0x91, 4102500, 0x91, 4923000, 0x91, 6564000,
    0x91, 9609500, 0x91, 11834500, 0x91, 14880000, 0x91, 16521000,
    0x91, 17341500, 0x91, 21791500, 0x91, 29750500, 0x91, 35484500,
    0x91, 42039000, 0x91, 820500, 0x91, 1641000, 0x91, 2461500, 0x91, 3282000,
    0x91, 4102500, 0x91, 4923000, 0x91, 7148000, 0x91, 9373000, 0x91, 10193500,
    0x91, 11014000, 0x91, 13239000, 0x91, 15464000, 0x91, 21198000,
    0x91, 26932000, 0x92, 56500, 0x92, 113000, 0x92, 169500, 0x92, 226000,
    0x92, 282500, 0x92, 339000, 0x92, 416500, 0x92, 494000, 0x92, 550500,
    0x92, 607000, 0x92, 684500, 0x92, 762000, 0x92, 868000, 0x92, 974000,
    0x90, 6000000, 0x90, 6000000, 0x92, 56500, 0x92, 56500, 0x92, 56500,
    0x92, 113000, 0x92, 113000, 0x92, 113000, 0x92, 190500, 0x92, 190500,
    0x92, 169500, 0x92, 247000, 0x92, 268000, 0x92, 247000, 0x92, 353000,
    0x92, 374000, 0x92, 303500, 0x92, 409500, 0x92, 430500, 0x92, 360000,
    0x92, 466000, 0x92, 487000, 0x92, 437500, 0x92, 543500, 0x92, 543500,
    0x92, 494000, 0x92, 621000, 0x92, 621000, 0x92, 600000, 0x92, 727000,
    0x92, 677500, 0x92, 656500, 0x92, 783500, 0x92, 734000, 0x92, 713000,
    0x92, 56500, 0x92, 134000, 0x92, 211500, 0x92, 268000, 0x92, 324500,
    0x92, 402000, 0x92, 479500, 0x91, 1604000, 0x92, 56500, 0x91, 1641000,
    0x92, 113000, 0x91, 2354000, 0x92, 169500, 0x91, 1641000, 0x92, 247000,
    0x92, 50001, 0x92, 100002, 0x92, 150003, 0x92, 200004, 0x92, 250005,
    0x92, 300006, 0x92, 377506, 0x92, 455006, 0x92, 505007, 0x92, 555008,
    0x92, 632508, 0x92, 710008, 0x92, 800009, 0x92, 890010, 0x90, 5000002,
    0x90, 5000002, 0x92, 50001, 0x92, 50001, 0x92, 50001, 0x92, 100002,
    0x92, 100002, 0x92, 100002, 0x92, 177502, 0x92, 177502, 0x92, 150003,
    0x92, 227503, 0x92, 255002, 0x92, 227503, 0x92, 317504, 0x92, 345003,
    0x92, 277504, 0x92, 367505, 0x92, 395004, 0x92, 327505, 0x92, 417506,
    0x92, 445005, 0x92, 405005, 0x92, 495006, 0x92, 495006, 0x92, 455006,
    0x92, 572506, 0x92, 572506, 0x92, 545007, 0x92, 662507, 0x92, 622507,
    0x92, 595008, 0x92, 712508, 0x92, 672508, 0x92, 645009, 0x92, 50001,
    0x92, 127501, 0x92, 205001, 0x92, 255002, 0x92, 305003, 0x92, 382503,
    0x92, 460003, 0x91, 1412509, 0x92, 50001, 0x91, 1400002, 0x92, 100002,
    0x91, 2045011, 0x92, 150003, 0x91, 1400002, 0x92, 227503,
};
const FemuOc12TraceWant femu_oc12_trace_want[] = {
    { femu_oc12_trace_on, G_N_ELEMENTS(femu_oc12_trace_on) },
    { femu_oc12_trace_off, G_N_ELEMENTS(femu_oc12_trace_off) },
};

void *femu_csd_warn_before(GString *cmd_line, void *arg)
{
    g_autofree char *quoted = g_shell_quote(femu_csd_warn_log);

    g_string_append_printf(cmd_line, " 2>%s", quoted);
    return arg;
}

void *femu_ns_subsys_before(GString *cmd_line, void *arg)
{
    g_string_prepend(cmd_line,
        " -device femu-subsys,id=nssub,nqn=nssub,fdp=off ");
    return arg;
}

void *femu_shared_before(GString *cmd_line, void *arg)
{
    g_string_prepend(cmd_line,
        " -device femu-subsys,id=shared,ns_mgmt=on ");
    return arg;
}

const FemuIdentity femu_id_nossd = {
    "vNoSSD0", "FEMU NoSSD NVMe Controller"
};
const FemuIdentity femu_id_bbssd = {
    "vSSD0", "FEMU BlackBox-SSD Controller", 2, "vNoSSD1"
};
const FemuIdentity femu_id_kvssd = {
    "vKVSSD0", "FEMU KV-SSD Controller"
};

const FemuWrrCase femu_wrr_cases[] = {
    /* urgent first, though its queue has the higher id */
    { ",wrr=on", 1, FEMU_ARB(31, 15, 7, 0), 2, { 3, 0 }, { 8, 8 },
      "2222222211111111" },
    /* urgent queues share in turn, one command each with AB 0 */
    { ",wrr=on", 1, FEMU_ARB(31, 15, 7, 0), 3, { 0, 0, 3 }, { 2, 2, 2 },
      "121233" },
    /* HPW 3: four high, one low, then four high again */
    { ",wrr=on", 1, FEMU_ARB(3, 0, 0, 0), 2, { 1, 3 }, { 8, 8 },
      "1111211112222222" },
    /* all weights 0: the high cursor moves, so SQ 2 is not starved */
    { ",wrr=on", 1, FEMU_ARB(0, 0, 0, 0), 4, { 1, 1, 2, 3 }, { 6, 6, 6, 6 },
      "134234134234134234121212" },
    /* CC.AMS 000b: round robin, the priority ignored */
    { ",wrr=on", 0, FEMU_ARB(31, 15, 7, 0), 2, { 3, 0 }, { 8, 8 },
      "1212121212121212" },
    /* AB 7: each urgent queue empties in one grant, then the low one */
    { ",wrr=on", 1, FEMU_ARB(31, 15, 7, 7), 3, { 0, 0, 3 }, { 8, 8, 8 },
      "111111112222222233333333" },
};

const FemuPreconCase femu_precon_base = {
    .opts = "", .fill = 90, .overwrite = 300, .seed = 11,
};
const FemuPreconCase femu_precon_seq = {
    .opts = "", .fill = 100, .overwrite = 150, .seq = true,
};
const FemuPreconCase femu_precon_policy = {
    .opts = ",gc_policy=d-choice,gc_seed=7,hot_cold_sep=on,gc_frontier=on",
    .fill = 90, .overwrite = 300, .seed = 11,
};
const FemuPreconCase femu_precon_buffer = {
    .opts = ",buffer_size=16,vwc=1", .fill = 90, .overwrite = 300,
    .seed = 11, .flush = true,
};
const FemuPreconCase femu_precon_wear = {
    .opts = ",blk_pe_limit=200,eol_read_only=off,wl_spread=4",
    .fill = 90, .overwrite = 300, .seed = 11,
};
const FemuPreconCase femu_precon_pace = {
    .opts = ",gc_pace=on", .fill = 90, .overwrite = 300, .seed = 11,
};
const FemuPreconCase femu_precon_break = {
    .opts = "", .fill = 90, .overwrite = 300, .seed = 11, .brk = true,
};
const FemuPreconCase femu_precon_short = {
    .opts = "", .fill = 90, .overwrite = 300, .seed = 11, .short_ref = true,
};
const FemuPreconCase femu_precon_permuted_hotcold = {
    .opts = "", .fill = 60, .permuted_fill = true, .overwrite = 250,
    .hotcold = true, .hot_pct = 20, .hot_write_pct = 80, .seed = 17,
};

/* the rotational subsystems of the rotational-* tests */
void *femu_rot_before(GString *cmd_line, void *arg)
{
    g_string_prepend(cmd_line,
        " -device femu-subsys,id=rotsub,nqn=rotsub,rotational=on"
        " -device femu-subsys,id=rotsub-off,nqn=rotsub-off"
        " -device femu-subsys,id=rotsub-fdp,nqn=rotsub-fdp,rotational=on,"
        "fdp=on,fdp.nruh=4"
        " -device femu-subsys,id=rotsub-fdp-off,nqn=rotsub-fdp-off,"
        "fdp=on,fdp.nruh=4 ");
    return arg;
}

/* rrlsub for the main controller; rrlsub-b and rrlsub-c for hot-plugs */
void *femu_rrl_before(GString *cmd_line, void *arg)
{
    g_string_prepend(cmd_line,
        " -device femu-subsys,id=rrlsub,nqn=rrlsub"
        " -device femu-subsys,id=rrlsub-b,nqn=rrlsub-b"
        " -device femu-subsys,id=rrlsub-c,nqn=rrlsub-c ");
    return arg;
}

/*
 * plmsub for the main controller; the empty plmsub-r and plmsub-sh
 * (shared namespaces) take the refused hot-plugs of plm-refused.
 */
void *femu_plm_before(GString *cmd_line, void *arg)
{
    g_string_prepend(cmd_line,
        " -device femu-subsys,id=plmsub,nqn=plmsub"
        " -device femu-subsys,id=plmsub-r,nqn=plmsub-r"
        " -device femu-subsys,id=plmsub-sh,nqn=plmsub-sh,ns_mgmt=on ");
    return arg;
}

/* kpsub: private namespaces */
void *femu_kpio_subsys_before(GString *cmd_line, void *arg)
{
    g_string_prepend(cmd_line, " -device femu-subsys,id=kpsub,nqn=kpsub ");
    return arg;
}

/* kpsh and kpsh2: shared namespaces, for kpio and for a plain controller */
void *femu_kpio_shared_before(GString *cmd_line, void *arg)
{
    g_string_prepend(cmd_line,
        " -device femu-subsys,id=kpsh,nqn=kpsh,ns_mgmt=on"
        " -device femu-subsys,id=kpsh2,nqn=kpsh2,ns_mgmt=on ");
    return arg;
}

void *femu_ocp_before(GString *cmd_line, void *arg)
{
    g_string_prepend(cmd_line, " -device femu-subsys,id=ocpsub,nqn=ocpsub ");
    return arg;
}
#define FEMU_ONCS_DEFAULT   0x19d   /* the oncs property's default */
#define FEMU_ONCS_OCSSD     0x10    /* Save/Select only: no generic command */

/*
 * Every mode, and the properties that change what is advertised. The
 * optional commands each configuration turns on are stated here as well, so
 * the registry is held to the configuration and not only to itself.
 */
const FemuCapsCfg femu_caps_cfgs[] = {
    { "caps-nossd", "", FEMU_ONCS_DEFAULT, true },
    { "caps-nossd-all", "oncs=0x19f,vwc=1,sgl=on", 0x19f, true },
    { "caps-nossd-bare", "oncs=0,oacs=0", 0, false },
    { "caps-nossd-compare-copy", "oncs=0x101", 0x101, true },
    { "caps-nossd-wu-wz-verify", "oncs=0x8a", 0x8a, true },
    { "caps-nossd-ns-mgmt", "ns_mgmt=on,namespaces=2", FEMU_ONCS_DEFAULT,
      true },
    { "caps-nossd-streams", "streams=on", FEMU_ONCS_DEFAULT, true },
    { "caps-nossd-pi", "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2", 0x19f,
      true },
    { "caps-bbssd", "femu_mode=1," FEMU_CAPS_GEO, FEMU_ONCS_DEFAULT, true },
    { "caps-bbssd-all", "femu_mode=1,oncs=0x19f,vwc=1,sgl=on," FEMU_CAPS_GEO,
      0x19f, true },
    { "caps-bbssd-ns-mgmt", "femu_mode=1,ns_mgmt=on,namespaces=2,"
      FEMU_CAPS_GEO, FEMU_ONCS_DEFAULT, true },
    { "caps-bbssd-fdp", "femu_mode=1,subsys=fdpsub," FEMU_CAPS_GEO,
      FEMU_ONCS_DEFAULT, true },
    /* an endurance group with FDP off */
    { "caps-bbssd-endgrp", "femu_mode=1,subsys=nssub," FEMU_CAPS_GEO,
      FEMU_ONCS_DEFAULT, true, femu_ns_subsys_before },
    { "caps-mixed-endgrp", "femu_mode=1,namespaces=3,subsys=nssub,"
      "namespace_modes=bbssd,,znssd,,kvssd," FEMU_CAPS_GEO,
      FEMU_ONCS_DEFAULT, true, femu_ns_subsys_before },
    { "caps-zns", "femu_mode=3,secsz=512", FEMU_ONCS_DEFAULT, true },
    { "caps-zns-all", "femu_mode=3,secsz=512,oncs=0x19f,vwc=1,sgl=on", 0x19f,
      true },
    { "caps-kv", "devsz_mb=512,femu_mode=5", FEMU_ONCS_DEFAULT, true },
    { "caps-kv-all", "devsz_mb=512,femu_mode=5,oncs=0x19f,vwc=1,sgl=on",
      0x19f, true },
    { "caps-csd", "femu_mode=4,fdm_size=16", FEMU_ONCS_DEFAULT, true },
    { "caps-csd-cpslm", "femu_mode=4,fdm_size=16,csd_slm_size=4,csd_cp=on",
      FEMU_ONCS_DEFAULT, true },
    { "caps-csd-legacy", "femu_mode=4,fdm_size=16,csd_legacy_opcodes=on,"
      "csd_slm_size=4,csd_cp=on", FEMU_ONCS_DEFAULT, true },
    { "caps-csd-no-csd-ns", "femu_mode=4,fdm_size=16,namespace_modes=nossd",
      FEMU_ONCS_DEFAULT, true },
    { "caps-csd-cpslm-fdp", "femu_mode=4,fdm_size=16,csd_slm_size=4,"
      "csd_cp=on,subsys=fdpsub," FEMU_CAPS_GEO, FEMU_ONCS_DEFAULT, true },
    { "caps-csd-slm-endgrp", "femu_mode=4,fdm_size=16,csd_slm_size=4,"
      "subsys=nssub," FEMU_CAPS_GEO, FEMU_ONCS_DEFAULT, true,
      femu_ns_subsys_before },
    { "caps-oc12", "femu_mode=0,lver=1", FEMU_ONCS_OCSSD, true },
    { "caps-oc20", "femu_mode=0,lver=2,lpgs_per_blk=64,sgl=on",
      FEMU_ONCS_OCSSD, true },
    { "caps-mixed", "femu_mode=1,namespaces=3,"
      "namespace_modes=bbssd,,znssd,,kvssd," FEMU_CAPS_GEO,
      FEMU_ONCS_DEFAULT, true },
    { "caps-mixed-all", "femu_mode=1,namespaces=3,oncs=0x19f,"
      "namespace_modes=bbssd,,znssd,,kvssd," FEMU_CAPS_GEO, 0x19f, true },
    { "caps-mixed-csd", "namespaces=2,namespace_modes=nossd,,csd,"
      "fdm_size=16," FEMU_CAPS_GEO, FEMU_ONCS_DEFAULT, true },
};

/* every gc_policy name */
const char *const femu_tier_gc_policies[] = {
    "greedy", "random", "cost-benefit", "fifo", "d-choice",
};

const FemuG1CqfSize femu_g1_cqf_pow2 = {
    64, 4, "/machine/peripheral/g1-cqfull",
};
const FemuG1CqfSize femu_g1_cqf_odd = {
    100, 5, "/machine/peripheral/g1-cqodd",
};
static void femu_register_nodes(void)
{
    QOSGraphEdgeOptions opts = {
        .extra_device_opts = "addr=04.0,devsz_mb=64,femu_mode=2",
        /*
         * A placement-enabled subsystem for the tests that link to it. It has
         * to be on the command line before the controller, which a test's own
         * options cannot arrange, and it is inert for a controller that does
         * not name it.
         */
        .before_cmd_line =
            "-device femu-subsys,id=fdpsub,nqn=fdpsub,fdp=on,fdp.nruh=4 "
            "-device femu-subsys,id=fdpsub-ii,nqn=fdpsub-ii,fdp=on,fdp.nruh=4,"
            "fdp.isolation_mode=1 "
            "-device femu-subsys,id=fdpsub-runs,nqn=fdpsub-runs,fdp=on,"
            "fdp.nruh=4,fdp.runs=64K "
            "-device femu-subsys,id=fdpsub-tiny,nqn=fdpsub-tiny,fdp=on,"
            "fdp.nruh=4,fdp.runs=1K "
            "-device femu-subsys,id=fdpsub-wide,nqn=fdpsub-wide,fdp=on,"
            "fdp.nruh=4,fdp.nrg=2,fdp.runs=64K "
            "-device femu-subsys,id=fdpsub-rg2,nqn=fdpsub-rg2,fdp=on,"
            "fdp.nruh=4,fdp.nrg=2 "
            "-device femu-subsys,id=fdpsub-rg2-ii,nqn=fdpsub-rg2-ii,fdp=on,"
            "fdp.nruh=4,fdp.nrg=2,fdp.isolation_mode=1 "
            "-device femu-subsys,id=fdpsub-rg3,nqn=fdpsub-rg3,fdp=on,"
            "fdp.nruh=4,fdp.nrg=3 "
            "-device femu-subsys,id=fdpsub-rg4,nqn=fdpsub-rg4,fdp=on,"
            "fdp.nruh=4,fdp.nrg=4 "
            "-device femu-subsys,id=g1sub,nqn=g1sub,fdp=on,fdp.nruh=256,"
            "fdp.nru=640",
    };

    /*
     * Every QEMU these tests start inherits this: a KV namespace checks the
     * owner of each page after value GC and every 64 commands, and aborts
     * on a broken invariant.
     */
    g_setenv("FEMU_KV_CHECK", "1", true);

    add_qpci_address(&opts, &(QPCIAddress) { .devfn = QPCI_DEVFN(4, 0) });
    qos_node_create_driver("femu", femu_create);
    qos_node_consumes("femu", "pci-bus", &opts);
    qos_node_produces("femu", "pci-device");

    femu_register_tests_core();
    femu_register_tests_bbssd_a();
    femu_register_tests_bbssd_b();
    femu_register_tests_modes();
}

libqos_init(femu_register_nodes);
