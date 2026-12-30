/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-reg.h"

/*
 * These traces submit one command at a time. Advance the device clock to
 * each completion so host scheduling cannot hide background GC work.
 */
#define FTL_TRACE_DEVICE \
    "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8," \
    "multipoller_enabled=0,x-replay-clock=on,"

void femu_register_tests_bbssd_b(void)
{
    qos_add_test("rate-rw-iops", "femu", femu_test_rate_limit,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(15 * 5000),
        .edge.extra_device_opts = "femu_mode=2,queues=2,namespaces=2,mdts=1,"
                                  "multipoller_enabled=1,rw_iops_limit=200"
    });
    qos_add_test("rate-wrr", "femu", femu_test_rate_wrr,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=2,queues=121,namespaces=2,mdts=1,"
                                  "wrr=on,rw_iops_limit=250,write_iops_limit=100"
    });
    qos_add_test("rate-mixed", "femu", femu_test_rate_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=2,queues=4,namespaces=2,mdts=1,"
                                  "multipoller_enabled=1,rw_iops_limit=250,"
                                  "write_iops_limit=100"
    });
    qos_add_test("rate-write-mbps", "femu", femu_test_rate_limit,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(6 * 4096),
        .edge.extra_device_opts = "femu_mode=2,queues=2,namespaces=2,mdts=1,"
                                  "multipoller_enabled=1,write_mbps_limit=1"
    });
    qos_add_test("rate-write-iops", "femu", femu_test_rate_limit,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(7 * 10000),
        .edge.extra_device_opts = "femu_mode=2,queues=2,namespaces=2,mdts=1,"
                                  "multipoller_enabled=1,write_iops_limit=100"
    });
    qos_add_test("fw-cost-read", "femu", femu_test_fw_cost,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"read",
        .edge.extra_device_opts = "femu_mode=2,fw_read_ns=200000000"
    });
    qos_add_test("fw-cost-other", "femu", femu_test_fw_cost,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"other",
        .edge.extra_device_opts = "femu_mode=2,vwc=1,fw_other_ns=200000000"
    });
    qos_add_test("fw-cost-reset", "femu", femu_test_fw_cost,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"reset",
        .edge.extra_device_opts = "femu_mode=2,fw_read_ns=200000000"
    });
    qos_add_test("fw-cost-cores1", "femu", femu_test_fw_cost,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cores1",
        .edge.extra_device_opts = "femu_mode=2,fw_read_ns=200000000,fw_cores=1"
    });
    qos_add_test("fw-cost-cores2", "femu", femu_test_fw_cost,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cores2",
        .edge.extra_device_opts = "femu_mode=2,fw_read_ns=200000000,fw_cores=2"
    });
    qos_add_test("stall-gc", "femu", femu_test_stalls,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("stall-buffer", "femu", femu_test_stalls,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"buffer",
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,buffer_size=16"
    });
    qos_add_test("stall-buffer-gc", "femu", femu_test_stalls,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"buffer-gc",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "buffer_size=16"
    });
    qos_add_test("stall-fdp", "femu", femu_test_stalls,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_thres_pcent=100,gc_thres_pcent_high=100"
    });
    qos_add_test("stall-cq", "femu", femu_test_stalls,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cq",
        .edge.extra_device_opts =
            "femu_mode=1"
    });
    qos_add_test("wear-refused", "femu", femu_test_wear_refused, NULL);
    qos_add_test("wear-fdp-props", "femu", femu_test_wear_fdp_props, NULL);
    qos_add_test("pace-refused", "femu", femu_test_wear_refused,
                 &(QOSGraphTestOptions) { .arg = (void *)"'gc_pace':true" });
    qos_add_test("ftl-trace-bbssd", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 4516720000 10306 10306 11408 5364 11536 21714 5364 "
                       "1758358858069010501",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2",
    });
    /* gc_frontier given as off: the same trace as the plain device */
    qos_add_test("ftl-trace-gc-frontier-off", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 4516720000 10306 10306 11408 5364 11536 21714 5364 "
                       "1758358858069010501",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_frontier=off",
    });
    /*
     * gc_frontier on: collection copies go to lines of their own. The
     * frontier needs one more reserve line, so the geometry has 22 blocks.
     */
    qos_add_test("ftl-trace-gc-frontier", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 3442280000 10306 10306 6849 4224 6977 17155 4224 "
                       "4430748168361763090",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=22,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_frontier=on",
    });
    /* rber_ppb given as 0: the same trace as the plain device */
    qos_add_test("ftl-trace-rber-off", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 4516720000 10306 10306 11408 5364 11536 21714 5364 "
                       "1758358858069010501",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "rber_ppb=0",
    });
    /* gc_idle_ms given as 0: the same trace as the plain device */
    qos_add_test("ftl-trace-gc-idle-off", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 4516720000 10306 10306 11408 5364 11536 21714 5364 "
                       "1758358858069010501",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_idle_ms=0",
    });
    qos_add_test("ftl-trace-hot-cold", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)
            "732 12121440000 10306 10306 44095 13536 44223 54401 13536 "
            "15350679178168073678",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "hot_cold_sep=on",
    });
    qos_add_test("ftl-trace-hot-window", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)
            "732 20394960000 10306 10306 79888 22484 80016 90194 22484 "
            "12088009688807047440",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "hot_cold_sep=on,hot_window_lines=3",
    });
    qos_add_test("ftl-trace-fdp", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 2860920000 10306 10306 4416 3616 4544 14722 3616 "
                       "5667387085002007720",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    /*
     * fw_gc_page_ns of 1 ns: the program of each move waits for its read and
     * a slot, which changes no count, no victim order and no WAF
     */
    qos_add_test("ftl-trace-gc-fw", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 4574206464 10306 10306 11408 5364 11536 21714 5364 "
                       "1758358858069010501",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "fw_gc_page_ns=1",
    });
    qos_add_test("ftl-trace-fdp-gc-fw", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 2882562308 10306 10306 4416 3616 4544 14722 3616 "
                       "5667387085002007720",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,fw_gc_page_ns=1",
    });
    /*
     * The victim order of each collection policy, on the workload above.
     * Cost-benefit has no pin: it ages victims by the host's real-time clock.
     * The counts alone can hide a changed draw: with gc_seed=7, FDP random
     * relocates the same pages when each draw is one higher. The victim
     * digest, the last field, still tells the two orders apart.
     */
    qos_add_test("ftl-trace-random", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 8071120000 10306 10306 26577 9156 26705 36883 9156 "
                       "2001030099875195277",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_policy=random,gc_seed=7",
    });
    qos_add_test("ftl-trace-d-choice", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 5567040000 10306 10306 15855 6476 15983 26161 6476 "
                       "15202952108705383366",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_policy=d-choice,gc_seed=7",
    });
    qos_add_test("ftl-trace-fifo", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 8046760000 10306 10306 26366 9104 26494 36672 9104 "
                       "15363890515473485230",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_policy=fifo",
    });
    qos_add_test("ftl-trace-fdp-random", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 4849320000 10306 10306 12910 5740 13038 23216 5740 "
                       "9224531952056629341",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_strategy=2,gc_seed=1",
    });
    /*
     * gc_policy picks the reclaim unit strategy under FDP. random is the
     * strategy gc_strategy=2 runs, so the trace is that one exactly. fifo
     * relocates more pages than greedy (4416) on this workload, d-choice
     * fewer; the victim digests differ from greedy's too.
     */
    qos_add_test("ftl-trace-fdp-policy-random", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 4849320000 10306 10306 12910 5740 13038 23216 5740 "
                       "9224531952056629341",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_policy=random,gc_seed=1",
    });
    qos_add_test("ftl-trace-fdp-fifo", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 3810320000 10306 10306 8495 4636 8623 18801 4636 "
                       "8979856547963124758",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_policy=fifo",
    });
    qos_add_test("ftl-trace-fdp-d-choice", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 3113720000 10306 10306 5487 3884 5615 15793 3884 "
                       "5908913319105439259",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_policy=d-choice,gc_seed=7",
    });
    /* every new FDP knob named at its default: the trace of ftl-trace-fdp */
    qos_add_test("ftl-trace-fdp-knobs-off", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 2860920000 10306 10306 4416 3616 4544 14722 3616 "
                       "5667387085002007720",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_policy=greedy,mapping=page,buffer_size=0",
    });
    qos_add_test("ftl-trace-fdp-placement", "femu", femu_test_ftl_trace_var,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_fdp_placement,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_strategy=7",
    });
    qos_add_test("ftl-trace-fdp-placement-ii", "femu", femu_test_ftl_trace_var,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_fdp_placement_ii,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub-ii,gc_strategy=7",
    });
    qos_add_test("ftl-trace-fdp-noisy", "femu", femu_test_ftl_trace_var,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_fdp_noisy,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_strategy=4",
    });
    qos_add_test("ftl-trace-fdp-noisy-ii", "femu", femu_test_ftl_trace_var,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_fdp_noisy_ii,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub-ii,gc_strategy=4",
    });
    qos_add_test("ftl-trace-fdp-trim-erase-all", "femu",
                 femu_test_ftl_trace_var, &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_fdp_trim,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_strategy=4,fdp_trim_erase_all=1",
    });
    qos_add_test("ftl-trace-fdp-reread", "femu", femu_test_ftl_trace_var,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_fdp_reread,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    /*
     * Read reclaim runs only with two lines free, so this device has more
     * lines than the others. The reads reach lines in the victim heap.
     */
    qos_add_test("ftl-trace-read-reclaim", "femu", femu_test_ftl_trace_var,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_read_reclaim,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "read_reclaim_limit=2",
    });
    /*
     * gc_erase_order off: the old timing. Every count and the victim digest
     * are those of ftl-trace-bbssd, so the order changes no WAF.
     */
    qos_add_test("ftl-trace-gc-erase-order-off", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 3890040000 10306 10306 11408 5364 11536 21714 5364 "
                       "1758358858069010501",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_erase_order=off",
    });
    qos_add_test("gc-erase-order-on", "femu", femu_test_gc_erase_order,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=gc-order,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2",
    });
    /* the planted control: the same workload books erases too early */
    qos_add_test("gc-erase-order-off", "femu", femu_test_gc_erase_order,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-order,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_erase_order=off,pg_wr_lat=2000000",
    });
    /* fast NAND, so the NAND work of a pass is far below x-gc-hold-us */
    qos_add_test("gc-clock", "femu", femu_test_gc_clock,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=gc-clock,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pg_rd_lat=2000,pg_wr_lat=5000,blk_er_lat=20000",
    });
    /* the control: with no pass, the stalls reach the fence */
    qos_add_test("gc-clock-control", "femu", femu_test_gc_clock,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"control",
        .edge.extra_device_opts =
            "id=gc-clock,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pg_rd_lat=2000,pg_wr_lat=5000,blk_er_lat=20000",
    });
    qos_add_test("gc-erase-order-fdp-on", "femu", femu_test_gc_erase_order,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=gc-order,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    qos_add_test("gc-erase-order-fdp-off", "femu", femu_test_gc_erase_order,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-order,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_erase_order=off,pg_wr_lat=2000000",
    });
    /* each copy program sealed: a read waits for it, so the fence holds */
    qos_add_test("gc-erase-order-suspend", "femu", femu_test_gc_erase_order,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"suspend",
        .edge.extra_device_opts =
            "id=gc-order,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pe_suspend=1,tsusp_ns=5000",
    });
    /* each copy program sealed: a priority read does not pass it */
    qos_add_test("gc-erase-order-prio", "femu", femu_test_gc_erase_order,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"prio",
        .edge.extra_device_opts =
            "id=gc-order,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "read_prio=1",
    });
    qos_add_test("fdp-gc-strategy-refused", "femu",
                 femu_test_fdp_gc_strategy_refused, NULL);
    qos_add_test("nand-tiers", "femu", femu_test_nand_tiers,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=mixed,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,nand_tiers=slc:1+mlc:1+tlc:28+qlc:2,hot_cold_sep=on"
    });
    qos_add_test("query-bbssd", "femu", femu_test_query,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qf,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("query-stats-bbssd", "femu", femu_test_query_stats,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qs,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "io_stages=on"
    });
    qos_add_test("query-stats-stage-hold", "femu",
                 femu_test_query_stats_stage_hold, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=stage-test,femu_mode=1,devsz_mb=64,"
            "io_stages=on"
    });
    qos_add_test("query-stats-two-ns", "femu", femu_test_query_stats_two_ns,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qs2,femu_mode=1,namespaces=2,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("query-stats-shared-ftl", "femu",
                 femu_test_query_stats_two_ns, &(QOSGraphTestOptions) {
        .arg = (void *)"shared",
        .edge.extra_device_opts = "id=qs2,femu_mode=1,devsz_mb=1,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=8,blks_per_pl=12,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2,namespaces=2,shared_ftl=on",
    });
    qos_add_test("query-zns", "femu", femu_test_query_zns,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_num_conv_zones=1,"
            "zns_max_open=3,zns_max_active=4"
    });
    qos_add_test("query-unsupported-nossd", "femu",
                 femu_test_query_unsupported, &(QOSGraphTestOptions) {
        .arg = (void *)"does not support nossd namespaces",
    });
    qos_add_test("query-media-m26-2lun", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m26-2lun",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=2,onfi_mode=26"
    });
    qos_add_test("query-media-m26-sca-2lun", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m26-sca-2lun",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=2,onfi_mode=26,onfi_sca=1"
    });
    qos_add_test("query-media-kvssd-m26-cache", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"kvssd-m26-cache",
        .edge.extra_device_opts =
            "devsz_mb=512,femu_mode=5,kv_timing=model,onfi_mode=26,"
            "onfi_cache_read=1"
    });
    qos_add_test("query-media-m26-cache-2lun", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m26-cache-2lun",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=2,onfi_mode=26,onfi_cache_read=1,trcbsy=4000"
    });
    qos_add_test("query-media-m26-1lun", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m26-1lun",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=1,onfi_mode=26"
    });
    qos_add_test("query-media-default", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"default",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=2"
    });
    qos_add_test("query-media-staged", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"staged",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=2,cmd_addr_lat=1000,pg_xfer_lat=10000,"
            "status_lat=500,tplebsy=900"
    });
    qos_add_test("query-media-csd", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"csd-m26",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=4,fdm_size=16,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,onfi_mode=26"
    });
    qos_add_test("query-media-kvssd", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"kvssd",
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5"
    });
    qos_add_test("query-media-zns", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"zns",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_cmd_addr_lat=700,"
            "zns_pg_xfer_lat=3000,zns_status_lat=200"
    });
    qos_add_test("query-media-oc12-off", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"oc12-off",
        .edge.extra_device_opts = "femu_mode=0,lver=1,ch_xfer_lat=7000"
    });
    qos_add_test("query-media-oc20", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"oc20",
        .edge.extra_device_opts = "femu_mode=0,lver=2,lpgs_per_blk=64"
    });
    qos_add_test("query-media-fdp", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp-m26",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,onfi_mode=26"
    });
    qos_add_test("query-media-kvssd-m26", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"kvssd-m26",
        .edge.extra_device_opts =
            "devsz_mb=512,femu_mode=5,kv_timing=model,onfi_mode=26"
    });
    qos_add_test("query-media-gap-no-bus", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gap-no-bus",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=2,tplebsy=900"
    });
    qos_add_test("shared-nand-onfi", "femu", femu_test_query_media_mixed,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,namespaces=2,namespace_modes=bbssd,,kvssd,"
            FEMU_CAPS_GEO ",onfi_mode=26,shared_nand_bus=on"
    });
    qos_add_test("shared-nand-mixed", "femu", femu_test_shared_nand,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,namespaces=3,namespace_modes=bbssd,,znssd,,kvssd,"
            FEMU_CAPS_GEO ",shared_nand_bus=on,pg_xfer_lat=20000,"
            "zns_pg_xfer_lat=25000,kv_gc_idle_ms=10"
    });
    qos_add_test("query-media-mixed", "femu", femu_test_query_media_mixed,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,namespaces=2,namespace_modes=bbssd,,kvssd,"
            FEMU_CAPS_GEO ",onfi_mode=26"
    });
    qos_add_test("query-media-oc12-on", "femu", femu_test_query_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"oc12-on",
        .edge.extra_device_opts =
            "femu_mode=0,lver=1,ch_xfer_lat=7000,oc12_channel_timing=on"
    });
    qos_add_test("query-unplug", "femu", femu_test_query_unplug,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qu,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    {
        /* the shipped profile, from a build directory or the source root */
        const char *np = "../hw/femu/profiles/bbssd-flat-default.nprof";
        char *popts;

        if (!g_file_test(np, G_FILE_TEST_EXISTS)) {
            np = "hw/femu/profiles/bbssd-flat-default.nprof";
        }
        /* the test graph keeps the string for the life of the process */
        popts = g_strdup_printf("id=qu,devsz_mb=1,femu_mode=1,secsz=512,"
                               "secs_per_pg=8,pgs_per_blk=4,blks_per_pl=19,"
                               "pls_per_lun=1,luns_per_ch=2,nchs=2,"
                               "nand_profile=%s", np);
        qos_add_test("query-unplug-profile", "femu", femu_test_query_unplug,
                     &(QOSGraphTestOptions) {
            .arg = (void *)"profile",
            .edge.extra_device_opts = popts,
        });
    }
    qos_add_test("query-zns-busy", "femu", femu_test_query_zns_busy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qz,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32"
    });
    qos_add_test("zone-report-unlocked", "femu",
                 femu_test_zone_report_unlocked, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qz,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32"
    });
    qos_add_test("zone-report-rom", "femu", femu_test_zone_report_rom,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qz,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32"
    });
    qos_add_test("zone-reset-inflight", "femu", femu_test_zone_reset_inflight,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qz,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,"
            "multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("zone-reset-all-inflight", "femu",
                 femu_test_zone_reset_inflight, &(QOSGraphTestOptions) {
        .arg = (void *)"all",
        .edge.extra_device_opts =
            "id=qz,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,"
            "multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("query-zns-busy-unplug", "femu",
                 femu_test_query_zns_busy_unplug, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qz,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32"
    });
    qos_add_test("query-zns-unplug", "femu", femu_test_query_unplug,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"znssd",
        .edge.extra_device_opts =
            "id=qu,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32"
    });
    qos_add_test("query-fdp-update", "femu", femu_test_query_fdp_update,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    qos_add_test("query-fdp-replace", "femu", femu_test_query_fdp_replace,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qr,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    qos_add_test("query-fdp", "femu", femu_test_query_fdp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    /* one plane: multi-plane commands have nothing to combine */
    qos_add_test("ftl-trace-mp-one-plane", "femu", femu_test_ftl_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"732 4516720000 10306 10306 11408 5364 11536 21714 5364 "
                       "1758358858069010501",
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "mp_program=1,mp_read=1",
    });
    qos_add_test("ftl-trace-mp-off", "femu", femu_test_ftl_trace_mp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_mp_off,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=2,blks_per_pl=19,pls_per_lun=2,luns_per_ch=2,nchs=2",
    });
    qos_add_test("ftl-trace-mp-on", "femu", femu_test_ftl_trace_mp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_mp_on,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=2,blks_per_pl=19,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "mp_program=1,mp_read=1",
    });
    /* FDP keeps its own read timing: mp_read must not move it */
    qos_add_test("ftl-trace-mp-fdp-off", "femu", femu_test_ftl_trace_mp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_mp_fdp,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=2,blks_per_pl=25,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    qos_add_test("ftl-trace-mp-fdp-read", "femu", femu_test_ftl_trace_mp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&ftl_trace_mp_fdp,
        .edge.extra_device_opts =
            FTL_TRACE_DEVICE
            "pgs_per_blk=2,blks_per_pl=25,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,mp_read=1",
    });
    qos_add_test("mp-program-scopes-off", "femu", femu_test_mp_program_scopes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=2,blks_per_pl=19,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "oncs=0x1f,vwc=1,buffer_size=64",
    });
    qos_add_test("mp-program-scopes-on", "femu", femu_test_mp_program_scopes,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=2,blks_per_pl=19,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "oncs=0x1f,vwc=1,buffer_size=64,mp_program=1",
    });
    qos_add_test("plane-first-off", "femu", femu_test_plane_first,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=2,blks_per_pl=19,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "mp_program=1",
    });
    qos_add_test("plane-first-on", "femu", femu_test_plane_first,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=2,blks_per_pl=19,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "mp_program=1,plane_first=1",
    });
    qos_add_test("gc-no-destination", "femu", femu_test_gc_no_destination,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("gc-no-destination-hot-cold", "femu",
                 femu_test_gc_no_destination,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "hot_cold_sep=on"
    });
    /*
     * placement keeps a unit open per handle and one to collect into per
     * handle, so it needs more lines
     */
    qos_add_test("gc-no-destination-fdp", "femu", femu_test_gc_no_destination,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub"
    });
    /* the smallest geometries a 1 MiB namespace on four handles fits */
    qos_add_test("fdp-capacity", "femu", femu_test_fdp_gc_handles,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub"
    });
    qos_add_test("fdp-capacity-ii", "femu", femu_test_fdp_gc_handles,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=24,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub-ii"
    });
    /* 128 KiB units: the forced percentage rounds to no unit at all */
    qos_add_test("fdp-capacity-small", "femu", femu_test_fdp_gc_handles,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,blks_per_pl=17,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub"
    });
    qos_add_test("fdp-capacity-refused", "femu",
                 femu_test_fdp_capacity_refused, NULL);
    qos_add_test("fdp-single-pool", "femu", femu_test_fdp_single_pool, NULL);
    /* gc_thres_base: 64 units of 16 pages, op_pcent=30 leaves 14 spare */
    qos_add_test("fdp-gc-spare", "femu", femu_test_fdp_gc_spare,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "op_pcent=30,subsys=fdpsub",
        .arg = (void *)"spare 4 5 14 8",
    });
    qos_add_test("fdp-gc-spare-raw", "femu", femu_test_fdp_gc_spare,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "op_pcent=30,gc_thres_base=raw,subsys=fdpsub",
        .arg = (void *)"raw 3 16 14 8",
    });
    qos_add_test("fdp-gc-spare-refused", "femu",
                 femu_test_fdp_gc_spare_refused, NULL);
    /*
     * auto at op_pcent=25: 12 spare units, and the spare levels need 4
     * forced, 8 open and 2. The raw levels stay, as before gc_thres_base.
     */
    qos_add_test("fdp-gc-auto-raw", "femu", femu_test_gc_lines_warned,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "op_pcent=25,subsys=fdpsub",
        .before = femu_csd_warn_before,
        .arg = (void *)"raw 3 16 12 8",
    });
    /*
     * Initially Isolated: the last handle collects into its open unit, so
     * 2 x 4 - 1 = 7 units are open. op_pcent=26 leaves 13 spare units,
     * just the 4 + 7 + 2 the spare levels need.
     */
    qos_add_test("fdp-gc-spare-ii", "femu", femu_test_gc_lines,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "op_pcent=26,subsys=fdpsub-ii",
        .arg = (void *)"spare 4 5 13 7",
    });
    qos_add_test("fdp-ns-phl", "femu", femu_test_fdp_ns_phl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2",
    });
    qos_add_test("fdp-ns-cmds", "femu", femu_test_fdp_ns_cmds,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2,oncs=0x10c",
    });
    qos_add_test("fdp-ns-format-shared", "femu", femu_test_fdp_ns_format,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"shared",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,2:1",
    });
    qos_add_test("fdp-ns-format-apart", "femu", femu_test_fdp_ns_format,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"apart",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,2:3",
    });
    qos_add_test("fdp-ns-events", "femu", femu_test_fdp_ns_events,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=20,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii,namespaces=2,namespace_phls=3:0,,1:2:3",
    });
    qos_add_test("fdp-ns-knobs", "femu", femu_test_fdp_ns_knobs,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,namespaces=2,namespace_phls=0:1,,2:3,"
            "buffer_size=16,vwc=1,gc_policy=fifo,mapping=dftl,"
            "read_reclaim_limit=8,retention_limit_sec=3600",
    });
    qos_add_test("fdp-ns-nossd", "femu", femu_test_fdp_ns_nossd,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=2,femu_mode=2,subsys=fdpsub,namespaces=2,"
            "namespace_phls=0:1,,2",
    });
    qos_add_test("fdp-ns-refused", "femu", femu_test_fdp_ns_refused, NULL);
    qos_add_test("fdp-hbmw-blocks", "femu", femu_test_fdp_hbmw_blocks,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"direct",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    qos_add_test("power-fdp-ns-plp", "femu", femu_test_power_namespaces,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2,"
            "buffer_size=4,power_loss=on,vwc=0,plp=on",
    });
    qos_add_test("power-fdp-ns-durable", "femu", femu_test_fdp_ns_durable,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2,"
            "buffer_size=4,power_loss=on,vwc=1,durable_at_done=on,pg_wr_lat=2000000000",
    });
    qos_add_test("power-fdp-sdc-plp", "femu", femu_test_fdp_sdc,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"plp",
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2,"
            "buffer_size=4,power_loss=on,sdc=on,vwc=0,plp=on",
    });
    qos_add_test("power-fdp-sdc-silent", "femu", femu_test_fdp_sdc,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"silent",
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2,"
            "buffer_size=4,power_loss=on,sdc=on,vwc=1,e2e_check=off",
    });
    qos_add_test("power-fdp-sdc-check", "femu", femu_test_fdp_sdc,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"check",
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2,"
            "buffer_size=4,power_loss=on,sdc=on,vwc=1",
    });
    qos_add_test("power-fdp-namespaces", "femu", femu_test_power_namespaces,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2,"
            "buffer_size=4,power_loss=on,vwc=1,oncs=415",
    });
    qos_add_test("power-fdp-placement", "femu", femu_test_fdp_power,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,buffer_size=4,vwc=1,power_loss=on",
    });
    qos_add_test("power-fdp-rollback", "femu", femu_test_power_loss,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,buffer_size=4,vwc=1,power_loss=on",
    });
    qos_add_test("power-fdp-destage", "femu", femu_test_power_destage,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,buffer_size=1,vwc=1,power_loss=on",
    });
    qos_add_test("fdp-hbmw-blocks-buffer", "femu", femu_test_fdp_hbmw_blocks,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"buffer",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,buffer_size=16,vwc=1",
    });
    {
        static const FemuFdpConfWant conf1 = {
            .nrg = 1, .rgif = 0, .nruh = 4, .runs = 64 * 1024,
        };

        qos_add_test("fdp-confs", "femu", femu_test_fdp_confs,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&conf1,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,subsys=fdpsub",
        });
    }
    {
        /* a group is one channel of two LUNs: units of 8 pages, 32 KiB */
        static const FemuFdpConfWant conf2 = {
            .nrg = 2, .rgif = 1, .nruh = 4, .runs = 32 * 1024,
        };
        static const FemuFdpConfWant wide = {
            .nrg = 2, .rgif = 1, .nruh = 4, .runs = 64 * 1024,
        };
        static const FemuRgWant rg2 = {
            .nrg = 2, .rgif = 1, .nchs = 2, .luns = 2,
        };
        static const FemuRgWant rg3 = {
            .nrg = 3, .rgif = 2, .nchs = 3, .luns = 1,
        };
        static const FemuRgWant rg4 = {
            .nrg = 4, .rgif = 2, .nchs = 2, .luns = 4, .ph = 1,
        };
        static const FemuRgWant rg2_ii = {
            .nrg = 2, .rgif = 1, .nchs = 2, .luns = 2, .ph = 3,
        };
        static const FemuRgWant rg2_burst = {
            .nrg = 2, .rgif = 1, .nchs = 2, .luns = 2, .burst = 16,
        };

        qos_add_test("fdp-wide-confs", "femu", femu_test_fdp_confs,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&wide,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=65,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-wide",
        });
        qos_add_test("fdp-wide-place", "femu", femu_test_fdp_rg_place,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg2,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=65,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-wide",
        });
        qos_add_test("fdp-wide-gc", "femu", femu_test_fdp_rg_gc,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg2_burst,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=65,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-wide",
        });
        qos_add_test("fdp-wide-copyback", "femu", femu_test_fdp_rg_gc,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg2,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=65,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-wide,gc_copyback=on",
        });
        qos_add_test("fdp-confs-rg2", "femu", femu_test_fdp_confs,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&conf2,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-rg2",
        });
        qos_add_test("fdp-rg2-place", "femu", femu_test_fdp_rg_place,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg2,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-rg2",
        });
        /* three groups of one die each */
        qos_add_test("fdp-rg3-place", "femu", femu_test_fdp_rg_place,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg3,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=128,pls_per_lun=1,luns_per_ch=1,"
                "nchs=3,lba_index=3,subsys=fdpsub-rg3",
        });
        /* four groups of two LUNs of one channel */
        qos_add_test("fdp-rg4-place", "femu", femu_test_fdp_rg_place,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg4,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=4,"
                "nchs=2,lba_index=3,subsys=fdpsub-rg4",
        });
        qos_add_test("fdp-rg2-gc", "femu", femu_test_fdp_rg_gc,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg2,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-rg2",
        });
        /* writes of 16 pages: foreground collection in the group */
        qos_add_test("fdp-rg2-gc-fg", "femu", femu_test_fdp_rg_gc,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg2_burst,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-rg2",
        });
        qos_add_test("fdp-rg2-gc-cb", "femu", femu_test_fdp_rg_gc,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg2,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,gc_copyback=on,subsys=fdpsub-rg2",
        });
        qos_add_test("fdp-rg2-gc-ii", "femu", femu_test_fdp_rg_gc,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg2_ii,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,subsys=fdpsub-rg2-ii",
        });
        qos_add_test("fdp-rg2-buffer", "femu", femu_test_fdp_rg_buffer,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,lba_index=3,gc_thres_pcent=100,"
                "gc_thres_pcent_high=100,buffer_size=8,vwc=1,"
                "subsys=fdpsub-rg2",
        });
        qos_add_test("fdp-rg2-format-mode", "femu",
                     femu_test_fdp_rg_format_mode, &(QOSGraphTestOptions) {
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=2,namespace_modes=bbssd,"
                "secsz=512,secs_per_pg=8,pgs_per_blk=4,blks_per_pl=64,"
                "pls_per_lun=1,luns_per_ch=2,nchs=2,lba_index=3,"
                "subsys=fdpsub-rg2",
        });
        qos_add_test("fdp-rg4-gc", "femu", femu_test_fdp_rg_gc,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg4,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=4,"
                "nchs=2,lba_index=3,subsys=fdpsub-rg4",
        });
        /* The last group starts at a nonzero channel and LUN. */
        qos_add_test("fdp-rg4-gc-cb", "femu", femu_test_fdp_rg_gc,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&rg4,
            .edge.extra_device_opts =
                "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=4,"
                "nchs=2,lba_index=3,gc_copyback=on,subsys=fdpsub-rg4",
        });
    }
    qos_add_test("fdp-invalid-pid", "femu", femu_test_fdp_invalid_pid,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    qos_add_test("fdp-invalid-pid-nossd", "femu", femu_test_fdp_invalid_pid,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=2,femu_mode=2,subsys=fdpsub",
    });
    qos_add_test("fdp-unprogrammed", "femu", femu_test_fdp_unprogrammed,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "oncs=0xe,subsys=fdpsub",
    });
    qos_add_test("fdp-runs-block", "femu", femu_test_fdp_runs_block,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=2,femu_mode=2,subsys=fdpsub-tiny",
    });
    qos_add_test("fdp-nossd-counts", "femu", femu_test_fdp_nossd_counts,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=2,femu_mode=2,oncs=0x10e,subsys=fdpsub-runs",
    });
    qos_add_test("fdp-replace-full", "femu", femu_test_fdp_replace_full,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=fdp-full,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_thres_pcent=100,gc_thres_pcent_high=100,subsys=fdpsub",
    });
    qos_add_test("fdp-ns-replace", "femu", femu_test_fdp_ns_replace,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=fdpns-r,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,namespaces=2,namespace_phls=0:1,,1:2",
    });
    /* forced only with no unit free, so a frontier can be dropped */
    qos_add_test("fdp-gc-recover", "femu", femu_test_fdp_gc_recover,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=24,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_thres_pcent=100,gc_thres_pcent_high=100,subsys=fdpsub"
    });
    qos_add_test("fdp-gc-recover-ii", "femu", femu_test_fdp_gc_recover,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=23,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_thres_pcent=100,gc_thres_pcent_high=100,subsys=fdpsub-ii",
        .arg = (void *)1,
    });
    qos_add_test("flush-without-vwc", "femu", femu_test_flush_without_vwc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2,vwc=0,"
            "buffer_size=16"
    });
    /* plug, use and unplug each mode; the process must not grow */
    qos_add_test("lifecycle-nossd", "femu", femu_test_lifecycle,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"io,\"femu_mode\":2" });
    qos_add_test("lifecycle-bbssd", "femu", femu_test_lifecycle,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"io,\"femu_mode\":1" });
    qos_add_test("lifecycle-zns", "femu", femu_test_lifecycle,
                 &(QOSGraphTestOptions) { .arg = (void *)"\"femu_mode\":3" });
    qos_add_test("lifecycle-kv", "femu", femu_test_lifecycle,
                 &(QOSGraphTestOptions) { .arg = (void *)"\"femu_mode\":5" });
    qos_add_test("lifecycle-csd", "femu", femu_test_lifecycle,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"\"femu_mode\":4,\"fdm_size\":64" });
    qos_add_test("lifecycle-ocssd", "femu", femu_test_lifecycle,
                 &(QOSGraphTestOptions) { .arg = (void *)"\"femu_mode\":0" });
    qos_add_test("lifecycle-ocssd12", "femu", femu_test_lifecycle,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"\"femu_mode\":0,\"lver\":1" });
    qos_add_test("gc-seed-d-choice", "femu", femu_test_gc_seed,
                 &(QOSGraphTestOptions) { .arg = (void *)"d-choice" });
    qos_add_test("gc-seed-random", "femu", femu_test_gc_seed,
                 &(QOSGraphTestOptions) { .arg = (void *)"random" });
    qos_add_test("gc-seed-fifo", "femu", femu_test_gc_seed,
                 &(QOSGraphTestOptions) { .arg = (void *)"fifo" });
    qos_add_test("media-counters", "femu", femu_test_media_counters,
                 &(QOSGraphTestOptions) {
        /*
         * A black-box device, because the counters come from its FTL. The
         * default no-SSD device has none and would report zeroes forever.
         */
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4"
    });
    qos_add_test("fdp-write-zeroes", "femu", femu_test_fdp_write_zeroes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,lba_index=3,"
            "oncs=0xc,subsys=fdpsub",
    });
    qos_add_test("fdp-ruh-update", "femu", femu_test_fdp_ruh_update,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,lba_index=3,"
            "subsys=fdpsub",
    });
    qos_add_test("fdp-csd-ruh-update", "femu", femu_test_fdp_csd_ruh_update,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=4,fdm_size=1"
    });
    qos_add_test("fdp-csd-ruh-update-buffer", "femu",
                 femu_test_fdp_csd_ruh_update, &(QOSGraphTestOptions) {
        .arg = (void *)"buffer",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=4,fdm_size=1,buffer_size=16"
    });
    qos_add_test("fdp-ruh-update-reserve", "femu",
                 femu_test_fdp_ruh_update_reserve, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_thres_pcent=99,gc_thres_pcent_high=99,subsys=fdpsub",
    });
    qos_add_test("fdp-ruh-update-moved", "femu",
                 femu_test_fdp_ruh_update_moved, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_thres_pcent=99,gc_thres_pcent_high=99,subsys=fdpsub-ii",
    });
    qos_add_test("fdp-ruh-update-none", "femu", femu_test_fdp_ruh_update_none,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_thres_pcent=100,gc_thres_pcent_high=100,subsys=fdpsub"
    });
    qos_add_test("fdp-ruh-update-full", "femu", femu_test_fdp_ruh_update_full,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,lba_index=3,"
            "gc_thres_pcent=100,gc_thres_pcent_high=100,subsys=fdpsub",
    });
    qos_add_test("fdp-cb-unwritten-age", "femu",
                 femu_test_fdp_cb_unwritten_age, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_strategy=1,subsys=fdpsub",
    });
    qos_add_test("fdp-cb-utilization", "femu", femu_test_fdp_cb_utilization,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_strategy=1,subsys=fdpsub",
    });
    qos_add_test("fdp-policy-fifo", "femu", femu_test_fdp_policy_pick,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fifo 14",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_policy=fifo,subsys=fdpsub",
    });
    qos_add_test("fdp-policy-fifo-greedy", "femu", femu_test_fdp_policy_pick,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fifo 4",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_policy=greedy,subsys=fdpsub",
    });
    qos_add_test("fdp-policy-cb", "femu", femu_test_fdp_policy_pick,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cb 8",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_policy=cost-benefit,subsys=fdpsub",
    });
    qos_add_test("fdp-policy-cb-strategy", "femu", femu_test_fdp_policy_pick,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cb 8",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_strategy=1,subsys=fdpsub",
    });
    qos_add_test("fdp-policy-cb-greedy", "femu", femu_test_fdp_policy_pick,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cb 6",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_strategy=0,subsys=fdpsub",
    });
    qos_add_test("fdp-policy-fifo-empty", "femu", femu_test_fdp_policy_pick,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"empty 0",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,gc_policy=fifo,subsys=fdpsub",
    });
    qos_add_test("fdp-policy-fifo-csd", "femu", femu_test_fdp_policy_pick,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fifo 14",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=4,fdm_size=1,gc_policy=fifo,subsys=fdpsub",
    });
    qos_add_test("dftl-ready", "femu", femu_test_dftl_ready,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,mapping=dftl,x-cmt-slots=1"
    });
    qos_add_test("dftl-batch", "femu", femu_test_dftl_batch,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=tp,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,mapping=dftl,x-cmt-slots=1"
    });
    qos_add_test("dftl-batch-csd", "femu", femu_test_dftl_batch,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"csd",
        .edge.extra_device_opts =
            "id=tp,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=4,fdm_size=1,mapping=dftl,x-cmt-slots=1"
    });
    qos_add_test("shutdown-abrupt", "femu", femu_test_shutdown_abrupt,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on"
    });
    qos_add_test("shutdown-sysreset", "femu", femu_test_shutdown_sysreset,
                 NULL);
    qos_add_test("shutdown-delay", "femu", femu_test_shutdown_delay,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=sd,femu_mode=1,devsz_mb=16,shutdown_ms=200",
    });
    qos_add_test("shutdown-bad", "femu", femu_test_shutdown_bad,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=sd0,femu_mode=1,devsz_mb=16",
    });
    qos_add_test("power-fua-place-fail", "femu", femu_test_power_fua_place_fail,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on"
    });
    qos_add_test("dftl-power", "femu", femu_test_dftl_power,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,mapping=dftl,x-cmt-slots=1,buffer_size=16,vwc=1,"
            "power_loss=on"
    });
    {
        /* translation pages under each media action */
        static const char *const media[][2] = {
            { "reads", "read_reclaim_limit=20" },
            { "open", "pd_open_read_limit=20" },
            { "publish", "read_reclaim_limit=4" },
            { "age", "retention_limit_sec=1" },
            { "pad", "pd_open_close_sec=1" },
        };

        for (int i = 0; i < ARRAY_SIZE(media); i++) {
            g_autofree char *name = g_strdup_printf("dftl-media-%s",
                                                    media[i][0]);

            qos_add_test(name, "femu", femu_test_dftl_media,
                         &(QOSGraphTestOptions) {
                .arg = (void *)media[i][0],
                .edge.extra_device_opts = g_strdup_printf(
                    "id=tp,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
                    "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
                    "femu_mode=1,mapping=dftl,x-cmt-slots=1,%s",
                    media[i][1]),
            });
        }
    }
    qos_add_test("dftl-wl", "femu", femu_test_dftl_wl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=tp,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=560,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "femu_mode=1,mapping=dftl,x-cmt-slots=1,wl_spread=4"
    });
    qos_add_test("dftl-capacity", "femu", femu_test_dftl_capacity, NULL);
    qos_add_test("dftl-tp-min", "femu", femu_test_dftl_tp_min,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=tp,devsz_mb=9,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=78,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,mapping=dftl,x-cmt-slots=1"
    });
    /* forced collection only at the 2 lines dftl keeps at least */
    qos_add_test("dftl-tp-min-tight", "femu", femu_test_dftl_tp_min,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=tp,devsz_mb=9,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=77,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,mapping=dftl,x-cmt-slots=1,gc_thres_pcent=99,"
            "gc_thres_pcent_high=100"
    });
    /* 512-byte pages, 4-page lines and 5 free lines after a fill */
    qos_add_test("dftl-tp-reserve", "femu", femu_test_dftl_tp_reserve,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=tp,devsz_mb=2,secsz=512,secs_per_pg=1,pgs_per_blk=2,"
            "blks_per_pl=1046,pls_per_lun=1,luns_per_ch=2,nchs=1,"
            "femu_mode=1,mapping=dftl,x-cmt-slots=1,gc_thres_pcent=100,"
            "gc_thres_pcent_high=100"
    });
    {
        /* the TP pages of mapping=dftl through each way collection runs */
        static const char *const tp_var[][2] = {
            { "dftl-tp", "femu_mode=1" },
            { "dftl-tp-copyback", "femu_mode=1,gc_copyback=on" },
            { "dftl-tp-pace", "femu_mode=1,gc_pace=on" },
            { "dftl-tp-hot-cold", "femu_mode=1,hot_cold_sep=on" },
            { "dftl-tp-buffer", "femu_mode=1,buffer_size=64" },
            { "dftl-tp-csd", "femu_mode=4,fdm_size=1" },
        };

        for (int i = 0; i < ARRAY_SIZE(tp_var); i++) {
            qos_add_test(tp_var[i][0], "femu", femu_test_dftl_tp,
                         &(QOSGraphTestOptions) {
                .arg = (void *)(!i ? "exact" :
                                g_str_has_prefix(tp_var[i][1], "femu_mode=4") ?
                                "csd" : "loose"),
                .edge.extra_device_opts = g_strdup_printf(
                    "id=tp,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
                    "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
                    "mapping=dftl,x-cmt-slots=1,%s", tp_var[i][1]),
            });
        }
    }
    /* the media charge of each TP read and program (T3.0) */
    qos_add_test("dftl-tp-charge", "femu", femu_test_dftl_tp_charge,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"slot",
        .edge.extra_device_opts =
            "id=tp,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "mapping=dftl,x-cmt-slots=1,femu_mode=1",
    });
    /* the control: the default cache holds all 4 TPs */
    qos_add_test("dftl-tp-charge-cached", "femu", femu_test_dftl_tp_charge,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cached",
        .edge.extra_device_opts =
            "id=tp,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "mapping=dftl,femu_mode=1",
    });
    qos_add_test("dftl-tp-gc-fw", "femu", femu_test_dftl_tp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fw",
        .edge.extra_device_opts =
            "id=tp,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "mapping=dftl,x-cmt-slots=1,femu_mode=1,fw_gc_page_ns=1000",
    });
    qos_add_test("fdp-dftl", "femu", femu_test_fdp_dftl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"dftl",
        .edge.extra_device_opts =
            "devsz_mb=11,secsz=512,secs_per_pg=8,pgs_per_blk=32,"
            "blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,mapping=dftl,subsys=fdpsub"
    });
    qos_add_test("fdp-dftl-page", "femu", femu_test_fdp_dftl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"page",
        .edge.extra_device_opts =
            "devsz_mb=11,secsz=512,secs_per_pg=8,pgs_per_blk=32,"
            "blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,subsys=fdpsub"
    });
    qos_add_test("fdp-dftl-csd", "femu", femu_test_fdp_dftl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"dftl",
        .edge.extra_device_opts =
            "devsz_mb=11,secsz=512,secs_per_pg=8,pgs_per_blk=32,"
            "blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=4,fdm_size=1,mapping=dftl,subsys=fdpsub"
    });
    qos_add_test("fdp-policy-refused", "femu", femu_test_fdp_policy_refused,
                 NULL);
    qos_add_test("fdp-policy-fifo-background", "femu",
                 femu_test_fdp_fifo_background, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_policy=fifo,subsys=fdpsub",
    });
    qos_add_test("fdp-cb-background", "femu", femu_test_fdp_cb_background,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_strategy=1,subsys=fdpsub",
    });
    qos_add_test("fdp-buffer-isolation", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"isolation",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128"
    });
    qos_add_test("fdp-buffer-isolation-csd", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"isolation-csd",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=4,fdm_size=1,buffer_size=128"
    });
    qos_add_test("fdp-buffer-rehandle", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rehandle",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128"
    });
    qos_add_test("fdp-buffer-dealloc", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"dealloc",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128"
    });
    qos_add_test("fdp-buffer-partial", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"partial",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128"
    });
    qos_add_test("fdp-buffer-fua", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fua",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128"
    });
    qos_add_test("fdp-buffer-vwc", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"vwc",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128,vwc=1"
    });
    qos_add_test("fdp-buffer-update", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"update",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128"
    });
    qos_add_test("fdp-buffer-update-suspend", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"update-suspend",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128,pe_suspend=1"
    });
    qos_add_test("fdp-buffer-full", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"full",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=16"
    });
    qos_add_test("fdp-buffer-copy", "femu", femu_test_fdp_buffer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"copy",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,femu_mode=1,buffer_size=128,oncs=0x104"
    });
    qos_add_test("fdp-refresh-reads", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"reads",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,read_reclaim_limit=8"
    });
    qos_add_test("fdp-refresh-age", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"age",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,retention_limit_sec=100,age_scale=1000000"
    });
    qos_add_test("fdp-refresh-open", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"open",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,read_reclaim_limit=8"
    });
    qos_add_test("fdp-refresh-copyback", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"copyback",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,read_reclaim_limit=8,gc_copyback=on"
    });
    qos_add_test("fdp-refresh-off", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub"
    });
    qos_add_test("fdp-refresh-victim", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"victim",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,read_reclaim_limit=8"
    });
    qos_add_test("fdp-refresh-victim-cb", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"victim",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,read_reclaim_limit=8,gc_strategy=1"
    });
    qos_add_test("fdp-refresh-victim-ruh", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"victim",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,read_reclaim_limit=8,gc_strategy=4"
    });
    qos_add_test("fdp-refresh-gcqueue", "femu", femu_test_fdp_refresh,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gcqueue",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=2,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,read_reclaim_limit=8,gc_copyback=on,gc_thres_pcent=10,gc_thres_pcent_high=40"
    });
    qos_add_test("fdp-copyback-pi-off", "femu", femu_test_fdp_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pi-off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "pg_xfer_lat=2000000,subsys=fdpsub"
    });
    qos_add_test("fdp-copyback-pi-on", "femu", femu_test_fdp_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pi-on",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "pg_xfer_lat=2000000,subsys=fdpsub,gc_copyback=on,io_stages=on"
    });
    qos_add_test("fdp-copyback-ii-off", "femu", femu_test_fdp_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"ii-off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "pg_xfer_lat=2000000,subsys=fdpsub-ii"
    });
    qos_add_test("fdp-copyback-ii-on", "femu", femu_test_fdp_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"ii-on",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "pg_xfer_lat=2000000,subsys=fdpsub-ii,gc_copyback=on,io_stages=on"
    });
    qos_add_test("fdp-events-gc-pi", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-pi",
        .edge.extra_device_opts =
            "id=fdpev-gc-pi,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub"
    });
    qos_add_test("fdp-events-gc-ii", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    qos_add_test("fdp-events-gc-ii-cb", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-cb",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-cb,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii,gc_copyback=on"
    });
    qos_add_test("fdp-events-gc-ii-4k", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-4k",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-4k,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii,lba_index=3"
    });
    qos_add_test("fdp-events-gc-ii-part", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-part",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-part,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    /*
     * The same with a 16-page write buffer: the partial pages wait in the
     * buffer, and the blocks they cover reach the event through write-back.
     */
    qos_add_test("fdp-events-gc-ii-part-buffer", "femu",
                 femu_test_fdp_move_events, &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-part",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-part,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii,buffer_size=16"
    });
    qos_add_test("fdp-events-gc-ii-mix-buffer", "femu",
                 femu_test_fdp_move_events, &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-mix",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-mix,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii,buffer_size=16"
    });
    qos_add_test("fdp-events-gc-ii-fua-buffer", "femu",
                 femu_test_fdp_move_events, &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-fua",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-fua,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii,buffer_size=16"
    });
    qos_add_test("fdp-events-gc-ii-redo-buffer", "femu",
                 femu_test_fdp_move_events, &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-redo",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-redo,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii,buffer_size=16"
    });
    qos_add_test("fdp-events-gc-ii-dsm", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-dsm",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-dsm,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    qos_add_test("fdp-events-gc-ii-dsm-buffer", "femu",
                 femu_test_fdp_move_events, &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-dsm",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-dsm,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii,buffer_size=16"
    });
    qos_add_test("fdp-events-gc-ii-rot", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-rot",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-rot,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    qos_add_test("fdp-events-gc-ii-mask", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-mask",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-mask,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    qos_add_test("fdp-events-gc-ii-no80", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-no80",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-no80,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    qos_add_test("fdp-events-gc-ii-no81", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-no81",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-no81,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    qos_add_test("fdp-events-gc-ii-other", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-other",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-other,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    qos_add_test("fdp-events-gc-ii-empty", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-ii-empty",
        .edge.extra_device_opts =
            "id=fdpev-gc-ii-empty,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=50,gc_thres_pcent_high=94,"
            "subsys=fdpsub-ii"
    });
    qos_add_test("fdp-events-rf-pi", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rf-pi",
        .edge.extra_device_opts =
            "id=fdpev-rf-pi,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub,read_reclaim_limit=8"
    });
    qos_add_test("fdp-events-rf-ii-part", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rf-ii-part",
        .edge.extra_device_opts =
            "id=fdpev-rf-ii-part,devsz_mb=11,femu_mode=1,secsz=512,"
            "secs_per_pg=8,pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,"
            "luns_per_ch=2,nchs=2,subsys=fdpsub-ii,read_reclaim_limit=8"
    });
    qos_add_test("fdp-events-rf-ii", "femu", femu_test_fdp_move_events,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rf-ii",
        .edge.extra_device_opts =
            "id=fdpev-rf-ii,devsz_mb=11,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=fdpsub-ii,read_reclaim_limit=8"
    });
    qos_add_test("fdp-background-gc", "femu", femu_test_fdp_background_gc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "gc_thres_pcent=1,gc_thres_pcent_high=100,subsys=fdpsub",
    });
    qos_add_test("sgl", "femu", femu_test_sgl, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "sgl=on"
    });
    qos_add_test("wide-lba-4k", "femu", femu_test_wide_lba,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,lba_index=3",
        .arg = &femu_wide_4k,
    });
    qos_add_test("wide-lba-8k", "femu", femu_test_wide_lba,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,lba_index=4",
        .arg = &femu_wide_8k,
    });
    qos_add_test("wide-lba-fdp", "femu", femu_test_wide_lba,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,lba_index=3,"
            "subsys=fdpsub",
        .arg = &femu_wide_fdp,
    });
    qos_add_test("ns-mgmt-commands", "femu", femu_test_ns_mgmt_commands,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on"
    });
    qos_add_test("ns-mgmt-notices", "femu", femu_test_ns_mgmt_notices,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on"
    });
    qos_add_test("ns-mgmt-overflow", "femu", femu_test_ns_mgmt_overflow,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,ns_mgmt=on"
    });
    qos_add_test("ns-mgmt-format-detached", "femu",
                 femu_test_ns_mgmt_format_detached, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on,oacs=0x2"
    });
    qos_add_test("ns-mgmt-delete-unallocated", "femu",
                 femu_test_ns_mgmt_unallocated, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on"
    });
    qos_add_test("ns-mgmt-attach-unallocated", "femu",
                 femu_test_ns_mgmt_unallocated, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on",
        .arg = GUINT_TO_POINTER(1),
    });
    qos_add_test("ns-mgmt-validation", "femu", femu_test_ns_mgmt_validation,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on"
    });
    qos_add_test("ns-shared-subsys-release", "femu",
                 femu_test_shared_subsys_release, &(QOSGraphTestOptions) {
        .before = femu_shared_before,
    });
    qos_add_test("ns-shared-features", "femu", femu_test_shared_features,
                 &(QOSGraphTestOptions) { .before = femu_shared_before });
    qos_add_test("ns-shared-sanitize", "femu", femu_test_shared_sanitize,
                 &(QOSGraphTestOptions) { .before = femu_shared_before });
    qos_add_test("ns-shared-admin", "femu", femu_test_shared_admin,
                 &(QOSGraphTestOptions) { .before = femu_shared_before });
    qos_add_test("ns-shared-private", "femu", femu_test_shared_private,
                 &(QOSGraphTestOptions) { .before = femu_shared_before });
    qos_add_test("ns-shared-remove-nossd", "femu", femu_test_shared_remove,
                 &(QOSGraphTestOptions) {
        .before = femu_shared_before, .arg = GINT_TO_POINTER(2),
    });
    qos_add_test("ns-shared-remove-bbssd", "femu", femu_test_shared_remove,
                 &(QOSGraphTestOptions) {
        .before = femu_shared_before, .arg = GINT_TO_POINTER(1),
    });
    qos_add_test("ns-shared-retire-nossd", "femu", femu_test_shared_retire,
                 &(QOSGraphTestOptions) {
        .before = femu_shared_before, .arg = GINT_TO_POINTER(2),
    });
    qos_add_test("ns-shared-retire-bbssd", "femu", femu_test_shared_retire,
                 &(QOSGraphTestOptions) {
        .before = femu_shared_before, .arg = GINT_TO_POINTER(1),
    });
    qos_add_test("ns-shared-discovery", "femu", femu_test_shared_discovery,
                 &(QOSGraphTestOptions) { .before = femu_shared_before });
    qos_add_test("ns-shared-lifecycle", "femu", femu_test_shared_lifecycle,
                 &(QOSGraphTestOptions) { .before = femu_shared_before });
    qos_add_test("kv-model-shared", "femu", femu_test_kv_model_shared,
                 &(QOSGraphTestOptions) { .before = femu_shared_before });
    qos_add_test("gc-erase-order-shared", "femu",
                 femu_test_gc_erase_order_shared,
                 &(QOSGraphTestOptions) { .before = femu_shared_before });
    qos_add_test("ns-mgmt-subsys", "femu", femu_test_ns_mgmt_subsys,
                 &(QOSGraphTestOptions) {
        .before = femu_ns_subsys_before,
    });
    qos_add_test("ns-mgmt-common-dpc", "femu", femu_test_ns_mgmt_common_dpc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on,pi=on,meta=8,mc=3"
    });
    qos_add_test("ns-mgmt-identify-csi-common", "femu",
                 femu_test_ns_mgmt_identify_csi_common,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on"
    });
    qos_add_test("ns-mgmt-identify", "femu", femu_test_ns_mgmt_identify,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on"
    });
    qos_add_test("ns-mgmt-default", "femu", femu_test_ns_mgmt_default,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test"
    });
    qos_add_test("namespace-copy-detached", "femu",
                 femu_test_namespace_copy_source, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on,namespaces=2,oncs=0x100",
        .arg = (void *)1,
    });
    qos_add_test("namespace-copy-high", "femu",
                 femu_test_namespace_copy_source, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on,namespaces=2,oncs=0x100"
    });
    qos_add_test("namespace-large", "femu", femu_test_namespace_large,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,lba_index=0"
    });
    qos_add_test("namespace-mixed-identity", "femu",
                 femu_test_namespace_mixed_identity, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "namespaces=2,namespace_modes=nossd,,csd,fdm_size=16,"
            "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,"
            "pls_per_lun=1,luns_per_ch=4,nchs=4",
        .arg = (void *)&femu_id_nossd,
    });
    qos_add_test("namespace-mixed-identity-bbssd", "femu",
                 femu_test_namespace_mixed_identity, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,namespaces=2,namespace_modes=bbssd,,nossd,"
            "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,"
            "pls_per_lun=1,luns_per_ch=4,nchs=4",
        .arg = (void *)&femu_id_bbssd,
    });
    qos_add_test("namespace-mixed-identity-kv", "femu",
                 femu_test_namespace_mixed_identity, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=5,namespaces=2,namespace_modes=bbssd,,kvssd,"
            "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,"
            "pls_per_lun=1,luns_per_ch=4,nchs=4",
        .arg = (void *)&femu_id_kvssd,
    });
    qos_add_test("kv-base-spread", "femu", femu_test_kv_base_spread,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8,pg_rd_lat=25000000"
    });
    qos_add_test("kv-gc-idle", "femu", femu_test_kv_gc_victim,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"idle",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=10000,pg_rd_lat=1000,blk_er_lat=1000,"
            "kv_gc_idle_ms=100"
    });
    qos_add_test("kv-gc-victim", "femu", femu_test_kv_gc_victim,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=2000000,pg_rd_lat=1000,blk_er_lat=1000"
    });
    qos_add_test("kv-hash-backshift", "femu", femu_test_kv_hash_backshift,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            "kv_max_keys=965"
    });
    qos_add_test("kv-hash-backshift-off", "femu", femu_test_kv_hash_backshift,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=96,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,kv_pack=off,"
            "kv_max_keys=965"
    });
    qos_add_test("kv-css-nvm", "femu", femu_test_kv_css,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=16,femu_mode=5"
    });
    qos_add_test("kv-css-all", "femu", femu_test_kv_css,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=16,femu_mode=5",
        .arg = (void *)1,
    });
    qos_add_test("oc-set-latency", "femu", femu_test_oc_set_latency,
                 &(QOSGraphTestOptions) {
        /* the oc20-vector-io geometry, eight backed chunks per unit */
        .edge.extra_device_opts =
            "devsz_mb=1024,femu_mode=0,lver=2,lnum_ch=3,lnum_lun=5,"
            "lsecs_per_pg=4,lpgs_per_blk=256,learly_reset=1",
        .arg = (void *)1,
    });
    qos_add_test("oc-set-latency-refused", "femu", femu_test_oc_set_latency,
                 NULL);
    qos_add_test("oc20-page-types-off", "femu", femu_test_oc20_page_types,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1024,femu_mode=0,lver=2,lnum_ch=3,lnum_lun=5,"
            "lsecs_per_pg=4,lpgs_per_blk=256,learly_reset=1",
    });
    qos_add_test("oc20-page-types-refused", "femu",
                 femu_test_oc20_page_types_refused, NULL);
    qos_add_test("kv-model-off", "femu", femu_test_kv_model,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=512,femu_mode=5,kv_timing=media,"
            "kv_model_coeffs=" KV_MODEL_TEST_OPT,
    });
    qos_add_test("kv-model-on", "femu", femu_test_kv_model,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=512,femu_mode=5,kv_timing=model,"
            "kv_model_coeffs=" KV_MODEL_TEST_OPT,
        .arg = (void *)1,
    });
    qos_add_test("kv-model-refused", "femu", femu_test_kv_model_refused,
                 NULL);
    qos_add_test("kv-lsm-paced-many-keys", "femu", femu_test_kv_lsm_many_keys,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8," FEMU_LSM_KNOBS "kv_lsm_paced=on,kv_lsm_pinned_levels=1"
    });
    qos_add_test("kv-lsm-many-keys", "femu", femu_test_kv_lsm_many_keys,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8," FEMU_LSM_KNOBS "kv_lsm_pinned_levels=1"
    });
    qos_add_test("kv-lsm-list-order", "femu", femu_test_kv_lsm_list_order,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8," FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0"
    });
    /* one value a page: the counts and times below are of value pages */
    qos_add_test("kv-lsm-probe-time", "femu", femu_test_kv_lsm_probe_time,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8,pg_rd_lat=100000000,pg_wr_lat=100000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0,kv_pack=off"
    });
    /* one value a page: the counts and times below are of value pages */
    qos_add_test("kv-lsm-background", "femu", femu_test_kv_lsm_background,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=200000000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0,kv_pack=off"
    });
    qos_add_test("kv-lsm-paced-idle", "femu", femu_test_kv_lsm_idle,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8," FEMU_LSM_KNOBS "kv_lsm_paced=on,kv_gc_idle_ms=10"
    });
    qos_add_test("kv-lsm-query", "femu", femu_test_kv_lsm_query,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8," FEMU_LSM_KNOBS "kv_lsm_pinned_levels=1",
        .arg = (void *)1,
    });
    qos_add_test("kv-lsm-query-hash", "femu", femu_test_kv_lsm_query,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8,kv_index=hash"
    });
    qos_add_test("kv-lsm-refused", "femu", femu_test_kv_lsm_refused, NULL);
    qos_add_test("kv-keys-small", "femu", femu_test_kv_keys_small,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=2,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000"
    });
    qos_add_test("kv-mnk-pcent", "femu", femu_test_kv_mnk_auto,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(29 * 124),
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=29"
    });
    qos_add_test("kv-mnk-top", "femu", femu_test_kv_mnk_auto,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(4194303),
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=256,blks_per_pl=64,pls_per_lun=1,luns_per_ch=4,"
            "nchs=4"
    });
    qos_add_test("kv-mnk-off", "femu", femu_test_kv_mnk_auto,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1023),
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,kv_pack=off"
    });
    qos_add_test("kv-keys-limit", "femu", femu_test_kv_keys_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=64,blks_per_pl=128,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            "kv_max_keys=3000"
    });
    qos_add_test("kv-keys-limit-off", "femu", femu_test_kv_keys_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=64,blks_per_pl=128,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            "kv_max_keys=3000,kv_pack=off"
    });
    /* 1 MiB of value space: the LSM table starts at 1024 slots and grows */
    qos_add_test("kv-keys-limit-lsm", "femu", femu_test_kv_keys_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=64,blks_per_pl=128,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            "kv_max_keys=3000,kv_index=lsm"
    });
    /* one value a page: the counts and times below are of value pages */
    qos_add_test("kv-lsm-gc", "femu", femu_test_kv_lsm_gc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0,kv_pack=off"
    });
    /* one value a page: the counts and times below are of value pages */
    qos_add_test("kv-lsm-gc-mp", "femu", femu_test_kv_lsm_gc,
                 &(QOSGraphTestOptions) {
        /* two planes, the same 1024 pages; values of two pages */
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=32,pls_per_lun=2,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0,kv_pack=off",
        .arg = (void *)1,
    });
    qos_add_test("kv-lsm-full-lines", "femu", femu_test_kv_lsm_full_lines,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=8,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=24"
    });
    qos_add_test("kv-lsm-paced-churn", "femu", femu_test_kv_lsm_churn,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=12,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_paced=on,kv_lsm_pinned_levels=0"
    });
    qos_add_test("kv-lsm-churn", "femu", femu_test_kv_lsm_churn,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=12,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0"
    });
    qos_add_test("kv-lsm-full-delete", "femu", femu_test_kv_lsm_full_delete,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=32,secs_per_pg=1,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0"
    });
    qos_add_test("kv-lsm-versions", "femu", femu_test_kv_lsm_versions,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=72,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0"
    });
    /* own device lines: qos reuses a QEMU whose line matches */
    qos_add_test("kv-lsm-stale", "femu", femu_test_kv_lsm_stale,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=88,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8," FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0"
    });
}
