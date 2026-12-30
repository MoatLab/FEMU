/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-reg.h"

void femu_register_tests_modes(void)
{
    /* one value a page: the counts and times below are of value pages */
    qos_add_test("kv-lsm-meta-flash", "femu", femu_test_kv_lsm_meta_flash,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=96,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8," FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0,kv_pack=off"
    });
    qos_add_test("kv-lsm-delete-ednek", "femu", femu_test_kv_lsm_delete_ednek,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8," FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0"
    });
    qos_add_test("kv-pack-pages", "femu", femu_test_kv_pack_pages,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000",
        .arg = (void *)1,
    });
    qos_add_test("kv-pack-off", "femu", femu_test_kv_pack_pages,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            "kv_pack=off"
    });
    qos_add_test("kv-pack-overwrite", "femu", femu_test_kv_pack_overwrite,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000",
        .arg = (void *)1,
    });
    qos_add_test("kv-pack-overwrite-off", "femu",
                 femu_test_kv_pack_overwrite, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            "kv_pack=off"
    });
    qos_add_test("kv-pack-flush", "femu", femu_test_kv_pack_flush,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,vwc=1"
    });
    qos_add_test("kv-pack-flush-wait", "femu", femu_test_kv_pack_flush_wait,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=2,pg_wr_lat=200000000,pg_rd_lat=1000,blk_er_lat=1000,"
            "vwc=1"
    });
    qos_add_test("kv-pack-query", "femu", femu_test_kv_pack_query,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,vwc=1",
        .arg = (void *)1,
    });
    qos_add_test("kv-pack-query-off", "femu", femu_test_kv_pack_query,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=16,femu_mode=5,kv_pack=off"
    });
    qos_add_test("kv-pack-lsm-stale", "femu", femu_test_kv_pack_lsm_stale,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=4,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0"
    });
    qos_add_test("kv-pack-read-time", "femu", femu_test_kv_pack_read_time,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=100000000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=24"
    });
    qos_add_test("kv-pack-gc", "femu", femu_test_kv_pack_gc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=48,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000"
    });
    qos_add_test("kv-pack-gc-lsm", "femu", femu_test_kv_pack_gc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=48,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_wr_lat=1000,pg_rd_lat=1000,blk_er_lat=1000,"
            FEMU_LSM_KNOBS "kv_lsm_pinned_levels=0",
        .arg = (void *)1,
    });
    qos_add_test("oc20-channel-timing", "femu", femu_test_oc20_channel,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=256,femu_mode=0,lver=2,lnum_ch=2,lnum_lun=2,"
            "lsecs_per_pg=4,lpgs_per_blk=256,oc20_channel_timing=on",
    });
    qos_add_test("oc20-page-types-on", "femu", femu_test_oc20_page_types,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1024,femu_mode=0,lver=2,lnum_ch=3,lnum_lun=5,"
            "lsecs_per_pg=4,lpgs_per_blk=256,learly_reset=1,"
            "oc20_page_types=on",
        .arg = (void *)1,
    });
    qos_add_test("namespace-sizes-rounding", "femu",
                 femu_test_namespace_sizes_rounding, NULL);
    qos_add_test("fdp-csd-knobs", "femu", femu_test_fdp_csd_knobs, NULL);
    qos_add_test("fdp-knobs-refused", "femu", femu_test_fdp_knobs_refused,
                 NULL);
    qos_add_test("fdp-csd-runs", "femu", femu_test_fdp_csd_runs,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=4,fdm_size=16,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,"
            "nchs=4,subsys=fdpsub"
    });
    qos_add_test("namespace-kv-byte-capacity", "femu",
                 femu_test_namespace_kv_byte_capacity, NULL);
    qos_add_test("namespace-empty-slice", "femu",
                 femu_test_namespace_empty_slice, NULL);
    qos_add_test("namespace-partial-failure-naming", "femu",
                 femu_test_namespace_failure_naming, &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
    });
    qos_add_test("namespace-early-failure-naming", "femu",
                 femu_test_namespace_failure_naming, NULL);
    qos_add_test("namespace-failed-identity", "femu",
                 femu_test_namespace_failed_identity, NULL);
    qos_add_test("namespace-sanitize-bounds", "femu",
                 femu_test_namespace_sanitize_bounds, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=ns-test,namespaces=2,namespace_sizes=1M,,1M"
    });
    qos_add_test("namespace-sanitize-pool", "femu",
                 femu_test_namespace_sanitize_bounds, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=ns-test,namespaces=2,namespace_sizes=1M,,1M,ns_mgmt=on",
        .arg = (void *)1,
    });
    qos_add_test("namespace-sanitize-op", "femu",
                 femu_test_namespace_sanitize_bounds, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=ns-test,femu_mode=1,op_pcent=20,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4"
    });
    qos_add_test("namespace-sanitize-free", "femu",
                 femu_test_namespace_sanitize_free, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,ns_mgmt=on,namespaces=2"
    });
    qos_add_test("namespace-lifecycle", "femu", femu_test_namespace_lifecycle,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,ns_mgmt=on,namespaces=2,oacs=0x2"
    });
    qos_add_test("namespace-capacity", "femu", femu_test_namespace_capacity,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,ns_mgmt=on,namespaces=2,oacs=0x2"
    });
    qos_add_test("namespace-identity", "femu", femu_test_namespace_identity,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,ns_mgmt=on,namespaces=2"
    });
    qos_add_test("namespace-allocated", "femu", femu_test_namespace_allocated,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,ns_mgmt=on,namespaces=2"
    });
    qos_add_test("namespace-sparse", "femu", femu_test_namespace_sparse,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,ns_mgmt=on,namespaces=2,oacs=0x2"
    });
    qos_add_test("invalid-nsid-reuse", "femu", femu_test_invalid_nsid_reuse,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "pcie_prop_delay_ns=2000000000"
    });
    qos_add_test("ns-retire-nossd", "femu", femu_test_ns_retire,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ns-test,namespaces=2,ns_mgmt=on"
    });
    qos_add_test("ns-retire-pollers", "femu", femu_test_ns_retire,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=ns-test,namespaces=2,ns_mgmt=on,"
            "multipoller_enabled=1"
    });
    qos_add_test("ns-retire-broadcast", "femu", femu_test_ns_retire,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=ns-test,namespaces=2,ns_mgmt=on,multipoller_enabled=1",
        .arg = GUINT_TO_POINTER(2),
    });
    qos_add_test("shared-cq", "femu", femu_test_shared_cq, NULL);
    qos_add_test("cq-full", "femu", femu_test_cq_full, NULL);
    qos_add_test("io-interrupts", "femu", femu_test_io_interrupts, NULL);
    qos_add_test("intc", "femu", femu_test_intc, NULL);
    qos_add_test("intc-msix-held", "femu", femu_test_intc_msix,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ich",
        .arg = (void *)"held",
    });
    /* SQ 1 posts to vector 130 in the second word owned by poller 2. */
    qos_add_test("intc-msix-sharded", "femu", femu_test_intc_msix,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ics,queues=130,multipoller_enabled=1,"
                                  "poller_ratio=65",
        .arg = (void *)"sharded",
    });
    qos_add_test("intc-shared-delete", "femu", femu_test_intc_shared,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=isd",
        .arg = (void *)"delete",
    });
    qos_add_test("intc-shared-ien", "femu", femu_test_intc_shared,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=isi",
        .arg = (void *)"ien",
    });
    qos_add_test("intc-msix-clear", "femu", femu_test_intc_msix,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=icc",
        .arg = (void *)"clear",
    });
    qos_add_test("intc-bbssd", "femu", femu_test_intc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64"
    });
    qos_add_test("io-stages", "femu", femu_test_io_stages,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=64,pg_rd_lat=3000000,io_stages=on",
        .arg = (void *)"3ms",
    });
    qos_add_test("ocp-die-offline", "femu", femu_test_ocp_die_offline,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"parity",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pg_rd_lat=100000000,die_parity=1,parity_xor_ns=50000000,"
            "ocp=on,inject_die=3"
    });
    qos_add_test("ocp-die-offline-noparity", "femu",
                 femu_test_ocp_die_offline, &(QOSGraphTestOptions) {
        .arg = (void *)"noparity",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "read_cache_mb=1,ocp=on,inject_die=3"
    });
    qos_add_test("rain-ro-base", "femu", femu_test_rain_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"base",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=44,gc_thres_pcent_high=78,"
            "rain_rebuild=on,rain_read_only=on"
    });
    qos_add_test("rain-ro-off", "femu", femu_test_rain_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=41,gc_thres_pcent_high=78,"
            "rain_rebuild=on"
    });
    qos_add_test("rain-ro-zero", "femu", femu_test_rain_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"zero",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=44,gc_thres_pcent_high=80,"
            "rain_rebuild=on,rain_read_only=on"
    });
    qos_add_test("rain-ro-round", "femu", femu_test_rain_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"round",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=16,blks_per_pl=263,gc_thres_pcent_high=99,"
            "rain_read_only=on"
    });
    qos_add_test("rain-ro-gc", "femu", femu_test_rain_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=2,blks_per_pl=44,gc_thres_pcent_high=100,"
            "rain_read_only=on"
    });
    qos_add_test("rain-ro-held", "femu", femu_test_rain_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"held",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=2,blks_per_pl=44,gc_thres_pcent=100,"
            "gc_thres_pcent_high=100,rain_read_only=on"
    });
    qos_add_test("rain-ro-refused", "femu", femu_test_rain_ro_refused, NULL);
    qos_add_test("rain-loss-base", "femu", femu_test_rain_loss,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"base",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=64,gc_thres_pcent_high=78,oncs=415,"
            "rain_read_only=on,rain_loss=on"
    });
    qos_add_test("rain-loss-partial", "femu", femu_test_rain_loss,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"partial",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=64,gc_thres_pcent_high=78,oncs=415,"
            "rain_read_only=on,rain_loss=on"
    });
    qos_add_test("rain-loss-wu", "femu", femu_test_rain_loss,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"wu",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=64,gc_thres_pcent_high=78,oncs=415,"
            "rain_read_only=on,rain_loss=on"
    });
    qos_add_test("rain-loss-trim", "femu", femu_test_rain_loss,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"trim",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=64,gc_thres_pcent_high=78,oncs=415,"
            "rain_read_only=on,rain_loss=on"
    });
    qos_add_test("rain-loss-copy", "femu", femu_test_rain_loss,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"copy",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=64,gc_thres_pcent_high=78,oncs=415,"
            "rain_read_only=on,rain_loss=on"
    });
    qos_add_test("rain-loss-sanitize", "femu", femu_test_rain_loss,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"sanitize",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=64,gc_thres_pcent_high=78,oncs=415,"
            "rain_read_only=on,rain_loss=on"
    });
    qos_add_test("rain-loss-hold", "femu", femu_test_rain_loss,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"hold",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=64,gc_thres_pcent_high=78,oncs=415,"
            "rain_read_only=on,rain_loss=on"
    });
    qos_add_test("rain-loss-off", "femu", femu_test_rain_loss,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "luns_per_ch=2,nchs=2,pls_per_lun=1,rain_parity=1,mdts=4,"
            "devsz_mb=1,blks_per_pl=64,gc_thres_pcent_high=78,oncs=415,"
            "rain_read_only=on"
    });
    qos_add_test("rain-loss-props", "femu", femu_test_rain_loss_props,
                 NULL);
    qos_add_test("rain-inject-base", "femu", femu_test_rain_inject,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"base",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1,ocp=on,inject_die=1"
    });
    qos_add_test("rain-inject-pending", "femu", femu_test_rain_inject,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pending",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1,ocp=on,inject_die=1"
    });
    qos_add_test("rain-inject-open", "femu", femu_test_rain_inject,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"open",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1,ocp=on,inject_die=0"
    });
    qos_add_test("rain-inject-old", "femu", femu_test_rain_inject,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"old",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1,ocp=on,inject_die=1"
    });
    qos_add_test("rain-inject-same", "femu", femu_test_rain_inject,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"same",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1,ocp=on,inject_die=1"
    });
    qos_add_test("rain-inject-trim", "femu", femu_test_rain_inject,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"trim",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1,ocp=on,inject_die=1"
    });
    qos_add_test("ocp-die-offline-off", "femu", femu_test_ocp_die_offline,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,inject_die=3"
    });
    qos_add_test("ocp-on", "femu", femu_test_ocp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,ocp=on",
        .arg = (void *)"on",
    });
    qos_add_test("fw-update", "femu", femu_test_fw_update,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=fw-test,femu_mode=1,devsz_mb=64,"
            "fw_slots=3,buffer_size=4,power_loss=on",
    });
    qos_add_test("fw-ocp", "femu", femu_test_fw_ocp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=fw-ocp,femu_mode=1,devsz_mb=64,ocp=on",
    });
    qos_add_test("ocp-hwcomp", "femu", femu_test_ocp_hwcomp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=hwc,femu_mode=1,devsz_mb=64,ocp=on",
    });
    qos_add_test("ocp-caps", "femu", femu_test_ocp_caps,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=caps,femu_mode=1,devsz_mb=64,ocp=on",
    });
    qos_add_test("thermal-throttle", "femu", femu_test_thermal_throttle,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=thr,femu_mode=1,devsz_mb=64,"
            "temperature=300,thermal_tau_ms=100,thermal_r=1,throttle=on,"
            "throttle_light_pct=150,throttle_heavy_pct=300,"
            "pg_rd_lat=50000000",
    });
    qos_add_test("thermal-ocp", "femu", femu_test_thermal_ocp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=thro,femu_mode=1,devsz_mb=64,ocp=on,"
            "temperature=300,thermal_tau_ms=100,thermal_r=1,throttle=on",
    });
    qos_add_test("ana", "femu", femu_test_ana,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=anac,ana=on,femu_mode=1,devsz_mb=64",
    });
    qos_add_test("ana-off", "femu", femu_test_ana_off, NULL);
    qos_add_test("l2p-dram-on", "femu", femu_test_l2p_dram,
                 &(QOSGraphTestOptions) {
        .arg = (void *)1,
        .edge.extra_device_opts = "id=l2p-on,femu_mode=1,devsz_mb=64,"
            "l2p_dram_ns=2000000",
    });
    qos_add_test("l2p-dram-off", "femu", femu_test_l2p_dram,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=l2p-off,femu_mode=1,devsz_mb=64",
    });
    qos_add_test("power-states", "femu", femu_test_power_states,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=pwr,femu_mode=1,devsz_mb=64,"
            "power_states=on,pg_rd_lat=1000000",
    });
    qos_add_test("power-states-off", "femu", femu_test_power_states_off,
                 NULL);
    qos_add_test("power-limit", "femu", femu_test_power_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=pwr,femu_mode=1,devsz_mb=64,"
            "power_states=on,power_limit=on,ps_max_watts=15,"
            "pg_rd_lat=1000000",
    });
    qos_add_test("power-limit-apst", "femu", femu_test_power_limit_apst,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=pwr-apst,femu_mode=1,devsz_mb=64,"
            "power_states=on,power_limit=on,ps_max_watts=15",
    });
    qos_add_test("power-limit-sysreset", "femu",
                 femu_test_power_limit_sysreset, NULL);
    qos_add_test("ns-wp", "femu", femu_test_ns_wp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=nswp,femu_mode=1,devsz_mb=16,"
            "namespaces=2,oncs=0x19f,ns_wp=on",
    });
    qos_add_test("ns-wp-buffer", "femu", femu_test_ns_wp_buffer,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,ns_wp=on"
    });
    qos_add_test("ns-wp-drain", "femu", femu_test_ns_wp_drain,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=wpd,femu_mode=1,devsz_mb=16,ns_wp=on",
    });
    qos_add_test("ns-wp-streams", "femu", femu_test_ns_wp_streams,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=nswps,femu_mode=1,devsz_mb=16,"
            "streams=on,streams.max=4,namespaces=2,ns_wp=on",
    });
    qos_add_test("ns-wp-off", "femu", femu_test_ns_wp_off, NULL);
    qos_add_test("sanitize-ns", "femu", femu_test_sanitize_ns,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=sanns,femu_mode=1,devsz_mb=16,"
            "namespaces=2,sanitize_ops=on,sanitize_ns=on,sanitize_ms=200",
    });
    qos_add_test("sanitize-ns-refused", "femu", femu_test_sanitize_ns_refused,
                 NULL);
    qos_add_test("durable-at-done", "femu", femu_test_durable_at_done,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-vwc-off", "femu", femu_test_durable_vwc_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-metadata", "femu", femu_test_durable_metadata,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,oncs=0x19f,"
            "durable_at_done=on,pg_wr_lat=2000000000,meta=16,pi=on,mc=3"
    });
    qos_add_test("durable-sdc", "femu", femu_test_durable_sdc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,oncs=0x1f,"
            "sdc=on,sdc_kind=flip,durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-partial", "femu", femu_test_durable_partial,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,oncs=0x1f,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-partial2", "femu", femu_test_durable_partial2,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,oncs=0x1f,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-stall", "femu", femu_test_durable_stall,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "femu_mode=1,buffer_size=3,vwc=1,power_loss=on,"
            "durable_at_done=on,pg_wr_lat=500000000"
    });
    qos_add_test("durable-wz-copy", "femu", femu_test_durable_wz_copy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,oncs=0x11f,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-fdp-at-done", "femu", femu_test_durable_at_done,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-fdp-vwc-off", "femu", femu_test_durable_vwc_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-fdp-sdc", "femu", femu_test_durable_sdc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "oncs=0x1f,"
            "sdc=on,sdc_kind=lost,durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-fdp-partial", "femu", femu_test_durable_partial,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "oncs=0x1f,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-fdp-partial2", "femu", femu_test_durable_partial2,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "oncs=0x1f,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-fdp-stall", "femu", femu_test_durable_stall,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "subsys=fdpsub,femu_mode=1,buffer_size=3,vwc=1,power_loss=on,"
            "durable_at_done=on,pg_wr_lat=500000000"
    });
    qos_add_test("durable-fdp-wz-copy", "femu", femu_test_durable_wz_copy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "oncs=0x11f,"
            "durable_at_done=on,pg_wr_lat=2000000000"
    });
    qos_add_test("durable-refused", "femu", femu_test_durable_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "durable_at_done=on"
    });
    qos_add_test("sdc-check", "femu", femu_test_sdc,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,sdc=on,ocp=on"
    });
    qos_add_test("sdc-silent", "femu", femu_test_sdc,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,sdc=on,"
            "e2e_check=off,sdc_kind=mix,sdc_seed=7,ocp=on"
    });
    qos_add_test("awupf-fdp-commands", "femu", femu_test_fdp_atomic,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "oncs=415,awupf_lbas=16,namespaces=2,namespace_phls=0:1,,1:2"
    });
    qos_add_test("awupf-fdp-control", "femu", femu_test_awupf,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "oncs=415,awupf_lbas=0"
    });
    qos_add_test("awupf-fdp", "femu", femu_test_awupf,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=power,devsz_mb=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "oncs=415,awupf_lbas=8"
    });
    qos_add_test("awupf-control", "femu", femu_test_awupf,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=15,vwc=1,power_loss=on"
    });
    qos_add_test("awupf", "femu", femu_test_awupf,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,awupf_lbas=8"
    });
    qos_add_test("plp-keep", "femu", femu_test_plp_keep,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=0,power_loss=on,plp=on,"
            "ocp=on,pg_wr_lat=2000000000"
    });
    qos_add_test("plp-fail-rom", "femu", femu_test_plp_fail_rom,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=0,power_loss=on,plp=on,"
            "ocp=on,ocp_profile=BAABAAAAAABAB"
    });
    qos_add_test("plp-fail-wtm", "femu", femu_test_plp_fail_wtm,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,plp=on,"
            "plp_fail_mode=wtm,pg_wr_lat=2000000000"
    });
    qos_add_test("plp-fail-normal", "femu", femu_test_plp_fail_normal,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=0,power_loss=on,plp=on,"
            "plp_fail_mode=normal,plp_health=0,ocp=on,"
            "ocp_profile=BAABAAAAAABAB"
    });
    qos_add_test("plp-fdp-keep", "femu", femu_test_plp_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"keep",
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=0,power_loss=on,"
            "plp=on,pg_wr_lat=2000000000"
    });
    qos_add_test("plp-fdp-fail-rom", "femu", femu_test_plp_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rom",
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=0,power_loss=on,"
            "plp=on,plp_fail_mode=rom,plp_health=0"
    });
    qos_add_test("plp-fdp-fail-wtm", "femu", femu_test_plp_fail_wtm,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=1,power_loss=on,plp=on,"
            "plp_fail_mode=wtm,pg_wr_lat=2000000000"
    });
    qos_add_test("plp-fdp-fail-normal", "femu", femu_test_plp_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"normal",
        .edge.extra_device_opts =
            "id=power,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,femu_mode=1,buffer_size=16,vwc=0,power_loss=on,"
            "plp=on,plp_fail_mode=normal,plp_health=0"
    });
    qos_add_test("io-stages-ns", "femu", femu_test_io_stages_ns,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=stns,femu_mode=1,devsz_mb=16,"
            "namespaces=2,io_stages=on,stage_ns=on,pg_rd_lat=3000000",
    });
    qos_add_test("io-causes", "femu", femu_test_io_causes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=16,io_stages=on,"
            "io_causes=on,pg_wr_lat=200000000,oncs=12",
    });
    qos_add_test("io-causes-refused", "femu", femu_test_io_causes_refused,
                 NULL);
    qos_add_test("io-causes-detail", "femu", femu_test_io_causes_detail,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=64,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=2,"
            "pg_rd_lat=10000000,pg_wr_lat=80000000,"
            "io_stages=on,io_causes=on,io_causes_detail=on",
    });
    qos_add_test("io-causes-flush", "femu", femu_test_io_causes_flush,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=64,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=1000000000,vwc=1,buffer_size=8,buffer_thres_pcent=100,"
            "namespaces=2,ns_wp=on,io_stages=on,stage_ns=on,io_causes=on",
    });
    {
        static const char *merges[][2] = {
            { "hybrid", "hybrid,blk_er_lat=2000000" },
            { "fast", "fast,blk_er_lat=2000000" },
            { "switch", "hybrid,blk_er_lat=100000000" },
        };

        for (int i = 0; i < ARRAY_SIZE(merges); i++) {
            g_autofree char *name = g_strdup_printf("io-causes-merge-%s",
                                                    merges[i][0]);
            g_autofree char *mopts = g_strdup_printf(
                "devsz_mb=1,femu_mode=1,mapping=%s,secsz=512,"
                "secs_per_pg=8,pgs_per_blk=4,blks_per_pl=128,pls_per_lun=1,"
                "luns_per_ch=1,nchs=1,buffer_size=0,pg_rd_lat=40000,"
                "pg_wr_lat=20000000,io_stages=on,io_causes=on",
                merges[i][1]);

            qos_add_test(name, "femu", femu_test_io_causes_merge,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = mopts,
                .arg = (void *)merges[i][0],
            });
        }
    }
    qos_add_test("io-causes-retry", "femu", femu_test_io_causes_retry,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1,rr_steps=2,rr_soft_ns=10000000,"
            "pg_rd_lat=100000000,io_stages=on,io_causes=on",
    });
    qos_add_test("io-causes-map", "femu", femu_test_io_causes_map,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=64,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_rd_lat=50000000,pg_wr_lat=20000000,mapping=dftl,"
            "x-cmt-slots=1,io_stages=on,io_causes=on",
    });
    {
        static const char *hmbs[] = { "5000", "1000", "1001", "serial",
                                      "buffer" };
        static const char *extra[] = { "", "", "", ",hot_cold_sep=on",
            ",hot_cold_sep=on,vwc=1,buffer_size=2,buffer_thres_pcent=50" };

        for (int i = 0; i < ARRAY_SIZE(hmbs); i++) {
            g_autofree char *name = g_strdup_printf("io-causes-hmb-%s",
                                                    hmbs[i]);
            g_autofree char *hopts = g_strdup_printf(
                "devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=64,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
                "nchs=1,pg_wr_lat=20000000,mapping=dftl,x-cmt-slots=1,"
                "hmb_mb=1,hmb_ns=%s,io_stages=on,io_causes=on%s",
                g_ascii_isdigit(hmbs[i][0]) ? hmbs[i] : "5000", extra[i]);

            qos_add_test(name, "femu", femu_test_io_causes_hmb,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = hopts,
                .arg = (void *)hmbs[i],
            });
        }
    }
    qos_add_test("io-stages-ns-refused", "femu",
                 femu_test_io_stages_ns_refused, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=16,io_stages=on",
    });
    qos_add_test("ns-channel-groups", "femu", femu_test_ns_channels,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=nsgrp,femu_mode=1,devsz_mb=4,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=24,"
            "pls_per_lun=1,luns_per_ch=4,nchs=4,namespaces=4,"
            "pg_xfer_lat=20000,cmd_addr_lat=300,ns_channel_groups=2,"
            "op_pcent=50",
    });
    qos_add_test("shared-ftl", "femu", femu_test_shared_ftl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=shftl,femu_mode=1,devsz_mb=1,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=8,blks_per_pl=12,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2,namespaces=2,shared_ftl=on",
    });
    qos_add_test("shared-ftl-format", "femu", femu_test_shared_ftl_format,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=shftl,femu_mode=1,devsz_mb=1,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=8,blks_per_pl=12,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2,namespaces=2,shared_ftl=on",
    });
    qos_add_test("shared-ftl-buffer", "femu", femu_test_shared_ftl_buffer,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=shftl,femu_mode=1,devsz_mb=1,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=8,blks_per_pl=12,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2,namespaces=2,shared_ftl=on,"
            "buffer_size=16,vwc=1",
    });
    qos_add_test("shared-ftl-refused", "femu", femu_test_shared_ftl_refused,
                 NULL);
    qos_add_test("cancel-deferred", "femu", femu_test_cancel_deferred,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=cancel,femu_mode=1,devsz_mb=16,"
            "namespaces=2,cancel=on",
    });
    qos_add_test("cancel-immediate", "femu", femu_test_cancel_immediate,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=cancel,femu_mode=1,devsz_mb=16,"
            "cancel=on",
    });
    qos_add_test("cancel-stages", "femu", femu_test_cancel_stages,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=cancel,femu_mode=1,devsz_mb=16,"
            "io_stages=on,stage_ns=on,pg_rd_lat=100000000,cancel=on",
    });
    qos_add_test("cancel-checks", "femu", femu_test_cancel_checks,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=cancel,femu_mode=1,devsz_mb=16,"
            "namespaces=2,cancel=on",
    });
    qos_add_test("cancel-nossd", "femu", femu_test_cancel_nossd,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=cancel,femu_mode=2,devsz_mb=16,"
            "fw_cpu_ns=1000,cancel=on",
    });
    qos_add_test("cancel-refused", "femu", femu_test_cancel_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=16",
    });
    qos_add_test("fused-refused", "femu", femu_test_fused_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=16,oncs=0x19f",
    });
    qos_add_test("ns-wp-refused", "femu", femu_test_ns_wp_refused, NULL);
    qos_add_test("power-limit-off", "femu", femu_test_power_limit_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,power_states=on",
    });
    qos_add_test("power-limit-refused", "femu", femu_test_power_limit_refused,
                 NULL);
    qos_add_test("plane-reads", "femu", femu_test_plane_reads, NULL);
    qos_add_test("plane-reads-on", "femu", femu_test_plane_reads_timing,
                 &(QOSGraphTestOptions) {
        .arg = (void *)1,
        .edge.extra_device_opts = "id=prd-on,femu_mode=1,devsz_mb=4,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,luns_per_ch=1,nchs=1,"
            "pls_per_lun=2,blks_per_pl=40,pg_rd_lat=5000000,plane_reads=on",
    });
    qos_add_test("plane-reads-off", "femu", femu_test_plane_reads_timing,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=prd-off,femu_mode=1,devsz_mb=4,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,luns_per_ch=1,nchs=1,"
            "pls_per_lun=2,blks_per_pl=40,pg_rd_lat=5000000",
    });
    qos_add_test("throttle-refused", "femu", femu_test_throttle_refused,
                 NULL);
    qos_add_test("fw-refused", "femu", femu_test_fw_refused,
                 &(QOSGraphTestOptions) {
        .before = femu_ocp_before,
    });
    qos_add_test("ocp-latency", "femu", femu_test_ocp_latency,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=lat-test,femu_mode=1,devsz_mb=64,"
            "ocp=on,pg_rd_lat=40000000",
    });
    qos_add_test("ocp-extcaps-on", "femu", femu_test_ocp_extcaps,
                 &(QOSGraphTestOptions) { .arg = (void *)"on" });
    qos_add_test("ocp-extcaps-off", "femu", femu_test_ocp_extcaps,
                 &(QOSGraphTestOptions) { .arg = (void *)"off" });
    qos_add_test("ocp-pcie-on", "femu", femu_test_ocp_pcie,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,ocp=on",
        .arg = (void *)"on",
    });
    qos_add_test("ocp-pcie-off", "femu", femu_test_ocp_pcie,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64",
        .arg = (void *)"off",
    });
    qos_add_test("ocp-off", "femu", femu_test_ocp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64",
        .arg = (void *)"off",
    });
    qos_add_test("ocp-refused", "femu", femu_test_ocp_refused,
                 &(QOSGraphTestOptions) {
        .before = femu_ocp_before,
    });
    qos_add_test("io-stages-overlap", "femu", femu_test_io_stages_overlap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=stage-test,femu_mode=1,devsz_mb=64,"
            "pg_rd_lat=3000000,io_stages=on",
    });
    qos_add_test("io-stages-zero", "femu", femu_test_io_stages,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=64,pg_rd_lat=0,io_stages=on",
        .arg = (void *)"zero",
    });
    qos_add_test("io-stages-off", "femu", femu_test_io_stages, NULL);
    qos_add_test("intx-shadow-doorbell", "femu",
                 femu_test_intx_shadow_doorbell, NULL);
    qos_add_test("dma-error", "femu", femu_test_dma_error, NULL);
    qos_add_test("queue-create-status", "femu", femu_test_queue_create_status,
                 NULL);
    qos_add_test("cc-states", "femu", femu_test_cc_states, NULL);
    qos_add_test("features-reset", "femu", femu_test_features_reset, NULL);
    qos_add_test("ctrl-defaults", "femu", femu_test_ctrl_defaults,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "max_sqes=6,max_cqes=4,elpe=1,intc_thresh=7,intc_time=43"
    });
    qos_add_test("error-log", "femu", femu_test_error_log, NULL);
    qos_add_test("prp-status", "femu", femu_test_prp_status, NULL);
    qos_add_test("doorbell-errors", "femu", femu_test_doorbell_errors, NULL);
    qos_add_test("format-ses", "femu", femu_test_format_ses, NULL);
    qos_add_test("copy", "femu", femu_test_copy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,oncs=0x104"
    });
    qos_add_test("copy-fdp", "femu", femu_test_copy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,oncs=0x104,"
            "subsys=fdpsub"
    });
    qos_add_test("sanitize-bg", "femu", femu_test_sanitize_bg,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,sanitize_ms=300,"
            "sanitize_ops=on",
    });
    qos_add_test("sanitize", "femu", femu_test_sanitize,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=32,pls_per_lun=1,luns_per_ch=4,nchs=4"
    });
    qos_add_test("format-ftl", "femu", femu_test_format_ftl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=32,pls_per_lun=1,luns_per_ch=4,nchs=4,oacs=0x2"
    });
    qos_add_test("bar0-size", "femu", femu_test_bar0_size, NULL);
    qos_add_test("io-fuzz", "femu", femu_test_io_fuzz,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_io_fuzz_conv,
        .edge.extra_device_opts = "sgl=on,vwc=1,oncs=0x19f"
    });
    qos_add_test("io-fuzz-zoned", "femu", femu_test_io_fuzz,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_io_fuzz_zoned,
        .edge.extra_device_opts = "femu_mode=3,secsz=512,sgl=on"
    });
    qos_add_test("fdp-dsm-empty", "femu", femu_test_fdp_dsm_empty,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "sgl=on,vwc=1,oncs=0x19f,subsys=fdpsub"
    });
    qos_add_test("fdp-dsm-reset", "femu", femu_test_fdp_dsm_empty,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"reset",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,gc_strategy=4,fdp_trim_erase_all=1"
    });
    qos_add_test("io-fuzz-fdp", "femu", femu_test_io_fuzz,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_io_fuzz_fdp,
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "sgl=on,vwc=1,oncs=0x19f,subsys=fdpsub"
    });
    qos_add_test("oc12-channel-gap", "femu", femu_test_oc12_channel_gap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=oc12-test,femu_mode=0,lver=1,oc12_channel_timing=on,"
            "flash_type=2,ch_xfer_lat=400000,lsec_size=512,lsecs_per_pg=4,"
            "lnum_pln=1,lnum_ch=2,lnum_lun=2,lpgs_per_blk=512"
    });
    qos_add_test("oc12-channel-timing", "femu", femu_test_oc12_channel_timing,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=oc12-test,femu_mode=0,lver=1,oc12_channel_timing=on,"
            "ch_xfer_lat=400000,lsec_size=512,lsecs_per_pg=4,lnum_pln=1,"
            "lnum_ch=2,lnum_lun=2,lpgs_per_blk=512"
    });
    qos_add_test("oc12-channel-default", "femu", femu_test_oc12_channel_profile,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "id=oc12-test,femu_mode=0,lver=1,oc12_channel_timing=on,"
            "lsec_size=512,lsecs_per_pg=4,lnum_pln=1,lnum_ch=2,lnum_lun=2"
    });
    qos_add_test("oc12-channel-off", "femu", femu_test_oc12_channel_profile,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=oc12-test,femu_mode=0,lver=1,ch_xfer_lat=400000,"
            "lsec_size=512,lsecs_per_pg=4,lnum_pln=1,lnum_ch=2,lnum_lun=2"
    });
    qos_add_test("oc12-ppa-timing", "femu", femu_test_oc12_ppa_timing,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=oc12-test,femu_mode=0,lver=1,lsec_size=512,"
            "lsecs_per_pg=4,lnum_pln=1,lnum_ch=2,lnum_lun=2"
    });
    qos_add_test("oc12-flash-type", "femu", femu_test_oc12_timing_config,
                 &(QOSGraphTestOptions) { .arg = GUINT_TO_POINTER(0) });
    qos_add_test("oc12-page-count", "femu", femu_test_oc12_timing_config,
                 &(QOSGraphTestOptions) { .arg = GUINT_TO_POINTER(1) });
    qos_add_test("oc12-transfer-cost", "femu", femu_test_oc12_timing_config,
                 &(QOSGraphTestOptions) { .arg = GUINT_TO_POINTER(2) });
    qos_add_test("oc12-capabilities", "femu", femu_test_oc12_capabilities,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=0,lver=1"
    });
    qos_add_test("oc12-opcodes", "femu", femu_test_oc12_opcodes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=0,lver=1"
    });
    qos_add_test("oc12-small-sectors", "femu", femu_test_oc12_small_sectors,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=0,lver=1,lmax_sec_per_rq=8"
    });
    qos_add_test("oc12-l2p-bounds", "femu", femu_test_oc12_l2p_bounds,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=oc12-l2p,femu_mode=0,lver=1"
    });
    qos_add_test("oc12-write-once", "femu", femu_test_oc12_bad_blocks,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"once",
        .edge.extra_device_opts =
            "femu_mode=0,lver=1,lsec_size=512,lsecs_per_pg=4,lnum_pln=2,"
            "lnum_ch=2,lnum_lun=2,oc12_write_once=on"
    });
    qos_add_test("oc12-bad-blocks", "femu", femu_test_oc12_bad_blocks,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=0,lver=1,lsec_size=512,lsecs_per_pg=4,lnum_pln=2,"
            "lnum_ch=2,lnum_lun=2"
    });
    qos_add_test("oc12-trace-on", "femu", femu_test_oc12_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_oc12_trace_want[0],
        .edge.extra_device_opts =
            "id=oc12-test,femu_mode=0,lver=1,oc12_channel_timing=on,"
            "flash_type=3,devsz_mb=16,lsec_size=512,lsecs_per_pg=4,"
            "lnum_pln=2,lnum_ch=2,lnum_lun=4,lpgs_per_blk=64"
    });
    qos_add_test("oc12-trace-off", "femu", femu_test_oc12_trace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_oc12_trace_want[1],
        .edge.extra_device_opts =
            "id=oc12-test,femu_mode=0,lver=1,flash_type=3,devsz_mb=16,"
            "lsec_size=512,lsecs_per_pg=4,lnum_pln=2,lnum_ch=2,lnum_lun=4,"
            "lpgs_per_blk=64"
    });
    qos_add_test("oc20-sgl-refused", "femu", femu_test_oc_sgl_refused,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(2),
        .edge.extra_device_opts = "femu_mode=0,lver=2,lpgs_per_blk=64,sgl=on"
    });
    qos_add_test("oc20-fuzz", "femu", femu_test_oc20_fuzz,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=0,lver=2,lpgs_per_blk=64,sgl=on"
    });
    qos_add_test("csd-cpslm-default", "femu", femu_test_cps_default,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=4,fdm_size=16"
    });
    qos_add_test("csd-cpslm-identify", "femu", femu_test_cps_identify,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_CPS_OPTS
    });
    qos_add_test("csd-slm-rw", "femu", femu_test_cps_slm_rw,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_CPS_OPTS ",sgl=on"
    });
    qos_add_test("csd-slm-copy", "femu", femu_test_cps_slm_copy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_CPS_OPTS
    });
    qos_add_test("csd-cp-admin", "femu", femu_test_cps_admin,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_CPS_OPTS
    });
    qos_add_test("csd-cp-exec", "femu", femu_test_cps_exec,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_CPS_OPTS
    });
    qos_add_test("csd-slm-atomic", "femu", femu_test_cps_slm_atomic,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_CPS_OPTS ",multipoller_enabled=1"
    });
    qos_add_test("csd-slm-only", "femu", femu_test_cps_slm_only,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=4,namespaces=2,"
            "namespace_modes=nossd,,csd,fdm_size=16,csd_slm_size=4"
    });
    qos_add_test("csd-fuzz", "femu", femu_test_csd_fuzz,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=4,fdm_size=16,sgl=on"
    });
    qos_add_test("io-fuzz-metadata", "femu", femu_test_io_fuzz,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_io_fuzz_conv,
        .edge.extra_device_opts = "sgl=on,vwc=1,oncs=0x19f,meta=8,mc=2"
    });
    qos_add_test("io-fuzz-nossd", "femu", femu_test_io_fuzz,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_io_fuzz_conv,
        .edge.extra_device_opts = "femu_mode=2,sgl=on,oncs=0x19f"
    });
    qos_add_test("pi-verify-8", "femu", femu_test_pi_verify,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(8),
        .edge.extra_device_opts = "pi=on,meta=8,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("trace-events", "femu", femu_test_trace_events, NULL);
    qos_add_test("iu-rmw", "femu", femu_test_iu_rmw,
                 &(QOSGraphTestOptions) {
        .arg = (void *)1,
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,iu_pages=4",
    });
    qos_add_test("iu-rmw-off", "femu", femu_test_iu_rmw,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64",
    });
    qos_add_test("buffer-adaptive", "femu", femu_test_buffer_bg,
                 &(QOSGraphTestOptions) {
        .arg = (void *)1,
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,buffer_size=64,"
            "buffer_thres_pcent=90,buffer_low_pcent=25,buffer_adaptive=on",
    });
    qos_add_test("buffer-bg", "femu", femu_test_buffer_bg,
                 &(QOSGraphTestOptions) {
        .arg = (void *)1,
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,buffer_size=64,"
            "buffer_thres_pcent=90,buffer_low_pcent=25",
    });
    qos_add_test("buffer-flush-fence", "femu", femu_test_buffer_flush_fence,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,buffer_size=16,"
            "buffer_thres_pcent=90,buffer_low_pcent=1,pg_wr_lat=1000000000",
    });
    qos_add_test("buffer-vwc-drain", "femu", femu_test_buffer_vwc_drain,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,buffer_size=16,"
            "vwc=1,pg_wr_lat=1000000000",
    });
    qos_add_test("buffer-place-fail", "femu", femu_test_buffer_place_fail,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=bp,femu_mode=1,devsz_mb=64,"
            "buffer_size=16,buffer_thres_pcent=90",
    });
    qos_add_test("buffer-bg-off", "femu", femu_test_buffer_bg,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=64,buffer_size=64,"
            "buffer_thres_pcent=90",
    });
    qos_add_test("pci-pm", "femu", femu_test_pci_pm,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "pci_pm=on"
    });
    qos_add_test("pi64", "femu", femu_test_pi64,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "pif=2,pi=on,meta=16,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("pi32", "femu", femu_test_pi32,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "pif=1,pi=on,meta=16,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("ocp-logs-v27", "femu", femu_test_ocp_logs_v27,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,ocp=on"
    });
    qos_add_test("nvme-spec-24", "femu", femu_test_nvme_spec_24,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "nvme_spec_profile=2.4"
    });
    qos_add_test("io-trace-live", "femu", femu_test_io_trace_live, NULL);
    qos_add_test("pi-verify-16", "femu", femu_test_pi_verify,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(16),
        .edge.extra_device_opts = "pi=on,meta=16,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("ns-create-pi-bbssd", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(528),
        .edge.extra_device_opts =
            "ns_mgmt=on,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "pi=on,meta=16,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("ns-create-pi-small-metadata", "femu",
                 femu_test_ns_create_pi_validation,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(2),
        .edge.extra_device_opts = "ns_mgmt=on,pi=on,meta=4,mc=3"
    });
    qos_add_test("ns-create-pi-extended-only", "femu",
                 femu_test_ns_create_pi_validation,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
        .edge.extra_device_opts = "ns_mgmt=on,pi=on,meta=8,mc=1,extended=1"
    });
    qos_add_test("ns-create-pi-8", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(520),
        .edge.extra_device_opts =
            "ns_mgmt=on,pi=on,meta=8,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("ns-create-pi-8-extended", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(776),
        .edge.extra_device_opts =
            "ns_mgmt=on,pi=on,meta=8,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("ns-create-pi-16", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(528),
        .edge.extra_device_opts =
            "ns_mgmt=on,pi=on,meta=16,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("ns-create-pi-16-extended", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(784),
        .edge.extra_device_opts =
            "ns_mgmt=on,pi=on,meta=16,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("ns-create-pi-validation", "femu",
                 femu_test_ns_create_pi_validation,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
        .edge.extra_device_opts = "ns_mgmt=on,pi=on,meta=8,mc=3"
    });
    qos_add_test("ns-create-pi-separate", "femu",
                 femu_test_ns_create_pi_validation,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
        .edge.extra_device_opts = "ns_mgmt=on,pi=on,meta=8,mc=2"
    });
    qos_add_test("ns-create-pi-off", "femu",
                 femu_test_ns_create_pi_validation,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(0),
        .edge.extra_device_opts = "ns_mgmt=on,pi=off,meta=8,mc=3"
    });
    qos_add_test("pi-rw-8", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(8),
        .edge.extra_device_opts = "pi=on,meta=8,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("pi-rw-8-extended", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(264),
        .edge.extra_device_opts = "pi=on,meta=8,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("pi-rw-16", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(16),
        .edge.extra_device_opts = "pi=on,meta=16,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("pi-rw-16-extended", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(272),
        .edge.extra_device_opts = "pi=on,meta=16,mc=3,oncs=0x19f,mdts=1"
    });
    qos_add_test("pi-write-ref-8", "femu", femu_test_pi_generate_ref,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(8 | (NVME_CMD_WRITE << 8)),
        .edge.extra_device_opts =
            "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-write-ref-16", "femu", femu_test_pi_generate_ref,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(16 | (NVME_CMD_WRITE << 8)),
        .edge.extra_device_opts =
            "pi=on,meta=16,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-zeroes-ref-8", "femu", femu_test_pi_generate_ref,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(8 | (NVME_CMD_WRITE_ZEROES << 8)),
        .edge.extra_device_opts =
            "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-zeroes-ref-16", "femu", femu_test_pi_generate_ref,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(16 | (NVME_CMD_WRITE_ZEROES << 8)),
        .edge.extra_device_opts =
            "pi=on,meta=16,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-copy-ref-8", "femu", femu_test_pi_generate_ref,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(8 | (FEMU_CMD_COPY << 8)),
        .edge.extra_device_opts =
            "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-copy-ref-16", "femu", femu_test_pi_generate_ref,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(16 | (FEMU_CMD_COPY << 8)),
        .edge.extra_device_opts =
            "pi=on,meta=16,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-compare", "femu", femu_test_pi_compare,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "pi=on,meta=16,mc=3,oncs=0x19f"
    });
    qos_add_test("pi-zeroes", "femu", femu_test_pi_zeroes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "pi=on,meta=16,mc=3,oncs=0x19f"
    });
    qos_add_test("pi-copy-8-fmt0", "femu", femu_test_pi_copy,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(8),
        .edge.extra_device_opts =
            "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-copy-8-fmt2", "femu", femu_test_pi_copy,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(520),
        .edge.extra_device_opts =
            "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-copy-16-fmt0", "femu", femu_test_pi_copy,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(16),
        .edge.extra_device_opts =
            "pi=on,meta=16,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-copy-16-fmt2", "femu", femu_test_pi_copy,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(528),
        .edge.extra_device_opts =
            "pi=on,meta=16,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-off-copy-metadata", "femu", femu_test_pi_copy_no_pi,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "pi=off,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-copy-no-pi", "femu", femu_test_pi_copy_no_pi,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-copy-convert", "femu", femu_test_pi_copy_convert,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-copy-bbssd", "femu", femu_test_pi_copy,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(8 | (2 << 8)),
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "pi=on,meta=8,mc=3,oncs=0x19f,namespaces=2"
    });
    qos_add_test("pi-off-dpc-no-metadata", "femu", femu_test_pi_dpc_no_metadata,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(0x11),
        .edge.extra_device_opts = "pi=off,meta=0,dpc=0x11"
    });
    qos_add_test("pi-dpc-no-metadata", "femu", femu_test_pi_dpc_no_metadata,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "pi=on,meta=0,dpc=0x11"
    });
    qos_add_test("pi-format", "femu", femu_test_pi_format,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts = "pi=on,meta=8,mc=3"
    });
    qos_add_test("pi-off", "femu", femu_test_pi_format,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "meta=8,mc=3"
    });
    qos_add_test("metadata", "femu", femu_test_metadata,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "meta=8,mc=2,oncs=0x19f"
    });
    qos_add_test("metadata-bbssd", "femu", femu_test_metadata,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "meta=8,mc=2,oncs=0x19f"
    });
    qos_add_test("metadata-extended", "femu", femu_test_metadata_extended,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "meta=8,mc=3,extended=1,mdts=1,oncs=0x19f"
    });
    qos_add_test("copy-fmt2", "femu", femu_test_copy_fmt2,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "namespaces=2,oacs=0x2,oncs=0x19f"
    });
    qos_add_test("copy-fmt2-bbssd", "femu", femu_test_copy_fmt2,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "namespaces=2,oacs=0x2,oncs=0x19f"
    });
    qos_add_test("admin-fuzz", "femu", femu_test_admin_fuzz,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "namespaces=2,oacs=0x2,oncs=0x19f"
    });
    /*
     * gf: QEMU's generic fuzzer. These are plain tests, so their names leave
     * out "fuzz", which CI reads as a fuzz case.
     */
    qos_add_test("gf-mode", "femu", femu_test_fuzz_mode,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("gf-mode-bbssd", "femu", femu_test_fuzz_mode,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(2) });
    qos_add_test("gf-mode-off", "femu", femu_test_fuzz_mode,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(0) });
    qos_add_test("gf-control-refused", "femu",
                 femu_test_fuzz_control_refused, NULL);
    qos_add_test("self-test", "femu", femu_test_self_test, NULL);
    qos_add_test("verify", "femu", femu_test_verify,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "oncs=0x8e"
    });
    qos_add_test("abort", "femu", femu_test_abort,
                 &(QOSGraphTestOptions) {
        /* a mode with an FTL, whose poller fetches while completions wait */
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4"
    });
    qos_add_test("fid-effects", "femu", femu_test_fid_effects, NULL);
    qos_add_test("fid-effects-kv", "femu", femu_test_fid_effects_kv,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5"
    });
    qos_add_test("fid-effects-fdp", "femu", femu_test_fid_effects_fdp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "subsys=fdpsub"
    });
    qos_add_test("cc-css", "femu", femu_test_cc_css, NULL);
    qos_add_test("admin-psdt", "femu", femu_test_admin_psdt, NULL);
    qos_add_test("media-dnr", "femu", femu_test_media_dnr,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "oncs=0x19f"
    });
    qos_add_test("frmw", "femu", femu_test_frmw, NULL);
    qos_add_test("aer-limit", "femu", femu_test_aer_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "aerl=255"
    });
    {
        static const FemuZaslCase cases[] = {
            { "zasl-clamp", "femu_mode=3,mdts=2", 2, 2, 1, 8 },
            { "zasl-mixed", "devsz_mb=128,femu_mode=1,namespaces=2,"
              "namespace_modes=bbssd,,znssd,mdts=2", 2, 2, 2, 8 },
            { "zasl-mixed-cap", "devsz_mb=128,femu_mode=1,namespaces=2,"
              "namespace_modes=bbssd,,znssd,mdts=3,zns_zasl_bs=8192",
              3, 1, 2, 8 },
            { "zasl-mdts1", "femu_mode=3,mdts=1,zns_zasl_bs=16384",
              1, 1, 1, 8 },
            { "zasl-one-page", "femu_mode=3,mdts=2,zns_zasl_bs=4096",
              2, 0, 1, 8 },
            { "zasl-inherit", "femu_mode=3,mdts=2,zns_zasl_bs=0", 2, 0, 1, 8 },
            { "zasl-mdts20", "femu_mode=3,nlbaf=1,mdts=20,zns_zasl_bs=0",
              20, 0, 1, 8 },
            { "zasl-mdts32", "femu_mode=3,nlbaf=1,mdts=32,zns_zasl_bs=0",
              32, 0, 1, 8 },
            { "zasl-explicit", "femu_mode=3,mdts=3,zns_zasl_bs=8192,"
              "lba_index=3", 3, 1, 1, 1 },
            { "zasl-default", "femu_mode=3,mdts=0", 0, 5, 1, 8 },
            { "zasl-mdts0", "femu_mode=3,nlbaf=1,mdts=0,zns_zasl_bs=8192",
              0, 1, 1, 8 },
        };

        for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
            qos_add_test(cases[i].name, "femu", femu_test_zasl,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = cases[i].opts,
                .arg = (void *)&cases[i],
            });
        }
    }
    qos_add_test("zoned-append-mdts0", "femu", femu_test_zoned_append_mdts0,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512,mdts=0,zns_zasl_bs=0"
    });
    qos_add_test("kv-mdts", "femu", femu_test_kv_mdts,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5,mdts=1"
    });
    qos_add_test("kv-identify-reserved", "femu",
                 femu_test_kv_identify_reserved, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5"
    });
    qos_add_test("log-contents-fdp", "femu", femu_test_log_contents_fdp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "subsys=fdpsub,oncs=0x2"
    });
    qos_add_test("fdp-ruh-usage", "femu", femu_test_fdp_ruh_usage,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "subsys=fdpsub"
    });
    qos_add_test("fdp-write-zeroes-placed", "femu",
                 femu_test_fdp_write_zeroes_placed,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,lba_index=3,"
            "oncs=0xc,subsys=fdpsub",
    });
    qos_add_test("log-contents-zoned", "femu", femu_test_log_contents_zoned,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512"
    });
    qos_add_test("mdts-unit", "femu", femu_test_mdts_unit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "mpsmax=4,mdts=1"
    });
    qos_add_test("zone-change-notice", "femu", femu_test_zone_change_notice,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=3,secsz=512,err_write_fail_ppm=1000000"
    });
    qos_add_test("zone-notice-other-ns", "femu",
                 femu_test_zone_notice_other_ns, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=64,femu_mode=3,namespaces=2,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,"
            "err_write_fail_ppm=1000000"
    });
    qos_add_test("zone-list-ack-fail", "femu", femu_test_zone_list_ack_fail,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,err_write_fail_ppm=1000000"
    });
    qos_add_test("zone-list-ack-race", "femu", femu_test_zone_list_ack_race,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=qz,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,"
            "err_write_fail_ppm=1000000"
    });
    qos_add_test("zone-notice-many-ns", "femu",
                 femu_test_zone_notice_many_ns, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=544,femu_mode=3,namespaces=17,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,"
            "err_write_fail_ppm=1000000"
    });
    qos_add_test("zone-active-limit", "femu", femu_test_zone_active_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=3,secsz=512,zns_max_open=2,zns_max_active=2"
    });
    qos_add_test("zone-full-wp-512", "femu", femu_test_zone_full_wp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=64,femu_mode=3,zns_zone_cap=32K,lba_index=0",
        .arg = GUINT_TO_POINTER(512),
    });
    qos_add_test("zone-full-wp-4096", "femu", femu_test_zone_full_wp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=64,femu_mode=3,zns_zone_cap=32K,lba_index=3",
        .arg = GUINT_TO_POINTER(4096),
    });
    qos_add_test("zone-recovery", "femu", femu_test_zone_recovery,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_max_open=1,zns_max_active=2",
        .arg = GUINT_TO_POINTER(4096),
    });
    qos_add_test("zone-contend-open", "femu",
                 femu_test_zone_contend,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "queues=2,multipoller_enabled=1,poller_ratio=1,"
            "zns_max_open=1,zns_max_active=2",
        .arg = GUINT_TO_POINTER(0),
    });
    qos_add_test("zone-contend-active", "femu",
                 femu_test_zone_contend,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "queues=2,multipoller_enabled=1,poller_ratio=1,"
            "zns_max_open=2,zns_max_active=2",
        .arg = GUINT_TO_POINTER(1),
    });
    qos_add_test("zone-recovery-cap", "femu", femu_test_zone_recovery,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_max_open=1,zns_max_active=2,zns_zone_cap=1M",
        .arg = GUINT_TO_POINTER(2048),
    });
    qos_add_test("zns-write-errors", "femu", femu_test_zns_write_errors,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,oncs=8,mdts=5,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1"
    });
    qos_add_test("zns-cross-zone-read", "femu", femu_test_zns_write_errors,
                 &(QOSGraphTestOptions) {
        .arg = (void *)1,
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,oncs=8,mdts=5,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_cross_zone_read=on"
    });
    qos_add_test("zoned-compare", "femu", femu_test_zoned_compare,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512,oncs=0x1"
    });
    qos_add_test("zone-open-lru", "femu", femu_test_zone_open_limits,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "femu_mode=3,secsz=512,zns_max_open=2,zns_open_lru=on"
    });
    qos_add_test("zone-open-limits", "femu", femu_test_zone_open_limits,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512,zns_max_open=2"
    });
    qos_add_test("identify-fields", "femu", femu_test_identify_fields,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "namespaces=2"
    });
    qos_add_test("features-reset-vwc", "femu", femu_test_features_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "vwc=1",
        .arg = &femu_vwc,
    });
    qos_add_test("sgl-zoned", "femu", femu_test_sgl_zoned,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512,sgl=on"
    });
    qos_add_test("sgl-kv", "femu", femu_test_sgl_kv,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5,sgl=on"
    });
    qos_add_test("prp-list-offset", "femu", femu_test_prp_list_offset, NULL);
    qos_add_test("fdp-features", "femu", femu_test_fdp_features,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "subsys=fdpsub"
    });
    qos_add_test("dma-error-bbssd", "femu", femu_test_dma_error,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4",
    });
    qos_add_test("dma-error-zoned", "femu", femu_test_dma_error,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512",
        .arg = &femu_zoned,
    });
    qos_add_test("shared-cq-pollers", "femu", femu_test_shared_cq,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "multipoller_enabled=1"
    });
    qos_add_test("shared-cq-retry", "femu", femu_test_shared_cq_wrap,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"retry",
        .edge.extra_device_opts = "queues=3,multipoller_enabled=0,"
                                  "hiops_inline=off"
    });
    qos_add_test("shared-cq-wrap-inline", "femu", femu_test_shared_cq_wrap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "queues=2,multipoller_enabled=1,"
                                  "poller_ratio=1,hiops_inline=on"
    });
    qos_add_test("shared-cq-wrap-deferred", "femu", femu_test_shared_cq_wrap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "queues=2,multipoller_enabled=1,"
                                  "poller_ratio=1,hiops_inline=off"
    });
    qos_add_test("poller-burst", "femu", femu_test_poller_burst, NULL);
    qos_add_test("poller-burst-per-queue", "femu", femu_test_poller_burst,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "multipoller_enabled=1"
    });
    qos_add_test("poller-burst-sharded", "femu", femu_test_poller_burst,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "multipoller_enabled=1,poller_ratio=3"
    });
    qos_add_test("poller-burst-no-rawmap", "femu", femu_test_poller_burst,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "hiops_rawmap=off"
    });
    qos_add_test("config-refused", "femu", femu_test_config_refused, NULL);
    femu_csd_dir = g_strdup_printf("%s/femu-csd-%d", g_get_tmp_dir(),
                                   (int)getpid());
    qos_add_test("csd-program-dir", "femu", femu_test_csd_program_dir,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = g_strdup_printf(
            "femu_mode=4,fdm_size=16,csd_program_dir=%s", femu_csd_dir),
    });
    femu_cps_dir = g_strdup_printf("%s/femu-cps-%d", g_get_tmp_dir(),
                                   (int)getpid());
    qos_add_test("csd-cp-download", "femu", femu_test_cps_download,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = g_strdup_printf(
            FEMU_CPS_OPTS ",csd_program_dir=%s", femu_cps_dir),
    });
    qos_add_test("csd-cp-modeled", "femu", femu_test_cps_modeled,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = g_strdup_printf(
            FEMU_CPS_OPTS ",csf_runtime_scale=100,csd_program_dir=%s",
            femu_cps_dir),
    });
    qos_add_test("csd-cp-subsys-fdp", "femu", femu_test_cps_subsys,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_CPS_OPTS ",subsys=fdpsub",
        .arg = (void *)1,
    });
    qos_add_test("csd-cp-subsys-endgrp", "femu", femu_test_cps_subsys,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_CPS_OPTS ",subsys=nssub",
        .before = femu_ns_subsys_before,
    });
    qos_add_test("csd-slm-subsys-single", "femu",
                 femu_test_cps_subsys_single,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=4,fdm_size=16,csd_slm_size=4,subsys=nssub",
        .before = femu_ns_subsys_before,
        .arg = (void *)1,
    });
    qos_add_test("csd-slm-subsys-joins", "femu", femu_test_cps_subsys_single,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,subsys=nssub," FEMU_CAPS_GEO,
        .before = femu_ns_subsys_before,
    });
    qos_add_test("csd-cp-mdts", "femu", femu_test_cps_mdts,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = g_strdup_printf(
            FEMU_CPS_OPTS ",mdts=1,csd_program_dir=%s", femu_cps_dir),
    });
    femu_csd_slow_dir = g_strdup_printf("%s/femu-csd-slow-%d",
                                        g_get_tmp_dir(), (int)getpid());
    femu_csd_warn_log = g_strdup_printf("%s/femu-csd-warn-%d.log",
                                        g_get_tmp_dir(), (int)getpid());
    qos_add_test("csd-runtime-floor", "femu", femu_test_csd_runtime_floor,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = g_strdup_printf(
            "femu_mode=4,fdm_size=16,nr_cu=1,csd_program_dir=%s",
            femu_csd_slow_dir),
        .before = femu_csd_warn_before,
    });
    qos_add_test("csd-pause", "femu", femu_test_csd_pause,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = g_strdup_printf(
            "id=csd-pause,femu_mode=4,fdm_size=16,nr_cu=1,"
            "csd_program_dir=%s,csd_pause=on", femu_csd_slow_dir),
        .arg = (void *)1,
    });
    qos_add_test("csd-pause-off", "femu", femu_test_csd_pause,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = g_strdup_printf(
            "id=csd-pause,femu_mode=4,fdm_size=16,nr_cu=1,"
            "csd_program_dir=%s", femu_csd_slow_dir),
    });
    qos_add_test("csd-copy-media", "femu", femu_test_csd_copy_media,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=4,fdm_size=1,devsz_mb=1,lba_index=3,nchs=1,"
            "luns_per_ch=1,pls_per_lun=1,pgs_per_blk=16,blks_per_pl=64,"
            "pg_rd_lat=100000000,pg_wr_lat=10000,ch_xfer_lat=0"
    });
    qos_add_test("csd-copy-striped", "femu", femu_test_csd_copy_media,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"striped",
        .edge.extra_device_opts =
            "femu_mode=4,fdm_size=1,devsz_mb=1,lba_index=3,nchs=2,"
            "luns_per_ch=1,pls_per_lun=1,pgs_per_blk=16,blks_per_pl=64,"
            "pg_rd_lat=100000000,pg_wr_lat=10000,ch_xfer_lat=0"
    });
    qos_add_test("csd-opcodes", "femu", femu_test_csd_opcodes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=4,fdm_size=16",
    });
    qos_add_test("csd-opcodes-legacy", "femu", femu_test_csd_opcodes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=4,fdm_size=16,csd_legacy_opcodes=on",
        .arg = (void *)1,
    });
    qos_add_test("csd-preempt", "femu", femu_test_csd_preempt,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=4,fdm_size=16,nr_cu=1,csd_preempt=on,"
            "time_slice=1000000,context_switch_time=1000",
    });
    qos_add_test("csd-no-namespace", "femu", femu_test_csd_no_namespace,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=4,fdm_size=16,namespace_modes=nossd",
    });
    qos_add_test("csd-exec-concurrency", "femu",
                 femu_test_csd_exec_concurrency,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = g_strdup_printf(
            "femu_mode=4,fdm_size=16,nr_cu=2,csf_runtime_scale=1,"
            "csd_program_dir=%s", femu_csd_slow_dir),
    });
    qos_add_test("power-loss-mmio-cut", "femu", femu_test_power_mmio_cut,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power-mmio-cut,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on,oncs=415",
        .arg = GINT_TO_POINTER(0),
    });
    qos_add_test("power-loss-dma-pointers", "femu",
                 femu_test_power_dma_pointers,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power-dma-pointers,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on,oncs=415,sgl=on",
    });
    qos_add_test("power-loss-cmb", "femu", femu_test_power_cmb,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power-cmb,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on,oncs=415,cmbsz=0x400000,cmbloc=2",
    });
    {
        static const char * const no_drain[] = {
            "invalid-opcode", "verify", "dsm-hint", "dsm-empty",
            "invalid-zeroes", "invalid-uncor", "invalid-dsm", "copy-overlap",
            "invalid-copy", "dsm-mmio", "invalid-format", "sanitize-noop",
            "invalid-sanitize", "compare",
        };
        static const char * const mutations[] = {
            "zeroes", "zeroes-deac", "uncor", "dsm", "copy", "format",
            "sanitize",
        };

        for (int i = 0; i < ARRAY_SIZE(no_drain); i++) {
            g_autofree char *name =
                g_strdup_printf("power-loss-%s", no_drain[i]);
            g_autofree char *device_opts = g_strdup_printf(
                "serial=%s,id=power,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,"
                "luns_per_ch=4,nchs=4,buffer_size=4,vwc=1,"
                "power_loss=on,oncs=415", name);

            qos_add_test(name, "femu", femu_test_power_no_drain,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = device_opts,
                .arg = GINT_TO_POINTER(i),
            });
        }
        for (int i = 0; i < ARRAY_SIZE(mutations); i++) {
            g_autofree char *name =
                g_strdup_printf("power-loss-mutate-%s", mutations[i]);
            g_autofree char *device_opts = g_strdup_printf(
                "serial=%s,id=power,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,"
                "luns_per_ch=4,nchs=4,buffer_size=4,vwc=1,"
                "power_loss=on,oncs=415,namespaces=2", name);

            qos_add_test(name, "femu", femu_test_power_mutation,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = device_opts,
                .arg = GINT_TO_POINTER(i),
            });
        }
        for (int i = 0; i < ARRAY_SIZE(mutations); i++) {
            g_autofree char *name =
                g_strdup_printf("power-fdp-mutate-%s", mutations[i]);
            g_autofree char *device_opts = g_strdup_printf(
                "serial=%s,id=power,devsz_mb=1,femu_mode=1,secsz=512,"
                "secs_per_pg=8,pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,"
                "luns_per_ch=2,nchs=2,buffer_size=4,vwc=1,power_loss=on,"
                "subsys=fdpsub,oncs=415,namespaces=2,namespace_phls=0:1,,1:2",
                name);

            qos_add_test(name, "femu", femu_test_power_mutation,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = device_opts,
                .arg = GINT_TO_POINTER(i),
            });
        }
    }
    qos_add_test("power-loss-pel", "femu", femu_test_power_log,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power0,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
        .arg = GINT_TO_POINTER(1),
    });
    qos_add_test("power-loss-smart", "femu", femu_test_power_log,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power1,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
        .arg = GINT_TO_POINTER(0),
    });
    qos_add_test("power-loss-reset", "femu", femu_test_power_lifecycle,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power2,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
        .arg = GINT_TO_POINTER(2),
    });
    qos_add_test("power-loss-shutdown", "femu", femu_test_power_lifecycle,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power3,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
        .arg = GINT_TO_POINTER(1),
    });
    qos_add_test("power-loss-cache-disable", "femu", femu_test_power_lifecycle,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power4,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
        .arg = GINT_TO_POINTER(0),
    });
    qos_add_test("power-loss-dma-error", "femu", femu_test_dma_error,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power5,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
    });
    qos_add_test("power-loss-flush-pending", "femu",
                 femu_test_power_flush_pending,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power6,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
    });
    qos_add_test("power-loss-validity", "femu", femu_test_power_validity,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power7,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on,oncs=31",
    });
    qos_add_test("power-loss-metadata", "femu", femu_test_power_metadata,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=16,vwc=1,power_loss=on,meta=16,pi=on,mc=3,"
            "oncs=0x19f,mdts=1"
    });
    qos_add_test("power-loss", "femu", femu_test_power_loss,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power8,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
    });
    qos_add_test("power-loss-flush", "femu", femu_test_power_durable,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power9,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
    });
    qos_add_test("power-loss-fua", "femu", femu_test_power_durable,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power10,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on",
        .arg = GINT_TO_POINTER(1),
    });
    qos_add_test("power-loss-destage", "femu", femu_test_power_destage,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power11,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=1,vwc=1,power_loss=on",
    });
    qos_add_test("power-loss-vwc-zero", "femu", femu_test_power_cache_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power12,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=0,power_loss=on",
    });
    qos_add_test("power-loss-off", "femu", femu_test_power_cache_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power13,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1",
        .arg = GINT_TO_POINTER(1),
    });
    qos_add_test("power-loss-namespaces", "femu", femu_test_power_namespaces,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=power14,"
            "id=power,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "buffer_size=4,vwc=1,power_loss=on,namespaces=2,oncs=415",
    });
    qos_add_test("buffer-counters", "femu", femu_test_buffer_counters,
                 &(QOSGraphTestOptions) {
        /* the same device with a buffer large enough that nothing destages */
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,buffer_size=64"
    });
    qos_add_test("ns-mgmt-before-identify", "femu",
                 femu_test_ns_mgmt_before_identify, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            /* each FTL holds 48 MiB, less than the end of namespace 2 */
            "ns_mgmt=on,namespaces=2,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=48,pls_per_lun=1,luns_per_ch=4,nchs=4",
    });
    qos_add_test("v2-refusals", "femu", femu_test_v2_refusals,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,namespaces=3,"
            "namespace_modes=bbssd,,znssd,,kvssd," FEMU_CAPS_GEO,
    });
    qos_add_test("endgrp-reported", "femu", femu_test_endgrp_reported,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,subsys=nssub,namespaces=2,"
            "namespace_modes=bbssd,,kvssd," FEMU_CAPS_GEO,
        .before = femu_ns_subsys_before,
    });
    qos_add_test("rotational-on", "femu", femu_test_rotational,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,subsys=rotsub," FEMU_CAPS_GEO,
        .before = femu_rot_before,
        .arg = (void *)"on",
    });
    qos_add_test("rotational-on-vwc", "femu", femu_test_rotational,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,subsys=rotsub,vwc=1,"
            FEMU_CAPS_GEO,
        .before = femu_rot_before,
        .arg = (void *)"on-vwc",
    });
    qos_add_test("rotational-off", "femu", femu_test_rotational,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,subsys=rotsub-off,"
            FEMU_CAPS_GEO,
        .before = femu_rot_before,
        .arg = (void *)"off",
    });
    qos_add_test("rotational-refused", "femu", femu_test_rotational_refused,
                 &(QOSGraphTestOptions) {
        .before = femu_rot_before,
    });
    qos_add_test("endgrp-list-absent", "femu", femu_test_endgrp_list_absent,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1," FEMU_CAPS_GEO,
    });
    qos_add_test("mdts-limit-512b", "femu", femu_test_g1_mdts_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-mdts,mdts=3",
        .arg = GUINT_TO_POINTER(512),
    });
    qos_add_test("mdts-limit-4k", "femu", femu_test_g1_mdts_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-mdts,mdts=3,lba_index=3",
        .arg = GUINT_TO_POINTER(4096),
    });
    qos_add_test("mdts-limit-bbssd", "femu", femu_test_g1_mdts_limit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=g1-mdts,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,mdts=3",
        .arg = GUINT_TO_POINTER(512),
    });
    qos_add_test("mdts0-16m", "femu", femu_test_g1_mdts0_large,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-large,mdts=0",
    });
    qos_add_test("mdts0-16m-bbssd", "femu", femu_test_g1_mdts0_large,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=g1-large,devsz_mb=32,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=64,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,mdts=0",
    });
    qos_add_test("mdts0-big-lbaf", "femu", femu_test_g1_mdts_cap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-cap,mdts=0,nlbaf=8,lba_index=7",
        .arg = GUINT_TO_POINTER(65536),
    });
    qos_add_test("mdts-high-big-lbaf", "femu", femu_test_g1_mdts_cap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-cap,mdts=25,nlbaf=8",
        .arg = GUINT_TO_POINTER(512),
    });
    qos_add_test("queues-64", "femu", femu_test_g1_many_queues,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-queues,queues=64",
    });
    qos_add_test("queues-64-pollers", "femu", femu_test_g1_many_queues,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=g1-queues,queues=64,multipoller_enabled=1,poller_ratio=24",
    });
    qos_add_test("queue-depth-4096", "femu", femu_test_g1_deep_queue,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-depth,entries=4095",
    });
    qos_add_test("ring-capacity-nossd", "femu", femu_test_g1_ring_capacity,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=g1-ring,queues=17,entries=4095,fw_cpu_ns=1",
    });
    qos_add_test("ring-capacity-bbssd", "femu", femu_test_g1_ring_capacity,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=g1-ring,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,queues=17,entries=4095",
    });
    qos_add_test("ring-full-bbssd", "femu", femu_test_g1_ring_full,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=g1-small,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2",
    });
    qos_add_test("cq-full-deep-nossd", "femu", femu_test_g1_cq_backlog,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_g1_cqf_pow2,
        .edge.extra_device_opts = "id=g1-cqfull,fw_cpu_ns=1",
    });
    qos_add_test("cq-full-deep-bbssd", "femu", femu_test_g1_cq_backlog,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_g1_cqf_pow2,
        .edge.extra_device_opts =
            "id=g1-cqfull,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2",
    });
    qos_add_test("cq-full-odd-nossd", "femu", femu_test_g1_cq_backlog,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_g1_cqf_odd,
        .edge.extra_device_opts = "id=g1-cqodd,fw_cpu_ns=1,entries=99",
    });
    qos_add_test("cq-full-odd-bbssd", "femu", femu_test_g1_cq_backlog,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_g1_cqf_odd,
        .edge.extra_device_opts =
            "id=g1-cqodd,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,entries=99",
    });
    qos_add_test("fdp-256-handles", "femu", femu_test_g1_fdp_handles,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=640,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=g1sub",
    });
    qos_add_test("fdp-256-handles-list", "femu", femu_test_g1_fdp_handles,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=640,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,subsys=g1sub,namespace_phls=255:128",
        .arg = (void *)"list",
    });
    qos_add_test("kv-value-max", "femu", femu_test_g1_kv_value_max,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-kv,devsz_mb=512,femu_mode=5,mdts=9",
    });
    qos_add_test("kv-value-mdts", "femu", femu_test_g1_kv_value_mdts,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-kv,devsz_mb=512,femu_mode=5,mdts=8",
    });
    qos_add_test("odd-dptr-layouts", "femu", femu_test_g1_dptr_layouts,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=g1-dptr,sgl=on,oncs=0x5",
    });
    for (int i = 0; i < ARRAY_SIZE(femu_caps_cfgs); i++) {
        qos_add_test(femu_caps_cfgs[i].name, "femu", femu_test_caps,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts = femu_caps_cfgs[i].opts,
            .before = femu_caps_cfgs[i].before,
            .arg = (void *)&femu_caps_cfgs[i],
        });
    }
    qos_add_test("dma-target-compare-status", "femu",
                 femu_test_dma_target_compare_status, NULL);
    qos_add_test("dma-target-prp1", "femu", femu_test_dma_target_prp1, NULL);
    qos_add_test("dma-target-prp-list", "femu",
                 femu_test_dma_target_prp_list, NULL);
    qos_add_test("dma-target-sgl", "femu", femu_test_dma_target_sgl, NULL);
    qos_add_test("dma-target-sgl-chain", "femu",
                 femu_test_dma_target_sgl_chain, NULL);
    qos_add_test("dma-target-single-prp", "femu",
                 femu_test_dma_target_single_prp, NULL);
    qos_add_test("dma-target-pause", "femu", femu_test_dma_target_pause,
                 NULL);
    qos_add_test("dma-peer-pause", "femu", femu_test_dma_peer_pause, NULL);
    qos_add_test("dma-target-peer-cmb", "femu",
                 femu_test_dma_target_peer_cmb, NULL);
    qos_add_test("dma-target-peer-replug", "femu",
                 femu_test_dma_target_peer_replug, NULL);
    qos_add_test("dma-target-peer-edge", "femu",
                 femu_test_dma_target_peer_edge, NULL);
    qos_add_test("dma-target-peer-reset", "femu",
                 femu_test_dma_target_peer_reset, NULL);
    qos_add_test("dma-target-cmb-queues", "femu",
                 femu_test_dma_target_cmb_queues, NULL);
    qos_add_test("pcie-fabric-uplink", "femu",
                 femu_test_pcie_fabric_uplink, NULL);
    qos_add_test("memdev-and-reserve", "femu",
                 femu_test_memdev_and_reserve, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,backend_reserve=off,oncs=0x1f,dlfeat=1",
    });
    qos_add_test("coarse-iu-ops", "femu",
                 femu_test_coarse_iu_ops, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=2,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,mapping=coarse-iu,iu_pages=4,buffer_size=16,"
            "oncs=0x19f,perf_hints=on",
    });
    qos_add_test("pi-rw-coarse-iu", "femu", femu_test_pi_rw,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(8),
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "mapping=coarse-iu,iu_pages=4,pi=on,meta=8,mc=3,oncs=0x19f,mdts=1",
    });
    qos_add_test("sparse-persist-implicit-seq", "femu",
                 femu_test_sparse_persist_and_implicit_seq, NULL);
    qos_add_test("poll-adaptive-races", "femu",
                 femu_test_poll_adaptive_races, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,poll_mode=adaptive,multipoller_enabled=1,poller_ratio=2,"
            "queues=4,intc=1,intc_thresh=4,pg_rd_lat=50000,pg_wr_lat=200000,"
            "blk_er_lat=2000000",
    });
    qos_add_test("ftl-workers-power-broker", "femu",
                 femu_test_ftl_workers_and_power_broker, NULL);
    qos_add_test("fdp-inline", "femu", femu_test_lun_inline,
                 &(QOSGraphTestOptions) { .arg = (void *)"fdp" });
    qos_add_test("fdp-inline-mixed", "femu", femu_test_inline_mixed,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=mix,femu_mode=1,devsz_mb=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=16,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,queues=2,multipoller_enabled=1,poller_ratio=1,"
            "ftl_inline=on,subsys=fdpsub"
    });
    qos_add_test("bbssd-inline-mixed", "femu", femu_test_inline_mixed,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=mix,femu_mode=1,devsz_mb=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=16,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,queues=2,multipoller_enabled=1,poller_ratio=1,ftl_inline=on"
    });
    qos_add_test("bbssd-inline", "femu", femu_test_lun_inline, NULL);
    qos_add_test("ftl-inline", "femu", femu_test_ftl_inline, NULL);
    qos_add_test("pass2-staging-and-cut", "femu",
                 femu_test_pass2_staging_and_cut, NULL);
    qos_add_test("rber-vth-and-ldpc", "femu",
                 femu_test_rber_vth_and_ldpc, NULL);
    qos_add_test("fdp-interference", "femu",
                 femu_test_fdp_interference, NULL);
    qos_add_test("cxl-dcd-full", "femu", femu_test_cxl_dcd_full, NULL);
    qos_add_test("cxl-dcd-lifecycle", "femu",
                 femu_test_cxl_dcd_lifecycle, NULL);
    qos_add_test("sriov-pf-vf-io", "femu",
                 femu_test_sriov_pf_vf, NULL);
    qos_add_test("sriov-namespaces", "femu",
                 femu_test_sriov_namespaces, NULL);
    qos_add_test("vmstate-live-migrate", "femu",
                 femu_test_vmstate_live_migrate, NULL);
    qos_add_test("milestone-a-safety", "femu",
                 femu_test_milestone_a_safety, NULL);
    qos_add_test("vmstate-migrate-128mb", "femu",
                 femu_test_vmstate_migrate_128mb, NULL);
    qos_add_test("vmstate-migrate-dirty-precopy", "femu",
                 femu_test_vmstate_migrate_dirty_precopy, NULL);
    qos_add_test("vmstate-cancel-retry", "femu",
                 femu_test_vmstate_cancel_retry, NULL);
    qos_add_test("vmstate-migrate-cq-backlog", "femu",
                 femu_test_vmstate_migrate_cq_backlog, NULL);
    qos_add_test("dsa-fallback", "femu",
                 femu_test_dsa_fallback, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "hiops_dsa=on,dsa_min_copy=4096",
    });
    qos_add_test("causal-fw-fabric", "femu",
                 femu_test_causal_fw_fabric, NULL);
    qos_add_test("zns-async-reset-wl", "femu",
                 femu_test_zns_async_reset_and_wl, NULL);
    qos_add_test("oneshot-and-preempt", "femu",
                 femu_test_oneshot_and_preempt, NULL);
    qos_add_test("oneshot-tier-fdp-cut-dram", "femu",
                 femu_test_oneshot_tier_fdp_cut_dram, NULL);
    qos_add_test("zns-gen-and-wear-pool", "femu",
                 femu_test_zns_gen_and_wear_pool, NULL);
    qos_add_test("policy-plugin-live", "femu",
                 femu_test_policy_plugin_live, NULL);
    qos_add_test("bbssd-ftl-shards", "femu",
                 femu_test_bbssd_ftl_shards, NULL);
    qos_add_test("bbssd-ftl-shards-migrate", "femu",
                 femu_test_bbssd_ftl_shards_migrate, NULL);
    qos_add_test("backend-sparse-and-metaonly", "femu",
                 femu_test_backend_sparse_and_metaonly, NULL);
    qos_add_test("bbssd-compress-impr-rber", "femu",
                 femu_test_bbssd_compress_impr_rber, NULL);
    qos_add_test("nvme-tp4159-cdq-migration", "femu",
                 femu_test_nvme_tp4159_cdq_migration, NULL);
    qos_add_test("cxl-hbf-and-hdmdb-uffd", "femu",
                 femu_test_cxl_hbf_and_hdmdb_uffd, NULL);
    qos_add_test("props-cov-bbssd-tuning", "femu",
                 femu_test_props_bbssd_tuning, NULL);
    qos_add_test("props-cov-fdp-streams", "femu",
                 femu_test_props_fdp_streams, NULL);
    qos_add_test("props-cov-modes", "femu",
                 femu_test_props_modes, NULL);
}
