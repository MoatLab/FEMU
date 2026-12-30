/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-reg.h"

void femu_register_tests_bbssd_a(void)
{
    /* the hot-plugged controller goes away; the next test needs a new QEMU */
    qos_add_test("plm-hold-unplug", "femu", femu_test_plm_hold_unplug,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-wait", "femu", femu_test_plm_pace_wait,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=plmp," FEMU_PLM_PACE_GEO
            ",pg_rd_lat=200000,pg_wr_lat=1000000,blk_er_lat=10000000,"
            "plm_ndwin_gc_us=5000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-rate", "femu", femu_test_plm_pace_rate,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmp,femu_mode=1,devsz_mb=64,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=64,blks_per_pl=32,pls_per_lun=1,luns_per_ch=4,"
            "nchs=4,gc_thres_pcent=90,gc_thres_pcent_high=95,rrl=on,"
            "plm=on,subsys=plmsub,plm_dtwin_ms=3600000,plm_ndwin_lines=10,"
            "pg_rd_lat=400000,pg_wr_lat=2000000,blk_er_lat=20000000,"
            "plm_ndwin_gc_us=10000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-hold", "femu", femu_test_plm_pace_hold,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmp," FEMU_PLM_PACE_GEO ",plm_ndwin_min_ms=1000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-io-hold", "femu", femu_test_plm_pace_io_hold,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmq,femu_mode=1,rrl=on,plm=on,subsys=plmsub,"
            "plm_ndwin_min_ms=1000,plm_dtwin_ms=3600000,"
            "pg_wr_lat=1500000000," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-stall", "femu", femu_test_plm_pace_stall,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=plmp," FEMU_PLM_PACE_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-cap", "femu", femu_test_plm_pace_cap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmp," FEMU_PLM_PACE_GEO ",blk_er_lat=2000000000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-forced", "femu", femu_test_plm_pace_forced,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmp," FEMU_PLM_PACE_GEO ",blk_er_lat=500000000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-zero", "femu", femu_test_plm_pace_zero,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=plmz," FEMU_PLM_PACE_GEO
            ",plm_ndwin_gc_us=0,plm_ndwin_min_ms=1000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-off", "femu", femu_test_plm_pace_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmn,femu_mode=1,devsz_mb=16,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=64,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=90,gc_thres_pcent_high=95",
    });
    qos_add_test("plm-pace-reset", "femu", femu_test_plm_pace_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmr," FEMU_PLM_PACE_GEO ",blk_er_lat=500000000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-churn", "femu", femu_test_plm_pace_churn,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmc," FEMU_PLM_PACE_GEO ",blk_er_lat=500000000",
        .before = femu_plm_before,
    });
    {
        static const char *const rel[] = { "lpe", "format", "gcus" };

        for (size_t i = 0; i < ARRAY_SIZE(rel); i++) {
            g_autofree char *name = g_strdup_printf("plm-pace-release-%s",
                                                    rel[i]);

            qos_add_test(name, "femu", femu_test_plm_pace_release,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts =
                    "id=plmx," FEMU_PLM_PACE_GEO ",blk_er_lat=500000000",
                .before = femu_plm_before,
                .arg = (void *)rel[i],
            });
        }
    }
    qos_add_test("plm-pace-maint", "femu", femu_test_plm_pace_maint,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95,gc_idle_ms=5,"
            "read_reclaim_limit=4,maint_idle=on,rrl=on,plm=on,"
            "subsys=plmsub,plm_dtwin_ms=3600000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-cap-min", "femu", femu_test_plm_pace_cap_min,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=plmm," FEMU_PLM_PACE_GEO
            ",plm_ndwin_ms=10000,plm_ndwin_min_ms=8000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-spin", "femu", femu_test_plm_pace_spin,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plms," FEMU_PLM_PACE_GEO ",blk_er_lat=500000000",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-band", "femu", femu_test_plm_pace_band,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmb,femu_mode=1,devsz_mb=16,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=64,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=90,gc_thres_pcent_high=95,rrl=on,"
            "plm=on,subsys=plmsub,plm_dtwin_ms=3600000,plm_ndwin_lines=2",
        .before = femu_plm_before,
    });
    qos_add_test("plm-pace-band-valid", "femu",
                 femu_test_plm_pace_band_valid,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmv,femu_mode=1,devsz_mb=27,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=64,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=90,gc_thres_pcent_high=95,"
            "gc_bg_invalid_pcent=20,rrl=on,plm=on,subsys=plmsub,"
            "plm_dtwin_ms=3600000,plm_ndwin_lines=2",
        .before = femu_plm_before,
    });
    qos_add_test("plm-gc-record-2pl", "femu", femu_test_plm_gc_record_2pl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg2,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=40,pls_per_lun=2,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95,rrl=on,"
            "plm=on,subsys=plmsub,plm_dtwin_ms=3600000,plm_ndwin_lines=8,"
            "plm_ndwin_gc_us=0",
        .before = femu_plm_before,
    });
    qos_add_test("plm-golden-off", "femu", femu_test_plm_golden_off,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"plain",
        .edge.extra_device_opts = "femu_mode=1,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-golden-off-rrl", "femu", femu_test_plm_golden_off,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rrl",
        .edge.extra_device_opts =
            "femu_mode=1,rrl=on,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("rber-clean", "femu", femu_test_rber_scripted,
                 &(QOSGraphTestOptions) { .arg = (void *)"clean",
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1"
            ",pg_rd_lat=100000000" });
    qos_add_test("rber-disturb", "femu", femu_test_rber_disturb,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1"
            ",rber_read_double=1,ecc_cw_bytes=1024,ecc_hard_bits=40,"
            "ecc_soft_bits=72,rr_gain=2,rr_floor_pct=10,rr_soft_senses=3,"
            "rr_soft_ns=20000,rber_seed=7,rber_pe_double=0,"
            "rber_age_double_sec=0" });
    qos_add_test("rber-refused", "femu", femu_test_rber_refused, NULL);
    qos_add_test("rber-off", "femu", femu_test_rber_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=0" });
    qos_add_test("rber-age", "femu", femu_test_rber_age,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1,pd_open_age=on,age_scale=1000000,"
            "rber_age_double_sec=1000" });
    qos_add_test("rber-age-hot", "femu", femu_test_rber_age,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1,pd_open_age=on,age_scale=1000000,"
            "rber_age_double_sec=1000000,temperature=350,rber_age_temp_k=5" });
    qos_add_test("rber-wear", "femu", femu_test_rber_wear,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=2000000,rber_pe_double=1" });
    qos_add_test("link-write-first", "femu", femu_test_link_write_order,
                 &(QOSGraphTestOptions) { .arg = (void *)"first",
        .edge.extra_device_opts =
            "id=link,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pcie_bandwidth_mbps=1" });
    qos_add_test("link-write-old", "femu", femu_test_link_write_order,
                 &(QOSGraphTestOptions) { .arg = (void *)"old",
        .edge.extra_device_opts =
            "id=link,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pcie_bandwidth_mbps=1"
            ",pcie_write_first=off" });
    qos_add_test("identify-fmt", "femu", femu_test_identify_fmt,
                 &(QOSGraphTestOptions) { .arg = (void *)"plain",
        .edge.extra_device_opts = "id=fmt21a,ns_mgmt=on" });
    qos_add_test("identify-fmt-meta", "femu", femu_test_identify_fmt,
                 &(QOSGraphTestOptions) { .arg = (void *)"meta",
        .edge.extra_device_opts = "id=fmt21b,ns_mgmt=on,meta=8,mc=3,pi=on" });
    qos_add_test("identify-fmt-bbssd", "femu", femu_test_identify_fmt,
                 &(QOSGraphTestOptions) { .arg = (void *)"plain",
        .edge.extra_device_opts =
            "id=fmt21c,femu_mode=1,ns_mgmt=on,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,"
            "nchs=4" });
    qos_add_test("identify-fmt-empty", "femu", femu_test_identify_fmt,
                 &(QOSGraphTestOptions) { .arg = (void *)"empty",
        .edge.extra_device_opts = "id=fmt21d,ns_mgmt=on" });
    qos_add_test("identify-fmt-off", "femu", femu_test_identify_fmt_off,
                 NULL);
    qos_add_test("kv-identify-fmt", "femu", femu_test_kv_identify_fmt,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=kvfmt21,femu_mode=5,namespaces=2,namespace_sizes=24M,,8M,"
            "devsz_mb=32" });
    /* a device line of its own each, so the error ring starts empty */
    qos_add_test("error-log-fields-nvm", "femu", femu_test_error_log_fields,
                 &(QOSGraphTestOptions) { .arg = (void *)"nvm",
        .edge.extra_device_opts = "id=err21nvm" });
    qos_add_test("error-log-fields-zns", "femu", femu_test_error_log_fields,
                 &(QOSGraphTestOptions) { .arg = (void *)"zns",
        .edge.extra_device_opts = "id=err21zns,femu_mode=3,devsz_mb=64" });
    qos_add_test("error-log-fields-admin", "femu", femu_test_error_log_fields,
                 &(QOSGraphTestOptions) { .arg = (void *)"admin",
        .edge.extra_device_opts = "id=err21adm,ns_mgmt=on" });
    qos_add_test("error-log-fields-ocssd", "femu", femu_test_error_log_fields,
                 &(QOSGraphTestOptions) { .arg = (void *)"ocssd",
        .edge.extra_device_opts = "id=err21oc,femu_mode=0,lpgs_per_blk=64" });
    qos_add_test("dpc-first-refused", "femu", femu_test_dpc_first_refused,
                 NULL);
    qos_add_test("format-pi-needs-metadata", "femu",
                 femu_test_format_pi_needs_metadata,
                 &(QOSGraphTestOptions) {
        /* Type 1, last eight bytes, is advertised; no format has metadata */
        .edge.extra_device_opts = "dpc=0x11"
    });
    qos_add_test("format", "femu", femu_test_format,
                 &(QOSGraphTestOptions) {
        /* start with 4 KiB blocks so a format to 512 grows the block count */
        .edge.extra_device_opts = "lba_index=3"
    });
    qos_add_test("log-pages", "femu", femu_test_log_pages, NULL);
    qos_add_test("spare-at-threshold", "femu", femu_test_spare_threshold,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"80",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=100,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "nand_bad_blocks=80,subsys=fdpsub"
    });
    qos_add_test("spare-below-threshold", "femu", femu_test_spare_threshold,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"81",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=100,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "nand_bad_blocks=81,subsys=fdpsub"
    });
    qos_add_test("get-lba-status", "femu", femu_test_get_lba_status,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "oncs=0x19f"
    });
    qos_add_test("lsi-feature", "femu", femu_test_lsi_feature, NULL);
    qos_add_test("lsi-log", "femu", femu_test_lsi_log,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "oncs=0x19f"
    });
    qos_add_test("lsi-many", "femu", femu_test_lsi_many,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "oncs=0x19f"
    });
    qos_add_test("lsi-alert", "femu", femu_test_lsi_alert,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-poll", "femu", femu_test_lsi_poll,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-component", "femu", femu_test_lsi_component,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-qfull", "femu", femu_test_lsi_qfull,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-disable", "femu", femu_test_lsi_disable,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-reset", "femu", femu_test_lsi_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-wrap", "femu", femu_test_lsi_wrap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-wu-race", "femu", femu_test_lsi_wu_race,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV ",multipoller_enabled=1"
    });
    qos_add_test("lsi-publish", "femu", femu_test_lsi_publish,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-format", "femu", femu_test_lsi_format,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("lsi-sanitize", "femu", femu_test_lsi_sanitize,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV ",sanitize_ops=on"
    });
    qos_add_test("lsi-recreate", "femu", femu_test_lsi_recreate,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV ",ns_mgmt=on,femu_mode=1,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,"
            "pls_per_lun=1,luns_per_ch=4,nchs=4"
    });
    qos_add_test("lsi-persist", "femu", femu_test_lsi_persist, NULL);
    qos_add_test("lsi-persist-pub", "femu", femu_test_lsi_persist_pub, NULL);
    qos_add_test("lsi-persist-live", "femu", femu_test_lsi_persist_live,
                 NULL);
    qos_add_test("lsi-gls-race", "femu", femu_test_lsi_gls_race,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_LSI_DEV
    });
    qos_add_test("mdts0-reports", "femu", femu_test_mdts0_reports,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "oncs=0x19f,mdts=0"
    });
    qos_add_test("mdts0-zone-report", "femu", femu_test_mdts0_zone_report,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512,mdts=0"
    });
    qos_add_test("report-zero-tail", "femu", femu_test_report_zero_tail,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,lba_index=3,"
            "subsys=fdpsub",
    });
    qos_add_test("timestamp", "femu", femu_test_timestamp, NULL);
    qos_add_test("persistent-event-log", "femu", femu_test_pel,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on",
        .arg = GUINT_TO_POINTER(1),
    });
    qos_add_test("persistent-event-log-fixed", "femu", femu_test_pel, NULL);
    qos_add_test("ns-mgmt-bbssd-lifecycle", "femu",
                 femu_test_ns_mgmt_commands, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "ns_mgmt=on,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4",
    });
    qos_add_test("ns-mgmt-bbssd-cap", "femu",
                 femu_test_ns_mgmt_bbssd_cap, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "ns_mgmt=on,femu_mode=1,namespace_sizes=1M,secsz=512,"
            "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,"
            "pls_per_lun=1,luns_per_ch=1,nchs=1",
    });
    qos_add_test("ns-mgmt-bbssd-cap-custom", "femu",
                 femu_test_ns_mgmt_bbssd_cap, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "ns_mgmt=on,femu_mode=1,bbssd_ns_limit=2,namespace_sizes=1M,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,"
            "pls_per_lun=1,luns_per_ch=1,nchs=1",
        .arg = GUINT_TO_POINTER(2),
    });
    qos_add_test("ns-mgmt-bbssd-boot-cap", "femu",
                 femu_test_ns_mgmt_bbssd_boot_cap, NULL);
    qos_add_test("ns-mgmt-bbssd-isolation", "femu",
                 femu_test_ns_mgmt_bbssd_isolation, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=ns-test,ns_mgmt=on,femu_mode=1,oacs=0x2,namespaces=2,"
            "namespace_sizes=2M,,2M,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=40,"
            "pls_per_lun=1,luns_per_ch=1,nchs=1",
    });
    qos_add_test("ns-mgmt-bbssd-capacity", "femu",
                 femu_test_ns_mgmt_bbssd_capacity, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "ns_mgmt=on,femu_mode=1,namespaces=2,namespace_sizes=2M,,2M,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
            "pls_per_lun=1,luns_per_ch=1,nchs=1",
    });
    qos_add_test("ns-mgmt-bbssd-retire", "femu",
                 femu_test_ns_retire, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=ns-test,ns_mgmt=on,femu_mode=1,namespaces=2,buffer_size=16,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,"
            "pls_per_lun=1,luns_per_ch=4,nchs=4",
        .arg = GUINT_TO_POINTER(1),
    });
    qos_add_test("ns-mgmt-unavailable-mixed", "femu",
                 femu_test_ns_mgmt_unavailable, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "ns_mgmt=on,namespaces=2,namespace_modes=nossd,,bbssd,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,"
            "pls_per_lun=1,luns_per_ch=4,nchs=4",
        .arg = GUINT_TO_POINTER(2),
    });
    qos_add_test("ns-mgmt-unavailable-fdp", "femu",
                 femu_test_ns_mgmt_unavailable, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "subsys=fdpsub",
        .arg = GUINT_TO_POINTER(1),
    });
    qos_add_test("ns-mgmt-unavailable-zoned", "femu",
                 femu_test_ns_mgmt_unavailable, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on,femu_mode=3",
        .arg = GUINT_TO_POINTER(1),
    });
    qos_add_test("ns-mgmt-pel", "femu", femu_test_ns_mgmt_pel,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "ns_mgmt=on"
    });
    qos_add_test("pel-file-quit", "femu", femu_test_pel_file_quit, NULL);
    qos_add_test("pel-file-quit-media", "femu", femu_test_pel_file_quit,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("pel-file-invalid", "femu", femu_test_pel_file_invalid, NULL);
    qos_add_test("pel-file", "femu", femu_test_pel_file, NULL);
    qos_add_test("persist-bbssd", "femu", femu_test_persist, NULL);
    qos_add_test("persist-zns-opal", "femu", femu_test_persist_zns_opal, NULL);
    qos_add_test("persist-nand-tiers", "femu", femu_test_persist_ftl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)",nand_tiers=slc:4+mlc:8+tlc:12+qlc:16",
    });
    qos_add_test("persist-incremental", "femu", femu_test_incremental, NULL);
    qos_add_test("persist-ftl", "femu", femu_test_persist_ftl, NULL);
    qos_add_test("precon-base", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) { .arg = (void *)&femu_precon_base });
    qos_add_test("precon-seq", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) { .arg = (void *)&femu_precon_seq });
    qos_add_test("precon-policy", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_precon_policy });
    qos_add_test("precon-buffer", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_precon_buffer });
    qos_add_test("precon-wear", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) { .arg = (void *)&femu_precon_wear });
    qos_add_test("precon-pace", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) { .arg = (void *)&femu_precon_pace });
    qos_add_test("precon-permuted-hotcold", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_precon_permuted_hotcold });
    qos_add_test("precon-control-break", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_precon_break });
    qos_add_test("precon-control-short", "femu", femu_test_precon,
                 &(QOSGraphTestOptions) {
        .arg = (void *)&femu_precon_short });
    qos_add_test("precon-refused", "femu", femu_test_precon_refused, NULL);
    qos_add_test("precon-persist", "femu", femu_test_precon_persist, NULL);
    qos_add_test("persist-aging-wear", "femu", femu_test_persist_aging,
                 &(QOSGraphTestOptions) { .arg = (void *)"wear" });
    qos_add_test("persist-aging-eol", "femu", femu_test_persist_aging,
                 &(QOSGraphTestOptions) { .arg = (void *)"eol" });
    qos_add_test("persist-aging-rber", "femu", femu_test_persist_aging,
                 &(QOSGraphTestOptions) { .arg = (void *)"rber" });
    qos_add_test("persist-aging-files", "femu", femu_test_persist_aging_files,
                 NULL);
    qos_add_test("persist-retention", "femu", femu_test_persist_retention,
                 NULL);
    qos_add_test("die-slow", "femu", femu_test_die_slow,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=ds,femu_mode=1,devsz_mb=64,pg_rd_lat=20000000,die_slow=on",
    });
    qos_add_test("die-slow-off", "femu", femu_test_die_slow_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=ds,femu_mode=1,devsz_mb=64",
    });
    qos_add_test("die-slow-events", "femu", femu_test_die_slow_events, NULL);
    qos_add_test("die-stats", "femu", femu_test_die_stats,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=dst,femu_mode=1,devsz_mb=64,pg_rd_lat=20000000,die_stats=on",
    });
    qos_add_test("die-thermal", "femu", femu_test_die_stats,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"thermal",
        .edge.extra_device_opts =
            "id=dst,femu_mode=1,devsz_mb=64,pg_rd_lat=20000000,die_stats=on,"
            "die_thermal_tau_ms=100,die_thermal_r=50,temperature=300,"
            "energy_read_nj=10000000,energy_prog_nj=200000",
    });
    qos_add_test("die-stats-refused", "femu", femu_test_die_stats_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=dso,femu_mode=1,devsz_mb=64",
    });
    qos_add_test("ready-delay", "femu", femu_test_ready_delay,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=rdy,femu_mode=1,devsz_mb=16,ready_ms=200",
    });
    qos_add_test("recovery-delay", "femu", femu_test_recovery_delay,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rec,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "femu_mode=1,buffer_size=16,vwc=1,power_loss=on,"
            "ready_ms=50,recovery_ms=300",
    });
    qos_add_test("ready-sysreset", "femu", femu_test_ready_sysreset, NULL);
    qos_add_test("arb-burst", "femu", femu_test_arb_burst, NULL);
    for (size_t i = 0; i < ARRAY_SIZE(femu_wrr_cases); i++) {
        g_autofree char *name = g_strdup_printf("wrr-%zu", i);

        qos_add_test(name, "femu", femu_test_wrr,
                     &(QOSGraphTestOptions) {
            .arg = (void *)&femu_wrr_cases[i],
        });
    }
    qos_add_test("wrr-refused", "femu", femu_test_wrr_refused, NULL);
    qos_add_test("wrr-blocked", "femu", femu_test_wrr_blocked, NULL);
    qos_add_test("ready-bad", "femu", femu_test_ready_bad,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=rdb0,femu_mode=1,devsz_mb=16",
    });
    qos_add_test("events", "femu", femu_test_events, NULL);
    qos_add_test("events-seed", "femu", femu_test_events_seed, NULL);
    qos_add_test("events-bad", "femu", femu_test_events_bad, NULL);
    qos_add_test("events-timer", "femu", femu_test_events_timer, NULL);
    qos_add_test("fsched-bad", "femu", femu_test_fsched_bad, NULL);
    qos_add_test("fsched-match", "femu", femu_test_fsched_match, NULL);
    qos_add_test("fsched-ppm", "femu", femu_test_fsched_ppm, NULL);
    qos_add_test("fsched-mdts", "femu", femu_test_fsched_mdts, NULL);
    qos_add_test("fsched-unplug", "femu", femu_test_fsched_unplug, NULL);
    qos_add_test("fsched-groups", "femu", femu_test_fsched_groups, NULL);
    qos_add_test("fsched-records", "femu", femu_test_fsched_records, NULL);
    qos_add_test("fsched-window", "femu", femu_test_fsched_window, NULL);
    qos_add_test("fsched-overflow", "femu", femu_test_fsched_overflow, NULL);
    qos_add_test("fsched-replay", "femu", femu_test_fsched_replay, NULL);
    qos_add_test("fsched-log-files", "femu", femu_test_fsched_log_files,
                 NULL);
    qos_add_test("fsched-log-unplug", "femu", femu_test_fsched_log_unplug,
                 NULL);
    qos_add_test("fsched-flush-lie", "femu", femu_test_fsched_flush_lie,
                 NULL);
    qos_add_test("fsched-fua-lie", "femu", femu_test_fsched_fua_lie, NULL);
    qos_add_test("fsched-lie-reasons", "femu", femu_test_fsched_lie_reasons,
                 NULL);
    qos_add_test("fsched-fused", "femu", femu_test_fsched_fused, NULL);
    qos_add_test("fsched-wbf-flush", "femu", femu_test_fsched_wbf_flush,
                 NULL);
    qos_add_test("fsched-wbf-write", "femu", femu_test_fsched_wbf_write,
                 NULL);
    qos_add_test("fsched-wbf-wzero", "femu", femu_test_fsched_wbf_wzero,
                 NULL);
    qos_add_test("fsched-wbf-dsm", "femu", femu_test_fsched_wbf_dsm, NULL);
    qos_add_test("fsched-wbf-copy", "femu", femu_test_fsched_wbf_copy, NULL);
    qos_add_test("fsched-wbf-wunc", "femu", femu_test_fsched_wbf_wunc, NULL);
    qos_add_test("fsched-wbf-vwc", "femu", femu_test_fsched_wbf_vwc, NULL);
    qos_add_test("fsched-wbf-wp", "femu", femu_test_fsched_wbf_wp, NULL);
    qos_add_test("fsched-wbf-format", "femu", femu_test_fsched_wbf_format,
                 NULL);
    qos_add_test("fsched-wbf-sanitize", "femu",
                 femu_test_fsched_wbf_sanitize, NULL);
    qos_add_test("fsched-wbf-bg", "femu", femu_test_fsched_wbf_bg, NULL);
    qos_add_test("fsched-wbf-hold", "femu", femu_test_fsched_wbf_hold, NULL);
    qos_add_test("fsched-wbf-fua", "femu", femu_test_fsched_wbf_fua, NULL);
    qos_add_test("fsched-wbf-aer", "femu", femu_test_fsched_wbf_aer, NULL);
    qos_add_test("fsched-wbf-ns", "femu", femu_test_fsched_wbf_ns, NULL);
    qos_add_test("fsched-wbf-slots", "femu", femu_test_fsched_wbf_slots,
                 NULL);
    qos_add_test("fsched-hang-io", "femu", femu_test_fsched_hang_io, NULL);
    qos_add_test("fsched-hang-reclaim", "femu",
                 femu_test_fsched_hang_reclaim, NULL);
    qos_add_test("fsched-hang-count", "femu", femu_test_fsched_hang_count,
                 NULL);
    qos_add_test("fsched-hang-mix", "femu", femu_test_fsched_hang_mix, NULL);
    qos_add_test("fsched-hang-report", "femu", femu_test_fsched_hang_report,
                 NULL);
    qos_add_test("fsched-cfs", "femu", femu_test_fsched_cfs, NULL);
    qos_add_test("fsched-cfs-paths", "femu", femu_test_fsched_cfs_paths,
                 NULL);
    qos_add_test("fsched-start", "femu", femu_test_fsched_start, NULL);
    qos_add_test("fsched-start-early", "femu", femu_test_fsched_start_early,
                 NULL);
    qos_add_test("fsched-fdp-full", "femu", femu_test_fsched_fdp_full, NULL);
    qos_add_test("fsched-fdp-ns", "femu", femu_test_fsched_fdp_ns, NULL);
    qos_add_test("fsched-fdp-wbf-fua", "femu",
                 femu_test_fsched_wbf_fua,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("fsched-fdp-sdc-span", "femu",
                 femu_test_fsched_sdc_span,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("fsched-fdp-sdc", "femu",
                 femu_test_fsched_sdc,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("fsched-fdp-cut-lie", "femu",
                 femu_test_fsched_cut_lie,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("fsched-fdp-cut-keep", "femu",
                 femu_test_fsched_cut_keep,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("fsched-fdp-cut-grain", "femu",
                 femu_test_fsched_cut_grain,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("fsched-fdp-cut-ns", "femu",
                 femu_test_fsched_cut_ns,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("fsched-cut-keep", "femu", femu_test_fsched_cut_keep, NULL);
    qos_add_test("fsched-cut-grain", "femu", femu_test_fsched_cut_grain, NULL);
    qos_add_test("fsched-cut-truncate", "femu", femu_test_fsched_cut_truncate,
                 NULL);
    qos_add_test("fsched-cut-hang", "femu", femu_test_fsched_cut_hang, NULL);
    qos_add_test("fsched-cut-refused", "femu", femu_test_fsched_cut_refused,
                 NULL);
    qos_add_test("fsched-cut-lie", "femu", femu_test_fsched_cut_lie, NULL);
    qos_add_test("fsched-cut-fence", "femu", femu_test_fsched_cut_fence, NULL);
    qos_add_test("fsched-cut-idle", "femu", femu_test_fsched_cut_idle, NULL);
    qos_add_test("fsched-cut-paths", "femu", femu_test_fsched_cut_paths, NULL);
    qos_add_test("fsched-cut-miss", "femu", femu_test_fsched_cut_miss, NULL);
    qos_add_test("fsched-cut-media", "femu", femu_test_fsched_cut_media, NULL);
    qos_add_test("fsched-cut-ns", "femu", femu_test_fsched_cut_ns, NULL);
    qos_add_test("fsched-cut-again", "femu", femu_test_fsched_cut_again, NULL);
    qos_add_test("fsched-cut-origin", "femu", femu_test_fsched_cut_origin,
                 NULL);
    qos_add_test("fsched-delay", "femu", femu_test_fsched_delay, NULL);
    qos_add_test("fsched-delay-link", "femu", femu_test_fsched_delay_link,
                 NULL);
    qos_add_test("fsched-media-fault", "femu", femu_test_fsched_media_fault,
                 NULL);
    qos_add_test("fsched-fail-wbf", "femu", femu_test_fsched_fail_wbf, NULL);
    qos_add_test("fsched-sdc", "femu", femu_test_fsched_sdc, NULL);
    qos_add_test("fsched-sdc-span", "femu", femu_test_fsched_sdc_span, NULL);
    qos_add_test("io-trace", "femu", femu_test_io_trace, NULL);
    qos_add_test("io-trace-append", "femu", femu_test_io_trace_append, NULL);
    qos_add_test("mode-names", "femu", femu_test_mode_names,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=mode-test,mode=bbssd,devsz_mb=16"
    });
    qos_add_test("checkpoint", "femu", femu_test_checkpoint, NULL);
    qos_add_test("checkpoint-reuse", "femu", femu_test_checkpoint_reuse,
                 NULL);
    qos_add_test("checkpoint-ro-dir", "femu", femu_test_checkpoint_ro_dir,
                 NULL);
    qos_add_test("zns-slc-zones", "femu", femu_test_zns_slc_zones,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=4,"
            "zns_slc_zones=2,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-slc-zones-inline", "femu", femu_test_zns_slc_zones,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"inline",
        .edge.extra_device_opts =
            "id=mixed,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=4,"
            "zns_slc_zones=2,zns_pg_rd_lat=100000000,zns_lun_contention=1,"
            "ftl_inline=on"
    });
    qos_add_test("zns-slc-zones-types", "femu", femu_test_zns_slc_zones,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"types",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=4,"
            "zns_slc_zones=2,zns_pg_rd_lat=100000000,zns_page_types=1"
    });
    qos_add_test("checkpoint-reuse-ftl", "femu",
                 femu_test_checkpoint_reuse_ftl, NULL);
    qos_add_test("save-data-background", "femu", femu_test_save_background,
                 NULL);
    qos_add_test("save-data-background-end", "femu",
                 femu_test_save_background_end, NULL);
    qos_add_test("persist-nossd", "femu", femu_test_persist,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("pel-file-media", "femu", femu_test_pel_file,
                 &(QOSGraphTestOptions) { .arg = GINT_TO_POINTER(1) });
    qos_add_test("pel-set-feature", "femu", femu_test_pel_set_feature, NULL);
    qos_add_test("pel-set-feature-buffer", "femu", femu_test_pel_set_feature,
                 &(QOSGraphTestOptions) { .arg = GUINT_TO_POINTER(1) });
    qos_add_test("persistent-event-log-events", "femu", femu_test_pel_events,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "oncs=0x86"
    });
    qos_add_test("resv", "femu", femu_test_resv,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "reservations=on,femu_mode=1,devsz_mb=64",
    });
    qos_add_test("resv-off", "femu", femu_test_resv_off, NULL);
    qos_add_test("lockdown", "femu", femu_test_lockdown,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "lockdown=on",
    });
    qos_add_test("lockdown-off", "femu", femu_test_lockdown_off, NULL);
    qos_add_test("opal-transport", "femu", femu_test_opal,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "x-opal=on",
    });
    qos_add_test("opal-session", "femu", femu_test_opal_session,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "x-opal=on,serial=opal-session",
    });
    qos_add_test("opal-locking", "femu", femu_test_opal_locking,
                 &(QOSGraphTestOptions){
        .edge.extra_device_opts = "x-opal=on,serial=opal-lock",
    });
    qos_add_test("opal-shadow", "femu", femu_test_opal_shadow, NULL);
    qos_add_test("opal-crypto-format", "femu", femu_test_opal_crypto_format,
                 NULL);
    qos_add_test("format-crypto-ns", "femu", femu_test_format_crypto_ns,
                 NULL);
    qos_add_test("opal-mpa", "femu", femu_test_opal_mpa, NULL);
    qos_add_test("opal-off", "femu", femu_test_opal_off, NULL);
    qos_add_test("opal-refused", "femu", femu_test_opal_refused, NULL);
    qos_add_test("kpio-flow", "femu", femu_test_kpio_flow,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "kpio=on,kpio_tags=8,serial=kpio",
    });
    qos_add_test("kpio-rules", "femu", femu_test_kpio_rules,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "kpio=on,kpio_tags=8,serial=kpio-r,"
                                  "oncs=415,crypto_mbps=4000",
    });
    qos_add_test("kpio-refused", "femu", femu_test_kpio_refused, NULL);
    qos_add_test("kpio-reset", "femu", femu_test_kpio_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "kpio=on,kpio_tags=8,serial=kpio-x,id=kpx",
    });
    qos_add_test("kpio-persist", "femu", femu_test_kpio_persist, NULL);
    qos_add_test("kpio-subsys", "femu", femu_test_kpio_subsys,
                 &(QOSGraphTestOptions) {
        .before = femu_kpio_subsys_before,
        .edge.extra_device_opts = "kpio=on,kpio_tags=4,serial=kpio-s,"
                                  "subsys=kpsub",
    });
    qos_add_test("kpio-shared", "femu", femu_test_kpio_shared,
                 &(QOSGraphTestOptions) {
        .before = femu_kpio_shared_before,
    });
    qos_add_test("kpio-cxl", "femu", femu_test_kpio_cxl, NULL);
    qos_add_test("spdm-doe-chain", "femu", femu_test_spdm_chain, NULL);
    qos_add_test("spdm-doe-mailbox", "femu", femu_test_spdm_mailbox, NULL);
    qos_add_test("spdm-doe-framing", "femu", femu_test_spdm_framing, NULL);
    qos_add_test("spdm-doe-deadline", "femu", femu_test_spdm_deadline, NULL);
    qos_add_test("spdm-doe-reset", "femu", femu_test_spdm_reset, NULL);
    qos_add_test("spdm-doe-reset-failure", "femu", femu_test_spdm_reset_fail,
                 NULL);
    qos_add_test("spdm-doe-isolation", "femu", femu_test_spdm_isolation, NULL);
    qos_add_test("spdm-doe-lifecycle", "femu", femu_test_spdm_lifecycle, NULL);
    qos_add_test("spdm-nvme-probe", "femu", femu_test_spdm_nvme_probe, NULL);
    qos_add_test("spdm-nvme-caps", "femu", femu_test_spdm_nvme_caps, NULL);
    qos_add_test("spdm-nvme-ops", "femu", femu_test_spdm_nvme_ops, NULL);
    qos_add_test("spdm-nvme-framing", "femu", femu_test_spdm_nvme_framing,
                 NULL);
    qos_add_test("spdm-nvme-coexist", "femu", femu_test_spdm_nvme_coexist,
                 NULL);
    qos_add_test("spdm-nvme-reset", "femu", femu_test_spdm_nvme_reset, NULL);
    qos_add_test("spdm-nvme-flr", "femu", femu_test_spdm_nvme_flr, NULL);
    qos_add_test("spdm-nvme-reset-failure", "femu",
                 femu_test_spdm_nvme_reset_fail, NULL);
    qos_add_test("spdm-nvme-exchange", "femu", femu_test_spdm_nvme_exchange,
                 NULL);
    qos_add_test("spdm-nvme-lifecycle", "femu", femu_test_spdm_nvme_lifecycle,
                 NULL);
    qos_add_test("mi-caps", "femu", femu_test_mi_caps, NULL);
    qos_add_test("mi-header", "femu", femu_test_mi_header, NULL);
    qos_add_test("mi-vpd", "femu", femu_test_mi_vpd, NULL);
    qos_add_test("mi-health", "femu", femu_test_mi_health, NULL);
    qos_add_test("mi-reset", "femu", femu_test_mi_reset, NULL);
    qos_add_test("mi-flr-cfs", "femu", femu_test_mi_flr_cfs, NULL);
    qos_add_test("mi-flr", "femu", femu_test_mi_flr, NULL);
    qos_add_test("mi-peer-shutdown", "femu", femu_test_mi_peer_shutdown, NULL);
    qos_add_test("mi-subsys", "femu", femu_test_mi_subsys, NULL);
    qos_add_test("mi-read-ds", "femu", femu_test_mi_read_ds, NULL);
    qos_add_test("mi-wear", "femu", femu_test_mi_wear,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "nvme_mi=on,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "pe_cycles_rated=1"
    });
    qos_add_test("mi-nac", "femu", femu_test_mi_nac, NULL);
    qos_add_test("kpio-multi", "femu", femu_test_kpio_multi,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "kpio=on,kpio_tags=4,serial=kpio-m,"
                                  "namespaces=2,crypto_mbps=4000",
    });
    qos_add_test("kpio-sanitize", "femu", femu_test_kpio_sanitize,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "kpio=on,kpio_tags=8,serial=kpio-z,"
                                  "sanitize_ops=on,sanitize_ns=on",
    });
    qos_add_test("kpio-state", "femu", femu_test_kpio_state,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "kpio=on,kpio_tags=8,serial=kpio-s,sgl=on",
    });
    /* about 40 GiB of memory: only on a host that sets FEMU_TEST_BIG */
    if (!g_strcmp0(g_getenv("FEMU_TEST_BIG"), "1")) {
        qos_add_test("kpio-big", "femu", femu_test_kpio_big,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts = "kpio=on,kpio_tags=8,serial=kpio-b,"
                                      "devsz_mb=40960",
        });
    }
    qos_add_test("telemetry-ctrl", "femu", femu_test_telemetry_ctrl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=telc,femu_mode=1,devsz_mb=64",
    });
    qos_add_test("telemetry", "femu", femu_test_telemetry,
                 &(QOSGraphTestOptions) {
        /* the captured counters come from the FTL, which NoSSD has none of */
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4"
    });
    qos_add_test("telemetry-da4", "femu", femu_test_telemetry_da4,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "telemetry_da4=on,id=telc"
    });
    qos_add_test("log-length", "femu", femu_test_log_length, NULL);
    qos_add_test("zone-report-length", "femu", femu_test_report_length,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512",
        .arg = GINT_TO_POINTER(1),
    });
    qos_add_test("fdp-report-length", "femu", femu_test_report_length,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,subsys=fdpsub",
    });
    qos_add_test("log-length-unlimited", "femu", femu_test_log_length,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "mdts=0"
    });
    qos_add_test("oc20-set-chunks", "femu", femu_test_oc20_set_chunks,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=0,lver=2,lpgs_per_blk=64"
    });
    qos_add_test("oc20-log-length", "femu", femu_test_oc20_log_length,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=0,lver=2,lpgs_per_blk=64"
    });
    /* 19 lines of 16 pages: the forced watermark is zero free lines */
    qos_add_test("wear-off", "femu", femu_test_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0 0 0 100 0",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("wear-limit", "femu", femu_test_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"52 4 1 0 103",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=75,"
            "eol_read_only=off"
    });
    qos_add_test("wear-spread", "femu", femu_test_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"72 1 1 0 186",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=60,blk_pe_spread=50,blk_pe_seed=7,"
            "eol_read_only=off"
    });
    /* 40 lines, a floor of 18: lines retire in a row until the guard holds */
    qos_add_test("wear-retire", "femu", femu_test_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"80 80 20 0 255",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,"
            "eol_read_only=off"
    });
    /* 8 spare lines replace worn-out blocks before any line retires */
    qos_add_test("wear-spare", "femu", femu_test_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"80 80 12 0 255",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,spare_lines=8,"
            "eol_read_only=off"
    });
    /* spread limits: planes run out of spares at different times */
    qos_add_test("wear-spare-spread", "femu", femu_test_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0 13 0 37 37",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=40,blk_pe_spread=60,blk_pe_seed=3,spare_lines=8,"
            "eol_read_only=off"
    });
    /* some planes run out of spares while others have them left */
    qos_add_test("wear-spare-uneven", "femu", femu_test_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0 31 5 0 52",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=30,blk_pe_spread=60,blk_pe_seed=3,spare_lines=8,"
            "eol_read_only=off"
    });
    qos_add_test("wear-aer-spare", "femu", femu_test_wear_aer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0x1",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=75,"
            "eol_read_only=off"
    });
    qos_add_test("wear-aer-reliability", "femu", femu_test_wear_aer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0x4",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=75,"
            "eol_read_only=off"
    });
    qos_add_test("wear-aer-off", "femu", femu_test_wear_aer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0x0",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=75,"
            "eol_read_only=off"
    });
    /* CSD runs its NVM commands through the same line FTL */
    qos_add_test("wear-csd", "femu", femu_test_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"52 4 1 0 103",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=4,fdm_size=16,secsz=512,"
            "secs_per_pg=8,pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,"
            "luns_per_ch=2,nchs=2,blk_pe_limit=75,"
            "eol_read_only=off"
    });
#define FEMU_WEAR_FDP_GEO \
    "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8," \
    "pgs_per_blk=4,pls_per_lun=1,luns_per_ch=2,nchs=2,eol_read_only=off,"
    /*
     * 40 units of 16 pages. The namespace fills 16, four handles keep 8,
     * forced collection 2, plus one: a floor of 27. 13 units retire, then
     * worn-out blocks stay in service.
     */
    qos_add_test("wear-fdp-retire", "femu", femu_test_wear_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"96 52 13 0 235",
        .edge.extra_device_opts = FEMU_WEAR_FDP_GEO
            "blks_per_pl=40,blk_pe_limit=8,subsys=fdpsub"
    });
    /*
     * One unit kept free for forced collection, so a relocation often
     * takes the last free unit: the victim must then go back to the free
     * list, not retire.
     */
    qos_add_test("wear-fdp-tight", "femu", femu_test_wear_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"104 56 14 0 224 handles",
        .edge.extra_device_opts = FEMU_WEAR_FDP_GEO
            "blks_per_pl=40,blk_pe_limit=8,gc_thres_pcent=99,"
            "gc_thres_pcent_high=99,subsys=fdpsub"
    });
    /* 28 units, a floor of 26: two units retire, then blocks stay */
    qos_add_test("wear-fdp-limit", "femu", femu_test_wear_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"92 8 2 0 136",
        .edge.extra_device_opts = FEMU_WEAR_FDP_GEO
            "blks_per_pl=28,blk_pe_limit=20,subsys=fdpsub"
    });
    /*
     * Two groups of one channel, 80 units of 8 pages each, a floor of 45 in
     * each. 24 units retire, 14 of them in one group: the spare is what
     * that group has left, 21 of 35 units.
     */
    qos_add_test("wear-fdp-rg2", "femu", femu_test_wear_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0 24 24 60 37",
        .edge.extra_device_opts = FEMU_WEAR_FDP_GEO
            "blks_per_pl=80,blk_pe_limit=20,blk_pe_spread=50,blk_pe_seed=5,"
            "lba_index=3,subsys=fdpsub-rg2"
    });
    /*
     * Every write placed in group 0: that group retires its 35 units and
     * keeps worn blocks in service, the other group wears nothing, and the
     * spare is group 0's. Format then keeps the retired units.
     */
    qos_add_test("wear-fdp-rg0", "femu", femu_test_wear_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"50 37 35 0 41 rg0 format",
        .edge.extra_device_opts = FEMU_WEAR_FDP_GEO
            "blks_per_pl=80,blk_pe_limit=20,blk_pe_spread=50,blk_pe_seed=5,"
            "lba_index=3,subsys=fdpsub-rg2"
    });
    /* two planes per LUN: a unit holds a block of each plane; floor 18 */
    qos_add_test("wear-fdp-pl2", "femu", femu_test_wear_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"120 48 6 0 150",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "eol_read_only=off,blks_per_pl=24,blk_pe_limit=12,subsys=fdpsub"
    });
    qos_add_test("wear-fdp-aer-spare", "femu", femu_test_wear_aer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0x1",
        .edge.extra_device_opts = FEMU_WEAR_FDP_GEO
            "blks_per_pl=40,blk_pe_limit=8,subsys=fdpsub"
    });
    qos_add_test("wear-fdp-aer-reliability", "femu", femu_test_wear_aer,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"0x4",
        .edge.extra_device_opts = FEMU_WEAR_FDP_GEO
            "blks_per_pl=40,blk_pe_limit=8,subsys=fdpsub"
    });
    qos_add_test("wear-query", "femu", femu_test_wear_query,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=30,blk_pe_spread=60,blk_pe_seed=3,spare_lines=8,"
            "eol_read_only=off"
    });
    /* 40 lines of 16 pages, MDTS 16 KiB: one reserve line */
    qos_add_test("eol-limits", "femu", femu_test_eol_limits,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=2"
    });
    qos_add_test("eol-limits-off", "femu", femu_test_eol_limits,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=2,eol_read_only=off"
    });
    qos_add_test("eol-refused", "femu", femu_test_eol_refused, NULL);
    qos_add_test("eol-many-queues", "femu", femu_test_g1_eol_queues,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=g1-eolq,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=2,oncs=0x8,queues=32"
    });
    qos_add_test("death-early", "femu", femu_test_block_death,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"early",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,blk_early_ppm=1000000,blk_early_pe=3,spare_lines=8,eol_read_only=off"
    });
    qos_add_test("death-early-off", "femu", femu_test_block_death,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"early-off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,spare_lines=8,eol_read_only=off"
    });
    qos_add_test("death-erase", "femu", femu_test_block_death,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"erase",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,erase_fail_ppm=1000000,spare_lines=8,mdts=2"
    });
    qos_add_test("death-erase-rate", "femu", femu_test_block_death,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"erase-rate",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,erase_fail_ppm=100000,spare_lines=8,mdts=2"
    });
    /* a normal limit below the early bound: the minimum is the limit */
    qos_add_test("death-early-min", "femu", femu_test_block_death,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"early",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=2,blk_early_ppm=1000000,blk_early_pe=100,spare_lines=8,eol_read_only=off"
    });
    qos_add_test("death-early-part", "femu", femu_test_block_death,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"early-part",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,blk_pe_seed=12345,blk_early_ppm=300000,blk_early_pe=5,spare_lines=8,eol_read_only=off"
    });
    /* each erase reaches the limit of 1, and still draws */
    qos_add_test("death-erase-limit", "femu", femu_test_block_death,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"erase-limit",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1,erase_fail_ppm=1000000,spare_lines=8,mdts=2"
    });
    qos_add_test("death-refused", "femu", femu_test_block_death_refused, NULL);
    qos_add_test("dsm-partial", "femu", femu_test_dsm_partial,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "oncs=12"
    });
    qos_add_test("dsm-partial-buffer", "femu", femu_test_dsm_partial,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"buffer",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "oncs=12,buffer_size=32"
    });
    qos_add_test("dsm-partial-fdp", "femu", femu_test_dsm_partial,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "oncs=12,subsys=fdpsub"
    });
    qos_add_test("eol-wzsl-meta", "femu", femu_test_eol_wzsl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"meta",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=1,meta=8,mc=3,extended=1"
    });
    qos_add_test("eol-wzsl-nowz", "femu", femu_test_eol_wzsl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"nowz",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=2,oncs=0x195"
    });
    /* 40 lines, 8 spare lines, one reserve line: the pools run out first */
    qos_add_test("eol-ro-pool", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pool",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,spare_lines=8,mdts=2,oncs=0x19f"
    });
    /* no spare lines: lines retire down to the floor first */
    qos_add_test("eol-ro-nopool", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"nopool",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,mdts=2,oncs=0x19f"
    });
    /*
     * gc_frontier on, no spare lines: the floor keeps a line for the
     * collection write pointer too, and admitted writes still finish
     */
    qos_add_test("eol-ro-nopool-gcf", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"nopool",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,mdts=2,oncs=0x19f,gc_frontier=on"
    });
    /*
     * No forced collection reserve and 32 pages of credits: when the media
     * goes read-only, the writes in flight need the reserve lines.
     */
    qos_add_test("eol-ro-tight", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"tight",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,mdts=4,oncs=0x19f,gc_thres_pcent=99,"
            "gc_thres_pcent_high=100"
    });
    qos_add_test("eol-ro-subsys", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"subsys",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,mdts=2,oncs=0x19f,subsys=nssub",
        .before = femu_ns_subsys_before,
    });
    /* 1024 pages: TPs 0 and 1, and the CMT holds one of them */
    qos_add_test("eol-ro-dftl", "femu", femu_test_eol_dftl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"1",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=96,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,mdts=2,oncs=0x19f,mapping=dftl,x-cmt-slots=1"
    });
    /* 8-page writes, and the free lines run down to the forced 2 */
    qos_add_test("eol-ro-dftl-big", "femu", femu_test_eol_dftl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"8",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=4,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=96,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,mdts=5,oncs=0x19f,mapping=dftl,x-cmt-slots=1,"
            "gc_thres_pcent=99,gc_thres_pcent_high=100"
    });
    /* the device of dftl-tp-reserve, with 9 reserve lines */
    qos_add_test("eol-ro-dftl-tp", "femu", femu_test_eol_dftl_tp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=2,secsz=512,secs_per_pg=1,pgs_per_blk=2,"
            "blks_per_pl=1055,pls_per_lun=1,luns_per_ch=2,nchs=1,"
            "femu_mode=1,mapping=dftl,x-cmt-slots=1,gc_thres_pcent=100,"
            "gc_thres_pcent_high=100,blk_pe_limit=1000,mdts=2"
    });
    qos_add_test("eol-ro-format", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"format",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,mdts=2,oncs=0x19f"
    });
    qos_add_test("eol-ro-sanitize", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"sanitize",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=8,mdts=2,oncs=0x19f"
    });
    qos_add_test("eol-abort-reset", "femu", femu_test_eol_abort_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=2"
    });
    qos_add_test("eol-format-busy", "femu", femu_test_eol_format_busy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=2"
    });
    qos_add_test("eol-ro-csd", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"csd",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=4,fdm_size=16,secsz=512,"
            "secs_per_pg=8,pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,"
            "luns_per_ch=2,nchs=2,blk_pe_limit=8,mdts=2,oncs=0x19f"
    });
#define FEMU_EOL_FDP_GEO \
    "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8," \
    "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2," \
    "blk_pe_limit=8,mdts=2,oncs=0x19f,"
    /*
     * FDP: 40 units of 16 pages; 16 credit pages and four handles hold 5
     * units back; units retire down to a floor of 27 of the other 35.
     */
    qos_add_test("eol-fdp", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp",
        .edge.extra_device_opts = FEMU_EOL_FDP_GEO "subsys=fdpsub"
    });
    qos_add_test("eol-fdp-ii", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp",
        .edge.extra_device_opts = FEMU_EOL_FDP_GEO "subsys=fdpsub-ii"
    });
    qos_add_test("eol-fdp-format", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp-format",
        .edge.extra_device_opts = FEMU_EOL_FDP_GEO "subsys=fdpsub"
    });
    qos_add_test("eol-fdp-sanitize", "femu", femu_test_eol_ro,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp-sanitize",
        .edge.extra_device_opts = FEMU_EOL_FDP_GEO "subsys=fdpsub"
    });
    /*
     * 32 credit pages (MDTS 64 KiB) and four handles: 6 reserve units of
     * 40. Forced collection keeps one unit free, so about one is free when
     * the media goes read-only.
     */
#define FEMU_EOL_FDP_DRAIN \
    "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8," \
    "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2," \
    "blk_pe_limit=1000,mdts=4,gc_thres_pcent=99,gc_thres_pcent_high=99," \
    "subsys=fdpsub"
    qos_add_test("eol-fdp-drain", "femu", femu_test_eol_fdp_drain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"plain",
        .edge.extra_device_opts = FEMU_EOL_FDP_DRAIN
    });
    qos_add_test("eol-fdp-drain-pad", "femu", femu_test_eol_fdp_drain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pad",
        .edge.extra_device_opts = FEMU_EOL_FDP_DRAIN ",pd_open_close_sec=1"
    });
    qos_add_test("eol-fdp-drain-reclaim", "femu", femu_test_eol_fdp_drain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"reclaim",
        .edge.extra_device_opts = FEMU_EOL_FDP_DRAIN ",read_reclaim_limit=4"
    });
    /*
     * Two groups of 64 units of 8 pages, 24 credit pages: 7 reserve units
     * in each. Every write goes to group 1.
     */
    qos_add_test("eol-fdp-drain-rg1", "femu", femu_test_eol_fdp_drain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rg1",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=4,gc_thres_pcent=99,"
            "gc_thres_pcent_high=99,lba_index=3,subsys=fdpsub-rg2"
    });
    qos_add_test("eol-fdp-full", "femu", femu_test_eol_fdp_full,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=4,gc_thres_pcent=100,"
            "gc_thres_pcent_high=100,subsys=fdpsub"
    });
    qos_add_test("eol-fdp-ruh", "femu", femu_test_eol_fdp_ruh,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_EOL_FDP_DRAIN
    });
    qos_add_test("eol-sq-delete", "femu", femu_test_eol_sq_delete,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=40,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "blk_pe_limit=1000,mdts=2"
    });
    qos_add_test("age-scale-warp", "femu", femu_test_age_scale,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"warp",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "ecc_step_ns=1000000,ecc_retention_sec=100,"
            "retention_limit_sec=100,age_scale=1000000"
    });
    qos_add_test("age-scale-fdp", "femu", femu_test_age_scale,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "ecc_step_ns=1000000,ecc_retention_sec=100,age_scale=1000000,"
            "subsys=fdpsub"
    });
    qos_add_test("pd-off", "femu", femu_test_pd,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts = FEMU_PD_GEO
            ",ecc_retention_sec=100,age_scale=1000000"
    });
    qos_add_test("pd-edge", "femu", femu_test_pd,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"edge",
        .edge.extra_device_opts = FEMU_PD_GEO
            ",cell_pages=2,pd_edge_wls=1,pd_edge_tiers=2"
    });
    qos_add_test("pd-edge-cap", "femu", femu_test_pd,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cap",
        .edge.extra_device_opts = FEMU_PD_GEO
            ",cell_pages=2,pd_edge_wls=1,pd_edge_tiers=2,"
            "ecc_retention_sec=100,age_scale=1000000"
    });
    qos_add_test("pd-open", "femu", femu_test_pd,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"open",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,luns_per_ch=1,"
            "nchs=2,ecc_step_ns=10000000,pd_open_tiers=1"
    });
    qos_add_test("pd-open-age", "femu", femu_test_pd,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"age",
        .edge.extra_device_opts = FEMU_PD_GEO
            ",pd_open_age=on,ecc_retention_sec=100000,age_scale=1000000"
    });
    qos_add_test("pd-stream", "femu", femu_test_pd_stream,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,ecc_step_ns=10000000,streams=on,pd_open_tiers=1"
    });
    qos_add_test("pd-fdp-open", "femu", femu_test_pd_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"open",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "ecc_step_ns=10000000,pd_open_tiers=1,subsys=fdpsub"
    });
    qos_add_test("pd-fdp-age", "femu", femu_test_pd_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"age",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "ecc_step_ns=10000000,pd_open_age=on,ecc_retention_sec=100000,"
            "age_scale=1000000,subsys=fdpsub"
    });
    qos_add_test("pd-kv-on", "femu", femu_test_pd_kv,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8,ecc_step_ns=200000000,pd_open_tiers=1"
    });
    qos_add_test("pd-kv-off", "femu", femu_test_pd_kv,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=16,femu_mode=5,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=8,ecc_step_ns=200000000"
    });
    qos_add_test("pd-map", "femu", femu_test_pd_map,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=6,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=128,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,ecc_step_ns=10000000,mapping=dftl,pd_edge_wls=1,"
            "pd_edge_tiers=2,pd_open_tiers=1,pd_open_age=on,"
            "ecc_retention_sec=100,age_scale=1000000,x-cmt-slots=1"
    });
    qos_add_test("pd-reuse", "femu", femu_test_pd_reuse,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_PD_GEO
            ",pd_open_tiers=1,pd_open_age=on,ecc_retention_sec=500000,"
            "age_scale=1000000"
    });
    qos_add_test("pd-mp", "femu", femu_test_pd_mp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=2,luns_per_ch=1,"
            "nchs=1,ecc_step_ns=10000000,mp_read=1,pd_open_tiers=1"
    });
    qos_add_test("pd-refused", "femu", femu_test_pd_refused, NULL);
    qos_add_test("pd2-read", "femu", femu_test_pd2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"read",
        .edge.extra_device_opts = FEMU_PD_GEO
            ",pd_open_read_limit=4,gc_copyback=on"
    });
    qos_add_test("pd2-read-under", "femu", femu_test_pd2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"under",
        .edge.extra_device_opts = FEMU_PD_GEO ",pd_open_read_limit=4"
    });
    qos_add_test("pd2-read-master", "femu", femu_test_pd2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"master",
        .edge.extra_device_opts = FEMU_PD_GEO ",read_reclaim_limit=4"
    });
    qos_add_test("pd2-read-closed", "femu", femu_test_pd2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"closed",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=24,pls_per_lun=1,luns_per_ch=1,"
            "nchs=2,pd_open_read_limit=4"
    });
    qos_add_test("pd2-pad", "femu", femu_test_pd2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pad",
        .edge.extra_device_opts = FEMU_PD_GEO
            ",pd_open_tiers=1,pd_open_close_sec=1,age_scale=1000"
    });
    qos_add_test("pd2-nopad", "femu", femu_test_pd2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"nopad",
        .edge.extra_device_opts = FEMU_PD_GEO ",pd_open_tiers=1,age_scale=1000"
    });
    qos_add_test("pd2-stream", "femu", femu_test_pd2_stream,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,streams=on,pd_open_close_sec=1,age_scale=10"
    });
    qos_add_test("pd2-fdp-pad", "femu", femu_test_pd2_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pad",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_close_sec=1,subsys=fdpsub"
    });
    qos_add_test("pd2-fdp-read", "femu", femu_test_pd2_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"read",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_read_limit=4,subsys=fdpsub"
    });
    qos_add_test("pd2-fdp-quiet", "femu", femu_test_pd2_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"quiet",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_read_limit=4,gc_strategy=4,subsys=fdpsub"
    });
    qos_add_test("pd2-fdp-read-ii", "femu", femu_test_pd2_fdp,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"read-ii",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_read_limit=4,subsys=fdpsub-ii"
    });
    qos_add_test("pd2-fdp-ruamw", "femu", femu_test_pd2_fdp_ruamw,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=25,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "buffer_size=32,pd_open_read_limit=4,onfi_mode=26,"
            "onfi_cache_read=1,subsys=fdpsub-ii"
    });
    qos_add_test("combo-fdp-hold-pad", "femu", femu_test_combo_fdp_hold,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pad",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "buffer_size=16,pd_open_close_sec=1,subsys=fdpsub"
    });
    qos_add_test("combo-fdp-hold-seal", "femu", femu_test_combo_fdp_hold,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"seal",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "buffer_size=16,pd_open_read_limit=4,subsys=fdpsub-ii"
    });
    qos_add_test("combo-read-limit-m0", "femu", femu_test_combo_read_limit,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m0",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,onfi_mode=0,onfi_cache_read=1,buffer_size=16,"
            "pd_open_read_limit=4"
    });
    qos_add_test("combo-read-limit-m26", "femu", femu_test_combo_read_limit,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m26",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,onfi_mode=26,onfi_cache_read=1,buffer_size=16,"
            "pd_open_read_limit=4"
    });
    qos_add_test("combo-pad-conv", "femu", femu_test_combo_pad_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"conv",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,onfi_mode=26,pd_open_close_sec=1,age_scale=1000"
    });
    qos_add_test("combo-pad-sca", "femu", femu_test_combo_pad_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"sca",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,onfi_mode=26,onfi_sca=1,pd_open_close_sec=1,"
            "age_scale=1000"
    });
    qos_add_test("combo-policy-greedy-seal", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"greedy/seal",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_read_limit=4,gc_policy=greedy,subsys=fdpsub"
    });
    qos_add_test("combo-policy-greedy-pad", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"greedy/pad",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_close_sec=1,age_scale=10,gc_policy=greedy,subsys=fdpsub"
    });
    qos_add_test("combo-policy-fifo-seal", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fifo/seal",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_read_limit=4,gc_policy=fifo,subsys=fdpsub"
    });
    qos_add_test("combo-policy-fifo-pad", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fifo/pad",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_close_sec=1,age_scale=10,gc_policy=fifo,subsys=fdpsub"
    });
    qos_add_test("combo-policy-d-choice-seal", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"d-choice/seal",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_read_limit=4,gc_policy=d-choice,subsys=fdpsub"
    });
    qos_add_test("combo-policy-d-choice-pad", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"d-choice/pad",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_close_sec=1,age_scale=10,gc_policy=d-choice,subsys=fdpsub"
    });
    qos_add_test("combo-policy-cost-benefit-seal", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cost-benefit/seal",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_read_limit=4,gc_policy=cost-benefit,subsys=fdpsub"
    });
    qos_add_test("combo-policy-cost-benefit-pad", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cost-benefit/pad",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_close_sec=1,age_scale=10,gc_policy=cost-benefit,subsys=fdpsub"
    });
    qos_add_test("combo-policy-random-seal", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"random/seal",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_read_limit=4,gc_policy=random,subsys=fdpsub"
    });
    qos_add_test("combo-policy-random-pad", "femu", femu_test_combo_policy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"random/pad",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "pd_open_close_sec=1,age_scale=10,gc_policy=random,subsys=fdpsub"
    });
    qos_add_test("fdp-format-ruamw", "femu", femu_test_fdp_format_ruamw,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub"
    });
    qos_add_test("onfi-refused", "femu", femu_test_onfi_refused, NULL);
    qos_add_test("onfi-page", "femu", femu_test_onfi_page, NULL);
    qos_add_test("onfi-m26", "femu", femu_test_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m26",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=1,onfi_mode=26"
    });
    qos_add_test("onfi-m26-2lun", "femu", femu_test_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m26-2lun",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=2,onfi_mode=26"
    });
    qos_add_test("onfi-m0", "femu", femu_test_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"m0",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=1,onfi_mode=0"
    });
    qos_add_test("onfi-mts", "femu", femu_test_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"mts",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,onfi_mode=26,onfi_mts=3200"
    });
    qos_add_test("onfi-spare", "femu", femu_test_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"spare",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,onfi_mode=26,onfi_spare_bytes=512"
    });
    qos_add_test("onfi-sca-2lun", "femu", femu_test_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"sca-2lun",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=2,onfi_mode=26,onfi_sca=1"
    });
    qos_add_test("onfi-cache-on", "femu", femu_test_onfi_cache,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,onfi_mode=0,onfi_cache_read=1"
    });
    qos_add_test("onfi-cache-off", "femu", femu_test_onfi_cache,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=1,onfi_mode=0"
    });
    qos_add_test("onfi-cache-on-m26", "femu", femu_test_onfi_cache,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on-m26",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,onfi_mode=26,onfi_cache_read=1"
    });
    qos_add_test("onfi-cache-off-m26", "femu", femu_test_onfi_cache,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off-m26",
        .edge.extra_device_opts = FEMU_ONFI_GEO "luns_per_ch=1,onfi_mode=26"
    });
    qos_add_test("onfi-cache-refused", "femu", femu_test_onfi_cache_refused,
                 NULL);
    qos_add_test("onfi-off", "femu", femu_test_onfi,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts = FEMU_ONFI_GEO
            "luns_per_ch=1,cmd_addr_lat=1000,pg_xfer_lat=10000,status_lat=500"
    });
    qos_add_test("gc-copyback-pd", "femu", femu_test_gc_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pd",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=75,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "pg_xfer_lat=2000000,gc_copyback=on,ecc_step_ns=1000000,"
            "pd_edge_wls=20,pd_edge_tiers=1"
    });
    qos_add_test("age-fdp-reuse", "femu", femu_test_age_fdp_reuse,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "ecc_step_ns=10000000,ecc_retention_sec=100,age_scale=1000000,"
            "subsys=fdpsub"
    });
    qos_add_test("trim-cost-on", "femu", femu_test_trim_cost,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "trim_lat_ns=1000000"
    });
    qos_add_test("trim-cost-fdp", "femu", femu_test_trim_cost,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "trim_lat_ns=1000000,subsys=fdpsub"
    });
    qos_add_test("trim-cost-off", "femu", femu_test_trim_cost,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub"
    });
    qos_add_test("age-scale-off", "femu", femu_test_age_scale,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "ecc_step_ns=1000000,ecc_retention_sec=100,"
            "retention_limit_sec=100,age_scale=1"
    });
    qos_add_test("wear-level-off", "femu", femu_test_wear_level,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"33 0",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2"
            ""
    });
    qos_add_test("wear-level-on", "femu", femu_test_wear_level,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"19 61",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2"
            ",wl_spread=4"
    });

    /*
     * gc_frontier on: this workload leaves collection nothing to copy, so
     * only levelling moves pages, and they must still land in the worn
     * line the data pointer holds. Same spread and moves as wear-level-on.
     */
    qos_add_test("wear-level-gc-frontier", "femu", femu_test_wear_level,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"19 61",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2"
            ",wl_spread=4,gc_frontier=on"
    });
    qos_add_test("wear-level-copyback", "femu", femu_test_wear_level,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cb 19 61",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2"
            ",wl_spread=4,gc_copyback=on"
    });
    qos_add_test("wear-level-wz", "femu", femu_test_wear_level,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"wz 19 61",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,nchs=2"
            ",wl_spread=4,oncs=0x1c"
    });
    qos_add_test("gc-pace-on", "femu", femu_test_gc_pace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=32,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=75,gc_thres_pcent_high=94,gc_pace=on"
    });
    qos_add_test("gc-pace-trim", "femu", femu_test_gc_pace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"trim",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=32,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=75,gc_thres_pcent_high=94,gc_pace=on"
    });
    qos_add_test("gc-pace-takeover", "femu", femu_test_gc_pace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"takeover",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=32,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=90,gc_pace=on"
    });
    qos_add_test("gc-pace-budget", "femu", femu_test_gc_pace_budget,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=32,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=87,gc_thres_pcent_high=90,gc_pace=on"
    });
    qos_add_test("gc-pace-budget-adaptive", "femu", femu_test_gc_pace_budget,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"adaptive",
        .edge.extra_device_opts =
            "gc_adaptive=on,"
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=32,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=87,gc_thres_pcent_high=90,gc_pace=on"
    });
    qos_add_test("gc-pace-format", "femu", femu_test_gc_pace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"format",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=32,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=75,gc_thres_pcent_high=94,gc_pace=on"
    });
    qos_add_test("gc-pace-reset", "femu", femu_test_gc_pace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"reset",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=32,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=75,gc_thres_pcent_high=94,gc_pace=on"
    });
    qos_add_test("gc-pace-off", "femu", femu_test_gc_pace,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=32,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=75,gc_thres_pcent_high=94"
    });
    qos_add_test("gc-pace-timing-on", "femu", femu_test_gc_pace_timing,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=5,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=12,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_rd_lat=200000,pg_wr_lat=4000000,blk_er_lat=1000000,gc_pace=on"
    });
    qos_add_test("gc-pace-timing-off", "femu", femu_test_gc_pace_timing,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=5,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=128,blks_per_pl=12,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,pg_rd_lat=200000,pg_wr_lat=4000000,blk_er_lat=1000000"
    });
    qos_add_test("gc-copyback-off", "femu", femu_test_gc_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=75,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "pg_xfer_lat=2000000,io_stages=on"
    });
    qos_add_test("gc-copyback-parity", "femu", femu_test_gc_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"parity",
        .before = femu_cb_page_before,
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=75,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "gc_copyback=on,onfi_param_page=@ONFI@"
    });
    qos_add_test("gc-copyback-on", "femu", femu_test_gc_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=75,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "pg_xfer_lat=2000000,gc_copyback=on,io_stages=on"
    });
    qos_add_test("gc-copyback-oneddie", "femu", femu_test_gc_copyback,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"oneddie",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=14,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=32,blks_per_pl=32,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,gc_thres_pcent=75,gc_thres_pcent_high=94,"
            "pg_rd_lat=100000,pg_wr_lat=100000,blk_er_lat=100000,"
            "pg_xfer_lat=2000000,gc_copyback=on"
    });
    qos_add_test("gc-copyback-refused", "femu", femu_test_gc_copyback_refused,
                 NULL);
    qos_add_test("read-prio-refused", "femu", femu_test_read_prio_refused,
                 NULL);
    qos_add_test("prog-pass2-refused", "femu", femu_test_prog_pass2_refused,
                 NULL);
    qos_add_test("tier-refused", "femu", femu_test_tier_refused, NULL);
    qos_add_test("tier-buffer-flush", "femu", femu_test_tier_buffer_flush,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,buffer_size=64,"
            "buffer_thres_pcent=90"
    });
    qos_add_test("tier-buffer-upkeep", "femu", femu_test_tier_buffer_upkeep,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_full_policy=through,"
            "buffer_size=64,buffer_thres_pcent=90,buffer_low_pcent=1"
    });
    qos_add_test("fdp-tier", "femu", femu_test_fdp_tier,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=fdpt,devsz_mb=8,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=48,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,nand_cell_type=3,tier_mode=static,tier_static_mb=1,"
            "subsys=fdpsub"
    });
    /* the fold of FDP pSLC units takes a slot per page */
    qos_add_test("gc-fw-tier-fdp", "femu", femu_test_fdp_tier,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc-fw",
        .edge.extra_device_opts =
            "id=fdpt,devsz_mb=8,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=48,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,nand_cell_type=3,tier_mode=static,tier_static_mb=1,"
            "subsys=fdpsub,fw_gc_page_ns=1000000"
    });
    qos_add_test("fdp-tier-timing", "femu", femu_test_fdp_tier_timing,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=fdpt,devsz_mb=8,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=48,blks_per_pl=64,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,nand_cell_type=3,tier_mode=static,tier_static_mb=1,"
            "tier_pslc_prog_ns=400000000,subsys=fdpsub"
    });
    qos_add_test("tier-dftl", "femu", femu_test_tier_dftl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,mapping=dftl,x-cmt-slots=2"
    });
    qos_add_test("tier-dftl-dyn", "femu", femu_test_tier_dftl,
                 &(QOSGraphTestOptions) {
        .arg = (void *)1,
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic,tier_static_mb=1,mapping=dftl,x-cmt-slots=2,"
            "tier_shrink_pct=99"
    });
    qos_add_test("tier-dftl-idle", "femu", femu_test_tier_dftl_idle,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,mapping=dftl,x-cmt-slots=2,"
            "tier_idle_ms=2000"
    });
    qos_add_test("tier-mp", "femu", femu_test_tier_mp,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=96,blks_per_pl=32,pls_per_lun=2,luns_per_ch=2,"
            "nchs=2,nand_cell_type=3,tier_mode=static,tier_static_mb=1,"
            "tier_full_policy=through,mp_program=1"
    });
    qos_add_test("tier-suspend-host", "femu", femu_test_tier_suspend_host,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_pslc_prog_ns=200000000,"
            "pe_suspend=1,tsusp_ns=10000"
    });
    qos_add_test("tier-suspend-fold", "femu", femu_test_tier_suspend_fold,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_full_policy=through,"
            "pe_suspend=1,tsusp_ns=10000,tier_pslc_prog_ns=20000000,"
            "tier_pslc_erase_ns=" stringify(TIER_SUSP_ERASE_NS)
    });
    qos_add_test("tier-direct", "femu", femu_test_tier_direct,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1"
    });
    qos_add_test("tier-through", "femu", femu_test_tier_through,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_full_policy=through,"
            "tier_pslc_read_ns=5000000"
    });
    qos_add_test("tier-pslc-wear", "femu", femu_test_tier_through,
                 &(QOSGraphTestOptions) {
        .arg = (void *)1,
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_full_policy=through,"
            "tier_pslc_read_ns=5000000,tier_pslc_pe_cycles=8000"
    });
    qos_add_test("tier-busy", "femu", femu_test_tier_busy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_pslc_erase_ns="
            stringify(TIER_BUSY_ERASE_NS)
    });
    qos_add_test("tier-dyn-borrow", "femu", femu_test_tier_dyn_borrow,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic"
    });
    qos_add_test("tier-adaptive", "femu", femu_test_tier_dyn_cap,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"adaptive",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic,tier_max_mb=1,tier_adaptive=on"
    });
    qos_add_test("tier-dyn-cap", "femu", femu_test_tier_dyn_cap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic,tier_max_mb=1"
    });
    qos_add_test("tier-dyn-shrink", "femu", femu_test_tier_dyn_shrink,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic,tier_shrink_pct=10"
    });
    qos_add_test("tier-dyn-floor", "femu", femu_test_tier_dyn_floor,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic,tier_static_mb=1,tier_shrink_pct=99"
    });
    qos_add_test("tier-dyn-through", "femu", femu_test_tier_dyn_through,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic,tier_static_mb=1,tier_full_policy=through"
    });
    qos_add_test("tier-dyn-full", "femu", femu_test_tier_dyn_full,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic"
    });
    qos_add_test("tier-fold-stop", "femu", femu_test_tier_fold_stop,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1"
    });
    qos_add_test("tier-dyn-fold-stop", "femu", femu_test_tier_dyn_fold_stop,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic,tier_max_mb=1"
    });
    qos_add_test("tier-idle-eager", "femu", femu_test_tier_idle_eager,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20"
    });
    qos_add_test("tier-idle-coordinated", "femu", femu_test_tier_idle_eager,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20"
            ",gc_idle_ms=3,coordinated_idle=on"
    });
    qos_add_test("tier-idle-wait", "femu", femu_test_tier_idle_wait,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=1000"
    });
    qos_add_test("tier-idle-off", "femu", femu_test_tier_idle_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1"
    });
    qos_add_test("tier-idle-lazy", "femu", femu_test_tier_idle_lazy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20,"
            "tier_lazy_pct=50"
    });
    qos_add_test("tier-idle-dyn", "femu", femu_test_tier_idle_dyn,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=dynamic,tier_idle_ms=20"
    });
    qos_add_test("tier-idle-steps", "femu", femu_test_tier_idle_steps,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20,"
            "tier_pslc_read_ns=5000000"
    });
    qos_add_test("tier-idle-write", "femu", femu_test_tier_idle_write,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20,"
            "tier_pslc_read_ns=20000000"
    });
    qos_add_test("tier-idle-format", "femu", femu_test_tier_idle_format,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20,"
            "tier_pslc_read_ns=20000000"
    });
    qos_add_test("tier-idle-sanitize", "femu", femu_test_tier_idle_sanitize,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20,"
            "tier_pslc_read_ns=20000000"
    });
    qos_add_test("tier-idle-reset", "femu", femu_test_tier_idle_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20,"
            "tier_pslc_read_ns=20000000"
    });
    for (size_t i = 0; i < ARRAY_SIZE(femu_tier_gc_policies); i++) {
        const char *pol = femu_tier_gc_policies[i];
        g_autofree char *name = g_strdup_printf("tier-dyn-gc-%s", pol);

        /* qos keeps the options for the whole run */
        qos_add_test(name, "femu", femu_test_tier_dyn_gc,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts = g_strdup_printf(
                "id=gc-test,devsz_mb=16,femu_mode=1," FEMU_TIER_GEO
                ",tier_mode=dynamic,gc_policy=%s", pol),
            .arg = (void *)pol,
        });
    }
    qos_add_test("thermal-idle", "femu", femu_test_thermal,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"idle",
        .edge.extra_device_opts =
            "femu_mode=1,temperature=300,thermal_tau_ms=1000,thermal_r=10,"
            "idle_mw=1000"
    });
    qos_add_test("thermal-pulse", "femu", femu_test_thermal,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pulse",
        .edge.extra_device_opts =
            "femu_mode=1,temperature=300,thermal_tau_ms=1000,thermal_r=10,"
            "energy_prog_nj=1000000"
    });
    qos_add_test("thermal-off", "femu", femu_test_thermal,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "femu_mode=1,temperature=300,energy_prog_nj=1000000"
    });
    qos_add_test("thermal-event", "femu", femu_test_thermal_event,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,temperature=300,thermal_tau_ms=1000,thermal_r=10,"
            "idle_mw=1000"
    });
    qos_add_test("thermal-refused", "femu", femu_test_thermal_refused, NULL);
    qos_add_test("power-meas-log", "femu", femu_test_pmeas,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,power_meas=on,idle_mw=500,energy_prog_nj=1000000"
    });
    qos_add_test("power-meas-off", "femu", femu_test_pmeas_off, NULL);
    qos_add_test("power-meas-refused", "femu", femu_test_pmeas_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,power_meas=on,subsys=nssub",
        .before = femu_ns_subsys_before,
    });
    qos_add_test("partial-writes-bbssd", "femu", femu_test_partial_writes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,oncs=0x1c"
    });
    qos_add_test("partial-writes-ns2", "femu", femu_test_partial_writes_ns2,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,devsz_mb=1,namespaces=3"
    });
    qos_add_test("partial-writes-fdp", "femu", femu_test_partial_writes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,subsys=fdpsub,oncs=0x1c"
    });
    qos_add_test("plane-energy", "femu", femu_test_plane_energy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"one",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=19,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "energy_read_nj=100,energy_prog_nj=1000,energy_erase_nj=10000"
    });
    qos_add_test("plane-energy-mp", "femu", femu_test_plane_energy,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"mp",
        .edge.extra_device_opts =
            "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=2,blks_per_pl=19,pls_per_lun=2,luns_per_ch=2,nchs=2,"
            "mp_program=1,mp_read=1,"
            "energy_read_nj=100,energy_prog_nj=1000,energy_erase_nj=10000"
    });
    qos_add_test("rate-rw-mbps", "femu", femu_test_rate_limit,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(14 * 4096),
        .edge.extra_device_opts = "femu_mode=2,queues=2,namespaces=2,mdts=1,"
                                  "multipoller_enabled=1,rw_mbps_limit=1"
    });
    qos_add_test("rate-tree-iops", "femu", femu_test_rate_limit,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(15 * 5000),
        .edge.extra_device_opts = "femu_mode=2,queues=2,namespaces=2,mdts=1,"
            "multipoller_enabled=1,rate_per_ns=on,rw_iops_limit=160,"
            "controller_iops_limit=200"
    });
    qos_add_test("rate-tree-bytes", "femu", femu_test_rate_limit,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(14 * 4096),
        .edge.extra_device_opts = "femu_mode=2,queues=2,namespaces=2,mdts=1,"
            "multipoller_enabled=1,rate_per_ns=on,write_iops_limit=250,"
            "controller_mbps_limit=1"
    });
    qos_add_test("rate-tree-wrr", "femu", femu_test_rate_wrr,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=2,queues=121,namespaces=2,mdts=1,"
            "wrr=on,rate_per_ns=on,rw_iops_limit=200,write_iops_limit=100,"
            "controller_iops_limit=250,controller_mbps_limit=2"
    });
    qos_add_test("rate-per-ns", "femu", femu_test_rate_limit,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(7 * 5000),
        .edge.extra_device_opts = "femu_mode=2,queues=2,namespaces=2,mdts=1,"
                                  "multipoller_enabled=1,rw_iops_limit=200,"
                                  "rate_per_ns=on"
    });
}
