/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "femu-test-reg.h"

void femu_register_tests_core(void)
{
    qos_add_test("doc-examples", "femu", femu_test_doc_examples, NULL);
    qos_add_test("ignored-props", "femu", femu_test_ignored_props, NULL);
    qos_add_test("kv-no-backend", "femu", femu_test_kv_no_backend, NULL);
    qos_add_test("memory", "femu", femu_test_memory, NULL);
    qos_add_test("memory-ftl", "femu", femu_test_memory_ftl, NULL);
    qos_add_test("memory-page-tables", "femu", femu_test_memory_page_tables,
                 NULL);
    qos_add_test("memory-parts", "femu", femu_test_memory_parts, NULL);
    qos_add_test("memory-kv-lsm", "femu", femu_test_memory_kv_lsm, NULL);
    qos_add_test("ftl-fail-sweep", "femu", femu_test_ftl_fail_sweep, NULL);
    qos_add_test("fdp-refused-restores", "femu",
                 femu_test_fdp_refused_restores, NULL);
    qos_add_test("geometry-big", "femu", femu_test_geometry_big,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=big,femu_mode=1,devsz_mb=64,secsz=512,secs_per_pg=256,"
            "pgs_per_blk=1024,blks_per_pl=256,pls_per_lun=1,luns_per_ch=4,"
            "nchs=8"
    });
    qos_add_test("geometry-limits", "femu", femu_test_geometry_limits, NULL);
    qos_add_test("multiplane-warnings", "femu", femu_test_multiplane_warnings,
                 NULL);
    qos_add_test("cxl-geometry-bounds", "femu", femu_test_cxl_geometry_bounds,
                 NULL);
    qos_add_test("cxl-log-missing", "femu", femu_test_cxl_log_missing, NULL);
    qos_add_test("cxl-lsa-normal", "femu", femu_test_cxl_lsa_normal, NULL);
    qos_add_test("cxl-ratio-off", "femu", femu_test_cxl_ratio_off, NULL);
    qos_add_test("cxl-ratio-runs", "femu", femu_test_cxl_ratio_runs, NULL);
    qos_add_test("cxl-der-budget", "femu", femu_test_cxl_der_budget, NULL);
    qos_add_test("cxl-der-budget-rate", "femu",
                 femu_test_cxl_der_budget_rate, NULL);
    qos_add_test("cxl-der-replace", "femu", femu_test_cxl_der_replace, NULL);
    qos_add_test("cxl-der-replace-rate", "femu",
                 femu_test_cxl_der_replace_rate, NULL);
    qos_add_test("cxl-der-budget-shared", "femu",
                 femu_test_cxl_der_budget_shared, NULL);
    qos_add_test("cxl-ratio-budget", "femu", femu_test_cxl_ratio_budget,
                 NULL);
    qos_add_test("cxl-ratio-restore", "femu", femu_test_cxl_ratio_restore,
                 NULL);
    qos_add_test("cxl-ratio-fallback", "femu", femu_test_cxl_ratio_fallback,
                 NULL);
    qos_add_test("cxl-lsa-bounds", "femu", femu_test_cxl_lsa_bounds, NULL);
    qos_add_test("cxl-lsa-queue", "femu", femu_test_cxl_lsa_queue, NULL);
    qos_add_test("cxl-sanitize-media", "femu", femu_test_cxl_sanitize_media,
                 NULL);
    qos_add_test("cxl-sanitize-ratio", "femu", femu_test_cxl_sanitize_ratio,
                 NULL);
    qos_add_test("cxl-never-emulate", "femu", femu_test_cxl_never_emulate,
                 NULL);
    qos_add_test("cxl-ratio-dirty", "femu", femu_test_cxl_ratio_dirty, NULL);
    qos_add_test("cxl-control-qom", "femu", femu_test_cxl_control, NULL);
    qos_add_test("cxl-control-lsa", "femu", femu_test_cxl_control,
                 &(QOSGraphTestOptions) { .arg = (void *)1 });
    qos_add_test("cxl-compat", "femu", femu_test_cxl_compat, NULL);
    qos_add_test("cxl-capacity", "femu", femu_test_cxl_capacity, NULL);
    qos_add_test("cxl-adaptive", "femu", femu_test_cxl_adaptive, NULL);
    qos_add_test("cxl-prefetch", "femu", femu_test_cxl_prefetch, NULL);
    qos_add_test("cxl-nand-reserve", "femu", femu_test_cxl_nand_reserve,
                 NULL);
    qos_add_test("cxl-gc-stall", "femu", femu_test_cxl_gc_stall, NULL);
    qos_add_test("cxl-gc-reserve-stall", "femu",
                 femu_test_cxl_gc_reserve_stall, NULL);
    qos_add_test("cxl-gc-wait", "femu", femu_test_cxl_gc_wait, NULL);
    qos_add_test("cxl-gc-stall-warn", "femu", femu_test_cxl_gc_stall_warn,
                 NULL);
    qos_add_test("cxl-prefetch-clamp", "femu", femu_test_cxl_prefetch_clamp,
                 NULL);
    qos_add_test("cxl-stats", "femu", femu_test_cxl_stats, NULL);
    qos_add_test("cxl-log-limit", "femu", femu_test_cxl_log_limit, NULL);
    qos_add_test("cxl-stale-translation", "femu",
                 femu_test_cxl_stale_translation, NULL);
    qos_add_test("cxl-forward", "femu", femu_test_cxl_forward, NULL);
    qos_add_test("cxl-target-bound", "femu", femu_test_cxl_target_bound,
                 NULL);
    qos_add_test("cxl-local-overlay", "femu", femu_test_cxl_local_overlay,
                 NULL);
    qos_add_test("cxl-topology", "femu", femu_test_cxl_topology, NULL);
    qos_add_test("cxl-topology-memslot", "femu", femu_test_cxl_topology,
                 &(QOSGraphTestOptions) { .arg = (void *)"memslot" });
    qos_add_test("cxl-switch", "femu", femu_test_cxl_switch, NULL);
    qos_add_test("cxl-prefetch-decoders", "femu",
                 femu_test_cxl_prefetch_decoders, NULL);
    qos_add_test("cxl-overlay-scope", "femu", femu_test_cxl_overlay_scope,
                 NULL);
    qos_add_test("cxl-slot-reservation", "femu",
                 femu_test_cxl_slot_reservation, NULL);
    qos_add_test("cxl-migrate-adaptive", "femu", femu_test_cxl_migrate,
                 &(QOSGraphTestOptions) { .arg = (void *)"adaptive" });
    qos_add_test("cxl-migrate-incremental", "femu", femu_test_cxl_migrate,
                 &(QOSGraphTestOptions) { .arg = (void *)"incremental" });
    qos_add_test("cxl-migrate-flat", "femu", femu_test_cxl_migrate,
                 &(QOSGraphTestOptions) { .arg = (void *)"flat" });
    qos_add_test("cxl-migrate", "femu", femu_test_cxl_migrate, NULL);
    qos_add_test("cxl-checkpoint", "femu", femu_test_cxl_checkpoint, NULL);
    qos_add_test("cxl-rehash-checkpoint", "femu",
                 femu_test_cxl_rehash_checkpoint, NULL);
    qos_add_test("cxl-ftl-fail-sweep", "femu", femu_test_cxl_ftl_fail_sweep,
                 NULL);
    qos_add_test("mem-limit", "femu", femu_test_mem_limit, NULL);
    qos_add_test("mem-limit-subsys", "femu", femu_test_mem_limit_subsys, NULL);
    qos_add_test("mem-limit-modes", "femu", femu_test_mem_limit_modes, NULL);
    qos_add_test("mem-limit-commands", "femu", femu_test_mem_limit_commands,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=mlc,mem_limit=1G,ns_mgmt=on,femu_mode=1,secsz=512,"
            "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,"
            "luns_per_ch=4,nchs=4",
    });
    qos_add_test("cxl-realize-retry", "femu", femu_test_cxl_realize_retry,
                 NULL);
    qos_add_test("cxl-bg-reset-unplug", "femu", femu_test_cxl_bg_unplug,
                 &(QOSGraphTestOptions) { .arg = (void *)2 });
    qos_add_test("cxl-bg-unplug", "femu", femu_test_cxl_bg_unplug,
                 NULL);
    qos_add_test("cxl-realize", "femu", femu_test_cxl_realize, NULL);
    qos_add_test("cxl-flush", "femu", femu_test_cxl_flush, NULL);
    qos_add_test("cxl-fast-load", "femu", femu_test_cxl_fast_load, NULL);
    qos_add_test("cxl-fast-load-drain", "femu", femu_test_cxl_fast_load_drain,
                 NULL);
    qos_add_test("cxl-fast-load-backlog", "femu",
                 femu_test_cxl_fast_load_backlog, NULL);
    qos_add_test("cxl-fast-load-state", "femu", femu_test_cxl_fast_load_state,
                 NULL);
    qos_add_test("cxl-der-default", "femu", femu_test_cxl_der_modes,
                 &(QOSGraphTestOptions) { .arg = (void *)"" });
    qos_add_test("cxl-der-off", "femu", femu_test_cxl_der_modes,
                 &(QOSGraphTestOptions) { .arg = (void *)"off" });
    qos_add_test("cxl-der-cylon", "femu", femu_test_cxl_der_modes,
                 &(QOSGraphTestOptions) { .arg = (void *)"cylon" });
    qos_add_test("cxl-der-invalid", "femu", femu_test_cxl_der_invalid, NULL);
    qos_add_test("cxl-memslot-tcg", "femu", femu_test_cxl_memslot_tcg, NULL);
    qos_add_test("cxl-der", "femu", femu_test_cxl_der, NULL);
    qos_add_test("cxl-wait-invalidate", "femu", femu_test_cxl_wait,
                 &(QOSGraphTestOptions) { .arg = (void *)2 });
    qos_add_test("cxl-wait", "femu", femu_test_cxl_wait, NULL);
    qos_add_test("cxl-wait-unplug", "femu", femu_test_cxl_wait,
                 &(QOSGraphTestOptions) { .arg = (void *)3 });
    qos_add_test("cxl-wait-other-page", "femu", femu_test_cxl_wait,
                 &(QOSGraphTestOptions) { .arg = (void *)4 });
    qos_add_test("cxl-wait-held-victim", "femu", femu_test_cxl_wait,
                 &(QOSGraphTestOptions) { .arg = (void *)5 });
    qos_add_test("cxl-wait-other-page-serial", "femu", femu_test_cxl_wait,
                 &(QOSGraphTestOptions) { .arg = (void *)6 });
    {
        static const FemuCxlStress st = { "", FEMU_STRESS_NONE, 0 };

        qos_add_test("cxl-stress-same-page", "femu", femu_test_cxl_stress,
                     &(QOSGraphTestOptions) { .arg = (void *)&st });
    }
    {
        static const FemuCxlStress st = { "", FEMU_STRESS_NONE, 1 };

        qos_add_test("cxl-stress-spread", "femu", femu_test_cxl_stress,
                     &(QOSGraphTestOptions) { .arg = (void *)&st });
    }
    {
        static const FemuCxlStress st = { "", FEMU_STRESS_FLUSH, 0 };

        qos_add_test("cxl-stress-flush", "femu", femu_test_cxl_stress,
                     &(QOSGraphTestOptions) { .arg = (void *)&st });
    }
    {
        static const FemuCxlStress st = { "", FEMU_STRESS_INVALIDATE, 0 };

        qos_add_test("cxl-stress-invalidate", "femu", femu_test_cxl_stress,
                     &(QOSGraphTestOptions) { .arg = (void *)&st });
    }
    {
        static const FemuCxlStress st = { "", FEMU_STRESS_WAYS, 1 };

        qos_add_test("cxl-stress-ways", "femu", femu_test_cxl_stress,
                     &(QOSGraphTestOptions) { .arg = (void *)&st });
    }
    {
        static const FemuCxlStress st = { ",cca=on", FEMU_STRESS_CCA, 1 };

        qos_add_test("cxl-stress-cca", "femu", femu_test_cxl_stress,
                     &(QOSGraphTestOptions) { .arg = (void *)&st });
    }
    {
        static const FemuCxlStress st = { "", FEMU_STRESS_UNPLUG, 1 };

        qos_add_test("cxl-stress-unplug", "femu", femu_test_cxl_stress,
                     &(QOSGraphTestOptions) { .arg = (void *)&st });
    }
    qos_add_test("cxl-wait-queue", "femu", femu_test_cxl_wait,
                 &(QOSGraphTestOptions) { .arg = (void *)1 });
    qos_add_test("cxl-dma-doorbell", "femu", femu_test_cxl_dma_doorbell,
                 NULL);
    qos_add_test("cxl-dma-doorbell-cached", "femu",
                 femu_test_cxl_dma_doorbell,
                 &(QOSGraphTestOptions) { .arg = (void *)1 });
    qos_add_test("cxl-dma-doorbell-queues", "femu",
                 femu_test_cxl_dma_doorbell,
                 &(QOSGraphTestOptions) { .arg = (void *)2 });
    qos_add_test("cxl-cylon-ack", "femu", femu_test_cxl_cylon_ack, NULL);
    qos_add_test("cxl-revoke-batch", "femu", femu_test_cxl_revoke_batch,
                 NULL);
    qos_add_test("cxl-revoke-ahead", "femu", femu_test_cxl_revoke_ahead,
                 NULL);
    qos_add_test("cxl-no-ftl", "femu", femu_test_cxl_no_ftl, NULL);
    qos_add_test("cxl-invalid", "femu", femu_test_cxl_invalid, NULL);
    qos_add_test("cxl-cca-off", "femu", femu_test_cca_off, NULL);
    qos_add_test("cxl-cca-layout", "femu", femu_test_cca_layout, NULL);
    qos_add_test("cxl-cca-nop", "femu", femu_test_cca_nop, NULL);
    qos_add_test("cxl-cca-pin", "femu", femu_test_cca_pin, NULL);
    qos_add_test("cxl-cca-budget", "femu", femu_test_cca_budget, NULL);
    qos_add_test("cxl-cca-unpin", "femu", femu_test_cca_unpin, NULL);
    qos_add_test("cxl-cca-invalidate", "femu", femu_test_cca_invalidate,
                 NULL);
    qos_add_test("cxl-cca-miss-time", "femu", femu_test_cca_miss_time,
                 NULL);
    qos_add_test("cxl-cca-uncached", "femu", femu_test_cca_uncached, NULL);
    qos_add_test("cxl-cca-prefetch", "femu", femu_test_cca_prefetch, NULL);
    qos_add_test("cxl-cca-flush", "femu", femu_test_cca_flush, NULL);
    qos_add_test("cxl-cca-ways", "femu", femu_test_cca_ways, NULL);
    qos_add_test("cxl-cca-ratio", "femu", femu_test_cca_ratio, NULL);
    qos_add_test("cxl-cca-query", "femu", femu_test_cca_query, NULL);
    qos_add_test("cxl-cca-errors", "femu", femu_test_cca_errors, NULL);
    qos_add_test("cxl-cca-reset", "femu", femu_test_cca_reset, NULL);
    qos_add_test("cxl-cca-der", "femu", femu_test_cca_der, NULL);
    qos_add_test("cxl-cca-der-replace", "femu", femu_test_cca_der_replace,
                 NULL);
    qos_add_test("cxl-cca-unplug", "femu", femu_test_cca_unplug, NULL);
    qos_add_test("cxl-cca-media", "femu", femu_test_cca_media, NULL);
    qos_add_test("cxl-fill-charge", "femu", femu_test_cxl_fill_charge, NULL);
    qos_add_test("cxl-fill-owner", "femu", femu_test_cxl_fill_owner, NULL);
    qos_add_test("cxl-pingpong-1", "femu", femu_test_cxl_pingpong_1, NULL);
    qos_add_test("cxl-pingpong-2", "femu", femu_test_cxl_pingpong_2, NULL);
    qos_add_test("cxl-pingpong-4", "femu", femu_test_cxl_pingpong_4, NULL);
    qos_add_test("cxl-overflow", "femu", femu_test_cxl_overflow, NULL);
    qos_add_test("cxl-walk-conflict", "femu", femu_test_cxl_walk_conflict,
                 NULL);
    qos_add_test("cxl-uncached-walk", "femu", femu_test_cxl_uncached_walk,
                 NULL);
    qos_add_test("cxl-overflow-cycle", "femu", femu_test_cxl_overflow_cycle,
                 NULL);
    qos_add_test("cxl-one-rip-loops", "femu", femu_test_cxl_one_rip_loops,
                 NULL);
    qos_add_test("cxl-prefetch-race", "femu", femu_test_cxl_prefetch_race,
                 NULL);
    qos_add_test("cxl-storm-set", "femu", femu_test_cxl_storm_set, NULL);
    qos_add_test("cxl-fault-stop", "femu", femu_test_cxl_fault_stop, NULL);
    qos_add_test("cxl-storm-bql", "femu", femu_test_cxl_storm_bql, NULL);
    qos_add_test("cxl-dma-queue", "femu", femu_test_cxl_dma_queue, NULL);
    qos_add_test("cxl-dma-main-loop", "femu", femu_test_cxl_dma_main_loop,
                 NULL);
    qos_add_test("cxl-dma-iothread", "femu", femu_test_cxl_dma_iothread,
                 NULL);
    qos_add_test("cxl-dma-page0", "femu", femu_test_cxl_dma_page0, NULL);
    qos_add_test("cxl-dma-thread", "femu", femu_test_cxl_dma_thread, NULL);
    qos_add_test("cxl-dma-fair", "femu", femu_test_cxl_dma_fair, NULL);
    qos_add_test("cxl-fast-load-held", "femu", femu_test_cxl_fast_load_held,
                 NULL);
    qos_add_test("cxl-fast-load-posted", "femu",
                 femu_test_cxl_fast_load_posted, NULL);
    qos_add_test("cxl-storm-change", "femu", femu_test_cxl_storm_change,
                 NULL);
    qos_add_test("cxl-storm-unplug", "femu", femu_test_cxl_storm_unplug,
                 NULL);
    qos_add_test("cxl-storm-bench", "femu", femu_test_cxl_storm_bench, NULL);
    qos_add_test("cxl-fill-delay", "femu", femu_test_cxl_fill_delay, NULL);
    qos_add_test("cxl-cca-bql", "femu", femu_test_cca_bql, NULL);
    qos_add_test("cxl-cca-lsa-busy", "femu", femu_test_cca_lsa_busy, NULL);
    qos_add_test("cxl-cca-disable-abandon", "femu",
                 femu_test_cca_disable_abandon, NULL);
    qos_add_test("cxl-cca-interleave", "femu", femu_test_cca_interleave,
                 NULL);
    qos_add_test("cxl-nvme-link", "femu", femu_test_cxl_nvme_link, NULL);
    qos_add_test("cxl-media-qos", "femu", femu_test_cxl_media_qos, NULL);
    qos_add_test("cxl-media-borrow", "femu", femu_test_cxl_media_qos,
                 &(QOSGraphTestOptions) { .arg = (void *)2 });
    qos_add_test("cxl-media-split", "femu", femu_test_cxl_media_qos,
                 &(QOSGraphTestOptions) { .arg = (void *)1 });
    qos_add_test("cxl-nvme-data", "femu", femu_test_cxl_nvme_data, NULL);
    qos_add_test("cxl-nvme-data-4k", "femu", femu_test_cxl_nvme_data,
                 &(QOSGraphTestOptions) { .arg = (void *)1 });
    qos_add_test("cxl-nvme-prp", "femu", femu_test_cxl_nvme_prp,
                 &(QOSGraphTestOptions) { .arg = (void *)128 });
    qos_add_test("cxl-nvme-prp-mdts", "femu", femu_test_cxl_nvme_prp,
                 &(QOSGraphTestOptions) { .arg = (void *)1024 });
    qos_add_test("cxl-nvme-prp-queues", "femu", femu_test_cxl_nvme_prp,
                 &(QOSGraphTestOptions) {
                     .arg = (void *)(uintptr_t)(128 | FEMU_LINK_QUEUES) });
    qos_add_test("cxl-nvme-write", "femu", femu_test_cxl_nvme_invalidate,
                 &(QOSGraphTestOptions) { .arg = (void *)FEMU_LINK_WRITE });
    qos_add_test("cxl-nvme-write-zeroes", "femu",
                 femu_test_cxl_nvme_invalidate,
                 &(QOSGraphTestOptions) { .arg = (void *)FEMU_LINK_ZEROES });
    qos_add_test("cxl-nvme-copy", "femu", femu_test_cxl_nvme_invalidate,
                 &(QOSGraphTestOptions) { .arg = (void *)FEMU_LINK_COPY });
    qos_add_test("cxl-nvme-ratio", "femu", femu_test_cxl_nvme_ratio, NULL);
    qos_add_test("cxl-nvme-deallocate", "femu",
                 femu_test_cxl_nvme_deallocate, NULL);
    qos_add_test("cxl-nvme-dulbe", "femu", femu_test_cxl_nvme_dulbe, NULL);
    qos_add_test("cxl-nvme-ratio-dulbe", "femu",
                 femu_test_cxl_nvme_ratio_dulbe, NULL);
    qos_add_test("cxl-nvme-flip", "femu", femu_test_cxl_nvme_flip, NULL);
    qos_add_test("cxl-nvme-pin", "femu", femu_test_cxl_nvme_pin, NULL);
    qos_add_test("cxl-nvme-relink", "femu", femu_test_cxl_nvme_relink, NULL);
    qos_add_test("cxl-nvme-unplug", "femu", femu_test_cxl_nvme_unplug, NULL);
    qos_add_test("cxl-nvme-slot-off", "femu", femu_test_cxl_nvme_unplug,
                 &(QOSGraphTestOptions) { .arg = (void *)1 });
    qos_add_test("cxl-nvme-guard", "femu", femu_test_cxl_nvme_guard, NULL);
    qos_add_test("cxl-tier-hits", "femu", femu_test_cxl_window,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cache-pages=16,cache-ways=16,cache-policy=adaptive,"
                       "cold-hit-ns=100000",
    });
    qos_add_test("cxl-nvme-barrier", "femu", femu_test_cxl_nvme_barrier,
                 NULL);
    qos_add_test("cxl-nvme-guard-unplug", "femu", femu_test_cxl_nvme_guard,
                 &(QOSGraphTestOptions) { .arg = (void *)1 });
    {
        static const char * const policies[] = {
            "fifo", "lifo", "clock", "s3-fifo", "adaptive"
        };
        unsigned i;
        unsigned ways;

        for (i = 0; i < G_N_ELEMENTS(policies); i++) {
            g_autofree char *runtime = g_strdup_printf("cxl-ways-%s",
                                                       policies[i]);

            qos_add_test(runtime, "femu", femu_test_cxl_ways,
                         &(QOSGraphTestOptions) { .arg = (void *)policies[i] });
            for (ways = 1; ways <= 16; ways *= 16) {
                char *name = g_strdup_printf("cxl-%s-%u", policies[i], ways);
                char *options = g_strdup_printf("cache-pages=16,"
                    "cache-ways=%u,cache-policy=%s", ways, policies[i]);

                qos_add_test(name, "femu", femu_test_cxl_window,
                             &(QOSGraphTestOptions) { .arg = options });
                g_free(name);
            }
        }
    }


    qos_add_test("hybrid-oracle-sequential", "femu", femu_test_hybrid_trace,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(0),
        .edge.extra_device_opts =
            "serial=hybrid-oracle-sequential,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("hybrid-oracle-random", "femu", femu_test_hybrid_trace,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "serial=hybrid-oracle-random,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("hybrid-oracle-hot-offset", "femu", femu_test_hybrid_trace,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(2),
        .edge.extra_device_opts =
            "serial=hybrid-oracle-hot-offset,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("hybrid-oracle-pool-pressure", "femu", femu_test_hybrid_trace,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(3),
        .edge.extra_device_opts =
            "serial=hybrid-oracle-pool-pressure,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    /*
     * fw_gc_page_ns of 1 ns: merge copies wait for a slot, which changes no
     * count of the oracle
     */
    qos_add_test("ftl-trace-hybrid-gc-fw", "femu", femu_test_hybrid_trace,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "serial=hybrid-oracle-gc-fw,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "fw_gc_page_ns=1"
    });
    qos_add_test("hybrid-batch-occupancy", "femu", femu_test_hybrid_batch,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=hybrid-batch-occupancy,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("hybrid-destage-occupancy", "femu", femu_test_hybrid_batch,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "serial=hybrid-destage-occupancy,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "vwc=1,buffer_size=16"
    });
    qos_add_test("hybrid-switch-trim-erase", "femu", femu_test_hybrid_trim,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "serial=hybrid-switch-trim-erase,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("hybrid-trim-occupancy", "femu", femu_test_hybrid_trim,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "serial=hybrid-trim-occupancy,"
            "devsz_mb=4,femu_mode=1,mapping=hybrid,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=128,pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-resources", "femu", femu_test_streams_resources,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "streams=on,streams.max=4,namespaces=2"
    });
    qos_add_test("streams-geometry", "femu", femu_test_streams_resources,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "streams=on,streams.max=4,namespaces=2,femu_mode=1,"
            "secs_per_pg=8,pgs_per_blk=32,blks_per_pl=128,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-write", "femu", femu_test_streams_write,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "streams=on,streams.max=2,namespaces=2"
    });
    qos_add_test("streams-placement", "femu", femu_test_streams_write,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts =
            "id=streams-test,streams=on,streams.max=2,namespaces=2,"
            "femu_mode=1,secs_per_pg=8,pgs_per_blk=32,blks_per_pl=128,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-recovery", "femu", femu_test_streams_recovery,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "streams=on,streams.max=2,devsz_mb=1,femu_mode=1,"
            "secs_per_pg=8,pgs_per_blk=4,blks_per_pl=24,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-gc-floor", "femu", femu_test_streams_gc_floor,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,streams=on,streams.max=1,devsz_mb=1,femu_mode=1,"
            "secsz=512,secs_per_pg=8,pgs_per_blk=8,blks_per_pl=12,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-subpage", "femu", femu_test_streams_subpage,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=streams-test,streams=on,streams.max=2,devsz_mb=1,"
            "femu_mode=1,secs_per_pg=8,pgs_per_blk=4,blks_per_pl=24,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-sws", "femu", femu_test_streams_sws,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "streams=on,streams.max=2,devsz_mb=1,femu_mode=1,"
            "secs_per_pg=16,pgs_per_blk=4,blks_per_pl=24,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-churn", "femu", femu_test_streams_churn,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "streams=on,streams.max=2,devsz_mb=1,femu_mode=1,"
            "secs_per_pg=8,pgs_per_blk=4,blks_per_pl=24,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-gc", "femu", femu_test_streams_gc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=streams-test,streams=on,streams.max=2,devsz_mb=1,"
            "femu_mode=1,secs_per_pg=8,pgs_per_blk=4,blks_per_pl=24,"
            "pls_per_lun=1,luns_per_ch=2,nchs=2"
    });
    qos_add_test("streams-config", "femu", femu_test_streams_config,
                 &(QOSGraphTestOptions) {
        .edge.before_cmd_line =
            "-device femu-subsys,id=streamsub,nqn=streamsub"
    });
    qos_add_test("streams-off", "femu", femu_test_streams_identify, NULL);
    qos_add_test("streams-identify", "femu", femu_test_streams_identify,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts = "streams=on"
    });
    qos_add_test("fdp-directive", "femu", femu_test_fdp_directive,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub",
    });
    qos_add_test("fdp-directive-no-fdp", "femu", femu_test_fdp_directive,
                 &(QOSGraphTestOptions) {
        .arg = GINT_TO_POINTER(1),
        .edge.extra_device_opts = "streams=on"
    });
    qos_add_test("io-by-doorbell", "femu", femu_test_io_by_doorbell,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "oncs=0x1f"
    });
    qos_add_test("io-by-shadow-doorbell", "femu",
                 femu_test_io_by_shadow_doorbell, NULL);
    qos_add_test("features", "femu", femu_test_features, NULL);
    qos_add_test("queue-mapping", "femu", femu_test_queue_mapping, NULL);
    qos_add_test("discontig-64k-pages", "femu",
                 femu_test_discontig_64k_pages, &(QOSGraphTestOptions) {
        /* non-contiguous queues allowed, memory pages up to 64 KiB */
        .edge.extra_device_opts = "cqr=0,mpsmax=4"
    });
    qos_add_test("admin-queue-refused", "femu", femu_test_admin_queue_refused,
                 NULL);
    qos_add_test("cq-churn", "femu", femu_test_cq_churn, NULL);
    qos_add_test("pause-mmio", "femu", femu_test_pause_mmio, NULL);
    qos_add_test("cmb-sgl", "femu", femu_test_cmb_sgl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "sgl=on,cmbsz=0x400000,cmbloc=2"
    });
    qos_add_test("cmb-last-byte", "femu", femu_test_cmb_last_byte,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "cmbsz=0x400000,cmbloc=2"
    });
    qos_add_test("cmb-data-buffer", "femu", femu_test_cmb_data_buffer,
                 &(QOSGraphTestOptions) {
        /* four megabytes of controller memory on base address register two */
        .edge.extra_device_opts = "cmbsz=0x400000,cmbloc=2"
    });
    /* Last fitting queue and its successor at two doorbell strides. */
    for (unsigned stride = 0; stride <= 1; stride++) {
        for (unsigned over = 0; over <= 1; over++) {
            unsigned nr = (512 >> stride) - 1 + over;
            g_autofree char *name = g_strdup_printf("dbbuf-queues-%u", nr);

            qos_add_test(name, "femu", femu_test_dbbuf_geometry,
                         &(QOSGraphTestOptions) {
                .arg = GUINT_TO_POINTER(!over),
                .edge.extra_device_opts =
                    g_strdup_printf("queues=%u,stride=%u", nr, stride),
            });
        }
    }
    qos_add_test("dbbuf-too-many-queues", "femu",
                 femu_test_dbbuf_geometry, &(QOSGraphTestOptions) {
        /* two entries per queue at four bytes each is past a 4 KiB page */
        .edge.extra_device_opts = "queues=1024"
    });
    qos_add_test("zoned-append-limit", "femu", femu_test_zoned_append_limit,
                 &(QOSGraphTestOptions) {
        /* a zoned namespace on a controller whose own mode is a black box */
        .edge.extra_device_opts =
            "devsz_mb=128,femu_mode=1,namespaces=2,namespace_modes=bbssd,,"
            "znssd"
    });
    qos_add_test("fdp-events", "femu", femu_test_fdp_events,
                 &(QOSGraphTestOptions) {
        /* the placement-enabled subsystem every controller node declares */
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "subsys=fdpsub"
    });
    qos_add_test("kv-list-mdts0", "femu", femu_test_kv_list_mdts0,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5,mdts=0"
    });
    qos_add_test("kv-short-into-list", "femu", femu_test_kv_short_into_list,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5"
    });
    qos_add_test("kv-list-walk", "femu", femu_test_kv_list_walk,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5"
    });
    qos_add_test("kv-fuzz", "femu", femu_test_kv_fuzz,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5,sgl=on"
    });
    qos_add_test("kv-accounting", "femu", femu_test_kv_accounting,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5"
    });
    qos_add_test("kv-discovery", "femu", femu_test_kv_discovery,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5"
    });
    qos_add_test("kv-namespaces", "femu",
                 femu_test_kv_namespaces_are_separate,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=512,femu_mode=5,namespaces=2"
    });
    qos_add_test("compare-verify-media-bbssd", "femu",
                 femu_test_compare_verify_media, &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1," FEMU_CAPS_GEO
    });
    qos_add_test("compare-verify-media-zns", "femu",
                 femu_test_compare_verify_zns, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_rd_lat=300000000"
    });
    qos_add_test("copy-timing-bbssd", "femu", femu_test_copy_timing,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_rd_lat=100000000,pg_wr_lat=400000000"
    });
    qos_add_test("copy-fmt2-own-csd", "femu", femu_test_copy_fmt2_own,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=4,fdm_size=16,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1"
    });
    qos_add_test("oncs-default-bbssd", "femu", femu_test_oncs_default,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1," FEMU_CAPS_GEO,
        .arg = (void *)1,
    });
    qos_add_test("oncs-zero-bbssd", "femu", femu_test_oncs_default,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,oncs=0," FEMU_CAPS_GEO
    });
    qos_add_test("oc20-generic-refused", "femu", femu_test_oc_generic_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=1024,femu_mode=0,lver=2,lnum_ch=3,lnum_lun=5,"
            "lsecs_per_pg=4,lpgs_per_blk=256,oncs=0x19f"
    });
    qos_add_test("oc12-generic-refused", "femu", femu_test_oc_generic_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=0,lver=1,oncs=0x19f"
    });
    qos_add_test("oc20-vector-io", "femu", femu_test_oc20_vector_io,
                 &(QOSGraphTestOptions) {
        /*
         * Three groups and five units, neither a power of two, so an address
         * outside the geometry is representable. One gigabyte leaves the
         * geometry eight chunks per unit.
         */
        .edge.extra_device_opts =
            "devsz_mb=1024,femu_mode=0,lver=2,lnum_ch=3,lnum_lun=5,"
            "lsecs_per_pg=4,lpgs_per_blk=256,learly_reset=1"
    });
    qos_add_test("oc20-vector-reset", "femu", femu_test_oc20_vector_reset,
                 &(QOSGraphTestOptions) {
        /*
         * A size of its own gives this test a new device: qos reuses the
         * QEMU of oc20-vector-io, whose chunks are no longer free.
         */
        .edge.extra_device_opts =
            "devsz_mb=768,femu_mode=0,lver=2,lnum_ch=3,lnum_lun=2,"
            "lsecs_per_pg=4,lpgs_per_blk=192,learly_reset=1"
    });
    qos_add_test("zoned-format-index", "femu", femu_test_zoned_format_index,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,lba_index=1"
    });
    qos_add_test("zone-append-parallel", "femu",
                 femu_test_zone_append_parallel, &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=3,secsz=512,multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("rw-atomic-write", "femu", femu_test_rw_atomic,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"write",
        .edge.extra_device_opts =
            "id=rwa,sgl=on,nlbaf=8,lba_index=7,"
            "multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("rw-atomic-copy", "femu", femu_test_rw_atomic,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"copy",
        .edge.extra_device_opts =
            "id=rwa,sgl=on,nlbaf=8,lba_index=7,"
            "multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("rw-atomic-write-4k", "femu", femu_test_rw_atomic,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"write-4k",
        .edge.extra_device_opts =
            "id=rwa,lba_index=3,multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("rw-atomic-bbssd-inline", "femu", femu_test_rw_atomic,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"write-4k",
        .edge.extra_device_opts =
            "id=rwa,femu_mode=1,devsz_mb=8,lba_index=3,secsz=4096,"
            "secs_per_pg=1,pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,"
            "luns_per_ch=2,nchs=2,ftl_inline=on,queues=2,"
            "multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("atomic-identify-off", "femu", femu_test_atomic_identify,
                 &(QOSGraphTestOptions) { .arg = (void *)"off" });
    qos_add_test("atomic-identify-on", "femu", femu_test_atomic_identify,
                 &(QOSGraphTestOptions) { .arg = (void *)"on",
        .edge.extra_device_opts = "atomic_write_lbas=16" });
    qos_add_test("atomic-hold", "femu", femu_test_atomic_hold,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rwa,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4,"
            "atomic_write_lbas=16,multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("atomic-refused", "femu", femu_test_atomic_refused, NULL);
    qos_add_test("perf-hints-off", "femu", femu_test_perf_hints,
                 &(QOSGraphTestOptions) { .arg = (void *)"off",
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2" });
    qos_add_test("perf-hints-on", "femu", femu_test_perf_hints,
                 &(QOSGraphTestOptions) { .arg = (void *)"on",
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "perf_hints=on" });
    qos_add_test("nand-profile-reload", "femu", femu_test_profile_reload,
                 NULL);
    qos_add_test("nand-profile", "femu", femu_test_nand_profile, NULL);
    qos_add_test("nand-profile-refused", "femu",
                 femu_test_nand_profile_refused, NULL);
    qos_add_test("perf-hints-refused", "femu", femu_test_perf_hints_refused,
                 NULL);
    qos_add_test("rw-atomic-split-write", "femu", femu_test_rw_atomic_split,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"write",
        .edge.extra_device_opts =
            "id=rwa,sgl=on,nlbaf=8,lba_index=7,multipoller_enabled=1,"
            "poller_ratio=1"
    });
    qos_add_test("rw-atomic-split-copy", "femu", femu_test_rw_atomic_split,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"copy",
        .edge.extra_device_opts =
            "id=rwa,sgl=on,nlbaf=8,lba_index=7,multipoller_enabled=1,"
            "poller_ratio=1"
    });
    qos_add_test("fused-cw-nossd", "femu", femu_test_fused_cw,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "fused_cw=on"
    });
    qos_add_test("fused-cw-bbssd", "femu", femu_test_fused_cw,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=8,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,nchs=2,fused_cw=on"
    });
    qos_add_test("fused-cw-refused", "femu", femu_test_fused_cw_refused,
                 NULL);
    qos_add_test("fused-cw-life", "femu", femu_test_fused_life,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=fcl,femu_mode=1,devsz_mb=8,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,fused_cw=on,sanitize_ops=on,sanitize_ms=300"
    });
    qos_add_test("fused-cw-lock", "femu", femu_test_fused_lock,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rwa,multipoller_enabled=1,poller_ratio=1,fused_cw=on"
    });
    qos_add_test("rw-atomic-wu", "femu", femu_test_rw_atomic_wu,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rwa,sgl=on,nlbaf=8,lba_index=7,multipoller_enabled=1,"
            "poller_ratio=1,oncs=0x19f"
    });
    /* one LUN and plane; a 200 ms program against a 40 us read */
    qos_add_test("pe-suspend-bbssd-off", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000,tsusp_ns=10000"
    });
    qos_add_test("pe-suspend-bbssd-on", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000,tsusp_ns=10000,pe_suspend=1"
    });
    /* the same LUN with a write buffer; a Flush and a read in one ring */
    qos_add_test("pe-suspend-flush-off", "femu", femu_test_pe_suspend_flush,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=20000000,tsusp_ns=10000,"
            "buffer_size=16"
    });
    qos_add_test("pe-suspend-flush-on", "femu", femu_test_pe_suspend_flush,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=20000000,tsusp_ns=10000,"
            "pe_suspend=1,buffer_size=16"
    });
    qos_add_test("pe-suspend-flush-fua", "femu",
                 femu_test_pe_suspend_flush_fua,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=20000000,tsusp_ns=10000,"
            "pe_suspend=1,buffer_size=16"
    });
    qos_add_test("die-parity-waf", "femu", femu_test_die_parity,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"waf",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=2,"
            "die_parity=1"
    });
    qos_add_test("die-parity-degraded", "femu", femu_test_die_parity,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"degraded",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=3,"
            "pg_rd_lat=100000000,die_parity=1,parity_xor_ns=50000000,"
            "failed_die=1"
    });
    qos_add_test("rain-line", "femu", femu_test_rain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"line",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=40,pls_per_lun=1"
    });
    qos_add_test("rain-pf", "femu", femu_test_rain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pf",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=40,pls_per_lun=2,plane_first=1"
    });
    qos_add_test("rain-gc", "femu", femu_test_rain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"gc",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=16,pls_per_lun=1"
    });
    qos_add_test("rain-fail-start", "femu", femu_test_rain_fail,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"start",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=40,pls_per_lun=1,failed_die=1"
    });
    qos_add_test("rain-fail-first", "femu", femu_test_rain_fail,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"first",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=42,pls_per_lun=1,failed_die=0"
    });
    qos_add_test("rain-fail-partial", "femu", femu_test_rain_fail,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"partial",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=46,pls_per_lun=1"
    });
    qos_add_test("rain-fail-refuse", "femu", femu_test_rain_fail,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"refuse",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=48,pls_per_lun=1,gc_thres_pcent_high=100"
    });
    qos_add_test("rain-fail-run", "femu", femu_test_rain_fail,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"run",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1"
    });
    qos_add_test("rain-erase-failed", "femu", femu_test_rain_wear,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1"
    });
    qos_add_test("rain-wear-erase", "femu", femu_test_rain_wear,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"wear",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=44,pls_per_lun=1,blk_pe_limit=6,eol_read_only=off"
    });
    qos_add_test("rain-wear-spare", "femu", femu_test_rain_wear_spare,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,pls_per_lun=1,"
            "blks_per_pl=64,rain_parity=1,blk_pe_limit=1000,mdts=4,"
            "op_pcent=0,mpsmin=0,gc_frontier=off,gc_thres_pcent_high=78"
    });
    qos_add_test("rain-wear-eol", "femu", femu_test_rain_wear_eol,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,pls_per_lun=1,"
            "blks_per_pl=64,rain_parity=1,blk_pe_limit=20,mdts=4,"
            "blk_pe_spread=50,blk_pe_seed=3,"
            "op_pcent=0,mpsmin=0,gc_frontier=off,gc_thres_pcent_high=78"
    });
    qos_add_test("rain-fifo-fit", "femu", femu_test_rain_fifo_fit,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "nchs=3,luns_per_ch=1,pls_per_lun=1,pgs_per_blk=8,"
            "blks_per_pl=40,rain_parity=1,gc_policy=fifo,"
            "gc_thres_pcent=95,gc_thres_pcent_high=95"
    });
    qos_add_test("rain-rebuild", "femu", femu_test_rain_rebuild,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "rain_rebuild=on,blks_per_pl=48,pls_per_lun=1"
    });
    qos_add_test("rain-seal2", "femu", femu_test_rain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"seal2",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=40,pls_per_lun=2,plane_first=1,pd_open_read_limit=4"
    });
    qos_add_test("rain-seal5", "femu", femu_test_rain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"seal5",
        /* its own device line: qos reuses a QEMU for an equal one */
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=48,pls_per_lun=2,plane_first=1,pd_open_read_limit=4"
    });
    qos_add_test("rain-seal", "femu", femu_test_rain,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"seal",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=40,pls_per_lun=1,pd_open_read_limit=4"
    });
    qos_add_test("hmb", "femu", femu_test_hmb,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=hmb,devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=64,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_rd_lat=50000000,mapping=dftl,x-cmt-slots=1,hmb_mb=1,"
            "hmb_ns=1000000"
    });
    qos_add_test("dram-port", "femu", femu_test_dram_port,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=2,devsz_mb=16,queues=2,"
                                  "multipoller_enabled=1,dram_mbps=1"
    });
    qos_add_test("crypto-on", "femu", femu_test_crypto,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts = "femu_mode=2,devsz_mb=16,oncs=8,"
                                  "crypto_mbps=1"
    });
    qos_add_test("crypto-off", "femu", femu_test_crypto,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts = "femu_mode=2,devsz_mb=16,oncs=8"
    });
    /* one LUN; a 100 ms read shows whether the array was used */
    qos_add_test("prog-pass2-off", "femu", femu_test_prog_pass2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=1000000,pg_rd_lat=100000000"
    });
    qos_add_test("prog-pass2-on", "femu", femu_test_prog_pass2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=1000000,pg_rd_lat=100000000,prog_pass2_ns=50000000"
    });
    qos_add_test("prog-pass2-lag2", "femu", femu_test_prog_pass2,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"lag2",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=40,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=1000000,pg_rd_lat=100000000,prog_pass2_ns=50000000,"
            "prog_pass2_lag=2"
    });
    /* two 200 ms programs queued on one LUN, then a 40 us read */
    qos_add_test("read-prio-bbssd-off", "femu", femu_test_read_prio,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000"
    });
    qos_add_test("read-prio-bbssd-on", "femu", femu_test_read_prio,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000,read_prio=1"
    });
    /* one suspension allowed, with a resume cost: the read still preempts */
    qos_add_test("pe-suspend-bbssd-limit", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000,tsusp_ns=10000,pe_suspend=1,"
            "pe_suspend_max=1,tresume_ns=1000"
    });
    qos_add_test("pe-suspend-csd-off", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=4,fdm_size=16,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000,tsusp_ns=10000"
    });
    qos_add_test("pe-suspend-csd-on", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=4,fdm_size=16,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000,tsusp_ns=10000,pe_suspend=1"
    });
    qos_add_test("pe-suspend-kv-off", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"kv-off",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000,tsusp_ns=10000"
    });
    qos_add_test("pe-suspend-kv-on", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"kv-on",
        .edge.extra_device_opts =
            "devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8,pgs_per_blk=4,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_wr_lat=200000000,pg_rd_lat=40000,tsusp_ns=10000,pe_suspend=1"
    });
    qos_add_test("pe-suspend-zns-off", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=1,zns_flash_type=1,zns_pg_wr_lat=200000000,"
            "zns_pg_rd_lat=40000,zns_tsusp_ns=10000"
    });
    qos_add_test("pe-suspend-zns-on", "femu", femu_test_pe_suspend,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=1,zns_flash_type=1,zns_pg_wr_lat=200000000,"
            "zns_pg_rd_lat=40000,zns_tsusp_ns=10000,zns_pe_suspend=1"
    });
    qos_add_test("zone-bad-dptr", "femu", femu_test_zone_bad_dptr,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512"
    });
    qos_add_test("zrwa-reopen", "femu", femu_test_zrwa_reopen,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=512,femu_mode=3,secsz=512,zns_chnls_per_zone=1,"
            "zns_zrwa_size=128,zns_zrwafg_size=32,zns_zrwa_num=1"
    });
    qos_add_test("zrwa-write-bounds", "femu", femu_test_zrwa_write_bounds,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=512,femu_mode=3,secsz=512,zns_chnls_per_zone=1,"
            "zns_zrwa_size=128,zns_zrwafg_size=32,zns_zrwa_num=1"
    });
    qos_add_test("zrwa-explicit-flush", "femu", femu_test_zrwa_explicit_flush,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,zns_zone_cap=32K,"
            "zns_zrwa_size=32,zns_zrwafg_size=8,zns_zrwa_num=1"
    });
    qos_add_test("zrwa-odd-granule", "femu", femu_test_zrwa_odd_granule,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=512,femu_mode=3,secsz=512,zns_chnls_per_zone=1,"
            "zns_zone_cap=3M,zns_zrwa_size=129,zns_zrwafg_size=3,"
            "zns_zrwa_num=1"
    });
    qos_add_test("zrwa-zd-ext", "femu", femu_test_zrwa_zd_ext,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=512,femu_mode=3,secsz=512,zns_chnls_per_zone=1,"
            "zns_zrwa_size=128,zns_zrwafg_size=32,zns_zrwa_num=1,"
            "zns_zd_ext_size=64"
    });
    qos_add_test("zone-reset", "femu", femu_test_zone_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512"
    });
    qos_add_test("zns-finish-lat", "femu", femu_test_zns_timing,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"finish",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000,"
            "zns_blk_er_lat=300000000"
    });
    qos_add_test("zns-reset-lat", "femu", femu_test_zns_timing,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"reset",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000,"
            "zns_blk_er_lat=300000000"
    });
    qos_add_test("zns-fzr", "femu", femu_test_zns_fzr,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_fzr_sec=2,zns_frl_sec=3"
    });
    qos_add_test("zns-fzr-cancel", "femu", femu_test_zns_fzr_cancel,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_fzr_sec=2,zns_frl_sec=3"
    });
    qos_add_test("zns-fzr-reset", "femu", femu_test_zns_fzr_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,zns_fzr_sec=2"
    });
    qos_add_test("zns-fzr-only", "femu", femu_test_zns_fzr_only,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,zns_fzr_sec=2"
    });
    qos_add_test("zns-finish-flush", "femu", femu_test_zns_finish_flush,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"host",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-ctlr", "femu", femu_test_zns_finish_flush,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"ctlr",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000,"
            "zns_fzr_sec=1,zns_frl_sec=1"
    });
    qos_add_test("zns-finish-flush-late", "femu", femu_test_zns_finish_flush,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"late",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-lostreset", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"lostreset",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-refinish", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"refinish",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000,"
            "zns_fzr_sec=1,zns_frl_sec=1"
    });
    qos_add_test("zns-finish-flush-heldreset", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"heldreset",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-lateread", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"lateread",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-twogen", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"twogen",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-latefive", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"latefive",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-fill", "femu", femu_test_zns_finish_flush,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fill",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_zone_cap=32K,zns_pg_wr_lat=200000000,"
            "zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-fillfin", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"fillfin",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_zone_cap=32K,zns_pg_wr_lat=200000000,"
            "zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-overrun", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"overrun",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,zns_num_wc=1"
    });
    qos_add_test("zns-finish-flush-tlcfill", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"tlcfill",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=3"
    });
    qos_add_test("zns-finish-flush-lostfill", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"lostfill",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_zone_cap=32K,zns_pg_wr_lat=200000000,"
            "zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-finish-flush-zrwaend", "femu",
                 femu_test_zns_finish_flush, &(QOSGraphTestOptions) {
        .arg = (void *)"zrwaend",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_zone_cap=32K,zns_pg_wr_lat=200000000,"
            "zns_pg_rd_lat=100000000,"
            "zns_zrwa_size=64,zns_zrwafg_size=8,zns_zrwa_num=1"
    });
    qos_add_test("zns-finish-flush-drop", "femu", femu_test_zns_finish_flush,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"drop",
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=200000000,zns_pg_rd_lat=100000000"
    });
    qos_add_test("zns-fzr-off", "femu", femu_test_zns_fzr_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1"
    });
    qos_add_test("zns-fzr-refused", "femu", femu_test_zns_fzr_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512"
    });
    qos_add_test("zns-refresh", "femu", femu_test_zns_rzr,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"refresh",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_rzr_sec=2,zns_rrl_sec=4,zns_refresh_media=on,"
            "zns_pg_rd_lat=100000000,zns_pg_wr_lat=10000000,"
            "zns_blk_er_lat=300000000,pe_cycles_rated=1,"
            "nand_wear_ppm_per_pe=1000000,zns_ecc_retention_sec=3,"
            "zns_ecc_step_ns=100000000"
    });
    qos_add_test("zns-refresh-rotate", "femu", femu_test_zns_rzr,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rotate",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_rzr_sec=2,zns_rrl_sec=4,zns_refresh_media=on,"
            "zns_rotate_planes=on,"
            "zns_pg_rd_lat=100000000,zns_pg_wr_lat=10000000,"
            "zns_blk_er_lat=300000000,pe_cycles_rated=1,"
            "nand_wear_ppm_per_pe=1000000,zns_ecc_retention_sec=3,"
            "zns_ecc_step_ns=100000000"
    });
    qos_add_test("zns-rzr", "femu", femu_test_zns_rzr,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_rzr_sec=2,zns_rrl_sec=4"
    });
    qos_add_test("zns-rzr-reset", "femu", femu_test_zns_rzr_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,zns_rzr_sec=2"
    });
    qos_add_test("zns-rzr-reset-rrl", "femu", femu_test_zns_rzr_reset,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"rrl",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,zns_rzr_sec=2,"
            "zns_rrl_sec=3"
    });
    qos_add_test("zns-rzr-origins", "femu", femu_test_zns_rzr_origins,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,zns_fzr_sec=2,"
            "zns_frl_sec=2,zns_rzr_sec=3,zns_rrl_sec=2"
    });
    qos_add_test("zns-rzr-off", "femu", femu_test_zns_rzr_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1"
    });
    qos_add_test("zns-rzr-refused", "femu", femu_test_zns_rzr_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=3,secsz=512"
    });
    qos_add_test("zns-wear", "femu", femu_test_zns_wear,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,pe_cycles_rated=1"
    });
    qos_add_test("zns-inline", "femu", femu_test_zns_inline,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"inline",
        .edge.extra_device_opts =
            "id=zi,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=1,zns_num_blk=32,zns_num_wc=1,"
            "zns_pg_rd_lat=10000000,zns_lun_contention=1,ftl_inline=on"
    });
    qos_add_test("zns-inline-staged", "femu", femu_test_zns_inline,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=zi,devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,"
            "zns_num_lun=1,zns_num_plane=1,zns_num_blk=32,zns_num_wc=1,"
            "zns_pg_rd_lat=10000000,zns_cmd_addr_lat=1000,ftl_inline=on"
    });
    qos_add_test("zns-page-types-off", "femu", femu_test_zns_page_types,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=1,zns_num_blk=32,zns_num_wc=1,"
            "zns_blk_er_lat=1000,zns_pg_rd_lat=200000000,"
            "zns_pg_wr_lat=100000000"
    });
    qos_add_test("zns-page-types-on", "femu", femu_test_zns_page_types,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=1,zns_num_blk=32,zns_num_wc=1,"
            "zns_blk_er_lat=1000,zns_pg_rd_lat=200000000,"
            "zns_pg_wr_lat=100000000,zns_page_types=1"
    });
    qos_add_test("zns-page-types-plc", "femu", femu_test_zns_page_types_plc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "devsz_mb=32,femu_mode=3"
    });
    qos_add_test("zns-age", "femu", femu_test_zns_age,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=1,zns_num_blk=32,zns_num_wc=1,"
            "zns_pg_wr_lat=1000000,zns_blk_er_lat=1000,zns_pg_rd_lat=50000000,"
            "zns_ecc_step_ns=150000000,zns_ecc_retention_sec=10,"
            "zns_ecc_disturb_reads=2"
    });
    qos_add_test("zns-ecc", "femu", femu_test_zns_ecc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=1,zns_num_blk=32,zns_num_wc=1,"
            "zns_pg_wr_lat=1000000,zns_blk_er_lat=1000,zns_pg_rd_lat=50000000,"
            "zns_ecc_step_ns=150000000"
    });
    qos_add_test("zns-array-environment", "femu", femu_test_zns_ecc,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"environment",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=1,zns_num_blk=32,zns_num_wc=1,temperature=325,"
            "zns_pg_wr_lat=1000000,zns_blk_er_lat=1000,zns_pg_rd_lat=100000000,"
            "nand_temp_ppm_per_k=10000,nand_wear_ppm_per_pe=750000,"
            "nand_jitter_ppm=1,nand_tail_ppm=1,nand_tail_pct=10,"
            "nand_timing_seed=42"
    });
    qos_add_test("zns-lun-off", "femu", femu_test_zns_lun,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=300000000,zns_blk_er_lat=300000000"
    });
    qos_add_test("zns-lun-on", "femu", femu_test_zns_lun,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_wr_lat=300000000,zns_blk_er_lat=300000000,"
            "zns_lun_contention=1"
    });
    qos_add_test("zns-reset-fill-off", "femu", femu_test_zns_reset_fill,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=2,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "pe_cycles_rated=1,zns_pg_wr_lat=1000000,zns_blk_er_lat=300000000,"
            "zns_num_wc=1"
    });
    qos_add_test("zns-reset-fill-on", "femu", femu_test_zns_reset_fill,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=2,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "pe_cycles_rated=1,zns_pg_wr_lat=1000000,zns_blk_er_lat=300000000,"
            "zns_reset_by_fill=1,zns_num_wc=1"
    });
    qos_add_test("zns-reset-fill-lun", "femu", femu_test_zns_reset_fill,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"lun",
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=2,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "pe_cycles_rated=1,zns_pg_wr_lat=1000000,zns_blk_er_lat=300000000,"
            "zns_reset_by_fill=1,zns_num_wc=1,zns_lun_contention=1"
    });
    qos_add_test("zns-lpz-one", "femu", femu_test_zns_lpz,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=8,femu_mode=3,secsz=512,zns_num_ch=2,zns_num_lun=2,"
            "zns_num_plane=1,zns_num_blk=2,zns_flash_type=1,"
            "pe_cycles_rated=1,zns_num_wc=1,zns_reset_by_fill=1,"
            "zns_chnls_per_zone=1,zns_luns_per_zone=1"
    });
    qos_add_test("zns-order-ch", "femu", femu_test_zns_order,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"ch",
        .edge.extra_device_opts =
            "devsz_mb=8,femu_mode=3,secsz=512,zns_num_ch=2,zns_num_lun=2,"
            "zns_num_plane=1,zns_num_blk=8,zns_flash_type=1,zns_num_wc=1,"
            "zns_pg_xfer_lat=400000000"
    });
    qos_add_test("zns-order-lun", "femu", femu_test_zns_order,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"lun",
        .edge.extra_device_opts =
            "devsz_mb=8,femu_mode=3,secsz=512,zns_num_ch=2,zns_num_lun=2,"
            "zns_num_plane=1,zns_num_blk=8,zns_flash_type=1,zns_num_wc=1,"
            "zns_pg_xfer_lat=400000000,zns_zone_order=lun"
    });
    qos_add_test("zns-lpz-refused", "femu", femu_test_zns_lpz_refused, NULL);
    qos_add_test("zns-cache-cap", "femu", femu_test_zns_cache_cap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=8,femu_mode=3,secsz=512,zns_num_ch=2,zns_num_lun=1,"
            "zns_num_plane=1,zns_num_blk=2,zns_flash_type=1,zns_num_wc=1,"
            "zns_chnls_per_zone=1,zns_pg_wr_lat=300000000"
    });
    qos_add_test("zns-cache-cap-lun", "femu", femu_test_zns_cache_cap,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=8,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=2,"
            "zns_num_plane=1,zns_num_blk=2,zns_flash_type=1,zns_num_wc=1,"
            "zns_luns_per_zone=1,zns_pg_wr_lat=300000000"
    });
    qos_add_test("zns-flush-plane", "femu", femu_test_zns_flush_plane,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "devsz_mb=32,femu_mode=3,secsz=512,zns_num_ch=1,zns_num_lun=1,"
            "zns_num_plane=2,zns_num_blk=32,zns_flash_type=1,"
            "zns_pg_rd_lat=2000000"
    });
    qos_add_test("identify-other-csi", "femu", femu_test_identify_other_csi,
                 &(QOSGraphTestOptions) {
        /* Open-Channel 2.0, whose state object is far smaller than KV's */
        .edge.extra_device_opts = "femu_mode=0,lver=2,lpgs_per_blk=64"
    });
    qos_add_test("shared-cq-reuse", "femu", femu_test_shared_cq_reuse,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=reuse,femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=20,pls_per_lun=1,luns_per_ch=2,"
            "nchs=2,queues=2,multipoller_enabled=1,poller_ratio=1"
    });
    qos_add_test("delete-sq-in-flight", "femu",
                 femu_test_delete_sq_in_flight, &(QOSGraphTestOptions) {
        /*
         * A black-box device, because that is the mode whose requests travel
         * through the poller's priority queue and the rings to the FTL. The
         * default no-SSD device completes inline and never reaches them.
         * The geometry holds 80 MiB so the 64 MiB namespace leaves garbage
         * collection somewhere to work.
         */
        .edge.extra_device_opts =
            "femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=4,nchs=4"
    });
    qos_add_test("gc-frontier-placement", "femu",
                 femu_test_gc_frontier_placement,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=trace,femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=95,gc_thres_pcent_high=95,"
            "gc_frontier=on" });
    qos_add_test("gc-frontier-read-reclaim", "femu",
                 femu_test_gc_frontier_reclaim,
                 &(QOSGraphTestOptions) { .arg = (void *)"rr",
        .edge.extra_device_opts =
            "id=trace,femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=95,gc_thres_pcent_high=95,"
            "read_reclaim_limit=4,gc_frontier=on" });
    qos_add_test("gc-frontier-open-reclaim", "femu",
                 femu_test_gc_frontier_reclaim,
                 &(QOSGraphTestOptions) { .arg = (void *)"open",
        .edge.extra_device_opts =
            "id=trace,femu_mode=1,devsz_mb=4,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=95,gc_thres_pcent_high=95,"
            "pd_open_read_limit=4,gc_frontier=on" });
    qos_add_test("gc-frontier-refused", "femu", femu_test_gc_frontier_refused,
                 NULL);
    qos_add_test("gc-frontier-skew", "femu", femu_test_gc_frontier_skew, NULL);
    {
        static const char *const maint[][2] = {
            { "refresh", ",retention_limit_sec=1,age_scale=4,maint_idle=on" },
            { "reclaim", ",read_reclaim_limit=4,maint_idle=on" },
            { "off", ",retention_limit_sec=1,age_scale=4" },
        };

        for (size_t i = 0; i < ARRAY_SIZE(maint); i++) {
            g_autofree char *name = g_strdup_printf("maint-idle-%s",
                                                    maint[i][0]);
            g_autofree char *dev_opts = g_strdup_printf(
                "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,"
                "secs_per_pg=8,pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,"
                "luns_per_ch=1,nchs=1,gc_idle_ms=5%s", maint[i][1]);

            qos_add_test(name, "femu", femu_test_maint_idle,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = dev_opts,
                .arg = (void *)maint[i][0],
            });
        }
    }
    qos_add_test("maint-idle-space", "femu", femu_test_maint_idle_space,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=56,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=90,gc_idle_ms=5,"
            "read_reclaim_limit=4,maint_idle=on" });
    qos_add_test("maint-idle-burst", "femu", femu_test_maint_idle_burst,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_idle_ms=5,retention_limit_sec=1,read_reclaim_limit=4,"
            "maint_idle=on" });
    qos_add_test("maint-idle-refused", "femu", femu_test_maint_idle_refused,
                 NULL);
    qos_add_test("gc-idle-recover", "femu", femu_test_gc_idle_recover,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95"
            ",gc_idle_ms=5,gc_idle_pcent=75" });
    qos_add_test("gc-idle-recover-adaptive", "femu", femu_test_gc_idle_recover,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"adaptive",
        .edge.extra_device_opts =
            "gc_adaptive=on,"
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95"
            ",gc_idle_ms=100,gc_idle_pcent=75" });
    qos_add_test("gc-idle-fence", "femu", femu_test_gc_idle_fence,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95"
            ",gc_idle_ms=3000,gc_idle_pcent=50" });
    qos_add_test("gc-idle-media", "femu", femu_test_gc_idle_media,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95"
            ",gc_idle_ms=1,gc_idle_pcent=50,blk_er_lat=2000000000" });
    qos_add_test("gc-idle-sweep", "femu", femu_test_gc_idle_sweep,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95"
            ",gc_idle_ms=1,gc_idle_pcent=50" });
    qos_add_test("gc-idle-off", "femu", femu_test_gc_idle_off,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95" });
    qos_add_test("gc-idle-refused", "femu", femu_test_gc_idle_refused, NULL);
    {
        static const char *const gbi[] = { "0", "50", "100" };

        for (size_t i = 0; i < ARRAY_SIZE(gbi); i++) {
            g_autofree char *name = g_strdup_printf("gc-bg-invalid-%s",
                                                    gbi[i]);
            g_autofree char *dev_opts = g_strdup_printf(
                "id=trace,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=16,blks_per_pl=60,pls_per_lun=1,luns_per_ch=1,"
                "nchs=1,gc_bg_invalid_pcent=%s", gbi[i]);

            qos_add_test(name, "femu", femu_test_gc_bg_invalid,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = dev_opts,
                .arg = (void *)gbi[i],
            });
        }
        for (size_t i = 0; i < 2; i++) {
            g_autofree char *name = g_strdup_printf("fdp-gc-bg-invalid-%s",
                                                    gbi[i]);
            g_autofree char *dev_opts = g_strdup_printf(
                "id=trace,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
                "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,"
                "nchs=2,gc_bg_invalid_pcent=%s,subsys=fdpsub", gbi[i]);

            qos_add_test(name, "femu", femu_test_fdp_gc_bg_invalid,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = dev_opts,
                .arg = (void *)gbi[i],
            });
        }
    }
    qos_add_test("gc-bg-invalid-refused", "femu",
                 femu_test_gc_bg_invalid_refused, NULL);
    {
        static const char *const gcl[][3] = {
            { "op7", "op_pcent=7", "spare 1 2 4 1" },
            { "op7-auto", "op_pcent=7,gc_thres_base=auto", "spare 1 2 4 1" },
            { "op7-raw", "op_pcent=7,gc_thres_base=raw", "raw 3 16 4 1" },
            { "stock", "devsz_mb=4", "raw 3 16 32 1" },
            { "spare", "devsz_mb=4,gc_thres_base=spare", "spare 1 8 32 1" },
            { "hotcold", "op_pcent=11,hot_cold_sep=on", "spare 2 3 6 2" },
        };

        for (size_t i = 0; i < ARRAY_SIZE(gcl); i++) {
            g_autofree char *name = g_strdup_printf("gc-lines-%s",
                                                    gcl[i][0]);
            g_autofree char *dev_opts = g_strdup_printf(GC_LINES_DEV "%s",
                                                        gcl[i][1]);

            qos_add_test(name, "femu", femu_test_gc_lines,
                         &(QOSGraphTestOptions) {
                .edge.extra_device_opts = dev_opts,
                .arg = (void *)gcl[i][2],
            });
        }
        /* 5 spare lines; the spare levels need 2 + 2 + 2: auto keeps raw */
        qos_add_test("gc-lines-auto-raw", "femu", femu_test_gc_lines_warned,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts =
                GC_LINES_DEV "op_pcent=10,hot_cold_sep=on",
            .before = femu_csd_warn_before,
            .arg = (void *)"raw 3 16 5 2",
        });
        /* CSD runs the same line FTL: auto takes spare with op_pcent */
        qos_add_test("gc-lines-csd", "femu", femu_test_gc_lines,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts = GC_LINES_CSD ",op_pcent=7",
            .arg = (void *)"spare 1 8 32 1",
        });
        qos_add_test("gc-lines-csd-stock", "femu", femu_test_gc_lines,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts = GC_LINES_CSD,
            .arg = (void *)"raw 3 16 32 1",
        });
        qos_add_test("gc-spare-waf", "femu", femu_test_gc_spare_waf,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts = GC_LINES_DEV "op_pcent=7",
            .arg = (void *)"spare",
        });
        qos_add_test("gc-spare-waf-raw", "femu", femu_test_gc_spare_waf,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts =
                GC_LINES_DEV "op_pcent=7,gc_thres_base=raw",
            .arg = (void *)"raw",
        });
        qos_add_test("gc-spare-hotcold", "femu", femu_test_gc_spare_hotcold,
                     &(QOSGraphTestOptions) {
            .edge.extra_device_opts =
                GC_LINES_DEV "op_pcent=11,hot_cold_sep=on",
        });
    }
    /*
     * raw keeps the double arithmetic of old: (1 - 0.90) * 70 is 6.9999,
     * so the background level is 6 lines where 70 * 10 / 100 gives 7
     */
    qos_add_test("gc-lines-raw-round", "femu", femu_test_gc_lines,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,secsz=512,secs_per_pg=8,pgs_per_blk=8,"
            "blks_per_pl=70,pls_per_lun=1,luns_per_ch=2,nchs=2,devsz_mb=4,"
            "gc_thres_pcent=90",
        .arg = (void *)"raw 3 6 38 1",
    });
    qos_add_test("gc-lines-refused", "femu", femu_test_gc_lines_refused,
                 NULL);
    qos_add_test("rber-retry", "femu", femu_test_rber_scripted,
                 &(QOSGraphTestOptions) { .arg = (void *)"retry",
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1"
            ",pg_rd_lat=100000000" });
    qos_add_test("rber-variable", "femu", femu_test_rber_scripted,
                 &(QOSGraphTestOptions) { .arg = (void *)"variable",
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1,rr_set_ns=300,ecc_hard_cw_ns=100,"
            "ecc_soft_cw_ns=500,rr_steps=2,rr_soft_ns=10000000,"
            "pg_rd_lat=100000000" });
    qos_add_test("rber-depth", "femu", femu_test_rber_scripted,
                 &(QOSGraphTestOptions) { .arg = (void *)"depth",
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1,rr_set_ns=300,ecc_hard_cw_ns=100,"
            "ecc_soft_cw_ns=500,rr_steps=2,rr_soft_ns=10000000,"
            "rr_depth_ns=200,pg_rd_lat=100000000" });
    qos_add_test("rber-soft", "femu", femu_test_rber_scripted,
                 &(QOSGraphTestOptions) { .arg = (void *)"soft",
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1"
            ",rr_steps=2,rr_soft_ns=10000000,pg_rd_lat=100000000" });
    qos_add_test("rber-limit-timing", "femu", femu_test_rber_scripted,
                 &(QOSGraphTestOptions) { .arg = (void *)"limit-timing",
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1,rber_timing_only=on"
            ",rr_steps=2,rr_soft_ns=10000000,pg_rd_lat=100000000" });
    qos_add_test("err-inject", "femu", femu_test_err_inject,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=err-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,err_read_unc_ppm=250000,err_write_fail_ppm=250000"
    });
    qos_add_test("rber-limit", "femu", femu_test_rber_scripted,
                 &(QOSGraphTestOptions) { .arg = (void *)"limit",
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1"
            ",rr_steps=2,rr_soft_ns=10000000,pg_rd_lat=100000000" });
    qos_add_test("dram-hit-buffer-on", "femu", femu_test_dram_hit,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"buffer-on",
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_rd_lat=100000000,buffer_size=16,dram_hit_ns=20000000"
    });
    qos_add_test("dram-hit-buffer-off", "femu", femu_test_dram_hit,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"buffer-off",
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_rd_lat=100000000,buffer_size=16"
    });
#define FEMU_CACHE_GEO \
    "id=trace,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,pgs_per_blk=16," \
    "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,read_cache_mb=1"
    qos_add_test("cache-evict-clock", "femu", femu_test_cache_evict,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(0),
        .edge.extra_device_opts = FEMU_CACHE_GEO ",cache_evict=clock"
    });
    qos_add_test("cache-evict-lru", "femu", femu_test_cache_evict,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(1),
        .edge.extra_device_opts = FEMU_CACHE_GEO ",cache_evict=lru"
    });
    qos_add_test("cache-evict-arc", "femu", femu_test_cache_evict,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(2),
        .edge.extra_device_opts = FEMU_CACHE_GEO ",cache_evict=arc"
    });
    qos_add_test("cache-evict-random", "femu", femu_test_cache_evict,
                 &(QOSGraphTestOptions) {
        .arg = GUINT_TO_POINTER(16),
        .edge.extra_device_opts = FEMU_CACHE_GEO ",cache_evict=random"
    });
#undef FEMU_CACHE_GEO
    qos_add_test("dram-hit-cache-on", "femu", femu_test_dram_hit,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cache-on",
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_rd_lat=100000000,read_cache_mb=1,dram_hit_ns=20000000"
    });
    qos_add_test("dram-hit-cache-off", "femu", femu_test_dram_hit,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"cache-off",
        .edge.extra_device_opts =
            "femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,pgs_per_blk=16,"
            "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,"
            "pg_rd_lat=100000000,read_cache_mb=1"
    });
#define FEMU_GC_FW_GEO \
    "id=gc-fw,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,pgs_per_blk=16," \
    "blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,nchs=1,pg_rd_lat=10000," \
    "pg_wr_lat=10000,blk_er_lat=100000"
    qos_add_test("gc-fw-on", "femu", femu_test_gc_fw,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts = FEMU_GC_FW_GEO ",fw_gc_page_ns=5000000"
    });
    qos_add_test("gc-fw-off", "femu", femu_test_gc_fw,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts = FEMU_GC_FW_GEO
    });
    qos_add_test("gc-fw-copyback", "femu", femu_test_gc_fw,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"copyback",
        .edge.extra_device_opts =
            FEMU_GC_FW_GEO ",fw_gc_page_ns=5000000,gc_copyback=on"
    });
    qos_add_test("gc-fw-pace", "femu", femu_test_gc_fw,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pace",
        .edge.extra_device_opts =
            FEMU_GC_FW_GEO ",fw_gc_page_ns=5000000,gc_pace=on"
    });
    qos_add_test("gc-fw-fdp", "femu", femu_test_gc_fw,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fdp",
        .edge.extra_device_opts =
            "id=gc-fw,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=4,blks_per_pl=25,pls_per_lun=1,luns_per_ch=2,nchs=2,"
            "subsys=fdpsub,fw_gc_page_ns=1000",
    });
    qos_add_test("gc-fw-hybrid", "femu", femu_test_gc_fw_path,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"hybrid",
        .edge.extra_device_opts =
            FEMU_GC_FW_GEO ",mapping=hybrid,fw_gc_page_ns=1000000"
    });
    qos_add_test("gc-fw-hybrid-merge", "femu", femu_test_gc_fw_merge,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"on",
        .edge.extra_device_opts =
            FEMU_GC_FW_GEO ",mapping=hybrid,fw_gc_page_ns=1000000"
    });
    qos_add_test("gc-fw-hybrid-off", "femu", femu_test_gc_fw_merge,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts = FEMU_GC_FW_GEO ",mapping=hybrid"
    });
    /* a slot below tR: one taken from the pass start ends before the read */
    qos_add_test("gc-fw-hybrid-small", "femu", femu_test_gc_fw_path,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"hybrid-small",
        .edge.extra_device_opts =
            FEMU_GC_FW_GEO ",mapping=hybrid,fw_gc_page_ns=2000"
    });
    qos_add_test("gc-fw-fast", "femu", femu_test_gc_fw_path,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fast",
        .edge.extra_device_opts =
            FEMU_GC_FW_GEO ",mapping=fast,fw_gc_page_ns=1000000"
    });
    /* FAST merge diagnostics must leave media accounting unchanged. */
    qos_add_test("gc-fw-fast-debug", "femu", femu_test_gc_fw_path,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"fast",
        .edge.extra_device_opts =
            FEMU_GC_FW_GEO ",mapping=fast,fw_gc_page_ns=1000000,debug_ftl=on"
    });
    /* one LUN of TLC: pool lines of 16 pSLC pages; 10 ms slots */
#define FEMU_GC_FW_TIER_GEO \
    "id=gc-fw,devsz_mb=16,femu_mode=1,secsz=512,secs_per_pg=8," \
    "pgs_per_blk=48,blks_per_pl=128,pls_per_lun=1,luns_per_ch=1,nchs=1," \
    "nand_cell_type=3"
    qos_add_test("gc-fw-tier", "femu", femu_test_gc_fw_tier,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"static",
        .edge.extra_device_opts = FEMU_GC_FW_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,fw_gc_page_ns=10000000"
    });
    qos_add_test("gc-fw-tier-dyn", "femu", femu_test_gc_fw_tier,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"dyn",
        .edge.extra_device_opts = FEMU_GC_FW_TIER_GEO
            ",tier_mode=dynamic,tier_max_mb=1,fw_gc_page_ns=10000000"
    });
    qos_add_test("gc-fw-tier-idle", "femu", femu_test_gc_fw_tier,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"idle",
        .edge.extra_device_opts = FEMU_GC_FW_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,tier_idle_ms=20,"
            "fw_gc_page_ns=10000000"
    });
    qos_add_test("gc-fw-tier-stop", "femu", femu_test_gc_fw_tier,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"stop",
        .edge.extra_device_opts = FEMU_GC_FW_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,fw_gc_page_ns=10000000"
    });
    qos_add_test("gc-fw-tier-hold", "femu", femu_test_gc_fw_tier,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"hold",
        .edge.extra_device_opts = FEMU_GC_FW_TIER_GEO
            ",tier_mode=static,tier_static_mb=1,fw_gc_page_ns=10000000"
    });
    qos_add_test("gc-fw-tier-off", "femu", femu_test_gc_fw_tier,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts = FEMU_GC_FW_TIER_GEO
            ",tier_mode=static,tier_static_mb=1"
    });
    /* key-value collection on one LUN, 1 ms slots */
#define FEMU_GC_FW_KV_GEO \
    "id=gc-fw,devsz_mb=1,femu_mode=5,secsz=512,secs_per_pg=8," \
    "pgs_per_blk=16,blks_per_pl=64,pls_per_lun=1,luns_per_ch=1,nchs=1," \
    "pg_rd_lat=10000,pg_wr_lat=10000,blk_er_lat=100000"
    qos_add_test("gc-fw-kv", "femu", femu_test_gc_fw_kv,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"pack",
        .edge.extra_device_opts = FEMU_GC_FW_KV_GEO ",fw_gc_page_ns=1000000"
    });
    qos_add_test("gc-fw-kv-nopack", "femu", femu_test_gc_fw_kv,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"nopack",
        .edge.extra_device_opts =
            FEMU_GC_FW_KV_GEO ",kv_pack=off,fw_gc_page_ns=1000000"
    });
    qos_add_test("gc-fw-kv-hold", "femu", femu_test_gc_fw_kv,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"hold",
        .edge.extra_device_opts =
            FEMU_GC_FW_KV_GEO ",kv_pack=off,fw_gc_page_ns=1000000"
    });
    qos_add_test("gc-fw-kv-lsm", "femu", femu_test_gc_fw_kv,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"lsm",
        .edge.extra_device_opts =
            FEMU_GC_FW_KV_GEO ",kv_pack=off," FEMU_LSM_KNOBS
            "fw_gc_page_ns=1000000"
    });
    qos_add_test("gc-fw-kv-off", "femu", femu_test_gc_fw_kv,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"off",
        .edge.extra_device_opts = FEMU_GC_FW_KV_GEO ",kv_pack=off"
    });
    qos_add_test("gc-fw-refused", "femu", femu_test_gc_fw_refused, NULL);
    qos_add_test("rrl", "femu", femu_test_rrl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=rber-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,rber_ppb=1,rrl=on,read_cache_mb=1"
            ",rr_steps=2,rr_soft_ns=10000000,pg_rd_lat=100000000" });
    qos_add_test("rrl-no-rber", "femu", femu_test_rrl_no_rber,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "femu_mode=1,rrl=on," FEMU_CAPS_GEO });
    qos_add_test("rrl-subsys-one", "femu", femu_test_rrl_subsys,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"one",
        .edge.extra_device_opts =
            "femu_mode=1,rrl=on,subsys=rrlsub," FEMU_CAPS_GEO,
        .before = femu_rrl_before,
    });
    qos_add_test("rrl-subsys-two", "femu", femu_test_rrl_subsys,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"two",
        .edge.extra_device_opts =
            "femu_mode=1,rrl=on,subsys=rrlsub," FEMU_CAPS_GEO,
        .before = femu_rrl_before,
    });
    qos_add_test("rrl-modes", "femu", femu_test_rrl_modes, NULL);
    qos_add_test("plm-identify", "femu", femu_test_plm_identify,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,rrl=on,plm=on,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-identify-hints", "femu", femu_test_plm_identify,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"hints",
        .edge.extra_device_opts = "femu_mode=1,rrl=on,plm=on,perf_hints=on,"
            "subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-rrl", "femu", femu_test_plm_rrl,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,rrl=on,plm=on,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-refused", "femu", femu_test_plm_refused,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "femu_mode=1,rrl=on,plm=on,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-nsid", "femu", femu_test_plm_nsid,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmd,femu_mode=1,rrl=on,plm=on,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-config", "femu", femu_test_plm_config,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmd,femu_mode=1,rrl=on,plm=on,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-lpe0", "femu", femu_test_plm_lpe0,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmd,femu_mode=1,rrl=on,plm=on,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-logs", "femu", femu_test_plm_logs,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmd,femu_mode=1,rrl=on,plm=on,subsys=plmsub,"
            "plm_dtwin_ms=2000,plm_dtwin_reads=4096,plm_ndwin_ms=3000,"
            "plm_ndwin_min_ms=500," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-reset", "femu", femu_test_plm_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmd,femu_mode=1,rrl=on,plm=on,subsys=plmsub," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-no-pause", "femu", femu_test_plm_no_pause,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,femu_mode=1,devsz_mb=3,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=16,blks_per_pl=80,pls_per_lun=1,luns_per_ch=1,"
            "nchs=1,gc_thres_pcent=90,gc_thres_pcent_high=95"
            ",gc_idle_ms=1,gc_idle_pcent=50,rrl=on,plm=on,subsys=plmsub"
            ",plm_ndwin_gc_us=0",
        .before = femu_plm_before,
    });
    qos_add_test("plm-defer", "femu", femu_test_plm_defer,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test," FEMU_PLM_GC_LONG ",gc_idle_ms=1,gc_idle_pcent=50",
        .before = femu_plm_before,
    });
    qos_add_test("plm-ndwin-prep", "femu", femu_test_plm_ndwin_prep,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_LONG ",plm_ndwin_lines=12",
        .before = femu_plm_before,
    });
    qos_add_test("plm-prep-steady", "femu", femu_test_plm_prep_steady,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=plmg," FEMU_PLM_GC_LONG,
        .before = femu_plm_before,
    });
    qos_add_test("plm-gc-record", "femu", femu_test_plm_gc_record,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_LONG ",plm_ndwin_lines=12",
        .before = femu_plm_before,
    });
    qos_add_test("plm-fence", "femu", femu_test_plm_fence,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test," FEMU_PLM_GC_GEO ",gc_idle_ms=3000,gc_idle_pcent=50",
        .before = femu_plm_before,
    });
    qos_add_test("plm-reclaim", "femu", femu_test_plm_reclaim,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_LONG ",read_reclaim_limit=4",
        .before = femu_plm_before,
    });
    qos_add_test("plm-buffer", "femu", femu_test_plm_buffer,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_LONG ",buffer_size=64,"
            "buffer_thres_pcent=90,buffer_low_pcent=25",
        .before = femu_plm_before,
    });
    /* the default target, named: qos would reuse the device above */
    qos_add_test("plm-excursion", "femu", femu_test_plm_excursion,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_LONG ",plm_ndwin_lines=7",
        .before = femu_plm_before,
    });
    qos_add_test("plm-rain", "femu", femu_test_plm_rain,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=gc-test,devsz_mb=1,femu_mode=1,secsz=512,secs_per_pg=8,"
            "pgs_per_blk=8,luns_per_ch=2,nchs=2,rain_parity=1,"
            "blks_per_pl=40,pls_per_lun=1,rrl=on,plm=on,subsys=plmsub,"
            "plm_dtwin_ms=3600000,plm_ndwin_gc_us=0",
        .before = femu_plm_before,
    });
    qos_add_test("plm-limits", "femu", femu_test_plm_limits,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_LONG ",plm_dtwin_reads=64",
        .before = femu_plm_before,
    });
    qos_add_test("plm-mveat-writes", "femu", femu_test_plm_mveat_writes,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_LONG ",plm_dtwin_writes=32",
        .before = femu_plm_before,
    });
    qos_add_test("plm-counts", "femu", femu_test_plm_counts,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=plmg," FEMU_PLM_GC_LONG ",vwc=1",
        .before = femu_plm_before,
    });
    qos_add_test("plm-ows", "femu", femu_test_plm_ows,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=plmo,femu_mode=1,rrl=on,plm=on,"
            "perf_hints=on,plm_dtwin_ms=3600000,subsys=plmsub,"
            FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-dtwwe-min", "femu", femu_test_plm_dtwwe_min,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_LONG ",buffer_size=64",
        .before = femu_plm_before,
    });
    qos_add_test("plm-mveat-time", "femu", femu_test_plm_mveat_time,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_GEO ",plm_dtwin_ms=300",
        .before = femu_plm_before,
    });
    qos_add_test("plm-warn", "femu", femu_test_plm_warn,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmg," FEMU_PLM_GC_GEO ",plm_dtwin_ms=2000,"
            "plm_dtwin_reads=64,plm_dtwin_writes=32",
        .before = femu_plm_before,
    });
    qos_add_test("plm-aen", "femu", femu_test_plm_aen,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmd," FEMU_PLM_GC_LONG ",plm_dtwin_reads=16",
        .before = femu_plm_before,
    });
    qos_add_test("plm-aen-after-copy", "femu", femu_test_plm_aen_after_copy,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = "id=plmd," FEMU_PLM_GC_LONG,
        .before = femu_plm_before,
    });
    qos_add_test("plm-aen-race", "femu", femu_test_plm_aen_race,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmd," FEMU_PLM_GC_LONG ",plm_dtwin_reads=8",
        .before = femu_plm_before,
    });
    qos_add_test("plm-format", "femu", femu_test_plm_format,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"format",
        .edge.extra_device_opts = "id=plmf," FEMU_PLM_GC_LONG,
        .before = femu_plm_before,
    });
    qos_add_test("plm-sanitize", "femu", femu_test_plm_format,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"sanitize",
        .edge.extra_device_opts = "id=plms," FEMU_PLM_GC_LONG,
        .before = femu_plm_before,
    });
    qos_add_test("plm-vwc", "femu", femu_test_plm_vwc,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmv," FEMU_PLM_GC_LONG ",vwc=1,buffer_size=64,"
            "buffer_thres_pcent=90",
        .before = femu_plm_before,
    });
    qos_add_test("plm-format-buffer", "femu", femu_test_plm_format_buffer,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmb," FEMU_PLM_GC_LONG ",vwc=1,buffer_size=64,"
            "buffer_thres_pcent=90",
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold", "femu", femu_test_plm_hold,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts =
            "id=plmt,femu_mode=1,rrl=on,plm=on,subsys=plmsub,"
            "plm_ndwin_min_ms=1000,plm_dtwin_ms=3600000,"
            "pg_wr_lat=1500000000,plm_ndwin_gc_us=0," FEMU_CAPS_GEO,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-reset", "femu", femu_test_plm_hold_reset,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-abort", "femu", femu_test_plm_hold_abort,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-cancel", "femu", femu_test_plm_hold_cancel,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-second", "femu", femu_test_plm_hold_second,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-lpe0", "femu", femu_test_plm_hold_lpe,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"lpe0",
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-lpe1", "femu", femu_test_plm_hold_lpe,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"lpe1",
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-format", "femu", femu_test_plm_hold_format,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"format",
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-sanitize", "femu", femu_test_plm_hold_format,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"sanitize",
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-small-abort", "femu", femu_test_plm_hold_small,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"abort",
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-small-seq", "femu", femu_test_plm_hold_small,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"seq",
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-small-full", "femu", femu_test_plm_hold_small,
                 &(QOSGraphTestOptions) {
        .arg = (void *)"full",
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
    qos_add_test("plm-hold-room", "femu", femu_test_plm_hold_room,
                 &(QOSGraphTestOptions) {
        .edge.extra_device_opts = FEMU_PLM_HOLD,
        .before = femu_plm_before,
    });
}
