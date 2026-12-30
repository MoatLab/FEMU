# SPDX-License-Identifier: GPL-2.0-or-later
#
# Input to hw/femu/scripts/gen-property-docs.py.
#
# Each FEMU-defined property belongs to exactly one topic, and 'runtime'
# topics go to runtime-properties.md. Descriptions live in the code
# (hw/femu/femu-props.c, hw/femu/cxlssd/props.c), so `-device <type>,help`
# prints them; only properties inherited from a QEMU parent type, whose
# help text FEMU does not own, are described here. test_only lists the
# properties that exist only under qtest; --check fails if any list here
# disagrees with the binary.

DEVICES = [
    {
        "type": "femu",
        "title": "NVMe controller",
        "parent": "pci-device",
        "test_only": ["x-cmt-slots", "x-copy-held", "x-copy-hold",
                      "x-csd-pause-stats", "x-durable-check", "x-eol-enter",
                      "x-events-now", "x-fault-bh-hold", "x-fault-draw",
                      "x-fault-held", "x-fault-hold", "x-fault-hung",
                      "x-fault-lie-lost", "x-fault-log-hold",
                      "x-fault-parked", "x-fault-sel", "x-fault-wbf-aer",
                      "x-fdp-check",
                      "x-fdp-ns-mapped", "x-fdp-slc", "x-fetch-hold",
                      "x-flush-check",
                      "x-ftl-check", "x-ftl-check-all",
                      "x-ftl-fail-at", "x-ftl-hold",
                      "x-mem-taken",
                      "x-ftl-probe", "x-ftl-ring-full", "x-ftl-inline-steps",
                      "x-ftl-state", "x-ftl-trace", "x-fuzz",
                      "x-fuzz-control",
                      "x-lsi", "x-lsi-state",
                      "x-cpl-count", "x-cpl-hold",
                      "x-gc-clock", "x-gc-frontier", "x-gc-fw",
                      "x-gc-hold-us",
                      "x-gc-idle",
                      "x-gc-idle-hold", "x-gc-idle-kick", "x-gc-idle-latch",
                      "x-gc-idle-order", "x-gc-lines", "x-gc-order",
                      "x-gc-pass-off",
                      "x-maint-idle",
                      "x-ns-test", "x-oc12-clock", "x-opal-gkey",
                      "x-replay-clock", "x-replay-queued", "x-replay-booking",
                      "x-opal-power-cycle",
                      "x-oc12-trace", "x-ocp-lat-skew-ms", "x-idle-mw", "x-telemetry-trigger",
                      "x-precon-break",
                      "x-persist-schema", "x-place-fail", "x-place-skip",
                      "x-poll-arm-hold", "x-poll-stats", "x-power-broker",
                      "x-fdp-interference", "x-pass2-stats", "x-rber-research",
                      "x-comp-stats", "x-sriov-stats", "x-mig-stats",
                      "x-mig-measure", "x-mig-stage",
                      "x-plm-after-copy", "x-plm-dtwwt", "x-plm-event",
                      "x-plm-ftl", "x-plm-gc-us", "x-plm-hold-cap",
                      "x-plm-lines", "x-plm-pace",
                      "x-rain-check",
                      "x-rain-fail",
                      "x-backend-size",
                      "x-query-delay-ms", "x-range-waits",
                      "x-fused-inflight",
                      "x-rber-u", "x-ring-slots", "x-save-hold", "x-sdc",
                      "x-stage-hold-ms",
                      "x-stream-test", "x-tier-check", "x-tier-fold-stop",
                      "x-tp-hold",
                      "x-zone-draining",
                      "x-zone-held", "x-zone-lock-hold-ms",
                      "x-zone-log-changes", "x-zone-log-hold-ms",
                      "x-zone-report-hold-ms", "x-zone-write-hold-ms"],
        "topics": [
            {
                "title": "Mode, capacity and namespaces",
                "kind": "static",
                "props": [
                    "femu_mode", "mode", "devsz_mb", "memdev",
                    "backend_reserve", "backend_mode", "backend_file",
                    "mem_limit",
                    "namespaces",
                    "namespace_sizes",
                    "namespace_modes", "namespace_phls", "op_pcent", "subsys",
                    "cxl_ssd",
                    "pel_file", "persist_file", "persist_ftl",
                    "persist_incremental", "persist_load_only",
                    "io_trace",
                    "io_trace_extended", "io_trace_fua",
                    "events_file", "events_start", "events_log",
                    "events_max_faults", "die_slow", "die_stats",
                    "serial",
                ],
            },
            {
                "title": "Queues, pollers and interrupts",
                "kind": "static",
                "props": [
                    "queues", "entries", "max_sqes", "max_cqes", "stride",
                    "adaptive_batch", "idle_backoff", "poll_mode",
                    "ftl_workers", "ftl_shards", "ftl_shard_stripe_kb",
                    "ftl_inline",
                    "numa_local_memory", "io_numa_node",
                    "multipoller_enabled", "poller_ratio",
                    "hiops_inline", "hiops_rawmap", "hiops_dsa",
                    "dsa_min_copy", "io_stages",
                    "stage_ns", "io_causes", "io_causes_detail",
                    "wrr",
                    "aerl", "elpe", "mdts", "intc", "intc_thresh", "intc_time",
                ],
            },
            {
                "title": "Controller identity and capabilities",
                "kind": "static",
                "props": [
                    "vid", "did", "pci_pm", "sriov_max_vfs",
                    "sriov_vq_flexible", "sriov_vi_flexible",
                    "sriov_vf_nsids", "sriov_vf_bw_mbps",
                    "migratable", "mig_async_events", "mig_file_staging",
                    "mig_stream_v3",
                    "nvme_live_mig",
                    "acl", "cqr", "vwc",
                    "temperature", "mpsmin",
                    "mpsmax", "oacs", "oncs", "sgl", "cmbsz", "cmbloc",
                    "fw_slots", "sanitize_ms", "sanitize_ops", "ana", "nvme_mi",
                    "power_states", "lockdown", "reservations", "ps_max_watts",
                    "power_limit", "ns_wp", "sanitize_ns", "cancel", "fused_cw",
                    "plm", "plm_dtwin_ms", "plm_dtwin_reads",
                    "plm_dtwin_writes",
                    "plm_ndwin_ms", "plm_ndwin_min_ms", "plm_ndwin_lines",
                    "plm_ndwin_gc_us",
                    "parallel_read_kib",
                    "ns_channel_groups", "shared_nand_bus", "shared_ftl",
                    "x-opal", "x-opal-mpa", "kpio", "kpio_tags",
                    "spdm_port", "spdm_trans", "x-spdm-timeout-ms",
                ],
            },
            {
                "title": "LBA formats, metadata and protection",
                "kind": "static",
                "props": [
                    "nlbaf", "atomic_write_lbas", "awupf_lbas",
                    "perf_hints", "hmb_mb", "hmb_ns", "crypto_mbps",
                    "telemetry_da4", "ocp", "ocp_profile",
                    "nvme_spec_profile",
                    "lba_index", "extended", "meta", "mc", "pi", "pif",
                    "dpc", "dps", "ms", "ms_max", "dlfeat",
                ],
            },
            {
                "title": "Namespace management, streams and power loss",
                "kind": "static",
                "props": [
                    "streams_lru", "fdp_wear_scan",
                    "ns_mgmt", "bbssd_ns_limit", "streams", "streams.max",
                    "power_loss", "durable_at_done", "plp", "plp_health",
                    "plp_fail_mode", "sdc", "sdc_ppm", "sdc_kind",
                    "sdc_seed", "e2e_check", "ready_ms", "recovery_ms",
                    "shutdown_ms",
                ],
            },
            {
                "title": "NAND geometry (bbssd, CSD, KV)",
                "kind": "static",
                "props": [
                    "secsz", "secs_per_pg", "pgs_per_blk", "blks_per_pl",
                    "pls_per_lun", "luns_per_ch", "nchs",
                ],
            },
            {
                "title": "NAND timing (bbssd, CSD, KV)",
                "kind": "static",
                "props": [
                    "pg_rd_lat", "pg_wr_lat", "blk_er_lat", "ch_xfer_lat",
                    "cmd_addr_lat", "pg_xfer_lat", "status_lat",
                    "onfi_mode", "onfi_mts", "onfi_spare_bytes",
                    "onfi_tccs_ns", "onfi_param_page", "onfi_sca",
                    "onfi_cache_read", "onfi_bus_guards", "tplpbsy",
                    "tplrbsy", "tplebsy", "mp_program", "mp_read",
                    "plane_first",
                    "trcbsy", "trim_lat_ns",
                    "pe_suspend", "tsusp_ns", "pe_suspend_max",
                    "suspend_max_shift_ns", "tresume_ns",
                    "read_prio", "read_bypass_max", "nand_preempt_policy",
                    "prog_mode", "oneshot_prog_ns", "oneshot_latch_ns",
                    "oneshot_flush_ms",
                    "prog_pass2_ns", "prog_pass2_lag",
                    "pass2_stage_pages",
                    "die_parity", "rain_parity", "rain_rebuild",
                    "rain_read_only", "rain_loss",
                    "parity_xor_ns",
                    "failed_die", "inject_die",
                    "nand_cell_type", "nand_tiers", "cell_pages",
                    "pgtype_lat",
                ],
            },
            {
                "title": "Reliability and wear",
                "kind": "static",
                "props": [
                    "ecc_step_ns", "ecc_retention_sec", "rber_ppb",
                    "rber_timing_only",
                    "rr_depth_ns", "rber_age_temp_k", "rber_age_pe",
                    "rber_pe_double", "rber_age_double_sec",
                    "rber_read_double", "rber_write_temp_c",
                    "rber_read_temp_c", "ldpc_soft_steps",
                    "ldpc_soft_step_ns", "ecc_cw_bytes", "ecc_hard_bits",
                    "ecc_soft_bits", "rr_steps", "rr_gain", "rr_floor_pct",
                    "rr_set_ns", "ecc_hard_cw_ns", "ecc_soft_cw_ns",
                    "rr_soft_senses", "rr_soft_ns", "rrl", "rber_seed",
                    "vth_tracker", "ldpc_decoders", "pd_edge_wls",
                    "pd_edge_tiers", "pd_open_tiers", "pd_open_age",
                    "pd_open_read_limit", "pd_open_close_sec",
                    "pe_cycles_rated", "nand_profile",
                    "nand_bad_blocks", "blk_pe_limit", "blk_pe_spread",
                    "blk_pe_seed", "blk_early_ppm", "blk_early_pe",
                    "erase_fail_ppm", "spare_lines", "eol_read_only",
                    "energy_read_nj", "energy_prog_nj", "energy_erase_nj", "thermal_tau_ms",
                    "channel_mw", "device_mw", "channel_hot_k",
                    "die_thermal_tau_ms", "die_thermal_r",
                    "thermal_r", "idle_mw", "power_meas", "thermal_step_ms",
                    "nand_block_ppm", "suspend_floor_ns",
                    "nand_jitter_ppm",
                    "nand_tail_ppm",
                    "nand_tail_pct",
                    "nand_timing_seed",
                    "nand_temp_ppm_per_k", "nand_wear_ppm_per_pe",
                    "throttle",
                    "throttle_light_pct", "throttle_heavy_pct", "hot_k",
                    "plane_reads", "impr_max_planes", "impr_same_pgtype",
                    "die_icc_max_ma", "plane_read_ma",
                    "err_read_unc_ppm",
                    "err_write_fail_ppm", "read_reclaim_limit",
                    "retention_limit_sec", "age_scale",
                ],
            },
            {
                "title": "Garbage collection, mapping and caches",
                "kind": "static",
                "props": [
                    "gc_thres_pcent", "gc_thres_pcent_high",
                    "gc_thres_base", "gc_bg_invalid_pcent", "gc_policy",
                    "policy_plugin", "policy_plugin_arg",
                    "gc_seed", "gc_strategy", "wl_spread", "gc_pace",
                    "gc_adaptive",
                    "precon_fill_pct", "precon_fill_pattern",
                    "precon_overwrite_pct", "precon_pattern",
                    "precon_hot_pct", "precon_hot_write_pct",
                    "precon_seed",
                    "gc_copyback", "gc_erase_order", "mapping",
                    "sparse_maps",
                    "mapping_cache_mb",
                    "read_cache_mb", "cache_evict", "hot_cold_sep",
                    "hot_window_lines",
                    "gc_frontier", "gc_idle_ms", "gc_idle_pcent",
                    "coordinated_idle", "maint_idle",
                    "buffer_size", "l2p_dram_ns", "dram_hit_ns",
                    "fw_gc_page_ns", "iu_pages",
                    "shared_data_cache", "buffer_reuse",
                    "buffer_adaptive", "buffer_low_pcent", "buffer_thres_pcent",
                    "inline_compress", "compress_ratio_pct", "inline_dedup",
                    "fdp_trim_erase_all",
                    "debug_ftl",
                ],
            },
            {
                "title": "pSLC tier (bbssd)",
                "kind": "static",
                "props": [
                    "tier_mode", "tier_full_policy", "tier_static_mb",
                    "tier_pslc_read_ns", "tier_pslc_prog_ns",
                    "tier_pslc_erase_ns", "tier_pslc_pe_cycles",
                    "tier_adaptive",
                    "tier_max_mb", "tier_shrink_pct", "tier_idle_ms",
                    "tier_lazy_pct",
                ],
            },
            {
                "title": "Host link and controller firmware",
                "kind": "static",
                "props": [
                    "pcie_fabric", "pcie_fabric_mbps",
                    "fabric_mtu_bytes", "fabric_hdr_bytes",
                    "fabric_cmd_framing", "fabric_dpu_cores",
                    "fabric_dpu_page_ns",
                    "pcie_bandwidth_mbps", "pcie_prop_delay_ns", "pcie_write_first",
                    "dram_mbps", "dram_banks", "dram_row_bytes",
                    "dram_trp_ns", "dram_trcd_ns", "dram_tcl_ns",
                    "fw_cpu_ns",
                    "controller_iops_limit", "controller_mbps_limit",
                    "rate_per_ns",
                    "rw_mbps_limit", "rw_iops_limit",
                    "write_mbps_limit", "write_iops_limit",
                    "fw_read_ns", "fw_write_ns", "fw_other_ns", "fw_cores",
                    "fw_stage", "fw_submit_ns", "fw_complete_ns",
                    "fw_page_ns", "fw_desc_ns", "fw_range_ns", "fw_gc_mode",
                ],
            },
            {
                "title": "ZNS",
                "kind": "static",
                "props": [
                    "zns_num_ch", "zns_num_lun", "zns_num_plane",
                    "zns_num_blk", "zns_flash_type", "zns_pg_rd_lat",
                    "zns_pg_wr_lat", "zns_blk_er_lat", "zns_cmd_addr_lat",
                    "zns_pg_xfer_lat", "zns_status_lat", "zns_pe_suspend",
                    "zns_lun_contention", "zns_reset_by_fill",
                    "zns_wl_align", "zns_async_reset", "zns_reset_cmd_ns",
                    "zns_wear_level",
                    "zns_fzr_sec",
                    "zns_frl_sec", "zns_rzr_sec", "zns_rrl_sec",
                    "zns_page_types",
                    "zns_refresh_media", "zns_rotate_planes",
                    "zns_ecc_retention_sec", "zns_ecc_disturb_reads",
                    "zns_ecc_step_ns", "zns_tsusp_ns", "zns_max_active",
                    "zns_max_open", "zns_open_lru", "zns_num_wc",
                    "zns_slc_zones", "zns_zd_ext_size",
                    "zns_num_conv_zones",
                    "zns_zone_cap", "zns_chnls_per_zone", "zns_luns_per_zone",
                    "zns_zone_order", "zns_zrwa_size",
                    "zns_zrwafg_size", "zns_zrwa_num", "zns_cross_zone_read",
                    "zns_zasl_bs",
                ],
            },
            {
                "title": "OCSSD (Open-Channel)",
                "kind": "static",
                "props": [
                    "lver", "flash_type", "oc12_channel_timing",
                    "oc12_write_once",
                    "oc20_channel_timing", "oc20_page_types", "lsec_size",
                    "lsecs_per_pg", "lpgs_per_blk", "lmax_sec_per_rq",
                    "lnum_ch", "lnum_lun", "lnum_pln", "lmetasize",
                    "learly_reset",
                ],
            },
            {
                "title": "CSD (computational storage)",
                "kind": "static",
                "props": [
                    "fdm_size", "nr_cu", "nr_thread", "time_slice",
                    "context_switch_time", "csf_runtime_scale",
                    "csd_program_dir", "csd_slm_size", "csd_cp",
                    "csd_stage_mbps", "csd_preempt",
                    "csd_legacy_opcodes", "csd_pause", "csd_pause_max_ms",
                ],
            },
            {
                "title": "KV timing",
                "kind": "static",
                "props": [
                    "kv_timing", "kv_model_coeffs", "kv_index",
                    "kv_lsm_memtable_keys", "kv_lsm_size_ratio",
                    "kv_lsm_paced",
                    "kv_lsm_cache",
                    "kv_lsm_bloom",
                    "kv_lsm_admit",
                    "kv_lsm_pinned_levels", "kv_pack", "kv_max_keys",
                    "kv_gc_idle_ms",
                ],
            },
            {
                "title": "Power loss trigger",
                "kind": "runtime",
                "props": [
                    "simulate-power-loss", "plp-health",
                ],
            },
            {
                "title": "I/O trace capture",
                "kind": "runtime",
                "props": [
                    "io-trace-active",
                ],
            },
            {
                "title": "ANA path state",
                "kind": "runtime",
                "props": [
                    "ana-state",
                ],
            },
            {
                "title": "Queue arbitration",
                "kind": "runtime",
                "props": ["grant-bytes"],
            },
            {
                "title": "Slow die",
                "kind": "runtime",
                "props": [
                    "die-slow",
                ],
            },
        ],
    },
    {
        "type": "femu-subsys",
        "title": "NVMe subsystem",
        "parent": "device",
        "test_only": ["x-fdp-state", "x-mem-taken"],
        "topics": [
            {
                "title": "Shared namespaces",
                "kind": "static",
                "props": [
                    "ns_mgmt", "nqn",
                ],
            },
            {
                "title": "Flexible Data Placement",
                "kind": "static",
                "props": [
                    "fdp", "fdp.runs", "fdp.nrg", "fdp.nruh", "fdp.nru",
                    "fdp.isolation_mode", "mem_limit",
                ],
            },
            {
                "title": "Rotational media",
                "kind": "static",
                "props": [
                    "rotational",
                ],
            },
        ],
    },
    {
        "type": "femu-cxl-ssd",
        "title": "CXL Type-3 SSD",
        "parent": "pci-device",
        "inherits_from": "cxl-type3",
        "test_only": ["test-change-dpa", "test-fault", "test-fault-decode",
                      "test-ftl-fail-at",
                      "test-fault-delivery", "test-fault-walk",
                      "test-fault-fill", "test-fill",
                      "test-fill-race", "test-map", "test-media-disabled",
                      "test-owner", "test-rip",
                      "test-prefetch-race",
                      "test-prefetch-race-end", "test-protect",
                      "test-protect-window",
                      "test-slot-reservation", "test-unprotect",
                      "test-revoke-ahead", "test-revoke-ahead-keep",
                      "test-storm", "test-storm-wait", "test-storm-served",
                      "test-storm-stops", "test-storm-ns",
                      "test-guarded-write", "test-ftl-hold",
                      "test-ftl-delay", "test-ftl-holding",
                      "test-posted-done", "test-lock-mutex",
                      "test-lock-wanted", "test-nvme-after-posted",
                      "test-thread-read",
                      "test-fault-version", "test-fault-repeats",
                      "x-dcd-stats", "x-dcd-offer"],
        "topics": [
            {
                "title": "Cache",
                "kind": "static",
                "props": [
                    "checkpoint-in", "checkpoint-cache", "live-migration",
                    "ftl-file-staging", "ftl-precopy",
                    "cache-pages", "cache-policy", "adaptive-prefetch",
                    "dcd-regions",
                    "cold-hit-ns",
                    "cache-split-page",
                ],
            },
            {
                "title": "NAND geometry and timing",
                "kind": "static",
                "props": [
                    "media-mbps", "media-nvme-pct", "media-borrow",
                    "ftl", "channels", "luns-per-channel", "pages-per-block",
                    "blocks-per-plane", "gc-threshold", "gc-threshold-high",
                    "read-ns", "program-ns", "erase-ns", "channel-ns",
                    "cylon-first-touch-program", "cylon-free-writeback",
                    "hbf", "hbf-stacks", "hbf-dies-per-stack",
                    "hbf-planes-per-die", "hbf-read-gbps", "hbf-write-gbps",
                    "hbf-tile-bytes", "hbf-pe-limit", "hbf-hbm-cache-mb",
                    "fabric-socket", "fabric-host-id",
                ],
            },
            {
                "title": "Direct mapping (DER)",
                "kind": "static",
                "props": [
                    "der", "der-replace-rate", "cylon-kernel-ack",
                    "cylon-emul-exit", "cylon-never-emulate",
                    "cylon-fault-stop", "cylon-revoke-batch",
                    "concurrent-misses",
                ],
            },
            {
                "title": "Caching API, control channel and logs",
                "kind": "static",
                "props": [
                    "cca", "lsa-control", "log-dir", "tracefs-dir",
                    "log-limit",
                ],
            },
            {
                "title": "Cache tunables (also accepted on -device)",
                "kind": "runtime",
                "props": [
                    "cache-ways", "cache-rehash-ways",
                    "prefetch-degree", "prefetch-stride",
                ],
            },
            {
                "title": "Actions and control",
                "kind": "runtime",
                "props": [
                    "der-ratio", "control-command", "control-argument",
                    "checkpoint-save",
                    "control-status", "flush-cache", "stats-reset",
                    "fast-load", "fast-load-drain-ns",
                    "fast-load-switch-ns", "nand-idle-ns",
                ],
            },
            {
                "title": "Cache counters",
                "kind": "runtime",
                "props": [
                    "cold-hits",
                    "cache-entries", "cache-hits", "cache-misses", "read-hits",
                    "read-misses", "write-hits", "write-misses",
                    "cache-inserts", "cache-evictions", "prefetch-inserts",
                ],
            },
            {
                "title": "Snapshot counters",
                "kind": "runtime",
                "props": [
                    "last-read-hits", "last-read-misses", "last-write-hits",
                    "last-write-misses", "last-inserts", "last-evictions",
                    "last-entries", "last-prefetch-inserts",
                ],
            },
            {
                "title": "Media counters",
                "kind": "runtime",
                "props": [
                    "media-time-ns", "media-reads", "media-writes",
                    "media-full", "gc-stalls", "gc-stall-ns",
                    "gc-stall-max-ns",
                    "qos-cxl-ns", "qos-nvme-ns", "qos-cxl-bytes",
                    "qos-nvme-bytes",
                    "dma-accesses", "dma-media-ops", "dma-media-time-ns",
                    "hbf-read-tiles", "hbf-write-tiles", "hbf-hbm-hits",
                    "hbf-bw-throttles", "hbf-wear-pct",
                    "hdm-db-bi-sent", "hdm-db-bi-acked", "hdm-db-conflicts",
                ],
            },
            {
                "title": "Direct mapping counters",
                "kind": "runtime",
                "props": [
                    "der-active", "der-probes", "der-mapped", "der-remaps",
                    "der-revocations", "der-quiet-revocations",
                    "der-replacements", "der-fallbacks", "der-emul-exit",
                    "der-emul-v2", "der-fault-reads", "der-fault-writes",
                    "der-fault-fetches", "der-fault-page-walks",
                    "der-fault-emulated", "der-fault-unprotected",
                    "der-fault-conflicts", "der-fault-overflows",
                    "der-fault-forced", "der-fault-deliveries",
                    "der-fault-marker-refused",
                    "der-revoke-flushes", "der-revoked-ahead",
                    "der-ahead-remaps", "der-fault-bql", "der-emul-fills",
                    "der-emul-fetch-fills",
                    "der-emul-failures",
                    "der-uffd-faults", "der-uffd-copies", "der-uffd-evicts",
                ],
            },
            {
                "title": "Caching API counters",
                "kind": "runtime",
                "props": [
                    "cca-commands", "cca-errors", "cca-pinned", "cca-uncached",
                    "cca-pin-fills", "cca-writebacks", "cca-dropped",
                    "cca-pinned-set-misses",
                ],
            },
            {
                "title": "Other counters",
                "kind": "runtime",
                "props": [
                    "invalidations", "nvme-drops", "nvme-link-blocks",
                    "log-dropped",
                ],
            },
        ],
        "inherited": {
            "cdat": (
                "Host file holding the CDAT table returned over DOE; unset "
                "builds a table from the backends; femu-cxl-ssd leaves it "
                "unchanged"
            ),
            "hdm-db": (
                "Report HDM-DB back-invalidation in the HDM decoders and "
                "track back-invalidation snoops on cache evictions; needs "
                "x-256b-flit=on"
            ),
            "lsa": (
                "Label storage area backend served by Get and Set LSA; "
                "femu-cxl-ssd accepts it only with lsa-control=off"
            ),
            "memdev": (
                "Legacy persistent memory backend of cxl-type3; femu-cxl-ssd "
                "refuses it at realize"
            ),
            "num-dc-regions": (
                "Number of dynamic capacity regions; femu-cxl-ssd requires it "
                "to stay 0"
            ),
            "persistent-memdev": (
                "Persistent memory backend of cxl-type3; femu-cxl-ssd refuses "
                "it at realize"
            ),
            "sn": (
                "PCIe Device Serial Number; the default (2^64 - 1) means "
                "unset, which gives no serial number capability; femu-cxl-ssd "
                "leaves it unchanged"
            ),
            "volatile-dc-memdev": (
                "Dynamic capacity memory backend; femu-cxl-ssd refuses it at "
                "realize"
            ),
            "volatile-memdev": (
                "Required: ID of the host memory backend that holds the "
                "device data, a non-zero multiple of 256 MiB, at most 120 "
                "GiB; der=cylon needs a hugetlbfs file backend with share=on "
                "and prealloc=on, or direct mapping falls back to MMIO with a "
                "warning"
            ),
            "x-256b-flit": (
                "Run the CXL link in 256-byte flit mode; femu-cxl-ssd leaves "
                "it unchanged"
            ),
            "x-speed": (
                "PCIe link speed the device reports; femu-cxl-ssd leaves it "
                "unchanged and its timing does not depend on it"
            ),
            "x-width": (
                "PCIe link width the device reports; femu-cxl-ssd leaves it "
                "unchanged and its timing does not depend on it"
            ),
        },
    },
]
