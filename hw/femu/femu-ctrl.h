/* SPDX-License-Identifier: GPL-2.0-or-later */
/* FEMU controller state (FemuCtrl) and mode operation table. */

#ifndef FEMU_CTRL_H
#define FEMU_CTRL_H

typedef struct Oc20Params {
    /* qemu configurable device characteristics */
    uint32_t mccap;
    uint32_t ws_min;
    uint32_t ws_opt;
    uint32_t mw_cunits;

    uint8_t debug;
    uint8_t early_reset;
    uint8_t sgl_lbal;

    char *chunkstate_fname;
    char *resetfail_fname;
    char *writefail_fname;
} Oc20Params;

typedef struct NvmeParams {
    char     *serial;
    uint32_t num_namespaces;
    uint32_t num_queues;
    uint32_t max_q_ents;
    uint8_t  max_sqes;
    uint8_t  max_cqes;
    uint8_t  db_stride;
    uint8_t  aerl;
    uint8_t  acl;
    uint8_t  elpe;
    uint8_t  mdts;
    uint8_t  cqr;
    uint8_t  vwc;
    uint8_t  dpc;
    uint8_t  dps;
    uint8_t  intc;
    uint8_t  intc_thresh;
    uint8_t  intc_time;
    uint8_t  extended;
    uint8_t  mpsmin;
    uint8_t  mpsmax;
    uint8_t  ms;
    uint8_t  ms_max;
    uint8_t  mc;
    uint16_t vid;
    uint16_t did;
    uint8_t  dlfeat;
    uint32_t cmb_size_mb;
    uint8_t  dialect;
    uint16_t oacs;
    uint16_t oncs;

    /* dialects */
    Oc20Params oc20;
} NvmeParams;

/* do NOT go beyound 256 (uint8_t) */
#define FEMU_MAX_NUM_CHNLS (256)
#define FEMU_MAX_NUM_CHIPS (4096)

typedef struct OcTimelineSlot {
    uint64_t avail;
} QEMU_ALIGNED(64) OcTimelineSlot;

typedef struct OcChLock {
    QemuSpin lock;
} QEMU_ALIGNED(64) OcChLock;

/*
 * qtest only: the opcode and modelled time of each OC 1.2 command, in the
 * order its time was computed. Kept while the test clock is on.
 */
#define FEMU_OC12_TRACE_MAX 512

typedef struct FemuOc12Trace {
    uint64_t count;
    uint8_t opcode[FEMU_OC12_TRACE_MAX];
    int64_t ns[FEMU_OC12_TRACE_MAX];
} FemuOc12Trace;

typedef struct BbCtrlParams {
    int secsz;
    int secs_per_pg;
    int pgs_per_blk;
    int blks_per_pl;
    int pls_per_lun;
    int luns_per_ch;
    int nchs;

    int pg_rd_lat;
    int pg_wr_lat;
    int blk_er_lat;
    int ch_xfer_lat;

    int gc_thres_pcent;
    int gc_thres_pcent_high;

    uint32_t hot_window_lines;
    bool hot_cold_sep;        /* separate overwrites from write-once pages */
    bool gc_frontier;         /* GC copies get a write pointer of their own */
    int read_reclaim_limit;   /* reads before a line is rewritten; 0 = never */
    int retention_limit_sec;  /* age before programmed data is refreshed; 0 = never */
    int age_scale;            /* data age per wall-time unit; 1 = real time */
    int wl_spread;            /* wear gap that starts wear levelling; 0 = off */
    bool gc_adaptive;         /* vary idle and paced work with free space */
    bool gc_pace;             /* collect a line a few pages per host write */
    bool gc_copyback;         /* collection moves pages on their die */
    bool gc_erase_order;      /* a victim erase waits for its copies */
    int pd_edge_wls;          /* bottom wordlines with program disturb tiers */
    int pd_edge_tiers;        /* ECC tiers for a read of those wordlines */
    int pd_open_tiers;        /* ECC tiers, read of a part-programmed block */
    bool pd_open_age;         /* data age counts from a line's first program */
    int pd_open_read_limit;   /* reads of an open block before a refresh */
    int pd_open_close_sec;    /* seconds a frontier stays open before a pad */
    int buffer_size;          /* pages held in the write buffer */
    int buffer_thres_pcent;   /* fill level at which eviction starts */
    bool buffer_reuse;
    bool shared_data_cache;
    bool buffer_adaptive;
    int buffer_low_pcent;     /* idle write-back stops here; 0 = none */
    int iu_pages;             /* mapping unit in pages; 0 or 1 = a page */
    int l2p_dram_ns;          /* controller DRAM time of a mapping lookup */
    int dram_hit_ns;          /* DRAM time of a buffer or cache page hit */
    int fw_gc_page_ns;        /* firmware time of one GC page move */
    int gc_strategy; /* FDP GC strategy: 0=greedy, 1=cost-benefit, 2=random */
    int fdp_trim_erase_all; /* FDP DSM: 1 = reset whole device (test only); 0 = range */
    char *gc_policy; /* base-path GC victim policy name (NULL/"" => greedy) */
    char *cache_evict; /* read-cache eviction: clock (default) | random | lru | arc */
    char *mapping_scheme; /* L2P mapping: page (default) | dftl (demand cache) */
    /* optional richer NAND timing model (all 0 = off, flat per-page latency) */
    int cell_pages;   /* pages per wordline = bits/cell: 1 SLC..5 PLC; 0 = off */
    int pgtype_lat;   /* model per-page-type program latency; 0 = off */
    int ecc_step_ns;  /* per-tier ECC read-latency adder vs P/E wear; 0 = off */
    int ecc_retention_sec; /* retention age per ECC tier (s); 0 = age adds none */
    /* raw bit error model of host reads (rber_ppb); 0 = off */
    uint32_t rber_ppb;        /* fresh raw bit error rate, parts per 10^9 */
    bool rber_timing_only;    /* an uncorrectable codeword costs time only */
    uint32_t rber_pe_double;  /* erases per doubling; 0 = no wear term */
    uint32_t rr_depth_ns;
    uint32_t rber_age_temp_k;
    uint32_t rber_age_pe;
    uint32_t rber_age_double_sec; /* data age per doubling; 0 = no term */
    uint32_t rber_read_double; /* block reads per doubling; 0 = no term */
    uint32_t rber_write_temp_c; /* cross-temp write temperature C; 0 = off */
    uint32_t rber_read_temp_c;  /* cross-temp read temperature C; 0 = off */
    uint32_t ldpc_soft_steps;   /* extra soft-decision RVC steps; 0 = off */
    uint32_t ldpc_soft_step_ns; /* ns per soft-decision RVC step; 0 = off */
    uint32_t ecc_cw_bytes;    /* data bytes per ECC codeword */
    uint32_t ecc_hard_bits;   /* bits hard decode corrects per codeword */
    uint32_t ecc_soft_bits;   /* bits soft decode corrects; 0 = no soft */
    uint32_t rr_steps;        /* read-retry steps before soft decode */
    uint32_t rr_gain;         /* error mean divisor per retry step */
    uint8_t rr_floor_pct;     /* part of the error mean no retry removes */
    uint32_t rr_soft_senses;  /* page reads of one soft decode */
    uint32_t rr_set_ns;
    uint32_t ecc_hard_cw_ns;
    uint32_t ecc_soft_cw_ns;
    uint32_t rr_soft_ns;      /* controller time of one soft decode */
    uint32_t rber_seed;       /* seed of the decode outcome generator */
    int cmd_addr_lat; /* command+address bus phase (ns); 0 = off */
    int pg_xfer_lat;  /* page data-in/data-out bus phase (ns); 0 = off */
    int status_lat;   /* status/ready-poll bus phase (ns); 0 = off */
    int tplpbsy;      /* multi-plane program inter-plane busy (ns); 0 = off */
    int tplrbsy;      /* multi-plane read inter-plane busy (ns); 0 = off */
    int tplebsy;      /* multi-plane erase inter-plane busy (ns); 0 = off */
    int trcbsy;       /* tRCBSY (ns) of onfi_cache_read; 0 = typical */
    int onfi_mode;    /* ONFI 6.0 timing mode 0 to 26; -1 = off */
    int onfi_mts;     /* payload rate (MT/s) instead of the mode's; 0 = mode */
    int onfi_spare_bytes; /* spare bytes moved with each page */
    int onfi_tccs_ns; /* tCCS from a datasheet (ns); 0 charges nothing */
    char *onfi_param_page; /* parameter page image file; NULL = none */
    int onfi_sca;           /* SCA protocol: CA bus for commands; 0 = off */
    int onfi_cache_read;    /* read cache sequences per command; 0 = off */
    bool onfi_bus_guards;   /* target selection & decoupled SCA guards */
    /* from a good onfi_param_page, set at realize; unused unless loaded */
    bool onfi_page_loaded;
    int onfi_page_mode;     /* the highest mode the page lists */
    int onfi_page_spare;    /* spare bytes per page */
    int onfi_page_col;      /* column address cycles */
    int onfi_page_row;      /* row address cycles */
    uint8_t onfi_page_luns; /* LUNs per target */
    bool onfi_page_parity;  /* copyback keeps the page parity */
    int trim_lat_ns;  /* modeled cost per processed DSM/TRIM range, ns; 0 = off */
    int pe_suspend;   /* reads preempt an in-flight program/erase on the LUN; 0 = off */
    int tsusp_ns;     /* suspend overhead per preempting read (ns) */
    uint32_t pe_suspend_max;  /* suspensions one program/erase allows */
    uint64_t suspend_max_shift_ns; /* cumulative shift cap per P/E; 0 = inf */
    int tresume_ns;   /* resume cost of a suspended program/erase (ns) */
    int read_prio;    /* reads go ahead of queued programs/erases; 0 = off */
    uint32_t read_bypass_max; /* consecutive queued bypass cap; 0 = inf */
    char *nand_preempt_policy; /* legacy | host | sq-priority */
    char *prog_mode;          /* page | two-pass | oneshot-* */
    uint64_t oneshot_prog_ns; /* one-shot group array tPROG (ns); 0 = table */
    uint64_t oneshot_latch_ns; /* per-component latch transfer overhead (ns) */
    uint32_t oneshot_flush_ms; /* idle wordline seal deadline (ms); 0 = off */
    int prog_pass2_ns;        /* fine program pass of a wordline; 0 = off */
    int die_parity;           /* a parity program per full die stripe */
    int rain_parity;          /* in-line parity pages per stripe (RAIN) */
    bool rain_rebuild;        /* move old lines off failed dies (RAIN) */
    bool rain_read_only;      /* a failure past the spare: read-only (RAIN) */
    bool rain_loss;           /* a second failure in a stripe loses data */
    int parity_xor_ns;        /* controller time per parity page */
    int failed_die;           /* die read through its stripe; -1 = none */
    int inject_die;           /* die that OCP event 0016h takes offline */
    uint32_t prog_pass2_lag;  /* wordlines between coarse and fine; 0 = 1 */
    uint32_t pass2_stage_pages; /* finite foggy-fine staging buffer; 0 = inf */
    char *vth_tracker;        /* RBER Vth tracker: off | online | oracle */
    uint32_t ldpc_decoders;   /* shared finite LDPC decoder pool; 0 = inf */
    int mp_program;   /* charge same-page programs on several planes as one; 0 = off */
    int mp_read;      /* charge same-page reads on several planes as one; 0 = off */
    int plane_first;  /* write pointers step the plane before the channel; 0 = off */
    /* pSLC tier in front of the dense lines (bbssd/ftl-tier.c) */
    char *nand_tiers;
    uint32_t tier_lines[MAX_FLASH_TYPE]; /* physical lines per cell type */
    char *tier_mode;          /* off (unset), static or dynamic */
    char *tier_full_policy;   /* direct (unset) or through */
    uint32_t tier_static_mb;  /* host MiB the static pool holds */
    uint64_t tier_pslc_read_ns;     /* pSLC page read time */
    uint64_t tier_pslc_prog_ns;     /* pSLC page program time */
    uint64_t tier_pslc_erase_ns;    /* pSLC block erase time */
    uint32_t tier_pslc_pe_cycles;   /* pSLC erase rating; 0: 30 x dense */
    uint32_t tier_max_mb;     /* dynamic: cap of borrowed lines; 0: none */
    bool tier_adaptive;
    uint32_t tier_shrink_pct; /* dynamic: fill where the allowance falls */
    uint32_t tier_idle_ms;    /* quiet time before an idle fold; 0: off */
    uint32_t gc_idle_ms;      /* quiet time before idle collection; 0: off */
    uint8_t gc_idle_pcent;    /* idle collection target; 0: gc_thres_pcent */
    uint8_t gc_bg_invalid_pcent; /* background victim floor; 0: 1/8 */
    char *gc_thres_base;      /* auto (unset), raw or spare */
    bool coordinated_idle;
    bool maint_idle;          /* idle steps also reclaim and refresh */
    uint32_t tier_lazy_pct;   /* idle folds: 0 eager; else pool use to keep */
} BbCtrlParams;

typedef struct ZNSCtrlParams {
    uint8_t  zns_num_ch;
    uint8_t  zns_num_lun;
    uint8_t  zns_num_plane;
    uint8_t  zns_num_blk;
    int zns_flash_type;
    /*
     * Optional ZNS resource limits, all 0 = unlimited (spec MAR/MOR "no limit",
     * no zone-descriptor extension). Non-zero activates the already-present
     * active/open-zone accounting and the zone-descriptor extension area.
     */
    /* NAND timing overrides for the configured cell type; 0 = built-in value */
    int64_t zns_pg_rd_lat;
    int64_t zns_pg_wr_lat;
    int64_t zns_blk_er_lat;
    /* channel bus phases (ns); any non-zero value turns the shared bus on */
    int64_t zns_cmd_addr_lat;
    int64_t zns_pg_xfer_lat;
    int64_t zns_status_lat;
    /* program/erase suspend: reads preempt a busy plane (0 = off), overhead ns */
    int32_t zns_pe_suspend;
    int64_t zns_tsusp_ns;
    /* planes of one LUN share the die: serialize them (0 = off) */
    int32_t zns_lun_contention;
    /* zone reset erases only programmed blocks (0 = off: every block) */
    int32_t zns_reset_by_fill;
    /* seconds a written zone may stay unfinished before FZR (0 = off) */
    uint32_t zns_fzr_sec;
    /* FRL: seconds from FZR to a Zone Active Excursion (0 = none) */
    uint32_t zns_frl_sec;
    /* seconds a Full zone may stay before RZR (0 = off) */
    uint32_t zns_rzr_sec;
    /* RRL: seconds from RZR to the controller's own refresh (0 = none) */
    uint32_t zns_rrl_sec;
    bool zns_refresh_media;
    bool zns_rotate_planes;
    /* reads take the latency of their page type (0 = off: one latency) */
    int32_t zns_page_types;
    /* ECC read time per wear step, ns (0 = off) */
    int64_t zns_ecc_step_ns;
    int32_t zns_ecc_retention_sec;
    uint32_t zns_ecc_disturb_reads;
    uint32_t zns_max_active;  /* max active zones (0 = unlimited) */
    bool zns_open_lru;        /* keep recently written zones open */
    uint32_t zns_max_open;    /* max open zones (0 = unlimited) */
    uint32_t zns_num_wc;      /* write caches (0 = zns_max_open, or 3 when unlimited) */
    uint32_t zns_slc_zones;   /* first sequential zones that run in SLC mode */
    uint32_t zns_zd_ext_size; /* per-zone descriptor extension bytes (0 = none) */
    uint32_t zns_num_conv_zones; /* leading conventional zones (0 = all sequential) */
    uint64_t zns_zone_cap;       /* usable bytes per zone; 0 = the whole zone */
    uint32_t zns_chnls_per_zone; /* channels a zone spans (0 = full width) */
    uint32_t zns_luns_per_zone;  /* LUNs a zone spans per channel (0 = all) */
    char *zns_zone_order;        /* "ch" (default) or "lun": what a zone steps first */
    uint64_t zns_zrwa_size;      /* ZRWA window, LBAs (0 = ZRWA off) */
    uint64_t zns_zrwafg_size;    /* ZRWA flush granularity, LBAs */
    uint32_t zns_zrwa_num;       /* how many zones may hold a ZRWA at once */
    bool zns_cross_zone_read;    /* allow a read to span zone boundaries */
    uint32_t zns_zasl_bs;        /* max Zone Append bytes; 0 = follow MDTS */
    bool zns_wl_align;           /* pad partial write-cache flushes to WL */
    bool zns_async_reset;        /* complete Zone Reset asynchronously */
    uint64_t zns_reset_cmd_ns;   /* command latency of async Zone Reset */
    bool zns_wear_level;         /* per-group dual-heap dynamic block pool */
} ZNSCtrlParams;

typedef struct CsdCtrlParams {
    uint64_t fdm_size_mb;
    uint8_t  nr_cu;
    uint8_t  nr_thread;
    uint64_t time_slice;
    uint64_t context_switch_time;
    uint16_t csf_runtime_scale;
    uint32_t stage_mbps;
    char     *program_dir;       /* where a loadable program may come from */
    uint32_t slm_size_mb;        /* memory namespace size; 0 adds none */
    bool     cp;                 /* add a compute namespace */
    bool     legacy_opcodes;     /* the CEMU opcodes before Base 2.3 */
    bool     preempt;            /* time-sliced CU preemption */
    bool     pause;              /* stop the guest while a program runs */
    uint32_t pause_max_ms;       /* the longest such stop */
} CsdCtrlParams;

typedef struct OcCtrlParams {
    uint16_t sec_size;
    uint8_t  secs_per_pg;
    uint16_t pgs_per_blk;
    uint8_t  max_sec_per_rq;
    uint8_t  num_ch;
    uint8_t  num_lun;
    uint8_t  num_pln;
    uint16_t sos;
    bool channel_timing;
    bool oc12_write_once;
    bool oc20_channel_timing;
    bool page_types;        /* OC 2.0: reads and programs by page type */
} OcCtrlParams;

struct FemuCtrl;

/* Each poller publishes its sweep twice per iteration. */
typedef struct FemuNsSpin {
    QemuSpin lock;
} QEMU_ALIGNED(64) FemuNsSpin;

typedef struct FemuSweep {
    bool active;
    bool inline_read;
} QEMU_ALIGNED(64) FemuSweep;

/* Per-poller ack slot (adm_freeze_ack, fs_fence_ack), cacheline-isolated. */
typedef struct FemuPollerAck {
    uint32_t val;
    uint32_t drained; /* admission frozen and completions drained or parked */
} QEMU_ALIGNED(64) FemuPollerAck;

/*
 * Named slow-path feature bits on FemuCtrl.slow_path_mask. Any feature that
 * hooks the I/O path sets its bit in femu_compute_slow_path_mask(), replacing
 * ad-hoc multi-flag conjunctions across fast_nossd_cfg / fast_ssd_cfg.
 */
enum {
    FEMU_SLOW_STAGE_SETS    = 1ULL << 0,
    FEMU_SLOW_IO_TRACE      = 1ULL << 1,
    FEMU_SLOW_RATE          = 1ULL << 2,
    FEMU_SLOW_PCIE          = 1ULL << 3,
    FEMU_SLOW_FW            = 1ULL << 4,
    FEMU_SLOW_DRAM          = 1ULL << 5,
    FEMU_SLOW_CRYPTO        = 1ULL << 6,
    FEMU_SLOW_POWER_LOSS    = 1ULL << 7,
    FEMU_SLOW_FUSED_CW      = 1ULL << 8,
    FEMU_SLOW_EOL           = 1ULL << 9,
    FEMU_SLOW_ANA           = 1ULL << 10,
    FEMU_SLOW_RESERVATIONS  = 1ULL << 11,
    FEMU_SLOW_OPAL_KPIO     = 1ULL << 12,
    FEMU_SLOW_CANCEL        = 1ULL << 13,
    FEMU_SLOW_NS_WP         = 1ULL << 14,
    FEMU_SLOW_POWER_STATES  = 1ULL << 15,
    FEMU_SLOW_SUBSYS        = 1ULL << 16,
    FEMU_SLOW_CXL_DEV       = 1ULL << 17,
    FEMU_SLOW_META          = 1ULL << 18,
    FEMU_SLOW_PERSIST       = 1ULL << 19,
    FEMU_SLOW_SRIOV         = 1ULL << 20,
    FEMU_SLOW_OCP           = 1ULL << 21,
    FEMU_SLOW_FSCHED        = 1ULL << 22,
    FEMU_SLOW_SDC           = 1ULL << 23,
    FEMU_SLOW_ERR_INJECT    = 1ULL << 24,
    FEMU_SLOW_NVME_MIG      = 1ULL << 25,
    FEMU_SLOW_HIOPS_DSA     = 1ULL << 26,
    FEMU_SLOW_IO_CAUSES     = 1ULL << 27,
    FEMU_SLOW_STREAMS       = 1ULL << 28,
    FEMU_SLOW_PLP           = 1ULL << 29,
    FEMU_SLOW_NS_SHARED     = 1ULL << 30,
};

#define FEMU_SLOW_OBS_MASK \
    (FEMU_SLOW_STAGE_SETS | FEMU_SLOW_IO_TRACE | FEMU_SLOW_RATE)

#define FEMU_SLOW_TIMING_MASK \
    (FEMU_SLOW_PCIE | FEMU_SLOW_FW | FEMU_SLOW_DRAM | FEMU_SLOW_CRYPTO)

#define FEMU_SLOW_COMMON_MASK \
    (FEMU_SLOW_POWER_LOSS | FEMU_SLOW_FUSED_CW | FEMU_SLOW_EOL | \
     FEMU_SLOW_ANA | FEMU_SLOW_RESERVATIONS | FEMU_SLOW_OPAL_KPIO | \
     FEMU_SLOW_CANCEL | FEMU_SLOW_NS_WP | FEMU_SLOW_POWER_STATES | \
     FEMU_SLOW_SUBSYS | FEMU_SLOW_CXL_DEV | FEMU_SLOW_META | \
     FEMU_SLOW_PERSIST | FEMU_SLOW_SRIOV | FEMU_SLOW_OCP | \
     FEMU_SLOW_FSCHED | FEMU_SLOW_SDC | FEMU_SLOW_ERR_INJECT | \
     FEMU_SLOW_NVME_MIG)

#define FEMU_SLOW_BBSSD_ONLY_MASK \
    (FEMU_SLOW_HIOPS_DSA | FEMU_SLOW_IO_CAUSES | FEMU_SLOW_STREAMS | \
     FEMU_SLOW_PLP | FEMU_SLOW_NS_SHARED)

typedef struct FemuFabric {
    QLIST_ENTRY(FemuFabric) entry;
    uint32_t id;
    uint32_t mbps;
    uint32_t mtu_bytes;
    uint32_t hdr_bytes;
    uint32_t dpu_cores;
    uint64_t dpu_page_ns;
    uint64_t *dpu_avail;
    unsigned users;
    QemuSpin lock;
    uint64_t next[2];
} FemuFabric;

/*
 * Per-poller I/O accounting, cacheline-isolated. The old single
 * FemuCtrl.nr_tt_ios was bumped by every poller on every I/O; that one shared
 * cacheline ping-ponged across all poller threads (and across sockets) and was
 * the dominant serialization capping a single multi-queue device. Sharding it
 * into 64-byte-aligned per-poller slots (1-based, indexed by poller) removes
 * the false sharing; readers sum across the slots. Pure statistics, no
 * correctness state.
 */
typedef struct FemuPollerCtr {
    int64_t nr_tt_ios;
    int64_t nr_tt_late_ios;
    /*
     * Host I/O totals behind the SMART health log. Bytes rather than logical
     * blocks so namespaces with different block sizes add up, and sharded per
     * poller for the same reason the counters above are: this runs on every
     * command, and a shared line would bounce between pollers.
     */
    uint64_t nr_host_rd_cmds;
    uint64_t nr_host_wr_cmds;
    uint64_t nr_host_rd_bytes;
    uint64_t nr_host_wr_bytes;
    /* modelled latency of the completed commands, for the qtest trace */
    int64_t nr_model_ns;
    /* completions held back because the host's completion queue was full */
    int64_t nr_cq_full;
    /* events_file command lines: I/O CQEs posted, for a cut record */
    int64_t nr_fs_cqes;
} QEMU_ALIGNED(64) FemuPollerCtr;

/* defaults and ranges of the kv_index=lsm knobs; KV_LSM_MAX_LEVELS is 24 */
#define FEMU_KV_LSM_MEMTABLE_DEF    1024
#define FEMU_KV_LSM_MEMTABLE_MIN    16
#define FEMU_KV_LSM_MEMTABLE_MAX    65536
#define FEMU_KV_LSM_RATIO_DEF       10
#define FEMU_KV_LSM_RATIO_MIN       2
#define FEMU_KV_LSM_RATIO_MAX       64
#define FEMU_KV_LSM_PINNED_DEF      1
#define FEMU_KV_LSM_PINNED_MAX      24
/*
 * kv_max_keys: the largest key limit whose index of K + K/3 + 1 slots
 * still fits a slot number in an int
 */
#define FEMU_KV_MAX_KEYS_MAX        1610612735u

/*
 * Predictable Latency Mode of the one NVM Set (femu-plm.c). The main loop
 * writes the config and the window under a pause. The FTL thread writes
 * the snapshot under @seq, so a log read never pauses the data plane.
 */
typedef struct FemuPlmSnap {
    uint64_t        free_lines;     /* free lines of the FTL */
    uint64_t        open_free;      /* free pages of the open data line */
    uint64_t        buf_pages;      /* pages held in the write buffer */
    uint64_t        dtwwe_min;      /* DTWWE low point since DTWIN entry */
} FemuPlmSnap;

/*
 * What GC did in one NDWIN (log C0h). At entry the counters are the base;
 * at exit the fields are the differences.
 */
typedef struct FemuPlmNd {
    uint64_t        seq;            /* NDWIN entry number, from 1 */
    int64_t         start_ms;
    uint64_t        ms;
    uint64_t        target;
    uint64_t        free0;
    uint64_t        free1;
    uint64_t        victims0;
    uint64_t        ahead0_ns;
    uint64_t        ahead_max_ns;
    uint64_t        copies;
    uint64_t        erases;
    uint64_t        gc_lun_ns;
    uint64_t        bg;
    uint64_t        prep;
    uint64_t        forced;
    uint64_t        wall_ns;
} FemuPlmNd;

typedef struct FemuPlm {
    /* properties, and what realize derives from them */
    uint32_t        dtwin_ms;       /* DTWTM */
    uint64_t        dtwin_reads;    /* DTWRT, 4 KiB reads */
    uint32_t        ndwin_ms;       /* NTWTMH */
    uint32_t        ndwin_min_ms;   /* NTWTML */
    uint32_t        ndwin_lines;    /* NDWIN free line target; 0: derived */
    uint32_t        ndwin_gc_us;    /* paced GC horizon; 0: burst GC */
    uint64_t        dtwin_writes;   /* DTWWT as set; 0: derived */
    uint64_t        dtwwt;          /* DTWWT, in @unit */
    uint64_t        unit;           /* OWS bytes, or one flash page */
    uint64_t        page_bytes;
    uint64_t        line_pages;
    uint64_t        high_lines;     /* gc_thres_lines_high */
    /* Feature 13h: LPE and the Figure 423 structure */
    bool            lpe;
    uint8_t         cfg[512];
    /* PLMW, and the time the window began (ms of femu_dev_now) */
    uint8_t         window;
    int64_t         start_ms;
    /* DTWTE in NDWIN: DTWTM, or the time a DEAT cut short */
    uint64_t        ndwin_dtwte;
    /* DTWIN amounts, 4 KiB reads and @unit writes */
    uint64_t        reads;
    uint64_t        writes;
    /* their bytes: units round up once over the window (FTL thread) */
    uint64_t        rd_bytes;
    uint64_t        wr_bytes;
    /* qtest only: ETYP bits to record after the next log 0Bh copy */
    uint32_t        after_copy;
    /* ETYP in bits 15:0; bit 16: the set is in log 0Bh */
    uint32_t        events;
    /* the warnings this DTWIN gave, ETYP bits 2:0 (FTL thread) */
    uint32_t        warned;
    /*
     * A Set 14h DTWIN held to @hold_end (main loop, BQL). It completes
     * with @hold_sc; success enters DTWIN then.
     */
    bool            held;
    uint16_t        hold_sc;
    NvmeAerHold     hold;
    int64_t         hold_end;
    /*
     * With paced GC, @hold_end is only the NTWTML floor. The hold ends
     * once the GC is done or stalled, or at @hold_cap; @hold_latched
     * keeps that end.
     */
    int64_t         hold_cap;
    bool            hold_latched;
    uint32_t        hold_cap_ms;    /* FEMU_PLM_HOLD_CAP_MS; qtest sets it */
    QEMUTimer       *hold_timer;
    QemuSeqLock     seq;
    FemuPlmSnap     snap;
    /* the open NDWIN (base) and the last one that ended, under @seq */
    uint64_t        ndwins;
    FemuPlmNd       nd_open;
    FemuPlmNd       nd;
} FemuPlm;

/*
 * Identical events coalesce. Namespace-specific notifications have a
 * separate admission limit so they cannot crowd out controller events.
 */
#define FEMU_AER_MAX_QUEUED     16
#define FEMU_AER_MAX_NS_QUEUED  (FEMU_AER_MAX_QUEUED + NVME_MAX_NAMESPACES)

typedef QSIMPLEQ_HEAD(aer_queue, NvmeAsyncEvent) NvmeAerQueue;

typedef struct FemuCtrl {
    PCIDevice       parent_obj;
    MemoryRegion    iomem;
    MemoryRegion    bar0;
    uint16_t        sriov_max_vfs;
    uint16_t        sriov_vq_flexible;
    uint16_t        sriov_vi_flexible;
    uint32_t        sriov_vf_bw_mbps;
    char            *sriov_vf_nsids;
    uint32_t        sriov_vf_nsid; /* zero for the PF and unrestricted VFs */
    uint16_t        sriov_private_io;
    uint16_t        sriov_primary[2];
    uint16_t        sriov_pending[2];
    uint32_t        sriov_vq_total;
    uint32_t        sriov_vq_avail;
    uint32_t        sriov_vi_total;
    uint32_t        sriov_vi_avail;
    uint16_t        sriov_vq_max_per_vf;
    uint16_t        sriov_vi_max_per_vf;
    bool            sriov_is_vf;
    struct FemuCtrl *sriov_pf;
    struct FemuSriovSecState *sriov_sec;
    uint64_t        sriov_vf_flr_resets;
    QemuMutex       sriov_ftl_lock;
    bool            sriov_ftl_lock_init;
    bool            sriov_vf_paused;
    bool            sriov_pf_resume;
    bool            sriov_vf_resume[64];
    int64_t         sriov_bw_next_ns;
    bool            migratable;
    bool            mig_file_staging;
    bool            mig_stream_v3;
    bool            mig_async_events;
    FemuMigMedia    *mig_media;
    FemuMigEvents   *mig_events;
    struct FemuMigrationCaps *mig_peer; /* local outgoing policy only */
    uint64_t        mig_send_limit;
    uint64_t        *mig_ftl_offsets;
    GMappedFile     *mig_ftl_file;
    bool            nvme_live_mig;
    FemuNvmeMigState nvme_mig;
    FemuNvmeMigState *mig_tracking;
    QemuMutex       nvme_mig_lock;
    QemuCond        cdq_changed;
    struct CdqWaiter *cdq_first, *cdq_last;
    unsigned        cdq_barriers;
    uint64_t        cdq_wait_ns, cdq_dma_ns, cdq_batches;
    Error           *migration_blocker;
    VMChangeStateEntry *mig_vmstate_cb;
    bool            mig_vm_stopped;
    const char      *mig_stop_error; /* first failure until resume or reset */
    uint32_t        mig_freeze_seq; /* only thaw a freeze owned by VMState */
    FemuStateHeader mig_hdr;
    /* Wire scalars stay separate until all incoming buffers are prepared. */
    NvmeBar         mig_bar;
    FemuMigFeatures mig_features;
    uint64_t        mig_dbs_addr;
    uint64_t        mig_eis_addr;
    bool            mig_resume_pollers;
    bool            mig_was_enabled;
    uint32_t        mig_n_sq;
    uint32_t        mig_n_cq;
    FemuMigQueue    mig_sq[FEMU_MIG_MAX_Q];
    FemuMigQueue    mig_cq[FEMU_MIG_MAX_Q];
    uint64_t        mig_ftl_len;
    uint8_t         *mig_ftl_buf;
    uint64_t        mig_saves;
    uint64_t        mig_loads;
    uint64_t        mig_last_ftl_bytes;
    uint64_t        mig_last_data_bytes;
    /* QTest only, local to the receiver and outside VMState. */
    uint32_t        test_mig_measure;
    int64_t         test_mig_allocated;
    int64_t         test_mig_cached;
    int64_t         test_mig_restored_cached;
    MemoryRegion    ctrl_mem;
    NvmeBar         bar;

    /* ZNS controller state */
    QemuUUID        uuid;
    uint32_t        zasl_bs;
    uint8_t         zasl;
    bool            zoned;

    const uint32_t  *iocs;
    uint8_t         csi;
    ZNSCtrlParams zns_params;
    int zns_refresh_pending;
    QemuThread      ftl_thread; /* one FTL thread serving every namespace */
    QemuEvent       ftl_start;
    bool            ftl_thread_running;
    bool            ftl_stopping;   /* asks the FTL thread to leave its loop */
    /* Opt-in adaptive polling (poll_mode=adaptive; busy is default). */
    char            *poll_mode;
    bool            poll_adaptive;
    struct FemuPollSleep *poller_sleep; /* 1..nr_pollers */
    struct FemuPollSleep *ftl_sleep;
    bool            test_poll_arm_hold; /* qtest: hold sleeper in ARMING */
    /* Phase 5A: multi-domain parallel FTL workers (1 = default bit-exact). */
    uint32_t        ftl_workers;
    uint32_t        n_ftl_workers;
    uint32_t        ftl_shards;
    uint32_t        ftl_shard_stripe_kb;
    char            *backend_mode;
    char            *backend_file;
    struct rte_ring **to_ftl_w;
    FemuSweep       *ftl_w_in_sweep;
    struct FemuPollSleep *ftl_w_sleep;
    bool            ftl_copy_pause;
    uint32_t        ftl_copy_pending;
    /*
     * ftl_inline: a poller times a request of a domain namespace itself
     * when no worker holds that namespace, instead of handing it across
     * cores. One lock per namespace (by nsid - 1), each on its own cache
     * line, only with ftl_inline on and ftl_workers > 1.
     */
    bool            ftl_inline;
    bool            ftl_inline_cfg;
    bool            lun_inline_cfg;
    struct FemuNsSpin *ns_ftl_spin;
    uint32_t        ftl_inline_steps;   /* qtest: x-ftl-inline-steps */
    /* Controller-wide power budget broker in mW (0 = off). */
    uint32_t        device_mw;
    QemuSpin        power_broker_lock;
    int64_t         power_window_end_ns;
    uint64_t        power_window_nj_used;
    uint64_t        power_broker_ops;
    uint64_t        power_broker_throttled;
    uint64_t        power_broker_delay_ns;
    uint64_t        power_broker_total_nj;
    /* times the ring to a poller had no room; 0 on a correct device */
    uint32_t        ftl_ring_full;
    /*
     * Fixed at realize from the namespace modes, not the controller mode,
     * since namespaces may run different modes: completions then arrive
     * through to_poller rather than straight off to_ftl.
     */
    bool            use_ftl_thread;

    /* Open-Channel 2.0 parameters */
    NvmeParams  params;
    FemuExtCtrlOps ext_ops;
    /*
     * Controller-wide CSD state. Kept out of ext_ops.state because that slot is
     * shared with whatever other mode a namespace runs: CSD claimed it
     * unconditionally at init and overwrote a KV namespace's, after which a KV
     * admin command naming no namespace read the CSD state as its own type.
     */
    void           *csd_ctrl_state;

    int64_t     power_on_ms;    /* QEMU_CLOCK_REALTIME at power on */
    uint16_t    temperature;
    uint32_t    page_size;
    uint16_t    page_bits;
    uint32_t    max_prp_ents;
    uint16_t    cqe_size;
    uint16_t    sqe_size;
    uint16_t    oacs;
    uint16_t    oncs;
    bool        sgl;        /* advertise + accept NVMe SGL data transfers */
    uint32_t    reg_size;
    uint32_t    num_namespaces;
    bool        ns_mgmt;
    bool        shared_storage;
    bool        opal_borrowed;  /* opal_tper and views belong to the storage */
    bool        created_storage; /* took the shared namespaces; realize runs */
    FemuMemAcct mem;            /* host memory the controller owns */
    uint64_t    mem_limit;      /* startup limit in bytes; 0 is off */
    FemuMemBudget budget;       /* takes of the running realize */
    DECLARE_BITMAP(attached_ns, NVME_MAX_NAMESPACES);
    bool        streams;
    bool        streams_lru;
    uint16_t    fdp_wear_scan;
    uint16_t    streams_max;
    QemuMutex   streams_lock;
    uint64_t    stream_access;
    uint64_t    stream_generation;
    struct {
        uint32_t nsid;
        uint16_t sid;
        uint64_t tag;
        uint64_t last_use;
    } stream_slots[32];
    uint32_t    bbssd_ns_limit;
    bool        test_ns_seed;
    bool        test_oc12_clock;
    bool        replay_clock;
    bool        replay_queued;
    uint64_t    replay_booked;
    int64_t     replay_deadline;
    int64_t     replay_done;
    FemuOc12Trace *oc12_trace;
    bool        test_ns_fail;
    /* x-fuzz: no poller thread, and a system reset is a CLR */
    bool        test_fuzz;
    /* x-fuzz: the guest ranges the controller touched since the reset */
    GArray      *fuzz_touched;
    /* x-fuzz-control: the buffer the plant writes past */
    uint8_t     *fuzz_control_buf;
    /* x-fuzz-control: enable the controller when bus mastering is set */
    bool        fuzz_control_pending;
    /* qtest: FTL allocation number x-ftl-fail-at fails; 0 is off */
    uint32_t    test_ftl_fail_at;
    uint32_t    test_ftl_allocs;    /* FTL allocations so far */
    /* the FDP subsystem state before this controller; see femu_fdp_snap */
    struct FemuFdpSnap *fdp_snap;
    uint32_t    changed_nsids[1024];
    uint16_t    changed_ns_count;
    bool        ns_notice_pending;
    bool        ns_notice_masked;
    uint32_t    namespace_limit;
    uint64_t    ns_creation_generation;
    uint64_t    namespace_pool_size;
    uint32_t    nr_io_queues;
    uint32_t    max_q_ents;
    uint64_t    ns_size;
    uint64_t    ns_capacity;    /* bytes the boot namespaces may take */
    uint8_t     db_stride;
    uint8_t     aerl;
    uint8_t     acl;
    uint8_t     elpe;
    uint8_t     elp_index;
    uint64_t    error_count;    /* the last Error Count reported, from 1 */
    QemuSpin    elp_lock;       /* pollers record errors too */
    uint8_t     mdts;
    uint8_t     cqr;
    uint8_t     max_sqes;
    uint8_t     max_cqes;
    uint8_t     meta;
    bool        pi;
    bool        power_loss;
    /* with power_loss: a written page is durable when its program ends */
    bool        durable_at_done;
    int64_t     durable_cut;    /* the time of the cut being recovered */
    /*
     * plp: the write buffer has hold-up energy, so a cut keeps what it
     * holds. plp_health is that energy in percent (C0h Capacitor Health),
     * which the check reads at enable and every C6h minutes. Below 1 the
     * protection has failed for good; the C2h mode in force then picks
     * read-only (plp_ro), write-through (plp_wt) or neither.
     */
    bool        plp;
    char        *plp_fail_mode;
    uint8_t     plp_mode_def;   /* C2h factory value from plp_fail_mode */
    uint32_t    plp_health;
    bool        plp_failed;
    bool        plp_ro;
    bool        plp_wt;
    uint64_t    plp_starts;     /* cuts the protection handled (SMART-24) */
    /*
     * sdc: media faults that leave wrong data (flip, lost, misdirect),
     * drawn per page install on the FTL thread, and the device's internal
     * LBA and version check (e2e_check) that turns them into 81h.
     */
    bool        sdc;
    uint32_t    sdc_ppm;
    char        *sdc_kind;
    uint64_t    sdc_seed;
    bool        e2e_check;
    uint8_t     sdc_kind_v;     /* FEMU_SDC_*, 0 for mix */
    uint64_t    sdc_rng;
    uint32_t    e2e_detected;   /* C0h end-to-end Detected Errors */
    uint64_t    e2e_detected_all; /* the same, unclamped, for SMART */
    uint32_t    sdc_one_nsid;   /* qtest x-sdc: one fault, next install */
    uint8_t     sdc_one_kind;
    uint64_t    sdc_one_lba;
    /*
     * events_file sdc: the override of the Write in this FTL step, or
     * NULL. Only the FTL thread sets, reads and clears it.
     */
    struct FemuFsSdc *fs_sdc;
    QEMUTimer   *plp_timer;
    /*
     * die_slow: a table of array time in percent of nominal for each LUN,
     * nchs x luns_per_ch, read atomically by the media; NULL when off.
     */
    bool        die_slow;
    uint32_t    *die_slow_pct;
    uint32_t    die_thermal_tau_ms;
    uint32_t    die_thermal_r;
    uint32_t    channel_mw;
    uint16_t    channel_hot_k;
    bool        die_stats;      /* per-LUN wait counters (query-femu dies) */
    uint64_t    unsafe_shutdowns[2];
    uint8_t     vwc;
    uint8_t     mc;
    uint8_t     dpc;
    uint8_t     dps;
    uint8_t     nlbaf;
    uint8_t     extended;
    uint8_t     lba_index;
    uint32_t    atomic_write_lbas; /* namespace atomic write unit; 0 = one */
    /* power_loss: a write of at most this many blocks never tears; 0 = one */
    uint32_t    awupf_lbas;
    bool        perf_hints;     /* NPWG, NPDG, NOWS from the bbssd geometry */
    bool        ocp;            /* OCP 2.7 feature set (optional) */
    char        *ocp_profile;   /* section 13: A or B for DP-CFG-1 to 13 */
    uint32_t    ocp_incomplete_shutdowns; /* cuts that dropped buffered pages */
    uint16_t    ocp_max_temp_k; /* highest composite temperature seen, K */
    uint32_t    ocp_aen_config; /* OCP C9h: bit 0 error, bit 1 media ready */
    uint8_t     fw_slots;       /* 0 auto: 1, or 3 with ocp */
    uint8_t     ps_max_watts;   /* Maximum Power of power state 0, in watts */
    /*
     * OCP features that only hold a value (C2h, C6h, C8h, CAh),
     * indexed by FID - C0h, in their Get Features layout.
     */
    uint32_t    ocp_val[12];
    uint32_t    ocp_val_saved[12];
    uint8_t     ocp_dssd_ps;    /* OCP C7h current DSSD power state */
    uint8_t     ocp_dssd_ps_saved;
    uint8_t     power_mgmt_saved;   /* feature 02h saved value (ocp=on) */
    FemuFw      fw;
    bool        ocp_media_ready_sent;   /* since the last Controller Level Reset */
    FemuOcpLat  ocp_lat;        /* OCP latency monitor (C5h, C3h) */
    uint32_t    test_ocp_lat_skew_ms; /* qtest: moves the monitor clock on */
    uint8_t     mpsmin;
    uint8_t     mpsmax;
    uint8_t     ms;
    uint8_t     ms_max;
    uint8_t     intc;
    uint8_t     intc_thresh;
    uint8_t     intc_time;
    uint16_t    outstanding_aers;   /* up to aerl + 1, which can be 256 */
    uint8_t     temp_warn_issued;
    uint64_t    num_errors;
    uint8_t     cqes_pending;
    uint16_t    vid;
    uint16_t    did;
    uint8_t     dlfeat;
    uint32_t    cmbsz;
    uint32_t    cmbloc;
    uint8_t     *cmbuf;

    QemuThread  *poller;
    bool        dataplane_started;
    bool        vector_poll_started;

    char            *serial;
    char            *logfile;
    NvmeErrorLog    *elpes;
    NvmeDstResult   dst_results[NVME_DST_RESULTS];  /* newest first */
    /* the last host-initiated telemetry capture, held until the next one */
    FemuStatsLog    telemetry_data;
    bool            telemetry_captured;
    uint8_t         telemetry_dgn;
    /*
     * Controller-initiated telemetry (log 08h). Workers set tel_req bits and
     * schedule aer_bh; the capture runs there, under the BQL. A Controller
     * Level Reset keeps all of it.
     */
    uint32_t        tel_req;        /* FEMU_TEL_* reasons not yet captured */
    FemuStatsLog    tel_ctrl_data;
    bool            tel_tcda;       /* data available, until a read clears it */
    uint8_t         tel_tcdgn;
    char            tel_rid[128];
    /*
     * telemetry_da4: Data Area 4 of each capture, one FemuStatsLog per
     * namespace slot, and its last block (0: the capture has none).
     */
    bool            telemetry_da4;
    uint8_t         *tel_host_da4;
    uint32_t        tel_host_da4lb;
    uint8_t         *tel_ctrl_da4;
    uint32_t        tel_ctrl_da4lb;
    bool            tel_temp_prev;  /* temperature condition, for its edge */
    /*
     * Command and Feature Lockdown: admin opcodes and Set Features FIDs that
     * the Admin Submission Queue refuses. A reset keeps them; only a new
     * QEMU (the power cycle) clears them.
     */
    bool            lockdown;
    DECLARE_BITMAP(lock_opc, 256);
    DECLARE_BITMAP(lock_fid, 256);
    /* TCG Opal TPer behind Security Send and Receive (x-opal) */
    bool            opal;
    bool            opal_mpa;           /* MEK Multiparty Authorization */
    struct FemuOpal *opal_tper;
    struct FemuOpalView *opal_view;     /* the pollers' copy */
    /* TCG Key Per I/O on the same engine (kpio) */
    bool            kpio;
    uint16_t        kpio_tags;
    struct FemuKpioView *kpio_view;     /* the pollers' copy */
    /* SPDM over DOE to a responder at a loopback port (femu-spdm.c) */
    uint16_t        spdm_port;
    SpdmTransportType spdm_trans;
    uint32_t        spdm_timeout_ms;
    struct FemuSpdm *spdm;
    /* Reservations: the host, its notices (log 80h) and their masks */
    bool            reservations;
    uint8_t         pif;            /* PI guard: 0 16-bit, 2 64-bit */
    bool            pci_pm;         /* PCI power management capability */
    char            born_on[9];     /* MMDDYYYY of realize, OCP log C6h */
    uint8_t         hostid[16];
    bool            hostid_ext;
    uint32_t        host_epoch;
    QemuMutex       rn_lock;
    NvmeResvNote    rn_queue[NVME_RESV_NOTES];
    int             rn_head;
    int             rn_len;
    uint64_t        rn_lpc;
    bool            rn_gone;        /* leaving: no more notices */
    /* NVMe-MI in-band tunnel (nvme-mi.c); mi is NULL with nvme_mi off */
    bool            nvme_mi;
    struct FemuMi   *mi;
    /* ANA (nvme-ana.c): one group per namespace, states through this path */
    bool            ana;
    uint8_t         ana_state[NVME_MAX_NAMESPACES];
    uint64_t        ana_chgc;
    bool            ana_pending;    /* a change the host has not read */
    /* LBA Status Information (nvme-lsi.c) */
    struct FemuLsiCov *lsi_r;       /* what the last host read listed */
    struct FemuLsiPage *lsi_s;      /* the page a RAE=1 read holds */
    uint64_t        lsi_g_r;        /* generation of the last host read */
    uint64_t        lsi_g_pub;      /* highest generation given out */
    uint64_t        lsi_r_ver;      /* steps on each successful read */
    uint64_t        lsi_alert_gen;  /* generation of the last alert */
    int64_t         lsi_last_clear; /* virtual ns of the last RAE=0 clear */
    int64_t         lsi_last_scan;
    QEMUTimer       *lsi_timer;     /* deadline and deferred evaluation */
    uint8_t         lsi_alert;      /* idle, queued or reported */
    bool            lsi_comp_pending;
    bool            lsi_comp_unacked;
    bool            lsi_listed;
    bool            lsi_cache_ok;
    bool            lsi_cache_tracked;
    uint64_t        lsi_cache_gen;
    uint64_t        lsi_cache_rver;
    uint64_t        lsi_cache_topo;
    uint64_t        *lsi_cache_mver;    /* media_ver per namespace slot */
    uint64_t        lsi_rejects;    /* alerts the full queue refused */
    uint32_t        lsi_wu_stop;    /* test: stop the next WU here */
    bool            lsi_gls_race;   /* test: clear the next GLS start bit */
    QLIST_ENTRY(FemuCtrl) lsi_link;
    uint64_t        ana_gchgc[NVME_MAX_NAMESPACES];
    NvmeSanitizeState sanitize;
    /*
     * Timestamp feature: the value at ts_anchor, in ms, and its origin. Set
     * under the BQL, read from the pollers too, hence the sequence lock.
     */
    QemuSeqLock     ts_seq;
    uint64_t        ts_base;
    int64_t         ts_anchor;
    uint8_t         ts_origin;
    int64_t         clr_ms;             /* realtime of the last reset */
    char            *pel_file;
    char            *pel_path;  /* resolved destination while locked */
    /* persist_file: the data backend kept across QEMU runs */
    char            *persist_file;
    Notifier        persist_notifier;
    FemuSaveJob     *save_job;       /* femu-save-data background; BQL */
    bool            save_hold;       /* x-save-hold */
    bool            persist_active;  /* loaded; saves at unplug or exit */
    bool            persist_incremental;
    bool            persist_ftl;     /* the file holds the bbssd FTL too */
    /* persist_file is a checkpoint: load it under a shared lock, never save */
    bool            persist_load_only;
    char            *mode_name;      /* mode=NAME, resolved into femu_mode */
    /* io_trace: one CSV line per posted I/O completion (femu-iotrace.c) */
    char            *io_trace;
    bool            io_trace_extended;
    bool            io_trace_fua;
    /* a timed list of actions on the controller (femu-events.c) */
    char            *events_file;
    char            *events_start;      /* "enable" (unset) or "qmp" */
    struct FemuEventSched *events;
    /* the command lines of events_file; NULL when it has none */
    struct FemuFsched *fsched;
    uint64_t        test_fs_rng;    /* qtest x-fault-draw: the draw state */
    uint32_t        test_fs_hold_ms;    /* qtest x-fault-hold */
    uint32_t        test_fs_held;       /* qtest x-fault-held */
    uint32_t        test_fs_log_hold;   /* qtest x-fault-log-hold */
    uint64_t        fault_lie_lost;     /* lie pages cuts rolled back */
    uint64_t        fault_wbf_aer;      /* AERs that wb-fail queued */
    /*
     * events_file wb-fail (femu-events.c): fault slots and failures, NULL
     * with no wb-fail line. wbf_drained: a write-back ran in this FTL step.
     */
    struct FemuWbf  *wbf;
    bool            wbf_drained;
    /*
     * events_file hang, cfs and power-loss (femu-events.c). fs_hung: per
     * poller, the requests a hang holds with no CQE; NULL with no command
     * line.
     * fs_parked: the command a cfs or power-loss holds before it runs.
     * fs_cfs: a cfs stopped the controller, until a reset. The main loop
     * changes them with the dataplane paused. fs_fence: the gen of the
     * park, 0 for none; while it is set a poller posts no I/O CQE, and
     * fs_fence_ack[p] tells that poller p saw it.
     */
    union cq_req_list *fs_hung;
    NvmeRequest     *fs_parked;
    bool            fs_cfs;
    uint32_t        fs_fence;
    FemuPollerAck   *fs_fence_ack;
    uint64_t        fault_hung;         /* requests a hang holds now */
    uint32_t        test_fs_bh_hold;    /* qtest x-fault-bh-hold */
    char            *events_log;        /* fault records, one JSON line each */
    char            *evlog_path;        /* events_log, resolved while open */
    uint32_t        events_max_faults;  /* slots of the fault record ring */
    char            *iotrace_path;   /* io_trace as an absolute path */
    FILE            *iotrace_f;
    char            *iotrace_buf;    /* the stdio buffer, freed after close */
    QemuMutex       iotrace_lock;    /* orders lines, final flush, close */
    Notifier        iotrace_notifier;
    bool            iotrace_on;      /* read by the pollers without the lock */
    bool            iotrace_closed;
    bool            iotrace_failed;
    uint64_t        iotrace_dropped;
    /*
     * Read Recovery Level (rrl, Feature 12h): the level the FTL thread
     * applies to host reads through the retry model; 4 is the default.
     */
    bool            rrl;
    uint8_t         rrl_level;
    /* a fetched request left without the FTL: no FTL save this run */
    bool            persist_torn;
    char            *persist_path;   /* persist_file, absolute and resolved */
    /*
     * Host Memory Buffer (hmb_mb): the host's last Set Features 0Dh, and
     * whether the mapping table lives there now. The FTL thread reads
     * hmb_active.
     */
    uint32_t        hmb_mb;
    int32_t         hmb_ns;
    bool            hmb_active;
    uint32_t        hmb_epoch;  /* times the HMB went off: FTLs reconcile */
    uint32_t        hmb_hsize;
    uint64_t        hmb_dla;
    uint32_t        hmb_dlec;
    /*
     * OCP Event Injection (FID C0h): the host's entry, whether one is set,
     * and the Read completions still to come before the event (0: none
     * pending). The pollers count under ocp_inj_lock, as Set Features does.
     */
    QemuMutex       ocp_inj_lock;
    uint8_t         ocp_inj_entry[32];
    bool            ocp_inj_set;
    uint32_t        ocp_inj_reads;
    int             persist_lock_fd; /* holds persist_path.lock */
    bool            persist_lock_on_file; /* the fd is persist_path */
    uint64_t        pel_power_cycles;
    struct FemuPel  *pel;               /* Persistent Event log */
    NvmeAerHold     *aer_held;     /* outstanding AERs, aerl + 1 entries */
    uint32_t        aer_queued;    /* events waiting for an outstanding AER */

    /* FDP: Endurance group and subsystem */
    NvmeEnduranceGroup *endgrp;
    NvmeSubsystem   *subsys;
    uint16_t        cntlid;

    NvmeNamespace   *namespaces;
    NvmeSQueue      **sq;
    NvmeCQueue      **cq;
    NvmeSQueue      admin_sq;
    NvmeCQueue      admin_cq;
    NvmeFeatureVal  features;
    NvmeIdCtrl      id_ctrl;

    NvmeAerQueue    aer_queue;
    /*
     * An asynchronous event can be raised from a poller thread, which must not
     * write the admin completion queue: that queue is served by the vCPU
     * thread, and two writers corrupt its tail and phase. A poller appends
     * under aer_lock and wakes aer_bh; the bottom half runs in the main loop
     * and is the only place events are posted from.
     */
    QemuMutex       aer_lock;
    QEMUBH          *aer_bh;
    /*
     * cancel=on: the pollers append each Cancel that passed its checks
     * under cancel_lock; cancel_bh runs them with the dataplane paused.
     */
    /* Fused Compare and Write: ACWU, and the pairs staged now */
    bool            fused_cw;
    uint16_t        fused_acwu;
    uint32_t        fused_inflight;
    bool            cancel;
    QemuMutex       cancel_lock;
    QTAILQ_HEAD(, NvmeRequest) cancel_list;
    QEMUBH          *cancel_bh;
    QEMUTimer       *aer_timer;
    uint8_t         aer_mask;
    /*
     * The event reported last of each type, which only a read of its own
     * log acknowledges. Under the BQL, as aer_mask.
     */
    struct {
        uint8_t     log_page;
        uint32_t    nsid;
    } aer_shown[8];

    uint64_t        dbs_addr;
    uint64_t        eis_addr;
    uint64_t        dbs_addr_hva;
    uint64_t        eis_addr_hva;
    uint64_t        dbbuf_map_len;  /* bytes mapped for each of the two above */
    struct NvmePollerThreadArgument *poller_args;
    uint32_t        sq_live[DIV_ROUND_UP(NVME_MAX_QS, 32)];

    uint8_t         femu_mode;
    uint8_t         lver; /* Coperd: OCSSD version, 0x1 -> OC1.2, 0x2 -> OC2.0 */
    uint32_t        memsz;
    uint32_t        read_cache_mb; /* bbssd DRAM read cache size (0 = off) */
    uint32_t        mapping_cache_mb; /* bbssd DFTL translation cache size (0 = off) */
    uint8_t         nand_cell_type; /* bbssd NAND cell type: 0=off(flat), 1 SLC..4 QLC */
    /* program/erase cycles the media is rated for; 0 takes the cell type's */
    uint32_t        pe_cycles_rated;
    char            *nand_profile;      /* profile file; NULL = none */
    char            *nvme_spec_profile; /* "2.3" (default) or "2.4" */
    char            *nand_profile_name; /* its name, once loaded */
    /* the parsed profile realize used, for query-femu; NULL = none */
    struct NandProfile *nand_profile_data;
    /* bbssd factory bad blocks reported via SMART; 0 = none */
    uint32_t        nand_bad_blocks;
    uint32_t        blk_pe_limit;   /* mean erases a block survives; 0 = off */
    uint32_t        blk_pe_spread;  /* spread of blk_pe_limit, percent */
    uint64_t        blk_pe_seed;    /* seed of the per-block limits */
    uint32_t        blk_early_ppm;  /* blocks in the early-life cohort */
    uint32_t        blk_early_pe;   /* erase limit bound of that cohort */
    uint32_t        erase_fail_ppm; /* erases that kill a block */
    /* energy of one plane read, program and erase, nJ; 0 = no figure */
    uint32_t        energy_read_nj;
    uint32_t        energy_prog_nj;
    uint32_t        energy_erase_nj;
    /* thermal model (femu-thermal.c); off while thermal_tau_ms is 0 */
    uint32_t        nand_temp_ppm_per_k;
    uint32_t        nand_block_ppm;
    uint32_t        suspend_floor_ns;
    uint32_t        nand_jitter_ppm;
    uint32_t        nand_tail_ppm;
    uint32_t        nand_tail_pct;
    uint32_t        nand_timing_seed;
    uint32_t        nand_wear_ppm_per_pe;
    uint32_t        thermal_tau_ms; /* package time constant */
    uint32_t        thermal_r;      /* mK per mW, package to ambient */
    uint32_t        idle_mw;        /* power with no NAND operations */
    uint32_t        thermal_step_ms; /* update period */
    QEMUTimer       *thermal_timer;
    double          thermal_t;      /* temperature in K, not rounded */
    uint16_t        thermal_ambient; /* the temperature property at realize */
    QemuSpin retention_lock;
    struct {
        uint64_t end;
        double factor;
    } retention_epochs[64];
    unsigned retention_head;
    unsigned retention_count;
    int64_t         thermal_last_ns;
    int64_t         thermal_deadline;
    uint64_t        *thermal_ops;   /* plane ops priced, 3 per namespace */
    /*
     * Power Measurement log 25h and feature 25h (femu-pmeas.c), under the
     * BQL. The state stays across resets and power cuts.
     */
    bool            power_meas;
    QEMUTimer       *pm_timer;
    uint64_t        *pm_ops;        /* plane ops at the interval start */
    int64_t         pm_last_ns;     /* the interval start */
    bool            pm_on;          /* PME */
    uint8_t         pm_gen;         /* PMGN */
    uint16_t        pm_smt;         /* SMT of the last start, minutes */
    uint32_t        pm_count;       /* PMC */
    uint64_t        pm_samples;     /* the samples in pm_sum_uw */
    uint64_t        pm_sum_uw;
    uint64_t        pm_max_uw;
    uint64_t        pm_max_ts;      /* MIPWRT */
    uint64_t        pm_stop_ts;     /* SMTS */
    /*
     * Thermal throttle (femu-thermal.c). The policy runs under the BQL;
     * the media layer reads only throttle_pct_now, atomically.
     */
    bool            plane_reads;    /* bbssd, CSD: independent plane reads */
    uint32_t        impr_max_planes; /* IMPR max concurrent read planes */
    bool            impr_same_pgtype; /* IMPR same-page-type constraint */
    uint32_t        die_icc_max_ma; /* per-die peak current limit (mA) */
    uint32_t        plane_read_ma;  /* current draw per plane read (mA) */
    char           *inline_compress; /* inline compression: off|fixed|lz4 */
    uint32_t        compress_ratio_pct; /* fixed ratio percent (10..100) */
    bool            inline_dedup;   /* inline content-hash deduplication */
    bool            throttle;
    uint32_t        throttle_light_pct;
    uint32_t        throttle_heavy_pct;
    uint16_t        hot_k;          /* autonomous protection; 0 = off */
    uint32_t        throttle_pct_now; /* max of the two below */
    uint32_t        thermal_pct;
    uint32_t        ps_pct;         /* the power state's cap */
    /* power states (femu-power.c) */
    bool            power_states;
    /* sanitize in the background, and its extra actions */
    uint32_t        sanitize_ms;
    bool            sanitize_ops;
    QEMUTimer       *san_timer;
    /*
     * ready_ms and recovery_ms: CSTS.RDY comes this long after CC.EN, the
     * longer recovery time on the first start after a power cut. While
     * starting is set the admin queue holds its doorbells and runs nothing.
     */
    uint32_t        ready_ms;
    uint32_t        recovery_ms;
    QEMUTimer       *ready_timer;
    bool            starting;
    bool            recovery_pending;
    /*
     * The shutdown the host asked for, apart from CC.SHN: the host may
     * clear SHN, and SHST still reports the shutdown until a reset or the
     * next enable.
     */
    uint8_t         shut;           /* FEMU_SHUT_* */
    uint32_t        shutdown_ms;    /* SHST 01b this long, then 10b */
    QEMUTimer       *shut_timer;
    /*
     * durable_at_done: SHST 10b also waits for the last pending program,
     * on the host clock (durable_timer); shut_wait holds the timers that
     * have not fired: bit 0 shut_timer, bit 1 durable_timer.
     */
    QEMUTimer       *durable_timer;
    uint8_t         shut_wait;
    /*
     * durable_at_done: a cache disable (Set Features 06h, WCE 0) completes
     * at vwc_end, when the programs it wrote back have ended. Until then
     * its identity is held and the admin queue fetches nothing more.
     */
    bool            vwc_held;
    NvmeAerHold     vwc_hold;
    int64_t         vwc_end;
    QEMUTimer       *vwc_timer;
    QemuMutex       ps_lock;
    uint8_t         ps_cur;
    uint8_t         ps_op;          /* the last operational state */
    int64_t         ps_entered;     /* when ps_cur began */
    int64_t         ps_ready_at;    /* a wake from PS3 ends */
    int64_t         ps_last_io;     /* fetch of the last I/O command */
    int64_t         ps_busy_until;  /* end of the work booked so far */
    bool            apste;
    uint64_t        apst[32];       /* by physical state */
    /*
     * Power Limit (feature 23h): the prohibited states are always the
     * first pl_drop ones. Written under the BQL and ps_lock.
     */
    bool            power_limit;
    bool            ns_wp;          /* Namespace Write Protection */
    /* plm=on: one NVM Set, NVMSETID 1, in Endurance Group 1 */
    bool            plm;
    FemuPlm         plm_st;
    bool            sanitize_ns;    /* Sanitize Namespace (8Ch) */
    /* shared_ftl=on: the bbssd namespaces share the FTL of namespace 1 */
    bool            shared_ftl;
    bool            shared_nand_bus;
    struct NandMedia *nand_bus;
    uint32_t        ns_channel_groups;
    int32_t         configured_nchs;
    int32_t         configured_luns;
    uint32_t        san_ns_target;  /* NSID being sanitized; 0 = none */
    uint64_t        sanns_genctr;   /* GENCTR of log 7Fh */
    int64_t         san_ns_start_ms;
    uint8_t         pl_drop;
    uint32_t        pl_cur;         /* CDW13 as set: PLS, PLV */
    uint32_t        pl_saved;
    uint64_t        apst_base[32];  /* the table when the limit came */
    uint16_t        hctm_tmt1;      /* feature 10h, 0 = that level off */
    uint16_t        hctm_tmt2;
    uint8_t         hctm_level;     /* 0 none, 1 light, 2 heavy (HCTM) */
    bool            auto_hot;       /* autonomous protection active */
    uint8_t         throttle_level; /* the level the actuator runs */
    int64_t         hctm_since_ns;  /* virtual clock: start of hctm_level */
    uint32_t        hctm_count[2];  /* SMART 216, 220 */
    uint64_t        hctm_ms[2];     /* SMART 224, 228, in milliseconds */
    uint64_t        hctm_rem_ns[2]; /* time below one millisecond */
    uint8_t         ocp_throttle_events;    /* OCP C0h byte 96 */
    bool            temp_cond_prev; /* condition seen with events enabled */
    uint32_t        spare_lines;    /* lines held back as spare blocks */
    /*
     * With blk_pe_limit: go read-only when a worn-out block has no
     * replacement, as a real drive does; off keeps it in service.
     */
    bool            eol_read_only;
    /* writes take page credits before they change anything (eol_read_only) */
    bool            eol_admit;
    /*
     * SMART critical warning bits whose condition the FTL thread saw begin
     * and the main loop has not yet raised as an event; set atomically.
     */
    uint32_t        health_pending;
    uint64_t        gc_seed; /* seed for the GC policies that sample victims */
    /* preconditioning at realize; precon_fill_pct 0 is off */
    uint8_t         precon_fill_pct;
    uint32_t        precon_overwrite_pct;
    char           *precon_fill_pattern;
    char           *precon_pattern;
    uint32_t        precon_hot_pct;
    uint32_t        precon_hot_write_pct;
    uint64_t        precon_seed;
    uint64_t        config_generation; /* provenance epoch; 1 at realize */
    bool            persist_ftl_loaded; /* realize loaded a saved FTL */
    bool            persist_file_loaded; /* realize loaded a persist_file */
    uint32_t        op_pcent; /* bbssd over-provisioning percent (0 = use devsz_mb) */
    bool            debug_ftl; /* check bbssd FTL invariants on the GC path */
    uint32_t        err_read_unc_ppm;  /* uncorrectable reads per million; 0 = off */
    uint32_t        err_write_fail_ppm; /* write faults per million; 0 = off */

    /* Host-configured block I/O admission, shared by all pollers. */
    struct FemuRate *rate;
    uint32_t        rw_mbps_limit;
    uint32_t        controller_iops_limit;
    uint32_t        controller_mbps_limit;
    bool            rate_per_ns;
    uint32_t        rw_iops_limit;
    uint32_t        write_mbps_limit;
    uint32_t        write_iops_limit;

    /*
     * Optional host-link and controller-CPU models, both off by default. The
     * link is one physical resource, so transfers serialize through a
     * next-available time per direction; the firmware core does the same for a
     * fixed per-command cost.
     */
    bool            pcie_enabled;
    uint32_t        pcie_bandwidth_mbps;
    uint32_t        pcie_fabric;
    uint32_t        pcie_fabric_mbps;
    uint32_t        fabric_mtu_bytes;
    uint32_t        fabric_hdr_bytes;
    bool            fabric_cmd_framing;
    uint32_t        fabric_dpu_cores;
    uint64_t        fabric_dpu_page_ns;
    FemuFabric      *fabric;
    uint32_t        pcie_prop_delay_ns;
    bool            pcie_write_first;   /* a write books the link before media */
    uint64_t        pcie_tx_next_avail_time QEMU_ALIGNED(64);
    uint64_t        pcie_rx_next_avail_time;
    QemuSpin        pcie_lock;
    uint64_t        fw_cpu_ns;
    /* per-opcode firmware time; 0 takes fw_cpu_ns */
    uint64_t        fw_read_ns;
    uint64_t        fw_write_ns;
    uint64_t        fw_other_ns;
    char            *fw_stage;
    uint8_t         fw_stage_mode;
    uint64_t        fw_submit_ns;
    uint64_t        fw_complete_ns;
    uint64_t        fw_page_ns;
    uint64_t        fw_desc_ns;
    uint64_t        fw_range_ns;
    char            *fw_gc_mode;
    bool            fw_gc_shared;
    uint32_t        fw_cores;       /* firmware cores, each serial */
    bool            fw_enabled;     /* any firmware time is charged */
    uint64_t        *fw_core_avail; /* min-heap above four cores */
    QemuSpin        fw_cpu_lock QEMU_ALIGNED(64);
    /* Shared controller buffer port, independent of host DRAM speed. */
    uint32_t        dram_mbps;
    uint32_t        dram_banks;
    uint32_t        dram_row_bytes;
    uint32_t        dram_trp_ns;
    uint32_t        dram_trcd_ns;
    uint32_t        dram_tcl_ns;
    FemuDramModel   dram_model;
    uint64_t        dram_next_avail_time QEMU_ALIGNED(64);
    QemuSpin        dram_lock;
    char            *policy_plugin;
    char            *policy_plugin_arg;
    struct FemuPluginInstance *policy_plugin_inst;
    /* inline encryption engine (crypto_mbps): isolated from dram_lock */
    uint32_t        crypto_mbps QEMU_ALIGNED(64);
    uint64_t        crypto_next_avail_time;
    QemuSpin        crypto_lock;
    char            *namespace_sizes; /* per-NS sizes "8G,4G"; NULL = equal split */
    /* per-NS modes "znssd,bbssd"; NULL = all femu_mode */
    char            *namespace_modes;
    /* per-NS FDP placement handle lists "0:1,2"; NULL = every handle */
    char            *namespace_phls;
    OcCtrlParams    oc_params;
    CsdCtrlParams   csd_params;
    char            *kv_timing;       /* KV: "media" (NULL) or "model" */
    char            *kv_model_coeffs; /* KV: model coefficients; NULL = default */
    char            *kv_index;        /* KV: "hash" (NULL) or "lsm" */
    /* kv_index=lsm: memtable keys, level size ratio, levels pinned in DRAM */
    uint32_t        kv_lsm_memtable_keys;
    uint32_t        kv_lsm_size_ratio;
    bool            kv_lsm_paced;
    bool            kv_lsm_cache;
    bool            kv_lsm_bloom;
    bool            kv_lsm_admit;
    uint32_t        kv_lsm_pinned_levels;
    uint32_t        kv_gc_idle_ms;
    bool            kv_pack;          /* KV: values below a page share pages */
    uint32_t        kv_max_keys;      /* KV: key limit (MNK), 0 = automatic */

    Oc12Ctrl  *oc12_ctrl;
    OcChLock *chnl_locks;

    /*
     * Open-Channel NAND times, indexed by page type, copied from the
     * flash_type table at init. Vendor admin command 0xEE rewrites them.
     */
    int64_t oc_pg_rd_lat[MAX_FLASH_TYPE];
    int64_t oc_pg_wr_lat[MAX_FLASH_TYPE];
    int64_t oc_blk_er_lat;
    int64_t oc_chnl_pg_xfer_lat;

    BbCtrlParams bb_params;

    struct ssd      *ssd;
    SsdDramBackend  *mbe;
    int             completed;

    char            devname[64];
    struct rte_ring **to_ftl;
    struct rte_ring **to_poller;
    FemuCplQueue    **pq;
    /* pin level in bit 0, or MSI vectors held back by INTMS */
    uint32_t        irq_status;
    /* per poller: completions waiting for space in their completion queue */
    NvmeCplBacklog *cpl_backlog;
    unsigned long   *ic_held;     /* held vectors grouped by owner poller */
    uint32_t        ic_words;     /* bitmap words per poller */
    bool            poller_on;

    FemuPollerCtr   *poller_ctr;   /* per-poller I/O accounting (1-based) */
    bool            cq_teardown;   /* a reset frees every CQ: no interrupts */
    bool            io_stages;     /* time each I/O command by stage */
    bool            io_causes;     /* name what slow commands waited for */
    bool            io_causes_detail; /* record per-op FemuDependency ring */
    FemuDepRing     dep_ring;
    QemuSpin        dep_ring_lock;
    uint64_t        next_issue_seq;
    FemuStageSet    *stage_sets;   /* per-poller stage times (1-based) */
    /*
     * stage_ns=on: for each poller, a set per namespace (NSID 1 to
     * FEMU_STAGE_NS) and class (read, write); see nvme_stage_ns_set()
     */
    bool            stage_ns;
    FemuStageSet    *stage_ns_sets;
    /* what query-femu-stages reset=true cleared, for query-stats */
    FemuStageSet    *stage_cleared;
    /*
     * query-stats: each resume adds one to stats_epoch, as the FTL may
     * have changed while paused. The rest is the FTL thread's own: when
     * it last published, and the epoch that publish covered.
     */
    uint32_t        stats_epoch;
    uint32_t        stats_epoch_seen;
    bool            stats_dirty;
    uint32_t        stats_passes;
    int64_t         stats_pub_ns;
    uint64_t        stats_pub_count;
    bool            print_log;

    uint8_t         multipoller_enabled;
    uint32_t        parallel_read_kib;
    uint32_t        grant_bytes; /* QOM, sampled once per SQ grant */
    bool            adaptive_batch;
    bool            idle_backoff;
    bool            sparse_maps;
    bool            backend_reserve;
    struct HostMemoryBackend *hostmem;
    bool            numa_local_memory;
    int32_t         io_numa_node;
    unsigned        *io_cpus;
    unsigned        nr_io_cpus;
    uint32_t        poller_ratio;  /* queues per poller; nr_pollers = ceil(N/ratio) */
    uint32_t        nr_pollers;
    bool            hiops_inline;  /* NoSSD: complete I/O inline in the SQ sweep */
    bool            hiops_rawmap;  /* cache guest-RAM GPA->HVA for copy */
    bool            hiops_dsa;     /* async Intel DSA read-copy offload */
    uint32_t        dsa_min_copy;  /* min read bytes for DSA offload (0=all) */
    struct DsaCopyCtx **dsa_ctx;   /* [1..nr_pollers] per-poller DSA contexts */
    uint64_t        slow_path_mask;
    bool            fast_skip_clock_cfg;
    bool            fast_batch_clock_cfg;
    bool            fast_nossd_cfg;
    bool            fast_ssd_cfg;
    bool            fast_cpl_cfg;
    int             hiops_nram;
    uint64_t        mdts_max_bytes;
    struct HiopsRamEnt {
        uint64_t gpa_base;
        uint64_t size;
        uint8_t *hva_base;
    } hiops_ram[32];               /* guest-RAM sections cached at start */
    MemoryListener  hiops_mem_listener;
    bool            hiops_listener_registered;
    bool            hiops_ram_dirty;

    /*
     * Poller quiesce handshake. A poller sets poller_in_sweep[idx].active (with
     * a barrier) before touching queue / dbbuf shadow memory and false after.
     * nvme_clear_ctrl() clears dataplane_started, then waits until every
     * in_sweep flag is false before freeing queues / unmapping the dbbuf
     * regions, so a poller can never write a freed eventidx_addr_hva
     * (use-after-free segfault on guest reboot / controller reset). 1-based
     * poller indices; NULL until pollers init.
     */
    FemuSweep       *poller_in_sweep;
    /*
     * The same handshake for the FTL thread: it publishes this while it holds
     * a request, so a caller that has cleared dataplane_started can wait until
     * the thread is between requests and touching nothing.
     */
    bool            ftl_in_sweep;
    /*
     * A query-femu request waiting for the FTL thread, which takes it between
     * two requests. Posted and taken back with atomic exchanges.
     */
    struct FemuQueryReq *query_req;
    /* qtest only: ms query-femu waits after the copy before it replies */
    uint32_t        test_query_delay_ms;
    /* qtest only (x-ftl-hold): the FTL thread takes no request while set */
    uint32_t        test_ftl_hold;
    uint32_t        test_fetch_hold;    /* pollers take no SQE */
    /*
     * Admission freeze: pollers take no SQE while adm_freeze is nonzero,
     * and each stores the value it saw in adm_freeze_ack[poller].val at the
     * end of a sweep. A drain waits on the acks, then on the to_ftl rings.
     */
    uint32_t        adm_freeze;
    uint32_t        adm_freeze_seq;
    FemuPollerAck   *adm_freeze_ack;
    /*
     * x-ftl-hold handshake: each change of test_ftl_hold takes a new
     * test_ftl_hold_req, and the FTL stores the last one it took in
     * test_ftl_hold_seen, before it decides with the hold it read after it.
     */
    uint32_t        test_ftl_hold_req;
    uint32_t        test_ftl_hold_seen;
    uint64_t        test_probe_lpn;     /* x-ftl-probe: the LPN to read */
    /*
     * qtest only (x-cpl-hold): 1, the pollers leave the requests the FTL
     * returned in their ring; 2, they leave them in pq. Backlogs post.
     * 3: the last poller skips the fence check at the start of its pass,
     * as if the fence came just after it; it never acks the fence.
     */
    uint32_t        test_cpl_hold;
    /* qtest only: slots of each request ring before the first enable */
    uint32_t        test_ring_slots;
    /*
     * wrr=on: weighted round robin with an urgent class (CC.AMS 001b).
     * The one poller owns the credits (high, medium, low) and the last-winner
     * cursor of each class; admin_busy holds off I/O grants while the
     * admin queue runs.
     */
    bool            wrr;
    uint16_t        wrr_credit[4];
    uint32_t        wrr_cursor[4];
    int             admin_busy;
    /* qtest only (x-stage-hold-ms): ms a poller waits inside a stage update */
    uint32_t        test_stage_hold_ms;
    uint32_t        test_cmt_slots; /* qtest: CMT slots instead of the MiB size */
    uint32_t        test_precon_break; /* qtest: plan skips background GC */
    bool            test_tp_hold;   /* qtest: publish no pending TP */
    uint32_t        test_gc_hold_us; /* qtest: host stall before a GC read */
    uint32_t        test_gc_pass_off; /* qtest: open no GC pass (control) */
    bool            tier_idle;      /* the FTL thread runs idle folds */
    bool            tier_upkeep;    /* the FTL thread runs owed pool folds */
    bool            gc_idle;        /* the FTL thread collects when idle */
    bool            buffer_bg;      /* the FTL thread writes back when idle */
    bool            oneshot_idle;   /* the FTL thread seals aged wordlines */
    /* qtest only: the next pSLC fold stops after this many pages, once */
    uint32_t        test_tier_fold_stop;
    uint32_t        test_place_fail;    /* qtest: the next N placements fail */
    uint32_t        test_place_skip;    /* qtest: placements before those */
    uint32_t        test_persist_schema; /* qtest: 1 saves FTL schema 1 */
    /* qtest only: ms Report Zones holds the zone lock before it reports */
    uint32_t        test_zone_lock_hold_ms;
    /* qtest only: ms a ZNS write waits between admission and its copy */
    uint32_t        test_zone_write_hold_ms;
    /* qtest only: Zone Management Send commands waiting for writes */
    uint32_t        test_zone_draining;
    /*
     * qtest only: a Changed Zone List read releases a held write after its
     * snapshot, then waits up to this many ms for a new change
     */
    uint32_t        test_zone_log_hold_ms;
    /* qtest only: such reads that saw the change */
    uint32_t        test_zone_log_changes;
    /* qtest only: ms a zone report waits before its transfer */
    uint32_t        test_zone_report_hold_ms;
    /* qtest only: threads asleep in a zone hold, for a test to wait on */
    uint32_t        test_zone_held;
    /*
     * qtest only: while test_copy_hold is set, a write stops between the two
     * halves of its data copy, with test_copy_held set while it waits
     */
    uint32_t        test_copy_hold;
    uint32_t        test_copy_held;
    /*
     * Asks the poller threads to leave their loop. They run until the device
     * goes away, so without this the join in teardown never returns.
     */
    bool            poller_stopping;

    /* Nand Flash Type: SLC/MLC/TLC/QLC/PLC */
    uint8_t         flash_type;

    /*
     * A femu-cxl-ssd whose backend and FTL namespace 1 shares. @cxl_media is
     * set while the medium serves requests; @cxl_done then points at the
     * last invalidation batch it applied, which completions wait for. Both
     * are cleared if the medium goes away first.
     */
    DeviceState     *cxl_dev;
    struct FemuCxlMedia *cxl_media;
    const uint64_t  *cxl_done;
    struct ssd      *cxl_ssd;
} FemuCtrl;


#endif /* FEMU_CTRL_H */
