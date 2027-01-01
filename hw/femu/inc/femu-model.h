/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Tier-1 public model types shared by FEMU storage engines and runners.
 * Standard C headers only: no QEMU or GLib headers may be included here.
 */

#ifndef FEMU_INC_MODEL_H
#define FEMU_INC_MODEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Wait categories in tie-break priority order: an earlier cause wins ties
 * and contested sub-intervals along a critical chain.
 */
enum {
    FEMU_WAIT_ERASE = 0,
    FEMU_WAIT_GC,
    FEMU_WAIT_HOST_PROG,
    FEMU_WAIT_HOST_READ,
    FEMU_WAIT_OTHER,
    FEMU_WAIT_ECC,
    FEMU_WAIT_BUFFER,
    FEMU_WAIT_MAP,
    FEMU_WAIT_RETRY,
    FEMU_WAIT_NCAT,
};

/*
 * Explicit operation identity and simulated arrival time passed into core
 * storage models. Core models never read a host wall clock directly.
 */
typedef struct FemuIssue {
    uint64_t id;
    uint64_t arrival_ns;
    uint64_t sequence;
    uint32_t domain_id;
    uint32_t flags;
} FemuIssue;

typedef enum FemuDepMode {
    FEMU_DEP_OFF = 0,
    FEMU_DEP_AGGREGATE = 1,
    FEMU_DEP_DETAILED = 2,
} FemuDepMode;

enum {
    FEMU_DEP_F_CRITICAL = 1u << 0,
    FEMU_DEP_F_OVERLAP  = 1u << 1,
};

typedef struct FemuDependency {
    uint64_t event_id;
    uint64_t operation_id;
    uint64_t predecessor_id;
    uint64_t begin_ns;
    uint64_t end_ns;
    uint32_t resource_id;
    uint16_t reason;
    uint16_t flags;
} FemuDependency;

/*
 * Per-operation wait attribution:
 *  - ns[]: critical-path waits on the branch that determined completion
 *  - overlap_ns[]: waits on parallel branches hidden under the critical path
 *  - model_ns: total modeled service + wait latency of the operation
 *  - residual_ns: intrinsic service or unattributed time
 *                 (model_ns == sum(ns[]) + residual_ns)
 */
typedef struct FemuWaitParts {
    uint64_t ns[FEMU_WAIT_NCAT];
    uint64_t overlap_ns[FEMU_WAIT_NCAT];
    uint64_t model_ns;
    uint64_t residual_ns;
} FemuWaitParts;

/*
 * Directed causal span in an operation's execution graph. parent_idx names
 * the immediate predecessor span in [0, nspans), or -1 for a root span.
 * reason < FEMU_WAIT_NCAT marks a resource wait; reason == FEMU_WAIT_NCAT
 * marks intrinsic array or DRAM service time.
 */
typedef struct FemuCausalSpan {
    int32_t  parent_idx;
    uint16_t reason;
    uint16_t pad;
    uint32_t resource_id;
    uint64_t predecessor_id;
    uint64_t begin_ns;
    uint64_t end_ns;
} FemuCausalSpan;

typedef struct FemuCausalSummary {
    uint64_t total_ns;
    uint64_t critical_ns[FEMU_WAIT_NCAT];
    uint64_t overlap_ns[FEMU_WAIT_NCAT];
    uint64_t residual_ns;
    uint32_t primary_reason;
    uint32_t critical_edges;
} FemuCausalSummary;

typedef struct FemuDepRing {
    FemuDependency *entries;
    uint32_t capacity;
    uint32_t head;
    uint32_t count;
    uint64_t next_event_id;
} FemuDepRing;

bool femu_dep_ring_init(FemuDepRing *ring, uint32_t capacity);
void femu_dep_ring_free(FemuDepRing *ring);
void femu_dep_ring_reset(FemuDepRing *ring);
uint64_t femu_dep_ring_push(FemuDepRing *ring, const FemuDependency *dep);
size_t femu_dep_ring_snapshot(const FemuDepRing *ring, FemuDependency *out,
                              size_t max_out);

void femu_wait_parts_branch(uint64_t *maxlat, FemuWaitParts *best,
                            uint64_t lat, const FemuWaitParts *parts);
void femu_wait_parts_finalize(FemuWaitParts *parts, uint64_t model_ns,
                              const FemuIssue *issue, FemuDepMode mode,
                              FemuDepRing *ring);

bool femu_causal_solve(const FemuIssue *issue, uint64_t done_ns,
                       const FemuCausalSpan *spans, size_t nspans,
                       uint64_t floor_ns, FemuDepMode mode,
                       FemuDepRing *ring, FemuCausalSummary *out);

/*
 * Time-weighted queue depth accumulator (O(1), allocation-free).
 * Accumulates area = integral(depth(t) dt) in 128-bit nanosecond-items so
 * multi-day high-QD runs cannot overflow.
 */
typedef struct FemuQueueProbe {
    uint64_t area_lo;
    uint64_t area_hi;
    uint64_t start_ns;
    uint64_t last_ns;
    uint64_t arrivals;
    uint64_t departures;
    uint32_t depth;
    uint32_t peak_depth;
    bool     started;
} FemuQueueProbe;

void femu_qprobe_init(FemuQueueProbe *p);
void femu_qprobe_reset(FemuQueueProbe *p, uint64_t now_ns);
void femu_qprobe_enter(FemuQueueProbe *p, uint64_t now_ns, uint32_t n);
void femu_qprobe_leave(FemuQueueProbe *p, uint64_t now_ns, uint32_t n);
uint64_t femu_qprobe_mean_milli(const FemuQueueProbe *p, uint64_t now_ns);

#ifndef FEMU_NVME_RECLAIM_UNIT_DEFINED
#define FEMU_NVME_RECLAIM_UNIT_DEFINED
typedef struct NvmeReclaimUnit {
    uint64_t ruamw;
} NvmeReclaimUnit;
#endif

typedef enum FemuPayloadMode {
    FEMU_PAYLOAD_BYTES = 0,
    FEMU_PAYLOAD_METADATA_ONLY = 1,
} FemuPayloadMode;

/*
 * Immutable configuration snapshot for a standalone or embedded BBSSD / FDP
 * storage model engine (struct ssd / FemuBlockEngine).
 */
typedef struct FemuBlockConfig {
    uint64_t devsz_mb;
    uint32_t lba_bytes;
    int32_t  secsz;
    int32_t  secs_per_pg;
    int32_t  pgs_per_blk;
    int32_t  blks_per_pl;
    int32_t  pls_per_lun;
    int32_t  luns_per_ch;
    int32_t  nchs;
    int32_t  pg_rd_lat;
    int32_t  pg_wr_lat;
    int32_t  blk_er_lat;
    int32_t  ch_xfer_lat;
    int32_t  cmd_addr_lat;
    int32_t  pg_xfer_lat;
    int32_t  status_lat;
    int32_t  gc_thres_pcent;
    int32_t  gc_thres_pcent_high;
    int32_t  buffer_size;
    int32_t  buffer_thres_pcent;
    int32_t  iu_pages;
    int32_t  l2p_dram_ns;
    int32_t  dram_hit_ns;
    int32_t  fw_gc_page_ns;
    int32_t  trim_lat_ns;
    uint32_t mapping_cache_mb;
    uint32_t read_cache_mb;
    uint32_t op_pcent;
    uint64_t gc_seed;
    bool     enable_gc_delay;
    bool     gc_erase_order;
    bool     sparse_maps;
    bool     shared_data_cache;
    bool     fdp_enabled;
    uint16_t fdp_nrg;
    uint16_t fdp_nruhs;
    int32_t  fdp_lines_per_ru;
    char     gc_policy[32];
    char     mapping_scheme[32];
    /* Phase 1-3 physics parity knobs (0 / false preserves legacy default) */
    uint8_t  prog_mode;          /* 0=page, 2=oneshot-buffered, 3=latched */
    uint8_t  preempt_policy;     /* 0=legacy, 1=host, 2=sq-priority */
    bool     onfi_bus_guards;
    int32_t  cell_pages;         /* bits/cell for one-shot grouping (1..5) */
    uint64_t oneshot_prog_ns;
    uint64_t oneshot_latch_ns;
    uint32_t dram_banks;         /* 0=off, pow2 1..64 */
    uint32_t dram_row_bytes;     /* default 4096 when dram_banks > 0 */
    uint32_t dram_trp_ns;
    uint32_t dram_trcd_ns;
    uint32_t dram_tcl_ns;
    uint32_t dram_mbps;
    uint32_t fw_cores;           /* 0=off, 1..64 causal FW cores */
    uint32_t fw_submit_ns;
    uint32_t fw_complete_ns;
    const char *policy_plugin;
    const char *policy_plugin_arg;
    FemuPayloadMode payload_mode;
    FemuDepMode     dep_mode;
    uint64_t fdp_runs; /* requested bytes, zero uses fdp_lines_per_ru */
    uint32_t fdp_nru;  /* optional cap per reclaim group */
} FemuBlockConfig;

typedef enum FtlOp {
    FTL_OP_READ = 0,
    FTL_OP_WRITE = 1,
    FTL_OP_WRITE_ZEROES = 2,
    FTL_OP_COMPARE = 3,
} FtlOp;

enum {
    FTL_IO_F_FUA = 1u << 0,
    /* Without a placement directive, let the controller choose a group. */
    FTL_IO_F_NO_PLACEMENT = 1u << 1,
    /* Missing write data invalidates byte snapshots and comparisons. */
    FTL_IO_F_TIMING_ONLY = 1u << 2,
};

/*
 * NVMe placement identifiers carry the group in the high RGIF bits.
 * Callers validate that at least one handle bit remains.
 */
static inline unsigned femu_fdp_rgif(uint32_t groups)
{
    unsigned bits = 0;

    for (uint32_t top = groups ? groups - 1 : 0; top; top >>= 1) {
        bits++;
    }
    return bits;
}

static inline uint16_t femu_fdp_pid_group(uint16_t pid, unsigned rgif)
{
    return (uint32_t)pid >> (16 - rgif);
}

static inline uint16_t femu_fdp_pid_handle(uint16_t pid, unsigned rgif)
{
    return pid & ((1U << (16 - rgif)) - 1);
}

static inline uint16_t femu_fdp_pid(uint16_t group, uint16_t handle,
                                    unsigned rgif)
{
    return ((uint32_t)group << (16 - rgif)) | handle;
}

typedef struct FtlIo {
    FtlOp       op;
    uint32_t    nsid;
    uint64_t    slba;
    uint32_t    nlb;
    uint16_t    placement_id;
    uint16_t    pad;
    uint32_t    flags;
    const void *write_buf;
    /* NULL requests timing only. A byte read requires complete payloads. */
    void       *read_buf;
} FtlIo;

/* Decode host-endian NVMe command words for standalone transports. */
static inline void femu_model_write_flags(FtlIo *io, uint32_t cdw12,
                                          uint32_t cdw13)
{
    if (cdw12 & (1U << 30)) {
        io->flags |= FTL_IO_F_FUA;
    }
    if (((cdw12 >> 20) & 0xfU) == 2U) {
        io->placement_id = cdw13 >> 16;
    } else {
        io->flags |= FTL_IO_F_NO_PLACEMENT;
    }
}

typedef struct FtlDiscardRange {
    uint64_t slba;
    uint32_t nlb;
    uint32_t attr;
} FtlDiscardRange;

enum {
    FEMU_MODEL_OK = 0x0000,
    FEMU_MODEL_ERR_INVALID = 0x0002,
    FEMU_MODEL_ERR_LBA_RANGE = 0x0080,
    FEMU_MODEL_ERR_CAP_EXCEEDED = 0x0081,
    FEMU_MODEL_ERR_COMPARE_MISCOMPARE = 0x0285,
    FEMU_MODEL_ERR_UNSUPPORTED = 0x000b,
};

typedef struct FtlResult {
    uint16_t      status;
    uint16_t      pad[3];
    uint64_t      visible_ns;
    uint64_t      completion_ns;
    uint64_t      durable_ns;
    uint64_t      latency_ns;
    FemuWaitParts causes;
    bool          causes_valid;
} FtlResult;

typedef struct FtlEngineStats {
    uint64_t host_write_pages;
    uint64_t nand_write_pages;
    uint64_t gc_write_pages;
    uint64_t bus_write_pages;
    uint64_t total_erases;
    uint64_t victim_digest;
    uint64_t oneshot_groups;
    uint64_t oneshot_seals;
    uint64_t oneshot_cut_lost;
    uint32_t oneshot_pending;
    uint64_t dram_row_hits;
    uint64_t dram_row_conflicts;
    uint64_t plugin_victim_calls;
    uint64_t plugin_classify_calls;
    uint64_t plugin_vendor_calls;
    uint32_t erase_min;
    uint32_t erase_max;
    uint32_t waf_x1000;
    uint32_t waf_bus_x1000;
    uint32_t free_lines;
    uint32_t full_lines;
    uint32_t victim_lines;
    char     physical_digest[65];
} FtlEngineStats;

typedef struct ssd FemuBlockEngine;

void femu_block_config_default(FemuBlockConfig *cfg);
/*
 * Resolve CXL FTL capacity, including forced GC reserve. Zero blocks selects
 * automatic sizing. On success only blks_per_pl may change.
 */
bool femu_block_config_cxl_geometry(FemuBlockConfig *cfg, char **err_out);
FemuBlockEngine *ftl_engine_create(const FemuBlockConfig *cfg, char **err_out);
void ftl_engine_destroy(FemuBlockEngine *eng);
/*
 * One logical namespace per engine. On a late write failure, accepted
 * pages retain their new data and mapping. A timing-only write without
 * bytes disables byte reads, comparisons and saves until a fresh load.
 */
FtlResult ftl_submit(FemuBlockEngine *eng, const FemuIssue *issue,
                     const FtlIo *io);
FtlResult ftl_discard(FemuBlockEngine *eng, const FemuIssue *issue,
                      uint32_t nsid, const FtlDiscardRange *ranges,
                      uint32_t nr_ranges);
/*
 * Drain buffered writes and partial program groups. Completion includes
 * outstanding write and trim service across all dies of this engine.
 */
FtlResult ftl_flush(FemuBlockEngine *eng, const FemuIssue *issue,
                    uint32_t nsid);
void ftl_advance(FemuBlockEngine *eng, uint64_t model_ns);
/*
 * Cut at a command boundary. Restore buffered preimages, then unmap and
 * zero any remaining unconfirmed one-shot pages. This engine has one
 * group per engine and does not reconstruct in-flight device events.
 */
bool ftl_power_cut(FemuBlockEngine *eng, uint64_t cut_ns);
void ftl_engine_mapping_digest(FemuBlockEngine *eng, uint32_t nsid,
                               char out[65]);
void ftl_engine_stats(FemuBlockEngine *eng, FtlEngineStats *out);
bool ftl_engine_check_invariants(FemuBlockEngine *eng, char **err_out);
/*
 * Standalone checkpoints require a quiescent non-FDP engine and matching
 * native layout, geometry, policy and payload mode. Save drains buffered
 * writes and replaces the destination with a private file by rename.
 * The .lock suffix is reserved. Linux saves take an exclusive FILE.lock
 * before draining and release it after directory sync. Keep FILE.lock in
 * place between saves. This lock covers publication only, not a replay.
 * POSIX saves require an absent destination or a regular file, reject
 * final symlinks, and sync the file before rename and the parent afterwards.
 * An error syncing the directory leaves the new image visible, with crash
 * durability uncertain. Windows saves retain rename-only publication.
 * Load requires an immutable regular file for the duration of the call.
 * Rejected inputs leave the engine unchanged. Legacy save writes v1.
 * Load accepts v1 or v2. Checked save and load require v2, with SHA-256
 * over the native body and an identity derived from FemuBlockConfig.
 * This detects corruption only. Use trusted checkpoints and plugins.
 */
bool ftl_engine_save(FemuBlockEngine *eng, const char *path, char **err_out);
bool ftl_engine_load(FemuBlockEngine *eng, const char *path, char **err_out);
bool ftl_engine_save_checked(FemuBlockEngine *eng, const char *path,
                             char **err_out);
bool ftl_engine_load_checked(FemuBlockEngine *eng, const char *path,
                             char **err_out);
bool ftl_engine_vendor_cmd(FemuBlockEngine *eng, const FemuIssue *issue,
                           uint8_t opcode, uint32_t nsid, uint32_t cdw10,
                           uint32_t cdw11, void *data, uint32_t data_len,
                           uint16_t *status_out, uint32_t *dw0_out,
                           uint64_t *lat_ns_out);

/*
 * Typed ZNS storage model engine configuration and entry points.
 */
typedef struct FemuZnsConfig {
    uint64_t devsz_mb;
    uint32_t lba_bytes;
    uint64_t zone_size_bytes;
    uint64_t zone_cap_bytes;
    uint8_t  num_ch;
    uint8_t  num_lun;
    uint8_t  num_plane;
    uint8_t  num_blk;
    uint8_t  flash_type;
    int64_t  pg_rd_lat_ns;
    int64_t  pg_wr_lat_ns;
    int64_t  blk_er_lat_ns;
    int64_t  cmd_addr_lat_ns;
    int64_t  pg_xfer_lat_ns;
    int64_t  status_lat_ns;
    bool     page_types;
    bool     async_reset;
    uint64_t reset_cmd_ns;
    bool     wear_level;
    bool     lun_contention;
    bool     cross_zone_read;
    bool     reset_by_fill;
    bool     rotate_planes;
    bool     wl_align;
    bool     pe_suspend;
    int64_t  tsusp_ns;
    uint8_t  chnls_per_zone; /* zero selects all channels */
    uint8_t  luns_per_zone;  /* zero selects all LUNs per channel */
    bool     zone_order_lun;
    uint32_t num_wc;         /* zero selects three caches */
} FemuZnsConfig;

typedef struct FemuZnsStats {
    uint64_t read_ops;
    uint64_t write_ops;
    uint64_t reset_ops;
    uint64_t async_resets;
    uint64_t wear_remaps;
    uint64_t read_pages, mapped_read_pages;
    uint64_t page_overruns;
    uint64_t padding_bytes;
    uint64_t blocks_erased;
    uint64_t implicit_pages;
    uint64_t explicit_pages;
    uint32_t erase_min;
    uint32_t erase_max;
    char     physical_digest[65];
} FemuZnsStats;

typedef enum ZftlOp {
    ZFTL_OP_READ = 0,
    ZFTL_OP_WRITE = 1,
    ZFTL_OP_APPEND = 2,
    ZFTL_OP_RESET_ZONE = 3,
    ZFTL_OP_RESET_ALL = 4,
} ZftlOp;

typedef struct ZftlIo {
    ZftlOp   op;  /* APPEND and RESET_ZONE require the zone start. */
    uint32_t nsid;
    uint64_t slba;
    uint32_t nlb;
    uint32_t flags;
} ZftlIo;

typedef struct ZftlResult {
    uint16_t status;
    uint16_t pad[3];
    uint64_t appended_slba;
    uint64_t completion_ns;
    uint64_t latency_ns;
} ZftlResult;

typedef struct FemuZnsEngine FemuZnsEngine;

void femu_zns_config_default(FemuZnsConfig *cfg);
FemuZnsEngine *zftl_engine_create(const FemuZnsConfig *cfg, char **err_out);
const FemuZnsConfig *zftl_engine_config(const FemuZnsEngine *eng);
void zftl_engine_destroy(FemuZnsEngine *eng);
ZftlResult zftl_submit(FemuZnsEngine *eng, const FemuIssue *issue,
                       const ZftlIo *io);
void zftl_engine_stats(const FemuZnsEngine *eng, FemuZnsStats *out);

#endif /* FEMU_INC_MODEL_H */
