/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * FEMU AI-Storage Benchmark Engine (femu-ai-bench):
 *  - Completion-driven 6-state object lifecycle machine
 *  - Deterministic SplitMix64 payload generator and CRC-32C verifier
 *  - Pluggable storage backends (POSIX/O_DIRECT, raw io_uring, NVMe FDP,
 *    NVMe ZNS, NVMe-KV 1.3, CXL-SSD mmap + BAR5 CCA, NVMe CSD)
 *  - Closed-loop LLM KV-cache and MoE expert offloading engines
 */

#ifndef FEMU_AI_BENCH_H
#define FEMU_AI_BENCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AI_OBJ_MAGIC       0x46414942u /* "FAIB" */
#define AI_OBJ_VERSION     1u
#define AI_HEADER_BYTES    64u
#define AI_MAX_TRIM_BATCH  256u
#define AI_LAT_SAMPLES_MAX 65536u

typedef enum AiObjKind {
    AI_OBJ_KV_SYS_PREFIX = 0,
    AI_OBJ_KV_SESSION    = 1,
    AI_OBJ_KV_DECODE     = 2,
    AI_OBJ_KV_SPEC       = 3,
    AI_OBJ_MOE_EXPERT    = 4,
} AiObjKind;

/*
 * Completion-driven storage slot/object lifecycle:
 *   ABSENT -> WRITE_IN_FLIGHT -> RESIDENT -> EVICTING ->
 *   TRIM_IN_FLIGHT -> REUSABLE -> WRITE_IN_FLIGHT
 */
typedef enum AiObjState {
    AI_STATE_ABSENT         = 0,
    AI_STATE_WRITE_IN_FLIGHT = 1,
    AI_STATE_RESIDENT       = 2,
    AI_STATE_EVICTING       = 3,
    AI_STATE_TRIM_IN_FLIGHT = 4,
    AI_STATE_REUSABLE       = 5,
} AiObjState;

typedef struct AiObjectHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t kind;
    uint64_t object_id;
    uint32_t generation;
    uint32_t layer_id;
    uint64_t logical_offset;
    uint32_t payload_length;
    uint32_t ruh_hint;
    uint64_t seed;
    uint32_t header_crc32c;
    uint32_t payload_crc32c;
    uint64_t reserved;
} AiObjectHeader;

typedef char AiHeaderSizeCheck[
    sizeof(AiObjectHeader) == AI_HEADER_BYTES ? 1 : -1];

typedef struct AiObjSlot {
    AiObjState state;
    uint32_t   active_readers;
    uint64_t   object_id;
    uint32_t   layer_id;
    uint32_t   generation;
    uint16_t   kind;
    uint16_t   ruh_tier;
    uint64_t   slot_idx;
    uint64_t   backend_loc;
    uint32_t   byte_len;
    uint32_t   zone_idx;
    uint64_t   seed;
    uint64_t   last_touch;
    bool       pinned;
} AiObjSlot;

typedef struct AiLifecycleStats {
    uint64_t transitions;
    uint64_t violations;
    uint64_t writes_started;
    uint64_t writes_completed;
    uint64_t reads_started;
    uint64_t reads_completed;
    uint64_t evictions_started;
    uint64_t trims_started;
    uint64_t trims_completed;
    uint64_t slots_reused;
    uint64_t crc_checks;
    uint64_t crc_failures;
    uint64_t slice_checks;
} AiLifecycleStats;

typedef enum AiBackendKind {
    AI_BACKEND_POSIX    = 0,
    AI_BACKEND_IO_URING = 1,
    AI_BACKEND_NVME_FDP = 2,
    AI_BACKEND_NVME_ZNS = 3,
    AI_BACKEND_NVME_KV  = 4,
    AI_BACKEND_CXL_MMAP = 5,
    AI_BACKEND_NVME_CSD = 6,
} AiBackendKind;

typedef struct AiBackendConfig {
    AiBackendKind kind;
    const char   *target_path;
    const char   *cca_dev_name;
    uint32_t      nsid;
    uint32_t      lba_bytes;
    uint32_t      chunk_bytes;
    uint32_t      capacity_slots;
    uint32_t      queue_depth;
    bool          use_o_direct;
    bool          bypass_cpu_cache;
    bool          use_cca_pin;
} AiBackendConfig;

typedef struct AiTrimRange {
    uint64_t slot_idx;
    uint64_t backend_loc;
    uint32_t byte_len;
    uint32_t zone_idx;
    uint64_t object_id;
    uint32_t layer_id;
    uint32_t generation;
} AiTrimRange;

typedef struct AiBackend AiBackend;

typedef struct AiBackendOps {
    const char *name;
    int  (*open)(AiBackend *b, const AiBackendConfig *cfg);
    void (*close)(AiBackend *b);
    int  (*put)(AiBackend *b, AiObjSlot *slot, const void *buf, size_t len);
    int  (*get)(AiBackend *b, const AiObjSlot *slot, void *buf, size_t len,
                size_t slice_off);
    int  (*trim_batch)(AiBackend *b, const AiTrimRange *ranges, size_t nr);
    int  (*pin_set)(AiBackend *b, AiObjSlot *slot, bool pin);
    int  (*sync)(AiBackend *b);
} AiBackendOps;

struct AiBackend {
    const AiBackendOps *ops;
    AiBackendConfig     cfg;
    int                 fd;
    void               *priv;
    uint64_t            bytes_written;
    uint64_t            bytes_read;
    uint64_t            bytes_trimmed;
    uint64_t            write_ops;
    uint64_t            read_ops;
    uint64_t            trim_ops;
    uint64_t            zone_resets;
    uint64_t            cca_pins;
    uint64_t            cca_invalidates;
    uint64_t            csd_execs;
};

typedef struct AiLatTracker {
    uint64_t samples[AI_LAT_SAMPLES_MAX];
    uint64_t count;
    uint64_t sum_ns;
    uint64_t max_ns;
} AiLatTracker;

typedef struct AiLatSummary {
    uint64_t count;
    double   mean_us;
    double   p50_us;
    double   p95_us;
    double   p99_us;
    double   p999_us;
    double   max_us;
} AiLatSummary;

typedef enum AiKvIdentity {
    AI_KV_PREFIX_CHAIN = 0,
    AI_KV_CONTENT_HASH = 1,
} AiKvIdentity;

typedef enum AiKvLayout {
    AI_KV_MONOLITHIC = 0,
    AI_KV_LAYERWISE  = 1,
} AiKvLayout;

typedef struct AiKvConfig {
    AiKvIdentity identity;
    AiKvLayout   layout;
    uint32_t     sessions;
    uint32_t     turns_per_session;
    uint32_t     layers;
    uint32_t     sys_chunks;
    uint32_t     turn_chunks;
    uint32_t     decode_chunks;
    uint32_t     spec_draft_chunks;
    uint32_t     spec_accept_chunks;
    uint32_t     chunk_bytes;
    uint32_t     capacity_slots;
    uint64_t     compute_per_turn_ns;
    uint64_t     seed;
} AiKvConfig;

typedef struct AiKvResult {
    uint64_t         Logical_writes;
    uint64_t         storage_hits;
    uint64_t         storage_misses;
    uint64_t         spec_rollbacks;
    uint64_t         evicted_objects;
    uint64_t         trimmed_objects;
    uint64_t         tier_writes[4];
    uint64_t         tier_trims[4];
    double           ttft_stall_total_ms;
    double           ttft_stall_mean_us;
    AiLatSummary     put_lat;
    AiLatSummary     get_lat;
    AiLifecycleStats lifecycle;
} AiKvResult;

typedef enum AiDramPolicy {
    AI_DRAM_INCLUSIVE = 0,
    AI_DRAM_EXCLUSIVE = 1,
} AiDramPolicy;

typedef struct AiMoeConfig {
    uint32_t     steps;
    uint32_t     tokens_per_step;
    uint32_t     layers;
    uint32_t     experts_per_layer;
    uint32_t     top_k;
    uint32_t     hbm_experts_per_layer;
    uint32_t     dram_experts_total;
    AiDramPolicy dram_policy;
    uint32_t     prefetch_window;
    uint32_t     expert_bytes;
    double       zipf_alpha;
    uint64_t     layer_compute_ns;
    uint64_t     dram_copy_ns;
    uint64_t     seed;
} AiMoeConfig;

typedef struct AiMoeResult {
    uint64_t         total_Selections;
    uint64_t         hbm_hits;
    uint64_t         dram_hits;
    uint64_t         ssd_fetches;
    uint64_t         dedup_hits;
    uint64_t         prefetches_issued;
    uint64_t         prefetches_timely;
    uint64_t         cca_pinned_experts;
    double           critical_stall_total_ms;
    double           critical_stall_per_step_us;
    double           end_to_end_step_mean_us;
    AiLatSummary     ssd_fetch_lat;
    AiLifecycleStats lifecycle;
} AiMoeResult;

/* Core CRC-32C, deterministic payload & lifecycle API (ai-core.c) */
uint64_t ai_now_ns(void);
uint64_t ai_splitmix64(uint64_t *state);
uint32_t ai_crc32c(uint32_t crc, const void *buf, size_t len);

int ai_payload_fill(void *buf, size_t total_len, uint16_t kind,
                    uint64_t object_id, uint32_t generation,
                    uint32_t layer_id, uint64_t logical_offset,
                    uint32_t ruh_hint, uint64_t seed);
int ai_payload_verify_full(const void *buf, size_t total_len,
                           uint64_t expect_obj_id, uint32_t expect_gen,
                           uint32_t expect_layer, uint64_t expect_offset,
                           AiLifecycleStats *stats);
int ai_payload_verify_slice(const void *slice_buf, size_t slice_len,
                            size_t slice_off, size_t total_len,
                            uint64_t object_id, uint32_t generation,
                            uint64_t logical_offset, uint64_t seed,
                            AiLifecycleStats *stats);

void ai_slot_init(AiObjSlot *slot, uint64_t slot_idx);
int ai_slot_begin_write(AiObjSlot *slot, uint64_t object_id, uint32_t layer_id,
                        uint16_t kind, uint16_t ruh_tier, uint32_t byte_len,
                        uint64_t seed, AiLifecycleStats *stats);
int ai_slot_complete_write(AiObjSlot *slot, uint64_t backend_loc,
                           AiLifecycleStats *stats);
int ai_slot_begin_read(AiObjSlot *slot, AiLifecycleStats *stats);
int ai_slot_complete_read(AiObjSlot *slot, AiLifecycleStats *stats);
int ai_slot_begin_evict(AiObjSlot *slot, AiLifecycleStats *stats);
int ai_slot_begin_trim(AiObjSlot *slot, AiLifecycleStats *stats);
int ai_slot_complete_trim(AiObjSlot *slot, AiLifecycleStats *stats);

void ai_lat_reset(AiLatTracker *tr);
void ai_lat_record(AiLatTracker *tr, uint64_t ns);
/* Sort the reservoir in place after the last observation. */
void ai_lat_finish(AiLatTracker *tr, AiLatSummary *out);

/* Backend registry (ai-backends.c) */
const char *ai_backend_kind_name(AiBackendKind kind);
bool ai_backend_kind_parse(const char *s, AiBackendKind *out);
int ai_backend_open(AiBackend *b, const AiBackendConfig *cfg);
void ai_backend_close(AiBackend *b);

/* Workload engines (ai-engines.c) */
int ai_run_kv_workload(AiBackend *b, const AiKvConfig *cfg, AiKvResult *res);
int ai_run_moe_workload(AiBackend *b, const AiMoeConfig *cfg,
                        AiMoeResult *res);

#endif /* FEMU_AI_BENCH_H */
