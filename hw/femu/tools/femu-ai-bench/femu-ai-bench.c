/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * CLI entry point, JSON report emitter, and self-test suite for femu-ai-bench.
 */

#define _GNU_SOURCE
#include "ai-bench.h"

#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool parse_u64_arg(const char *s, uint64_t *out)
{
    uint64_t val = 0;
    uint64_t base = 10u;
    size_t i = 0;

    if (!s || s[0] == '\0') {
        return false;
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16u;
        i = 2u;
        if (s[i] == '\0') {
            return false;
        }
    }
    for (; s[i] != '\0'; i++) {
        uint64_t d;

        if (s[i] >= '0' && s[i] <= '9') {
            d = (uint64_t)(s[i] - '0');
        } else if (base == 16u && s[i] >= 'a' && s[i] <= 'f') {
            d = (uint64_t)(10 + (s[i] - 'a'));
        } else if (base == 16u && s[i] >= 'A' && s[i] <= 'F') {
            d = (uint64_t)(10 + (s[i] - 'A'));
        } else {
            return false;
        }
        if (val > (UINT64_MAX - d) / base) {
            return false;
        }
        val = val * base + d;
    }
    *out = val;
    return true;
}

static uint32_t must_u32(const char *s)
{
    uint64_t v = 0;

    if (!parse_u64_arg(s, &v) || v > UINT32_MAX) {
        fprintf(stderr, "Invalid uint32 argument: %s\n", s ? s : "(null)");
        exit(2);
    }
    return (uint32_t)v;
}

static uint64_t must_u64(const char *s)
{
    uint64_t v = 0;

    if (!parse_u64_arg(s, &v)) {
        fprintf(stderr, "Invalid uint64 argument: %s\n", s ? s : "(null)");
        exit(2);
    }
    return v;
}

static void print_lifecycle_json(const AiLifecycleStats *st)
{
    printf("    \"lifecycle\": {\n"
           "      \"transitions\": %" PRIu64 ",\n"
           "      \"violations\": %" PRIu64 ",\n"
           "      \"writes_started\": %" PRIu64 ",\n"
           "      \"writes_completed\": %" PRIu64 ",\n"
           "      \"reads_started\": %" PRIu64 ",\n"
           "      \"reads_completed\": %" PRIu64 ",\n"
           "      \"evictions_started\": %" PRIu64 ",\n"
           "      \"trims_started\": %" PRIu64 ",\n"
           "      \"trims_completed\": %" PRIu64 ",\n"
           "      \"slots_reused\": %" PRIu64 ",\n"
           "      \"crc_checks\": %" PRIu64 ",\n"
           "      \"crc_failures\": %" PRIu64 ",\n"
           "      \"slice_checks\": %" PRIu64 "\n"
           "    }",
           st->transitions, st->violations, st->writes_started,
           st->writes_completed, st->reads_started, st->reads_completed,
           st->evictions_started, st->trims_started, st->trims_completed,
           st->slots_reused, st->crc_checks, st->crc_failures,
           st->slice_checks);
}

static void print_backend_json(const AiBackend *b)
{
    printf("  \"backend\": {\n"
           "    \"kind\": \"%s\",\n"
           "    \"bytes_written\": %" PRIu64 ",\n"
           "    \"bytes_read\": %" PRIu64 ",\n"
           "    \"bytes_trimmed\": %" PRIu64 ",\n"
           "    \"write_ops\": %" PRIu64 ",\n"
           "    \"read_ops\": %" PRIu64 ",\n"
           "    \"trim_ops\": %" PRIu64 ",\n"
           "    \"zone_resets\": %" PRIu64 ",\n"
           "    \"cca_pins\": %" PRIu64 ",\n"
           "    \"cca_invalidates\": %" PRIu64 ",\n"
           "    \"csd_execs\": %" PRIu64 "\n"
           "  }",
           ai_backend_kind_name(b->cfg.kind), b->bytes_written,
           b->bytes_read, b->bytes_trimmed, b->write_ops, b->read_ops,
           b->trim_ops, b->zone_resets, b->cca_pins, b->cca_invalidates,
           b->csd_execs);
}

static void print_lat_json(const char *key, const AiLatSummary *lat)
{
    printf("    \"%s\": {\n"
           "      \"count\": %" PRIu64 ",\n"
           "      \"mean_us\": %.3f,\n"
           "      \"p50_us\": %.3f,\n"
           "      \"p95_us\": %.3f,\n"
           "      \"p99_us\": %.3f,\n"
           "      \"p999_us\": %.3f,\n"
           "      \"max_us\": %.3f\n"
           "    }",
           key, lat->count, lat->mean_us, lat->p50_us, lat->p95_us,
           lat->p99_us, lat->p999_us, lat->max_us);
}

static void print_kv_report(const AiBackend *b, const AiKvConfig *cfg,
                            const AiKvResult *r, bool as_json)
{
    if (!as_json) {
        printf("femu-ai-bench [kv/%s]: writes=%" PRIu64 " hits=%" PRIu64
               " misses=%" PRIu64 " evict=%" PRIu64 " trim=%" PRIu64
               " spec_rb=%" PRIu64 " ttft_mean=%.2f us crc_err=%" PRIu64
               " violations=%" PRIu64 "\n",
               ai_backend_kind_name(b->cfg.kind), r->Logical_writes,
               r->storage_hits, r->storage_misses, r->evicted_objects,
               r->trimmed_objects, r->spec_rollbacks, r->ttft_stall_mean_us,
               r->lifecycle.crc_failures, r->lifecycle.violations);
        return;
    }
    printf("{\n"
           "  \"engine\": \"kv\",\n"
           "  \"seed\": %" PRIu64 ",\n",
           cfg->seed);
    print_backend_json(b);
    printf(",\n  \"metrics\": {\n"
           "    \"logical_writes\": %" PRIu64 ",\n"
           "    \"storage_hits\": %" PRIu64 ",\n"
           "    \"storage_misses\": %" PRIu64 ",\n"
           "    \"spec_rollbacks\": %" PRIu64 ",\n"
           "    \"evicted_objects\": %" PRIu64 ",\n"
           "    \"trimmed_objects\": %" PRIu64 ",\n"
           "    \"tier_writes\": [%" PRIu64 ", %" PRIu64 ", %" PRIu64
           ", %" PRIu64 "],\n"
           "    \"tier_trims\": [%" PRIu64 ", %" PRIu64 ", %" PRIu64
           ", %" PRIu64 "],\n"
           "    \"ttft_stall_total_ms\": %.4f,\n"
           "    \"ttft_stall_mean_us\": %.3f,\n",
           r->Logical_writes, r->storage_hits, r->storage_misses,
           r->spec_rollbacks, r->evicted_objects, r->trimmed_objects,
           r->tier_writes[0], r->tier_writes[1],
           r->tier_writes[2], r->tier_writes[3],
           r->tier_trims[0], r->tier_trims[1],
           r->tier_trims[2], r->tier_trims[3],
           r->ttft_stall_total_ms, r->ttft_stall_mean_us);
    print_lat_json("put_lat", &r->put_lat);
    printf(",\n");
    print_lat_json("get_lat", &r->get_lat);
    printf(",\n");
    print_lifecycle_json(&r->lifecycle);
    printf("\n  }\n}\n");
}

static void print_moe_report(const AiBackend *b, const AiMoeConfig *cfg,
                             const AiMoeResult *r, bool as_json)
{
    if (!as_json) {
        printf("femu-ai-bench [moe/%s]: sel=%" PRIu64 " hbm=%" PRIu64
               " dram=%" PRIu64 " ssd=%" PRIu64 " dedup=%" PRIu64
               " pref=%" PRIu64 "/%" PRIu64 " stall_step=%.2f us"
               " crc_err=%" PRIu64 " violations=%" PRIu64 "\n",
               ai_backend_kind_name(b->cfg.kind), r->total_Selections,
               r->hbm_hits, r->dram_hits, r->ssd_fetches, r->dedup_hits,
               r->prefetches_timely, r->prefetches_issued,
               r->critical_stall_per_step_us,
               r->lifecycle.crc_failures, r->lifecycle.violations);
        return;
    }
    printf("{\n"
           "  \"engine\": \"moe\",\n"
           "  \"seed\": %" PRIu64 ",\n",
           cfg->seed);
    print_backend_json(b);
    printf(",\n  \"metrics\": {\n"
           "    \"total_selections\": %" PRIu64 ",\n"
           "    \"hbm_hits\": %" PRIu64 ",\n"
           "    \"dram_hits\": %" PRIu64 ",\n"
           "    \"ssd_fetches\": %" PRIu64 ",\n"
           "    \"dedup_hits\": %" PRIu64 ",\n"
           "    \"prefetches_issued\": %" PRIu64 ",\n"
           "    \"prefetches_timely\": %" PRIu64 ",\n"
           "    \"cca_pinned_experts\": %" PRIu64 ",\n"
           "    \"critical_stall_total_ms\": %.4f,\n"
           "    \"critical_stall_per_step_us\": %.3f,\n"
           "    \"end_to_end_step_mean_us\": %.3f,\n",
           r->total_Selections, r->hbm_hits, r->dram_hits, r->ssd_fetches,
           r->dedup_hits, r->prefetches_issued, r->prefetches_timely,
           r->cca_pinned_experts, r->critical_stall_total_ms,
           r->critical_stall_per_step_us, r->end_to_end_step_mean_us);
    print_lat_json("ssd_fetch_lat", &r->ssd_fetch_lat);
    printf(",\n");
    print_lifecycle_json(&r->lifecycle);
    printf("\n  }\n}\n");
}

#define SELF_ASSERT(cond, msg)                                              \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "femu-ai-bench self-test FAIL (%s:%d): %s\n",   \
                    __FILE__, __LINE__, (msg));                             \
            return 1;                                                       \
        }                                                                   \
    } while (0)

static int selftest_payload_and_lifecycle(void)
{
    uint8_t buf[4096];
    AiLifecycleStats st;
    AiObjSlot slot;

    memset(&st, 0, sizeof(st));
    SELF_ASSERT(ai_payload_fill(buf, sizeof(buf), AI_OBJ_KV_SESSION,
                                0x1234ULL, 7u, 2u, 8192ULL, 1u,
                                0xcafebabeULL) == 0,
                "ai_payload_fill failed");
    SELF_ASSERT(ai_payload_verify_full(buf, sizeof(buf), 0x1234ULL, 7u,
                                       2u, 8192ULL, &st) == 0,
                "valid payload rejected");
    SELF_ASSERT(ai_payload_verify_slice(buf + 128, 256, 128, sizeof(buf),
                                        0x1234ULL, 7u, 8192ULL,
                                        0xcafebabeULL, &st) == 0,
                "valid slice rejected");
    SELF_ASSERT(st.crc_failures == 0, "unexpected crc failure");

    /* Stale generation must fail with -ESTALE */
    SELF_ASSERT(ai_payload_verify_full(buf, sizeof(buf), 0x1234ULL, 8u,
                                       2u, 8192ULL, &st) == -ESTALE,
                "stale generation not caught");
    /* Bit flip in body must fail CRC-32C */
    buf[512] ^= 0x01u;
    SELF_ASSERT(ai_payload_verify_full(buf, sizeof(buf), 0x1234ULL, 7u,
                                       2u, 8192ULL, &st) == -EBADMSG,
                "corrupted body not caught");
    SELF_ASSERT(ai_payload_verify_slice(buf + 500, 32, 500, sizeof(buf),
                                        0x1234ULL, 7u, 8192ULL,
                                        0xcafebabeULL, &st) == -EBADMSG,
                "corrupted slice not caught");
    buf[512] ^= 0x01u;
    /* Bit flip in header must fail header CRC-32C */
    buf[10] ^= 0x80u;
    SELF_ASSERT(ai_payload_verify_full(buf, sizeof(buf), 0x1234ULL, 7u,
                                       2u, 8192ULL, &st) == -EBADMSG,
                "corrupted header not caught");

    /* 6-state lifecycle machine positive & negative rules */
    memset(&st, 0, sizeof(st));
    ai_slot_init(&slot, 0);
    SELF_ASSERT(ai_slot_begin_read(&slot, &st) == -EPROTO,
                "read on ABSENT must fail");
    SELF_ASSERT(ai_slot_begin_write(&slot, 99ULL, 0, AI_OBJ_KV_DECODE, 2u,
                                    4096u, 1ULL, &st) == 0,
                "ABSENT -> WRITE_IN_FLIGHT failed");
    SELF_ASSERT(ai_slot_begin_read(&slot, &st) == -EPROTO,
                "read on WRITE_IN_FLIGHT must fail");
    SELF_ASSERT(ai_slot_complete_write(&slot, 0, &st) == 0,
                "WRITE_IN_FLIGHT -> RESIDENT failed");

    slot.pinned = true;
    SELF_ASSERT(ai_slot_begin_evict(&slot, &st) == -EPROTO,
                "evicting pinned slot must fail");
    slot.pinned = false;

    SELF_ASSERT(ai_slot_begin_read(&slot, &st) == 0, "begin_read failed");
    SELF_ASSERT(ai_slot_begin_evict(&slot, &st) == 0,
                "RESIDENT -> EVICTING with active reader must succeed");
    SELF_ASSERT(ai_slot_begin_read(&slot, &st) == -EPROTO,
                "new read on EVICTING must fail");
    SELF_ASSERT(ai_slot_begin_trim(&slot, &st) == -EPROTO,
                "trim while active_readers > 0 must fail");
    SELF_ASSERT(ai_slot_complete_read(&slot, &st) == 0,
                "complete_read on EVICTING failed");
    SELF_ASSERT(ai_slot_begin_trim(&slot, &st) == 0,
                "EVICTING -> TRIM_IN_FLIGHT failed");
    SELF_ASSERT(ai_slot_begin_write(&slot, 100ULL, 0, AI_OBJ_KV_DECODE, 2u,
                                    4096u, 1ULL, &st) == -EPROTO,
                "reuse before trim completion must fail");
    SELF_ASSERT(ai_slot_complete_trim(&slot, &st) == 0,
                "TRIM_IN_FLIGHT -> REUSABLE failed");
    SELF_ASSERT(ai_slot_begin_write(&slot, 100ULL, 0, AI_OBJ_KV_DECODE, 2u,
                                    4096u, 1ULL, &st) == 0,
                "REUSABLE -> WRITE_IN_FLIGHT failed");
    SELF_ASSERT(slot.generation == 2u, "generation must increment on reuse");
    SELF_ASSERT(st.slots_reused == 1u, "reuse counter mismatch");
    return 0;
}

static int selftest_latency(void)
{
    AiLatTracker *tr = calloc(1, sizeof(*tr));
    AiLatSummary s;

    SELF_ASSERT(tr, "latency tracker allocation failed");
    for (unsigned i = 1000; i; i--) {
        ai_lat_record(tr, i * 1000);
    }
    ai_lat_finish(tr, &s);
    SELF_ASSERT(s.p50_us == 500 && s.p95_us == 950 &&
                s.p99_us == 990 && s.p999_us == 999,
                "latency percentile rank mismatch");

    ai_lat_reset(tr);
    for (unsigned i = 0; i < 4 * AI_LAT_SAMPLES_MAX; i++) {
        ai_lat_record(tr, i < AI_LAT_SAMPLES_MAX ? 1000 : 5000);
    }
    ai_lat_finish(tr, &s);
    SELF_ASSERT(s.count == 4 * AI_LAT_SAMPLES_MAX && s.mean_us == 4 &&
                s.p50_us == 5 && s.max_us == 5,
                "latency reservoir missed later observations");
    free(tr);
    return 0;
}

static int fail_sync(AiBackend *b)
{
    (void)b;
    return -EIO;
}

static int selftest_workloads(void)
{
    char tmpl[] = "/tmp/femu-ai-bench-XXXXXX";
    char path[256];
    const AiBackendKind kinds[] = {
        AI_BACKEND_POSIX,
        AI_BACKEND_IO_URING,
        AI_BACKEND_CXL_MMAP,
        AI_BACKEND_NVME_CSD,
    };
    size_t i;

    if (!mkdtemp(tmpl)) {
        return 1;
    }
    snprintf(path, sizeof(path), "%s/store.bin", tmpl);

    for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        AiBackend b;
        AiBackendConfig bcfg;
        AiKvConfig kcfg;
        AiKvResult kres;
        int rc;

        unlink(path);
        memset(&bcfg, 0, sizeof(bcfg));
        bcfg.kind = kinds[i];
        bcfg.target_path = path;
        bcfg.chunk_bytes = 4096u;
        bcfg.capacity_slots = 48u;
        bcfg.queue_depth = 16u;
        bcfg.use_o_direct = (kinds[i] == AI_BACKEND_POSIX);
        bcfg.bypass_cpu_cache = (kinds[i] == AI_BACKEND_CXL_MMAP);
        bcfg.use_cca_pin = (kinds[i] == AI_BACKEND_CXL_MMAP);

        rc = ai_backend_open(&b, &bcfg);
        if (kinds[i] == AI_BACKEND_IO_URING &&
            (rc == -ENOSYS || rc == -EPERM)) {
            continue;
        }
        SELF_ASSERT(rc == 0, "ai_backend_open failed in KV selftest");

        memset(&kcfg, 0, sizeof(kcfg));
        kcfg.identity = (i & 1u) ? AI_KV_CONTENT_HASH : AI_KV_PREFIX_CHAIN;
        kcfg.layout = (i & 1u) ? AI_KV_LAYERWISE : AI_KV_MONOLITHIC;
        kcfg.sessions = 4u;
        kcfg.turns_per_session = 3u;
        kcfg.layers = 2u;
        kcfg.sys_chunks = 2u;
        kcfg.turn_chunks = 2u;
        kcfg.decode_chunks = 2u;
        kcfg.spec_draft_chunks = 3u;
        kcfg.spec_accept_chunks = 1u;
        kcfg.chunk_bytes = 4096u;
        kcfg.capacity_slots = 48u;
        kcfg.compute_per_turn_ns = 500ULL;
        kcfg.seed = 0x20261224ULL + i;

        if (kinds[i] == AI_BACKEND_POSIX) {
            const AiBackendOps *original = b.ops;
            AiBackendOps injected = *original;

            injected.sync = fail_sync;
            b.ops = &injected;
            rc = ai_run_kv_workload(&b, &kcfg, &kres);
            b.ops = original;
            SELF_ASSERT(rc == -EIO, "KV sync failure went unreported");
        }
        rc = ai_run_kv_workload(&b, &kcfg, &kres);
        ai_backend_close(&b);
        SELF_ASSERT(rc == 0, "ai_run_kv_workload failed");
        SELF_ASSERT(kres.lifecycle.violations == 0, "KV lifecycle violation");
        SELF_ASSERT(kres.lifecycle.crc_failures == 0, "KV CRC-32C mismatch");
        SELF_ASSERT(kres.storage_hits > 0, "expected KV prefix reuse hits");
        SELF_ASSERT(kres.spec_rollbacks > 0, "expected speculative rollbacks");
        SELF_ASSERT(kres.evicted_objects > 0, "expected capacity evictions");
    }

    /* MoE offloading self-test: inclusive vs. exclusive, prefetch 0 vs. 2 */
    for (int p = 0; p < 2; p++) {
        AiBackend b;
        AiBackendConfig bcfg;
        AiMoeConfig mcfg;
        AiMoeResult mres;
        int rc;

        unlink(path);
        memset(&bcfg, 0, sizeof(bcfg));
        bcfg.kind = (p == 0) ? AI_BACKEND_POSIX : AI_BACKEND_CXL_MMAP;
        bcfg.target_path = path;
        bcfg.chunk_bytes = 4096u;
        bcfg.capacity_slots = 64u;
        bcfg.use_cca_pin = (p == 1);

        rc = ai_backend_open(&b, &bcfg);
        SELF_ASSERT(rc == 0, "ai_backend_open failed in MoE selftest");

        memset(&mcfg, 0, sizeof(mcfg));
        mcfg.steps = 6u;
        mcfg.tokens_per_step = 8u;
        mcfg.layers = 6u;
        mcfg.experts_per_layer = 8u;
        mcfg.top_k = 2u;
        mcfg.hbm_experts_per_layer = 2u;
        mcfg.dram_experts_total = 12u;
        mcfg.dram_policy = p ? AI_DRAM_EXCLUSIVE : AI_DRAM_INCLUSIVE;
        mcfg.prefetch_window = p ? 2u : 0u;
        mcfg.expert_bytes = 4096u;
        mcfg.zipf_alpha = 1.1;
        mcfg.layer_compute_ns = 50000ULL;
        mcfg.dram_copy_ns = 1000ULL;
        mcfg.seed = 0x5150ULL;

        rc = ai_run_moe_workload(&b, &mcfg, &mres);
        ai_backend_close(&b);
        SELF_ASSERT(rc == 0, "ai_run_moe_workload failed");
        SELF_ASSERT(mres.lifecycle.violations == 0, "MoE lifecycle violation");
        SELF_ASSERT(mres.lifecycle.crc_failures == 0, "MoE CRC-32C mismatch");
        SELF_ASSERT(mres.ssd_fetches > 0, "expected cold SSD expert fetches");
        SELF_ASSERT(mres.dedup_hits > 0, "expected intra-batch expert dedup");
        if (p == 1) {
            SELF_ASSERT(mres.prefetches_issued > 0,
                        "expected lookahead prefetches");
            SELF_ASSERT(mres.cca_pinned_experts == 12u,
                        "expected 2 pinned experts per layer");
        }
    }

    unlink(path);
    rmdir(tmpl);
    printf("femu-ai-bench: self-test passed\n");
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --self-test                    Run deterministic self-tests\n"
            "  --engine kv|moe                Workload engine (default: kv)\n"
            "  --backend KIND                 posix|io-uring|nvme-fdp|\n"
            "                                 nvme-zns|nvme-kv|cxl-mmap|\n"
            "                                 nvme-csd\n"
            "  --target PATH                  Device or file path\n"
            "  --cca-dev DEV                  CXL CCA device (e.g. mem0)\n"
            "  --nsid N                       NVMe namespace ID (default 1)\n"
            "  --lba-bytes N                  NVMe LBA bytes (default 4096)\n"
            "  --chunk-bytes N                Object chunk size (default 16384)\n"
            "  --capacity-slots N             Backing store slots (default 256)\n"
            "  --o-direct                     Open POSIX file/dev with O_DIRECT\n"
            "  --cca-pin                      Pin hot objects via CXL CCA\n"
            "  --bypass-cpu-cache             clflush+mfence on CXL mmap\n"
            "  --identity prefix-chain|content-hash\n"
            "  --layout monolithic|layerwise\n"
            "  --reject-all                   Roll back every draft chunk\n"
            "  --sessions N                   KV sessions (default 8)\n"
            "  --turns N                      KV turns/session (default 4)\n"
            "  --layers N                     Transformer layers (default 8)\n"
            "  --experts N                    MoE experts/layer (default 16)\n"
            "  --top-k N                      MoE top-k per token (default 2)\n"
            "  --steps N                      MoE decode steps (default 16)\n"
            "  --tokens N                     MoE tokens/step (default 8)\n"
            "  --hbm-experts N                MoE HBM experts/layer (default 4)\n"
            "  --dram-experts N               MoE Host DRAM experts (default 32)\n"
            "  --dram-policy inclusive|exclusive\n"
            "  --prefetch-window N            MoE layer lookahead (default 1)\n"
            "  --zipf ALPHA                   MoE Zipf skewness (default 1.1)\n"
            "  --compute-us US                Compute overlap budget (us)\n"
            "  --seed N                       Deterministic workload seed\n"
            "  --json                         Emit JSON metrics report\n",
            prog);
}

int main(int argc, char **argv)
{
    enum {
        OPT_SELF_TEST = 256,
        OPT_ENGINE,
        OPT_BACKEND,
        OPT_TARGET,
        OPT_CCA_DEV,
        OPT_NSID,
        OPT_LBA_BYTES,
        OPT_CHUNK_BYTES,
        OPT_CAP_SLOTS,
        OPT_O_DIRECT,
        OPT_CCA_PIN,
        OPT_BYPASS_CACHE,
        OPT_IDENTITY,
        OPT_LAYOUT,
        OPT_REJECT_ALL,
        OPT_SESSIONS,
        OPT_TURNS,
        OPT_LAYERS,
        OPT_EXPERTS,
        OPT_TOP_K,
        OPT_STEPS,
        OPT_TOKENS,
        OPT_HBM_EXP,
        OPT_DRAM_EXP,
        OPT_DRAM_POL,
        OPT_PREFETCH,
        OPT_ZIPF,
        OPT_COMPUTE_US,
        OPT_SEED,
        OPT_JSON,
    };
    static const struct option opts[] = {
        { "self-test",        no_argument,       NULL, OPT_SELF_TEST },
        { "engine",           required_argument, NULL, OPT_ENGINE },
        { "backend",          required_argument, NULL, OPT_BACKEND },
        { "target",           required_argument, NULL, OPT_TARGET },
        { "cca-dev",          required_argument, NULL, OPT_CCA_DEV },
        { "nsid",             required_argument, NULL, OPT_NSID },
        { "lba-bytes",        required_argument, NULL, OPT_LBA_BYTES },
        { "chunk-bytes",      required_argument, NULL, OPT_CHUNK_BYTES },
        { "capacity-slots",   required_argument, NULL, OPT_CAP_SLOTS },
        { "o-direct",         no_argument,       NULL, OPT_O_DIRECT },
        { "cca-pin",          no_argument,       NULL, OPT_CCA_PIN },
        { "bypass-cpu-cache", no_argument,       NULL, OPT_BYPASS_CACHE },
        { "identity",         required_argument, NULL, OPT_IDENTITY },
        { "layout",           required_argument, NULL, OPT_LAYOUT },
        { "reject-all",       no_argument, NULL, OPT_REJECT_ALL },
        { "sessions",         required_argument, NULL, OPT_SESSIONS },
        { "turns",            required_argument, NULL, OPT_TURNS },
        { "layers",           required_argument, NULL, OPT_LAYERS },
        { "experts",          required_argument, NULL, OPT_EXPERTS },
        { "top-k",            required_argument, NULL, OPT_TOP_K },
        { "steps",            required_argument, NULL, OPT_STEPS },
        { "tokens",           required_argument, NULL, OPT_TOKENS },
        { "hbm-experts",      required_argument, NULL, OPT_HBM_EXP },
        { "dram-experts",     required_argument, NULL, OPT_DRAM_EXP },
        { "dram-policy",      required_argument, NULL, OPT_DRAM_POL },
        { "prefetch-window",  required_argument, NULL, OPT_PREFETCH },
        { "zipf",             required_argument, NULL, OPT_ZIPF },
        { "compute-us",       required_argument, NULL, OPT_COMPUTE_US },
        { "seed",             required_argument, NULL, OPT_SEED },
        { "json",             no_argument,       NULL, OPT_JSON },
        { "help",             no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    AiBackendConfig bcfg;
    AiKvConfig kcfg;
    AiMoeConfig mcfg;
    bool run_moe = false;
    bool as_json = false;
    int c;

    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.kind = AI_BACKEND_POSIX;
    bcfg.nsid = 1u;
    bcfg.lba_bytes = 4096u;
    bcfg.chunk_bytes = 16384u;
    bcfg.capacity_slots = 256u;
    bcfg.queue_depth = 32u;

    memset(&kcfg, 0, sizeof(kcfg));
    kcfg.identity = AI_KV_PREFIX_CHAIN;
    kcfg.layout = AI_KV_MONOLITHIC;
    kcfg.sessions = 8u;
    kcfg.turns_per_session = 4u;
    kcfg.layers = 8u;
    kcfg.sys_chunks = 4u;
    kcfg.turn_chunks = 3u;
    kcfg.decode_chunks = 2u;
    kcfg.spec_draft_chunks = 4u;
    kcfg.spec_accept_chunks = 2u;
    kcfg.chunk_bytes = bcfg.chunk_bytes;
    kcfg.capacity_slots = bcfg.capacity_slots;
    kcfg.compute_per_turn_ns = 100000ULL;
    kcfg.seed = 0x20261224ULL;

    memset(&mcfg, 0, sizeof(mcfg));
    mcfg.steps = 16u;
    mcfg.tokens_per_step = 8u;
    mcfg.layers = 8u;
    mcfg.experts_per_layer = 16u;
    mcfg.top_k = 2u;
    mcfg.hbm_experts_per_layer = 4u;
    mcfg.dram_experts_total = 32u;
    mcfg.dram_policy = AI_DRAM_INCLUSIVE;
    mcfg.prefetch_window = 1u;
    mcfg.expert_bytes = bcfg.chunk_bytes;
    mcfg.zipf_alpha = 1.1;
    mcfg.layer_compute_ns = 100000ULL;
    mcfg.dram_copy_ns = 5000ULL;
    mcfg.seed = 0x20261224ULL;

    while ((c = getopt_long(argc, argv, "h", opts, NULL)) != -1) {
        switch (c) {
        case OPT_SELF_TEST:
            if (selftest_latency() || selftest_payload_and_lifecycle()) {
                return 1;
            }
            return selftest_workloads();
        case OPT_ENGINE:
            if (strcmp(optarg, "kv") == 0) {
                run_moe = false;
            } else if (strcmp(optarg, "moe") == 0) {
                run_moe = true;
            } else {
                usage(argv[0]);
                return 2;
            }
            break;
        case OPT_BACKEND:
            if (!ai_backend_kind_parse(optarg, &bcfg.kind)) {
                fprintf(stderr, "Unknown backend: %s\n", optarg);
                return 2;
            }
            break;
        case OPT_TARGET:
            bcfg.target_path = optarg;
            break;
        case OPT_CCA_DEV:
            bcfg.cca_dev_name = optarg;
            break;
        case OPT_NSID:
            bcfg.nsid = must_u32(optarg);
            break;
        case OPT_LBA_BYTES:
            bcfg.lba_bytes = must_u32(optarg);
            break;
        case OPT_CHUNK_BYTES:
            bcfg.chunk_bytes = must_u32(optarg);
            kcfg.chunk_bytes = bcfg.chunk_bytes;
            mcfg.expert_bytes = bcfg.chunk_bytes;
            break;
        case OPT_CAP_SLOTS:
            bcfg.capacity_slots = must_u32(optarg);
            kcfg.capacity_slots = bcfg.capacity_slots;
            break;
        case OPT_O_DIRECT:
            bcfg.use_o_direct = true;
            break;
        case OPT_CCA_PIN:
            bcfg.use_cca_pin = true;
            break;
        case OPT_BYPASS_CACHE:
            bcfg.bypass_cpu_cache = true;
            break;
        case OPT_IDENTITY:
            if (strcmp(optarg, "prefix-chain") == 0) {
                kcfg.identity = AI_KV_PREFIX_CHAIN;
            } else if (strcmp(optarg, "content-hash") == 0) {
                kcfg.identity = AI_KV_CONTENT_HASH;
            } else {
                return 2;
            }
            break;
        case OPT_LAYOUT:
            if (strcmp(optarg, "monolithic") == 0) {
                kcfg.layout = AI_KV_MONOLITHIC;
            } else if (strcmp(optarg, "layerwise") == 0) {
                kcfg.layout = AI_KV_LAYERWISE;
            } else {
                return 2;
            }
            break;
        case OPT_REJECT_ALL:
            kcfg.spec_accept_chunks = 0;
            break;
        case OPT_SESSIONS:
            kcfg.sessions = must_u32(optarg);
            break;
        case OPT_TURNS:
            kcfg.turns_per_session = must_u32(optarg);
            break;
        case OPT_LAYERS:
            kcfg.layers = must_u32(optarg);
            mcfg.layers = kcfg.layers;
            break;
        case OPT_EXPERTS:
            mcfg.experts_per_layer = must_u32(optarg);
            break;
        case OPT_TOP_K:
            mcfg.top_k = must_u32(optarg);
            break;
        case OPT_STEPS:
            mcfg.steps = must_u32(optarg);
            break;
        case OPT_TOKENS:
            mcfg.tokens_per_step = must_u32(optarg);
            break;
        case OPT_HBM_EXP:
            mcfg.hbm_experts_per_layer = must_u32(optarg);
            break;
        case OPT_DRAM_EXP:
            mcfg.dram_experts_total = must_u32(optarg);
            break;
        case OPT_DRAM_POL:
            if (strcmp(optarg, "inclusive") == 0) {
                mcfg.dram_policy = AI_DRAM_INCLUSIVE;
            } else if (strcmp(optarg, "exclusive") == 0) {
                mcfg.dram_policy = AI_DRAM_EXCLUSIVE;
            } else {
                return 2;
            }
            break;
        case OPT_PREFETCH:
            mcfg.prefetch_window = must_u32(optarg);
            break;
        case OPT_ZIPF:
            mcfg.zipf_alpha = strtod(optarg, NULL);
            break;
        case OPT_COMPUTE_US:
            kcfg.compute_per_turn_ns = must_u64(optarg) * 1000ULL;
            mcfg.layer_compute_ns = kcfg.compute_per_turn_ns;
            break;
        case OPT_SEED:
            kcfg.seed = must_u64(optarg);
            mcfg.seed = kcfg.seed;
            break;
        case OPT_JSON:
            as_json = true;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return c == 'h' ? 0 : 2;
        }
    }

    if (!bcfg.target_path || bcfg.target_path[0] == '\0') {
        fprintf(stderr, "--target PATH is required (or pass --self-test)\n");
        return 2;
    }

    {
        AiBackend b;
        int rc = ai_backend_open(&b, &bcfg);

        if (rc < 0) {
            fprintf(stderr, "Failed to open backend %s on %s: %s\n",
                    ai_backend_kind_name(bcfg.kind), bcfg.target_path,
                    strerror(-rc));
            return 1;
        }
        if (run_moe) {
            AiMoeResult mres;

            rc = ai_run_moe_workload(&b, &mcfg, &mres);
            if (rc == 0) {
                print_moe_report(&b, &mcfg, &mres, as_json);
                if (mres.lifecycle.crc_failures > 0 ||
                    mres.lifecycle.violations > 0) {
                    rc = -EBADMSG;
                }
            }
        } else {
            AiKvResult kres;

            rc = ai_run_kv_workload(&b, &kcfg, &kres);
            if (rc == 0) {
                print_kv_report(&b, &kcfg, &kres, as_json);
                if (kres.lifecycle.crc_failures > 0 ||
                    kres.lifecycle.violations > 0) {
                    rc = -EBADMSG;
                }
            }
        }
        ai_backend_close(&b);
        if (rc < 0) {
            fprintf(stderr, "Workload failed: %s\n", strerror(-rc));
            return 1;
        }
    }
    return 0;
}
