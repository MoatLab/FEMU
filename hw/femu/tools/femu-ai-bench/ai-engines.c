/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Closed-loop AI-storage workload engines:
 *   1. LLM KV-Cache Engine (4-tier FDP/ZNS lifetime steering, prefix-chain
 *      vs. content-hash identity, monolithic vs. layerwise layout,
 *      speculative rollback trim, LRU eviction, full + slice CRC-32C checks)
 *   2. MoE Expert Offloading Engine (Zipf top-k router, per-layer GPU HBM
 *      LRU + inclusive/exclusive Host DRAM tier + SSD/CXL backing store,
 *      concurrent (layer, expert) fetch deduplication, lookahead prefetch
 *      window, and closed-loop critical-path layer stall accounting)
 */

#define _GNU_SOURCE
#include "ai-bench.h"

#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

static int alloc_aligned_buf(uint8_t **out, size_t len)
{
    size_t sz = ((len + 4095u) / 4096u) * 4096u;

    if (sz == 0) {
        sz = 4096u;
    }
    if (posix_memalign((void **)out, 4096u, sz) != 0) {
        *out = NULL;
        return -ENOMEM;
    }
    memset(*out, 0, sz);
    return 0;
}

static AiObjSlot *kv_find_resident(AiObjSlot *slots, uint32_t nslots,
                                   uint64_t obj_id, uint32_t layer_id)
{
    uint32_t i;

    for (i = 0; i < nslots; i++) {
        if (slots[i].state == AI_STATE_RESIDENT &&
            slots[i].object_id == obj_id &&
            slots[i].layer_id == layer_id) {
            return &slots[i];
        }
    }
    return NULL;
}

static int kv_evict_batch(AiBackend *b, AiObjSlot *slots, uint32_t nslots,
                          uint32_t need_free, AiKvResult *res)
{
    AiTrimRange ranges[AI_MAX_TRIM_BATCH];
    uint32_t victims[AI_MAX_TRIM_BATCH];
    uint32_t count = 0;
    uint32_t k, i;
    int rc;

    if (need_free > AI_MAX_TRIM_BATCH) {
        need_free = AI_MAX_TRIM_BATCH;
    }
    for (k = 0; k < need_free; k++) {
        int best = -1;
        uint64_t oldest = UINT64_MAX;

        for (i = 0; i < nslots; i++) {
            if (slots[i].state != AI_STATE_RESIDENT ||
                slots[i].active_readers != 0 || slots[i].pinned) {
                continue;
            }
            /* Prefer short-lived speculative/decode tiers first, then LRU */
            uint64_t score = slots[i].last_touch;

            if (slots[i].ruh_tier == 0) {
                score += 1000000ULL;
            } else if (slots[i].ruh_tier == 1) {
                score += 10000ULL;
            }
            if (score < oldest) {
                oldest = score;
                best = (int)i;
            }
        }
        if (best < 0) {
            break;
        }
        rc = ai_slot_begin_evict(&slots[best], &res->lifecycle);
        if (rc < 0) {
            return rc;
        }
        rc = ai_slot_begin_trim(&slots[best], &res->lifecycle);
        if (rc < 0) {
            return rc;
        }
        victims[count] = (uint32_t)best;
        ranges[count].slot_idx = slots[best].slot_idx;
        ranges[count].backend_loc = slots[best].backend_loc;
        ranges[count].byte_len = slots[best].byte_len;
        ranges[count].zone_idx = slots[best].zone_idx;
        ranges[count].object_id = slots[best].object_id;
        ranges[count].layer_id = slots[best].layer_id;
        ranges[count].generation = slots[best].generation;
        count++;
    }
    if (count == 0) {
        return -ENOSPC;
    }
    rc = b->ops->trim_batch(b, ranges, count);
    if (rc < 0) {
        return rc;
    }
    for (k = 0; k < count; k++) {
        AiObjSlot *s = &slots[victims[k]];

        rc = ai_slot_complete_trim(s, &res->lifecycle);
        if (rc < 0) {
            return rc;
        }
        res->evicted_objects++;
        res->trimmed_objects++;
        if (s->ruh_tier < 4u) {
            res->tier_trims[s->ruh_tier]++;
        }
    }
    return 0;
}

static int kv_acquire_slot(AiBackend *b, AiObjSlot *slots, uint32_t nslots,
                           AiKvResult *res, AiObjSlot **out)
{
    uint32_t i;

    for (i = 0; i < nslots; i++) {
        if (slots[i].state == AI_STATE_ABSENT ||
            slots[i].state == AI_STATE_REUSABLE) {
            *out = &slots[i];
            return 0;
        }
    }
    {
        uint32_t batch = nslots / 8u;
        int rc;

        if (batch < 1u) {
            batch = 1u;
        }
        rc = kv_evict_batch(b, slots, nslots, batch, res);
        if (rc < 0) {
            return rc;
        }
    }
    for (i = 0; i < nslots; i++) {
        if (slots[i].state == AI_STATE_REUSABLE ||
            slots[i].state == AI_STATE_ABSENT) {
            *out = &slots[i];
            return 0;
        }
    }
    return -ENOSPC;
}

static uint64_t kv_make_object_id(const AiKvConfig *cfg, uint16_t tier,
                                  uint32_t session_id, uint32_t turn_id,
                                  uint32_t chunk_idx)
{
    uint64_t h = cfg->seed ^ ((uint64_t)tier << 56);

    if (tier == 0) {
        /* Shared system prompt chunks reuse identical IDs across sessions */
        h ^= (uint64_t)(chunk_idx + 1u) * 0x9e3779b97f4a7c15ULL;
    } else if (cfg->identity == AI_KV_CONTENT_HASH && tier == 1 &&
               (chunk_idx % 3u) == 0) {
        /* Content-addressed RAG chunk shared by session pairs */
        h ^= ((uint64_t)(session_id / 2u) << 32) ^
             ((uint64_t)turn_id << 16) ^ chunk_idx;
        h = ai_splitmix64(&h);
    } else {
        /* Prefix-chain identity binds full ancestor path */
        h ^= ((uint64_t)(session_id + 1u) << 36) ^
             ((uint64_t)(turn_id + 1u) << 18) ^ chunk_idx;
        if (cfg->identity == AI_KV_PREFIX_CHAIN) {
            uint64_t chain = ((uint64_t)session_id << 32) | turn_id;

            h ^= ai_splitmix64(&chain);
        }
    }
    return h ? h : 1ULL;
}

static int kv_store_object(AiBackend *b, const AiKvConfig *cfg,
                           AiObjSlot *slots, uint8_t *wbuf,
                           uint64_t obj_id, uint32_t layer_id,
                           uint16_t kind, uint16_t tier, uint32_t unit_bytes,
                           uint64_t *tick, AiLatTracker *put_tr,
                           AiKvResult *res, AiObjSlot **stored_out)
{
    AiObjSlot *slot = NULL;
    uint64_t t0, logical_off;
    int rc;

    rc = kv_acquire_slot(b, slots, cfg->capacity_slots, res, &slot);
    if (rc < 0) {
        return rc;
    }
    rc = ai_slot_begin_write(slot, obj_id, layer_id, kind, tier,
                             unit_bytes, cfg->seed, &res->lifecycle);
    if (rc < 0) {
        return rc;
    }
    logical_off = (uint64_t)layer_id * (uint64_t)unit_bytes;
    rc = ai_payload_fill(wbuf, unit_bytes, kind, obj_id, slot->generation,
                         layer_id, logical_off, tier, cfg->seed);
    if (rc < 0) {
        return rc;
    }
    t0 = ai_now_ns();
    rc = b->ops->put(b, slot, wbuf, unit_bytes);
    if (rc < 0) {
        return rc;
    }
    ai_lat_record(put_tr, ai_now_ns() - t0);
    rc = ai_slot_complete_write(slot, slot->backend_loc, &res->lifecycle);
    if (rc < 0) {
        return rc;
    }
    slot->last_touch = ++(*tick);
    if (tier == 0 && b->cfg.use_cca_pin && b->ops->pin_set) {
        (void)b->ops->pin_set(b, slot, true);
    }
    res->Logical_writes++;
    if (tier < 4u) {
        res->tier_writes[tier]++;
    }
    if (stored_out) {
        *stored_out = slot;
    }
    return 0;
}

static int kv_load_verify_object(AiBackend *b, AiObjSlot *slot, uint8_t *rbuf,
                                 uint64_t *tick, bool check_slice,
                                 AiLatTracker *get_tr, AiKvResult *res,
                                 uint64_t *io_ns_out)
{
    uint64_t t0, dt, logical_off;
    int rc;

    rc = ai_slot_begin_read(slot, &res->lifecycle);
    if (rc < 0) {
        return rc;
    }
    logical_off = (uint64_t)slot->layer_id * (uint64_t)slot->byte_len;
    t0 = ai_now_ns();
    rc = b->ops->get(b, slot, rbuf, slot->byte_len, 0);
    dt = ai_now_ns() - t0;
    if (rc == 0) {
        ai_lat_record(get_tr, dt);
        rc = ai_payload_verify_full(rbuf, slot->byte_len, slot->object_id,
                                    slot->generation, slot->layer_id,
                                    logical_off, &res->lifecycle);
    }
    if (rc == 0 && check_slice && slot->byte_len >= AI_HEADER_BYTES + 128u) {
        size_t soff = AI_HEADER_BYTES + 32u;
        size_t slen = 64u;

        rc = b->ops->get(b, slot, rbuf, slen, soff);
        if (rc == 0) {
            rc = ai_payload_verify_slice(rbuf, slen, soff, slot->byte_len,
                                         slot->object_id, slot->generation,
                                         logical_off, slot->seed,
                                         &res->lifecycle);
        }
    }
    {
        int rc2 = ai_slot_complete_read(slot, &res->lifecycle);

        if (rc == 0) {
            rc = rc2;
        }
    }
    slot->last_touch = ++(*tick);
    if (io_ns_out) {
        *io_ns_out = dt;
    }
    return rc;
}

int ai_run_kv_workload(AiBackend *b, const AiKvConfig *cfg, AiKvResult *res)
{
    AiObjSlot *slots = NULL;
    AiLatTracker *put_tr = NULL;
    AiLatTracker *get_tr = NULL;
    uint8_t *wbuf = NULL;
    uint8_t *rbuf = NULL;
    uint32_t unit_layers, unit_bytes;
    uint64_t tick = 0;
    uint64_t total_ttft_stall_ns = 0;
    uint64_t total_turns = 0;
    uint32_t i, t, s, c, l;
    int rc = 0;

    if (!b || !cfg || !res || cfg->capacity_slots == 0 ||
        cfg->chunk_bytes < AI_HEADER_BYTES) {
        return -EINVAL;
    }
    memset(res, 0, sizeof(*res));
    unit_layers = (cfg->layout == AI_KV_LAYERWISE && cfg->layers > 1u) ?
                  cfg->layers : 1u;
    unit_bytes = cfg->chunk_bytes;

    slots = (AiObjSlot *)calloc(cfg->capacity_slots, sizeof(*slots));
    put_tr = (AiLatTracker *)calloc(1, sizeof(*put_tr));
    get_tr = (AiLatTracker *)calloc(1, sizeof(*get_tr));
    if (!slots || !put_tr || !get_tr) {
        rc = -ENOMEM;
        goto out;
    }
    for (i = 0; i < cfg->capacity_slots; i++) {
        ai_slot_init(&slots[i], i);
    }
    rc = alloc_aligned_buf(&wbuf, unit_bytes);
    if (rc < 0) {
        goto out;
    }
    rc = alloc_aligned_buf(&rbuf, unit_bytes);
    if (rc < 0) {
        goto out;
    }

    for (t = 0; t < cfg->turns_per_session; t++) {
        for (s = 0; s < cfg->sessions; s++) {
            uint64_t turn_io_ns = 0;

            total_turns++;
            /* 1. Shared system prefix (RUH 0): read if resident, else store */
            for (c = 0; c < cfg->sys_chunks; c++) {
                uint64_t oid = kv_make_object_id(cfg, 0, s, 0, c);

                for (l = 0; l < unit_layers; l++) {
                    AiObjSlot *hit = kv_find_resident(slots,
                                                      cfg->capacity_slots,
                                                      oid, l);
                    uint64_t dt = 0;

                    if (hit) {
                        res->storage_hits++;
                        rc = kv_load_verify_object(b, hit, rbuf, &tick,
                                                   (c == 0 && l == 0),
                                                   get_tr, res, &dt);
                    } else {
                        res->storage_misses++;
                        rc = kv_store_object(b, cfg, slots, wbuf, oid, l,
                                             AI_OBJ_KV_SYS_PREFIX, 0,
                                             unit_bytes, &tick, put_tr,
                                             res, NULL);
                    }
                    if (rc < 0) {
                        goto out;
                    }
                    turn_io_ns += dt;
                }
            }

            /* 2. Prior multi-turn session history (RUH 1) */
            for (uint32_t pt = 0; pt < t; pt++) {
                for (c = 0; c < cfg->turn_chunks; c++) {
                    uint64_t oid = kv_make_object_id(cfg, 1, s, pt, c);

                    for (l = 0; l < unit_layers; l++) {
                        AiObjSlot *hit = kv_find_resident(slots,
                                                          cfg->capacity_slots,
                                                          oid, l);
                        uint64_t dt = 0;

                        if (hit) {
                            res->storage_hits++;
                            rc = kv_load_verify_object(b, hit, rbuf, &tick,
                                                       false, get_tr, res,
                                                       &dt);
                        } else {
                            res->storage_misses++;
                            rc = kv_store_object(b, cfg, slots, wbuf, oid, l,
                                                 AI_OBJ_KV_SESSION, 1,
                                                 unit_bytes, &tick, put_tr,
                                                 res, NULL);
                        }
                        if (rc < 0) {
                            goto out;
                        }
                        turn_io_ns += dt;
                    }
                }
            }

            if (turn_io_ns > cfg->compute_per_turn_ns) {
                total_ttft_stall_ns += (turn_io_ns - cfg->compute_per_turn_ns);
            }

            /* 3. Persist current turn's session prefix chunks (RUH 1) */
            for (c = 0; c < cfg->turn_chunks; c++) {
                uint64_t oid = kv_make_object_id(cfg, 1, s, t, c);

                for (l = 0; l < unit_layers; l++) {
                    rc = kv_store_object(b, cfg, slots, wbuf, oid, l,
                                         AI_OBJ_KV_SESSION, 1, unit_bytes,
                                         &tick, put_tr, res, NULL);
                    if (rc < 0) {
                        goto out;
                    }
                }
            }

            /* 4. Streaming decode append chunks (RUH 2) */
            for (c = 0; c < cfg->decode_chunks; c++) {
                uint64_t oid = kv_make_object_id(cfg, 2, s, t, c);

                for (l = 0; l < unit_layers; l++) {
                    rc = kv_store_object(b, cfg, slots, wbuf, oid, l,
                                         AI_OBJ_KV_DECODE, 2, unit_bytes,
                                         &tick, put_tr, res, NULL);
                    if (rc < 0) {
                        goto out;
                    }
                }
            }

            /* 5. Speculative draft chunks (RUH 3): roll back rejected tail */
            for (c = 0; c < cfg->spec_draft_chunks; c++) {
                uint64_t oid = kv_make_object_id(cfg, 3, s, t, c);

                for (l = 0; l < unit_layers; l++) {
                    AiObjSlot *sp = NULL;

                    rc = kv_store_object(b, cfg, slots, wbuf, oid, l,
                                         AI_OBJ_KV_SPEC, 3, unit_bytes,
                                         &tick, put_tr, res, &sp);
                    if (rc < 0) {
                        goto out;
                    }
                    if (c >= cfg->spec_accept_chunks && sp) {
                        AiTrimRange tr;

                        rc = ai_slot_begin_evict(sp, &res->lifecycle);
                        if (rc < 0) {
                            goto out;
                        }
                        rc = ai_slot_begin_trim(sp, &res->lifecycle);
                        if (rc < 0) {
                            goto out;
                        }
                        tr.slot_idx = sp->slot_idx;
                        tr.backend_loc = sp->backend_loc;
                        tr.byte_len = sp->byte_len;
                        tr.zone_idx = sp->zone_idx;
                        tr.object_id = sp->object_id;
                        tr.layer_id = sp->layer_id;
                        tr.generation = sp->generation;
                        rc = b->ops->trim_batch(b, &tr, 1u);
                        if (rc < 0) {
                            goto out;
                        }
                        rc = ai_slot_complete_trim(sp, &res->lifecycle);
                        if (rc < 0) {
                            goto out;
                        }
                        res->spec_rollbacks++;
                        res->trimmed_objects++;
                        res->tier_trims[3]++;
                    }
                }
            }
        }
    }

    if (b->ops->sync) {
        rc = b->ops->sync(b);
        if (rc < 0) {
            goto out;
        }
    }
    res->ttft_stall_total_ms = (double)total_ttft_stall_ns / 1e6;
    res->ttft_stall_mean_us = total_turns ?
        ((double)total_ttft_stall_ns / (double)total_turns) / 1e3 : 0.0;
    ai_lat_finish(put_tr, &res->put_lat);
    ai_lat_finish(get_tr, &res->get_lat);

out:
    free(rbuf);
    free(wbuf);
    free(get_tr);
    free(put_tr);
    free(slots);
    return rc;
}

/* --- Closed-Loop MoE Expert Offloading Engine --- */

typedef struct MoeCacheEntry {
    uint32_t layer;
    uint32_t expert;
    uint64_t last_use;
    bool     valid;
} MoeCacheEntry;

static bool moe_cache_lookup(MoeCacheEntry *arr, uint32_t cap,
                             uint32_t layer, uint32_t expert, uint64_t tick)
{
    uint32_t i;

    for (i = 0; i < cap; i++) {
        if (arr[i].valid && arr[i].layer == layer &&
            arr[i].expert == expert) {
            arr[i].last_use = tick;
            return true;
        }
    }
    return false;
}

static void moe_cache_remove(MoeCacheEntry *arr, uint32_t cap,
                             uint32_t layer, uint32_t expert)
{
    uint32_t i;

    for (i = 0; i < cap; i++) {
        if (arr[i].valid && arr[i].layer == layer &&
            arr[i].expert == expert) {
            arr[i].valid = false;
            return;
        }
    }
}

static void moe_cache_insert(MoeCacheEntry *arr, uint32_t cap,
                             uint32_t layer, uint32_t expert, uint64_t tick,
                             bool *evicted_valid, uint32_t *ev_layer,
                             uint32_t *ev_expert)
{
    uint32_t i;
    int victim = 0;
    uint64_t oldest = UINT64_MAX;

    if (evicted_valid) {
        *evicted_valid = false;
    }
    if (cap == 0) {
        return;
    }
    for (i = 0; i < cap; i++) {
        if (arr[i].valid && arr[i].layer == layer &&
            arr[i].expert == expert) {
            arr[i].last_use = tick;
            return;
        }
    }
    for (i = 0; i < cap; i++) {
        if (!arr[i].valid) {
            arr[i].valid = true;
            arr[i].layer = layer;
            arr[i].expert = expert;
            arr[i].last_use = tick;
            return;
        }
        if (arr[i].last_use < oldest) {
            oldest = arr[i].last_use;
            victim = (int)i;
        }
    }
    if (evicted_valid) {
        *evicted_valid = true;
        *ev_layer = arr[victim].layer;
        *ev_expert = arr[victim].expert;
    }
    arr[victim].valid = true;
    arr[victim].layer = layer;
    arr[victim].expert = expert;
    arr[victim].last_use = tick;
}

static void moe_build_zipf_cdf(double *cdf, uint32_t n, double alpha)
{
    double sum = 0.0;
    uint32_t i;

    for (i = 0; i < n; i++) {
        double w = (alpha <= 0.0) ? 1.0 : (1.0 / pow((double)(i + 1u), alpha));

        sum += w;
        cdf[i] = sum;
    }
    for (i = 0; i < n; i++) {
        cdf[i] /= sum;
    }
}

static uint32_t moe_sample_expert(const double *cdf, uint32_t n,
                                  uint64_t *rng_state)
{
    double u = (double)(ai_splitmix64(rng_state) >> 11) *
               (1.0 / 9007199254740992.0);
    uint32_t i;

    for (i = 0; i + 1u < n; i++) {
        if (u <= cdf[i]) {
            return i;
        }
    }
    return n - 1u;
}

static int moe_ssd_fetch_one(AiBackend *b, AiObjSlot *slot, uint8_t *rbuf,
                             AiLatTracker *lat_tr, AiMoeResult *res,
                             uint64_t *fetch_ns_out)
{
    uint64_t t0, dt, logical_off;
    int rc;

    rc = ai_slot_begin_read(slot, &res->lifecycle);
    if (rc < 0) {
        return rc;
    }
    logical_off = (uint64_t)slot->layer_id * (uint64_t)slot->byte_len;
    t0 = ai_now_ns();
    rc = b->ops->get(b, slot, rbuf, slot->byte_len, 0);
    dt = ai_now_ns() - t0;
    if (rc == 0) {
        ai_lat_record(lat_tr, dt);
        rc = ai_payload_verify_full(rbuf, slot->byte_len, slot->object_id,
                                    slot->generation, slot->layer_id,
                                    logical_off, &res->lifecycle);
    }
    {
        int rc2 = ai_slot_complete_read(slot, &res->lifecycle);

        if (rc == 0) {
            rc = rc2;
        }
    }
    res->ssd_fetches++;
    *fetch_ns_out = dt;
    return rc;
}

int ai_run_moe_workload(AiBackend *b, const AiMoeConfig *cfg,
                        AiMoeResult *res)
{
    uint32_t total_experts;
    AiObjSlot *slots = NULL;
    MoeCacheEntry *hbm = NULL;
    MoeCacheEntry *dram = NULL;
    uint64_t *ready_ns = NULL;
    bool *prefetched = NULL;
    uint32_t *routed = NULL;
    double *cdf = NULL;
    AiLatTracker *lat_tr = NULL;
    uint8_t *wbuf = NULL;
    uint8_t *rbuf = NULL;
    uint64_t rng;
    uint64_t tick = 0;
    uint64_t sim_clock_ns = 0;
    uint64_t total_stall_ns = 0;
    uint64_t total_step_ns = 0;
    uint32_t l, e, step;
    int rc = 0;

    if (!b || !cfg || !res || cfg->layers == 0 ||
        cfg->experts_per_layer == 0 || cfg->top_k == 0 ||
        cfg->top_k > cfg->experts_per_layer ||
        cfg->expert_bytes < AI_HEADER_BYTES) {
        return -EINVAL;
    }
    memset(res, 0, sizeof(*res));
    total_experts = cfg->layers * cfg->experts_per_layer;
    if (b->cfg.capacity_slots < total_experts) {
        return -ENOSPC;
    }

    slots = (AiObjSlot *)calloc(total_experts, sizeof(*slots));
    hbm = (MoeCacheEntry *)calloc((size_t)cfg->layers *
                                  cfg->hbm_experts_per_layer + 1u,
                                  sizeof(*hbm));
    dram = (MoeCacheEntry *)calloc((size_t)cfg->dram_experts_total + 1u,
                                   sizeof(*dram));
    ready_ns = (uint64_t *)calloc(total_experts, sizeof(*ready_ns));
    prefetched = (bool *)calloc(total_experts, sizeof(*prefetched));
    routed = (uint32_t *)calloc((size_t)cfg->layers *
                                cfg->tokens_per_step * cfg->top_k,
                                sizeof(*routed));
    cdf = (double *)calloc(cfg->experts_per_layer, sizeof(*cdf));
    lat_tr = (AiLatTracker *)calloc(1, sizeof(*lat_tr));
    if (!slots || !hbm || !dram || !ready_ns || !prefetched ||
        !routed || !cdf || !lat_tr) {
        rc = -ENOMEM;
        goto out;
    }

    rc = alloc_aligned_buf(&wbuf, cfg->expert_bytes);
    if (rc < 0) {
        goto out;
    }
    rc = alloc_aligned_buf(&rbuf, cfg->expert_bytes);
    if (rc < 0) {
        goto out;
    }

    moe_build_zipf_cdf(cdf, cfg->experts_per_layer, cfg->zipf_alpha);

    /* 1. Populate all (layer, expert) weight objects onto backing store */
    for (l = 0; l < cfg->layers; l++) {
        for (e = 0; e < cfg->experts_per_layer; e++) {
            uint32_t idx = l * cfg->experts_per_layer + e;
            uint64_t oid = 0x4d4f450000000000ULL | ((uint64_t)l << 24) | e;
            uint64_t loff = (uint64_t)l * (uint64_t)cfg->expert_bytes;
            uint16_t tier = (e < cfg->hbm_experts_per_layer) ? 0u : 1u;

            ai_slot_init(&slots[idx], idx);
            rc = ai_slot_begin_write(&slots[idx], oid, l, AI_OBJ_MOE_EXPERT,
                                     tier, cfg->expert_bytes, cfg->seed,
                                     &res->lifecycle);
            if (rc < 0) {
                goto out;
            }
            rc = ai_payload_fill(wbuf, cfg->expert_bytes, AI_OBJ_MOE_EXPERT,
                                 oid, slots[idx].generation, l, loff, tier,
                                 cfg->seed);
            if (rc < 0) {
                goto out;
            }
            rc = b->ops->put(b, &slots[idx], wbuf, cfg->expert_bytes);
            if (rc < 0) {
                goto out;
            }
            rc = ai_slot_complete_write(&slots[idx], slots[idx].backend_loc,
                                        &res->lifecycle);
            if (rc < 0) {
                goto out;
            }
            /* Pin top-2 hottest Zipf experts per layer in CXL CCA if enabled */
            if (b->cfg.use_cca_pin && b->ops->pin_set && e < 2u) {
                if (b->ops->pin_set(b, &slots[idx], true) == 0) {
                    res->cca_pinned_experts++;
                }
            }
            /* Warm initial HBM with top-ranked experts */
            if (e < cfg->hbm_experts_per_layer) {
                moe_cache_insert(hbm + (size_t)l * cfg->hbm_experts_per_layer,
                                 cfg->hbm_experts_per_layer, l, e, ++tick,
                                 NULL, NULL, NULL);
                if (cfg->dram_policy == AI_DRAM_INCLUSIVE &&
                    cfg->dram_experts_total > 0) {
                    moe_cache_insert(dram, cfg->dram_experts_total, l, e,
                                     tick, NULL, NULL, NULL);
                }
            }
        }
    }

    rng = cfg->seed ^ 0xfeedfacecafebeefULL;

    /* 2. Closed-loop step & layer execution */
    for (step = 0; step < cfg->steps; step++) {
        uint64_t step_start_ns = sim_clock_ns;
        uint32_t fanout = cfg->tokens_per_step * cfg->top_k;

        memset(ready_ns, 0, total_experts * sizeof(*ready_ns));
        memset(prefetched, 0, total_experts * sizeof(*prefetched));

        /* Pre-compute router decisions across layers for lookahead window */
        for (l = 0; l < cfg->layers; l++) {
            uint32_t *dst = routed + (size_t)l * fanout;

            for (uint32_t tok = 0; tok < cfg->tokens_per_step; tok++) {
                uint32_t chosen = 0;

                while (chosen < cfg->top_k) {
                    uint32_t cand = moe_sample_expert(cdf,
                                                      cfg->experts_per_layer,
                                                      &rng);
                    bool dup = false;

                    for (uint32_t j = 0; j < chosen; j++) {
                        if (dst[tok * cfg->top_k + j] == cand) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        dst[tok * cfg->top_k + chosen] = cand;
                        chosen++;
                    }
                }
            }
        }

        for (l = 0; l < cfg->layers; l++) {
            MoeCacheEntry *lhbm = hbm + (size_t)l * cfg->hbm_experts_per_layer;
            uint32_t *cur = routed + (size_t)l * fanout;
            uint64_t layer_sched_ns = sim_clock_ns;
            uint64_t layer_barrier_ns = layer_sched_ns + cfg->layer_compute_ns;
            uint64_t max_done_ns = layer_barrier_ns;

            /* Issue lookahead prefetches for [l + 1 .. l + prefetch_window] */
            for (uint32_t w = 1u;
                 w <= cfg->prefetch_window && (l + w) < cfg->layers; w++) {
                uint32_t pl = l + w;
                MoeCacheEntry *phbm = hbm +
                                      (size_t)pl * cfg->hbm_experts_per_layer;
                uint32_t *pcur = routed + (size_t)pl * fanout;

                for (uint32_t j = 0; j < fanout; j++) {
                    uint32_t pe = pcur[j];
                    uint32_t pidx = pl * cfg->experts_per_layer + pe;

                    if (prefetched[pidx] || ready_ns[pidx] > 0) {
                        continue;
                    }
                    if (moe_cache_lookup(phbm, cfg->hbm_experts_per_layer,
                                         pl, pe, tick) ||
                        moe_cache_lookup(dram, cfg->dram_experts_total,
                                         pl, pe, tick)) {
                        continue;
                    }
                    {
                        uint64_t fetch_dt = 0;

                        rc = moe_ssd_fetch_one(b, &slots[pidx], rbuf, lat_tr,
                                               res, &fetch_dt);
                        if (rc < 0) {
                            goto out;
                        }
                        ready_ns[pidx] = layer_sched_ns + fetch_dt;
                        prefetched[pidx] = true;
                        res->prefetches_issued++;
                    }
                }
            }

            /* Resolve current layer's routed experts with inflight dedup */
            for (uint32_t j = 0; j < fanout; j++) {
                uint32_t ce = cur[j];
                uint32_t idx = l * cfg->experts_per_layer + ce;
                uint64_t done_ns = layer_sched_ns;

                res->total_Selections++;
                if (moe_cache_lookup(lhbm, cfg->hbm_experts_per_layer,
                                     l, ce, ++tick)) {
                    /* Distinguish intra-batch dedup after cold fetch */
                    if (ready_ns[idx] > 0) {
                        res->dedup_hits++;
                        done_ns = ready_ns[idx];
                    } else {
                        res->hbm_hits++;
                    }
                } else if (moe_cache_lookup(dram, cfg->dram_experts_total,
                                            l, ce, ++tick)) {
                    bool ev = false;
                    uint32_t evl = 0, eve = 0;

                    res->dram_hits++;
                    done_ns = layer_sched_ns + cfg->dram_copy_ns;
                    if (cfg->dram_policy == AI_DRAM_EXCLUSIVE) {
                        moe_cache_remove(dram, cfg->dram_experts_total, l, ce);
                    }
                    moe_cache_insert(lhbm, cfg->hbm_experts_per_layer, l, ce,
                                     ++tick, &ev, &evl, &eve);
                    if (ev && cfg->dram_policy == AI_DRAM_EXCLUSIVE &&
                        cfg->dram_experts_total > 0) {
                        moe_cache_insert(dram, cfg->dram_experts_total,
                                         evl, eve, tick, NULL, NULL, NULL);
                    }
                } else {
                    bool ev = false;
                    uint32_t evl = 0, eve = 0;

                    if (prefetched[idx]) {
                        done_ns = ready_ns[idx] + cfg->dram_copy_ns;
                        if (done_ns <= layer_barrier_ns) {
                            res->prefetches_timely++;
                        }
                    } else {
                        uint64_t fetch_dt = 0;

                        rc = moe_ssd_fetch_one(b, &slots[idx], rbuf, lat_tr,
                                               res, &fetch_dt);
                        if (rc < 0) {
                            goto out;
                        }
                        done_ns = layer_sched_ns + fetch_dt +
                                  cfg->dram_copy_ns;
                        ready_ns[idx] = done_ns;
                    }
                    moe_cache_insert(lhbm, cfg->hbm_experts_per_layer, l, ce,
                                     ++tick, &ev, &evl, &eve);
                    if (cfg->dram_policy == AI_DRAM_INCLUSIVE &&
                        cfg->dram_experts_total > 0) {
                        moe_cache_insert(dram, cfg->dram_experts_total, l, ce,
                                         tick, NULL, NULL, NULL);
                    } else if (ev && cfg->dram_policy == AI_DRAM_EXCLUSIVE &&
                               cfg->dram_experts_total > 0) {
                        moe_cache_insert(dram, cfg->dram_experts_total,
                                         evl, eve, tick, NULL, NULL, NULL);
                    }
                }

                if (done_ns > max_done_ns) {
                    max_done_ns = done_ns;
                }
            }

            /*
             * Closed-loop critical-path layer stall:
             *   T_{l,stall} = max(0, max_{e in E_l} T_done(e) - T_{l,barrier})
             */
            if (max_done_ns > layer_barrier_ns) {
                total_stall_ns += (max_done_ns - layer_barrier_ns);
            }
            sim_clock_ns = max_done_ns;
        }
        total_step_ns += (sim_clock_ns - step_start_ns);
    }

    res->critical_stall_total_ms = (double)total_stall_ns / 1e6;
    res->critical_stall_per_step_us = cfg->steps ?
        ((double)total_stall_ns / (double)cfg->steps) / 1e3 : 0.0;
    res->end_to_end_step_mean_us = cfg->steps ?
        ((double)total_step_ns / (double)cfg->steps) / 1e3 : 0.0;
    ai_lat_finish(lat_tr, &res->ssd_fetch_lat);

out:
    free(rbuf);
    free(wbuf);
    free(lat_tr);
    free(cdf);
    free(routed);
    free(prefetched);
    free(ready_ns);
    free(dram);
    free(hbm);
    free(slots);
    return rc;
}
