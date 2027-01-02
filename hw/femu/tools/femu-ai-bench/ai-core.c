/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Core payload verifier, Castagnoli CRC-32C, SplitMix64 stream generator,
 * latency percentile tracker, and completion-driven 6-state slot lifecycle.
 */

#define _GNU_SOURCE
#include "ai-bench.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint32_t crc32c_table[256];
static bool crc32c_ready;

static void ai_crc32c_init(void)
{
    uint32_t i;
    int bit;

    if (crc32c_ready) {
        return;
    }
    for (i = 0; i < 256; i++) {
        uint32_t c = i;

        for (bit = 0; bit < 8; bit++) {
            if (c & 1u) {
                c = (c >> 1) ^ 0x82f63b78u;
            } else {
                c >>= 1;
            }
        }
        crc32c_table[i] = c;
    }
    crc32c_ready = true;
}

uint32_t ai_crc32c(uint32_t crc, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    uint32_t c = ~crc;
    size_t i;

    if (!crc32c_ready) {
        ai_crc32c_init();
    }
    for (i = 0; i < len; i++) {
        c = crc32c_table[(c ^ p[i]) & 0xffu] ^ (c >> 8);
    }
    return ~c;
}

uint64_t ai_now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t ai_splitmix64(uint64_t *state)
{
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);

    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static uint64_t ai_stream_word(uint64_t seed, uint64_t object_id,
                               uint32_t generation, uint64_t logical_offset,
                               uint64_t word_index)
{
    uint64_t st = seed ^ (object_id * 0x9e3779b97f4a7c15ULL) ^
                  ((uint64_t)generation << 32) ^
                  (logical_offset * 0xbf58476d1ce4e5b9ULL) ^
                  (word_index * 0x94d049bb133111ebULL);

    return ai_splitmix64(&st);
}

static void ai_fill_body_range(uint8_t *dst, size_t body_off, size_t len,
                               uint64_t seed, uint64_t object_id,
                               uint32_t generation, uint64_t logical_offset)
{
    size_t pos = 0;

    while (pos < len) {
        size_t abs_off = body_off + pos;
        uint64_t widx = (uint64_t)(abs_off / 8u);
        size_t lane = abs_off & 7u;
        uint64_t w = ai_stream_word(seed, object_id, generation,
                                    logical_offset, widx);
        size_t chunk = 8u - lane;

        if (chunk > len - pos) {
            chunk = len - pos;
        }
        if (lane == 0 && chunk == 8u) {
            memcpy(dst + pos, &w, 8u);
        } else {
            uint8_t tmp[8];

            memcpy(tmp, &w, 8u);
            memcpy(dst + pos, tmp + lane, chunk);
        }
        pos += chunk;
    }
}

int ai_payload_fill(void *buf, size_t total_len, uint16_t kind,
                    uint64_t object_id, uint32_t generation,
                    uint32_t layer_id, uint64_t logical_offset,
                    uint32_t ruh_hint, uint64_t seed)
{
    AiObjectHeader hdr;
    uint8_t *bytes = (uint8_t *)buf;
    size_t body_len;

    if (!buf || total_len < AI_HEADER_BYTES || total_len > UINT32_MAX) {
        return -EINVAL;
    }
    body_len = total_len - AI_HEADER_BYTES;
    ai_fill_body_range(bytes + AI_HEADER_BYTES, 0, body_len, seed,
                       object_id, generation, logical_offset);

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = AI_OBJ_MAGIC;
    hdr.version = AI_OBJ_VERSION;
    hdr.kind = kind;
    hdr.object_id = object_id;
    hdr.generation = generation;
    hdr.layer_id = layer_id;
    hdr.logical_offset = logical_offset;
    hdr.payload_length = (uint32_t)body_len;
    hdr.ruh_hint = ruh_hint;
    hdr.seed = seed;
    hdr.payload_crc32c = ai_crc32c(0, bytes + AI_HEADER_BYTES, body_len);
    hdr.header_crc32c = ai_crc32c(0, &hdr,
                                  offsetof(AiObjectHeader, header_crc32c));
    memcpy(bytes, &hdr, sizeof(hdr));
    return 0;
}

int ai_payload_verify_full(const void *buf, size_t total_len,
                           uint64_t expect_obj_id, uint32_t expect_gen,
                           uint32_t expect_layer, uint64_t expect_offset,
                           AiLifecycleStats *stats)
{
    AiObjectHeader hdr;
    const uint8_t *bytes = (const uint8_t *)buf;
    uint32_t hcrc, pcrc;

    if (stats) {
        stats->crc_checks++;
    }
    if (!buf || total_len < AI_HEADER_BYTES) {
        if (stats) {
            stats->crc_failures++;
        }
        return -EINVAL;
    }
    memcpy(&hdr, bytes, sizeof(hdr));
    if (hdr.magic != AI_OBJ_MAGIC || hdr.version != AI_OBJ_VERSION) {
        if (stats) {
            stats->crc_failures++;
        }
        return -EBADMSG;
    }
    hcrc = ai_crc32c(0, &hdr, offsetof(AiObjectHeader, header_crc32c));
    if (hcrc != hdr.header_crc32c) {
        if (stats) {
            stats->crc_failures++;
        }
        return -EBADMSG;
    }
    if (hdr.object_id != expect_obj_id || hdr.generation != expect_gen ||
        hdr.layer_id != expect_layer || hdr.logical_offset != expect_offset ||
        (size_t)hdr.payload_length + AI_HEADER_BYTES != total_len) {
        if (stats) {
            stats->crc_failures++;
        }
        return -ESTALE;
    }
    pcrc = ai_crc32c(0, bytes + AI_HEADER_BYTES, hdr.payload_length);
    if (pcrc != hdr.payload_crc32c) {
        if (stats) {
            stats->crc_failures++;
        }
        return -EBADMSG;
    }
    return 0;
}

int ai_payload_verify_slice(const void *slice_buf, size_t slice_len,
                            size_t slice_off, size_t total_len,
                            uint64_t object_id, uint32_t generation,
                            uint64_t logical_offset, uint64_t seed,
                            AiLifecycleStats *stats)
{
    const uint8_t *got = (const uint8_t *)slice_buf;
    size_t pos = 0;

    if (stats) {
        stats->slice_checks++;
    }
    if (!slice_buf || total_len < AI_HEADER_BYTES ||
        slice_off < AI_HEADER_BYTES || slice_off + slice_len > total_len) {
        if (stats) {
            stats->crc_failures++;
        }
        return -EINVAL;
    }
    while (pos < slice_len) {
        uint8_t expect[256];
        size_t chunk = slice_len - pos;

        if (chunk > sizeof(expect)) {
            chunk = sizeof(expect);
        }
        ai_fill_body_range(expect, (slice_off - AI_HEADER_BYTES) + pos, chunk,
                           seed, object_id, generation, logical_offset);
        if (memcmp(got + pos, expect, chunk) != 0) {
            if (stats) {
                stats->crc_failures++;
            }
            return -EBADMSG;
        }
        pos += chunk;
    }
    return 0;
}

void ai_slot_init(AiObjSlot *slot, uint64_t slot_idx)
{
    memset(slot, 0, sizeof(*slot));
    slot->state = AI_STATE_ABSENT;
    slot->slot_idx = slot_idx;
}

int ai_slot_begin_write(AiObjSlot *slot, uint64_t object_id, uint32_t layer_id,
                        uint16_t kind, uint16_t ruh_tier, uint32_t byte_len,
                        uint64_t seed, AiLifecycleStats *stats)
{
    if (!slot || (slot->state != AI_STATE_ABSENT &&
                  slot->state != AI_STATE_REUSABLE) ||
        slot->active_readers != 0) {
        if (stats) {
            stats->violations++;
        }
        return -EPROTO;
    }
    if (slot->state == AI_STATE_REUSABLE && stats) {
        stats->slots_reused++;
    }
    slot->generation++;
    if (slot->generation == 0) {
        slot->generation = 1;
    }
    slot->object_id = object_id;
    slot->layer_id = layer_id;
    slot->kind = kind;
    slot->ruh_tier = ruh_tier;
    slot->byte_len = byte_len;
    slot->seed = seed;
    slot->pinned = false;
    slot->state = AI_STATE_WRITE_IN_FLIGHT;
    if (stats) {
        stats->transitions++;
        stats->writes_started++;
    }
    return 0;
}

int ai_slot_complete_write(AiObjSlot *slot, uint64_t backend_loc,
                           AiLifecycleStats *stats)
{
    if (!slot || slot->state != AI_STATE_WRITE_IN_FLIGHT) {
        if (stats) {
            stats->violations++;
        }
        return -EPROTO;
    }
    slot->backend_loc = backend_loc;
    slot->state = AI_STATE_RESIDENT;
    if (stats) {
        stats->transitions++;
        stats->writes_completed++;
    }
    return 0;
}

int ai_slot_begin_read(AiObjSlot *slot, AiLifecycleStats *stats)
{
    if (!slot || slot->state != AI_STATE_RESIDENT) {
        if (stats) {
            stats->violations++;
        }
        return -EPROTO;
    }
    slot->active_readers++;
    if (stats) {
        stats->reads_started++;
    }
    return 0;
}

int ai_slot_complete_read(AiObjSlot *slot, AiLifecycleStats *stats)
{
    if (!slot || slot->active_readers == 0 ||
        (slot->state != AI_STATE_RESIDENT &&
         slot->state != AI_STATE_EVICTING)) {
        if (stats) {
            stats->violations++;
        }
        return -EPROTO;
    }
    slot->active_readers--;
    if (stats) {
        stats->reads_completed++;
    }
    return 0;
}

int ai_slot_begin_evict(AiObjSlot *slot, AiLifecycleStats *stats)
{
    if (!slot || slot->state != AI_STATE_RESIDENT || slot->pinned) {
        if (stats) {
            stats->violations++;
        }
        return -EPROTO;
    }
    slot->state = AI_STATE_EVICTING;
    if (stats) {
        stats->transitions++;
        stats->evictions_started++;
    }
    return 0;
}

int ai_slot_begin_trim(AiObjSlot *slot, AiLifecycleStats *stats)
{
    if (!slot || slot->state != AI_STATE_EVICTING ||
        slot->active_readers != 0) {
        if (stats) {
            stats->violations++;
        }
        return -EPROTO;
    }
    slot->state = AI_STATE_TRIM_IN_FLIGHT;
    if (stats) {
        stats->transitions++;
        stats->trims_started++;
    }
    return 0;
}

int ai_slot_complete_trim(AiObjSlot *slot, AiLifecycleStats *stats)
{
    if (!slot || slot->state != AI_STATE_TRIM_IN_FLIGHT ||
        slot->active_readers != 0) {
        if (stats) {
            stats->violations++;
        }
        return -EPROTO;
    }
    slot->state = AI_STATE_REUSABLE;
    if (stats) {
        stats->transitions++;
        stats->trims_completed++;
    }
    return 0;
}

void ai_lat_reset(AiLatTracker *tr)
{
    memset(tr, 0, sizeof(*tr));
}

/* SplitMix64 indexed by observation number, independent of workload RNG. */
static uint64_t lat_draw(uint64_t n)
{
    uint64_t x = n * UINT64_C(0x9e3779b97f4a7c15);

    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

void ai_lat_record(AiLatTracker *tr, uint64_t ns)
{
    uint64_t idx = tr->count++;

    tr->sum_ns += ns;
    if (ns > tr->max_ns) {
        tr->max_ns = ns;
    }
    if (idx < AI_LAT_SAMPLES_MAX) {
        tr->samples[idx] = ns;
    } else {
        /* Algorithm R needs a draw over the full 64-bit count. */
        uint64_t r = lat_draw(tr->count) % tr->count;

        if (r < AI_LAT_SAMPLES_MAX) {
            tr->samples[r] = ns;
        }
    }
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;

    return (va > vb) - (va < vb);
}

void ai_lat_finish(AiLatTracker *tr, AiLatSummary *out)
{
    uint64_t n;
    uint64_t *sorted;

    memset(out, 0, sizeof(*out));
    if (!tr || tr->count == 0) {
        return;
    }
    out->count = tr->count;
    out->mean_us = ((double)tr->sum_ns / (double)tr->count) / 1000.0;
    out->max_us = (double)tr->max_ns / 1000.0;

    n = tr->count < AI_LAT_SAMPLES_MAX ? tr->count : AI_LAT_SAMPLES_MAX;
    sorted = tr->samples;
    qsort(sorted, (size_t)n, sizeof(uint64_t), cmp_u64);

    /* Nearest rank is one-based, including at exact percent boundaries. */
    out->p50_us = (double)sorted[(n * 50 - 1) / 100] / 1000.0;
    out->p95_us = (double)sorted[(n * 95 - 1) / 100] / 1000.0;
    out->p99_us = (double)sorted[(n * 99 - 1) / 100] / 1000.0;
    out->p999_us = (double)sorted[(n * 999 - 1) / 1000] / 1000.0;
}
