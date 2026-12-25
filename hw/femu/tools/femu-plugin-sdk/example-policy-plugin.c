/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Reference FemuPolicyOps v1 runtime plugin demonstrating:
 *  - Custom age-weighted cost-benefit GC victim selection
 *  - Frequency-sketched hot/cold write placement classification
 *  - Selective read-cache admission filtering
 *  - Custom vendor NVMe I/O opcode 0xc2 (returns live plugin telemetry)
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "femu-plugin.h"

#define HOT_SKETCH_SLOTS 1024U
#define VENDOR_OP_TELEM  0xc2U
#define VENDOR_MAGIC     0xfe40c201U

typedef struct ExamplePluginCtx {
    uint32_t hot_cnt[HOT_SKETCH_SLOTS];
    uint64_t victim_picks;
    uint64_t hot_writes;
    uint64_t cold_writes;
    uint64_t cache_admits;
    uint64_t cache_skips;
    uint64_t vendor_ops;
    bool     prefer_oldest;
    bool     skip_even_cache;
} ExamplePluginCtx;

static void *example_init(const FemuPluginDeviceInfo *info, char *err_buf,
                          size_t err_len)
{
    ExamplePluginCtx *ctx = calloc(1, sizeof(*ctx));

    if (!ctx) {
        snprintf(err_buf, err_len, "out of memory");
        return NULL;
    }
    if (info && info->arg) {
        if (strstr(info->arg, "mode=oldest")) {
            ctx->prefer_oldest = true;
        }
        if (strstr(info->arg, "skip_even")) {
            ctx->skip_even_cache = true;
        }
        if (strstr(info->arg, "fail_init")) {
            snprintf(err_buf, err_len, "requested init failure");
            free(ctx);
            return NULL;
        }
    }
    return ctx;
}

static void example_exit(void *opaque)
{
    free(opaque);
}

static int example_select_victim(void *opaque, const FemuVictimCand *cands,
                                 size_t ncands, uint64_t now_ns, bool force)
{
    ExamplePluginCtx *ctx = opaque;
    int best = -1;
    uint64_t best_score = 0;

    (void)force;
    if (!ctx || !ncands) {
        return -1;
    }
    for (size_t i = 0; i < ncands; i++) {
        const FemuVictimCand *c = &cands[i];
        uint64_t age = now_ns > c->close_time_ns ?
                       (now_ns - c->close_time_ns) / 1000ULL + 1ULL : 1ULL;
        uint64_t score;

        if (ctx->prefer_oldest) {
            score = (UINT64_MAX - c->close_seq);
        } else {
            uint64_t denom = (uint64_t)(c->vpc > 0 ? c->vpc : 1);

            score = ((uint64_t)(c->ipc + 1) * age) / denom;
        }
        if (best < 0 || score > best_score) {
            best = (int)i;
            best_score = score;
        }
    }
    if (best >= 0) {
        ctx->victim_picks++;
    }
    return best;
}

static int example_classify_write(void *opaque, const FemuWriteHint *hint)
{
    ExamplePluginCtx *ctx = opaque;
    uint32_t slot;

    if (!ctx || !hint) {
        return FEMU_PLUGIN_CLASS_DEFAULT;
    }
    slot = (uint32_t)((hint->lpn * 2654435761ULL) & (HOT_SKETCH_SLOTS - 1U));
    ctx->hot_cnt[slot]++;
    if (hint->is_overwrite || ctx->hot_cnt[slot] >= 2U) {
        ctx->hot_writes++;
        return FEMU_PLUGIN_CLASS_HOT;
    }
    ctx->cold_writes++;
    return FEMU_PLUGIN_CLASS_DATA;
}

static bool example_admit_cache(void *opaque, const FemuCacheCand *cand)
{
    ExamplePluginCtx *ctx = opaque;

    if (!ctx || !cand) {
        return true;
    }
    if (ctx->skip_even_cache && ((cand->lpn & 1ULL) == 0)) {
        ctx->cache_skips++;
        return false;
    }
    ctx->cache_admits++;
    return true;
}

static int example_vendor_cmd(void *opaque, FemuVendorCmd *cmd)
{
    ExamplePluginCtx *ctx = opaque;

    if (!ctx || !cmd || cmd->opcode != VENDOR_OP_TELEM) {
        return 0;
    }
    ctx->vendor_ops++;
    cmd->handled = true;
    cmd->status = 0;
    cmd->cqe_dw0 = (uint32_t)ctx->victim_picks;
    cmd->modeled_lat_ns = 12345ULL;
    if (cmd->data && cmd->data_len >= 32U) {
        uint32_t hdr[8];

        hdr[0] = VENDOR_MAGIC;
        hdr[1] = (uint32_t)ctx->victim_picks;
        hdr[2] = (uint32_t)ctx->hot_writes;
        hdr[3] = (uint32_t)ctx->cold_writes;
        hdr[4] = (uint32_t)ctx->cache_admits;
        hdr[5] = (uint32_t)ctx->cache_skips;
        hdr[6] = (uint32_t)ctx->vendor_ops;
        hdr[7] = cmd->cdw11 ^ VENDOR_MAGIC;
        memcpy(cmd->data, hdr, sizeof(hdr));
    }
    return 0;
}

static const FemuPluginDesc example_desc = {
    .abi_version = FEMU_PLUGIN_ABI_VERSION,
    .name = "example-policy",
    .version = "1.0.0",
    .init = example_init,
    .exit = example_exit,
    .select_victim = example_select_victim,
    .classify_write = example_classify_write,
    .admit_cache = example_admit_cache,
    .handle_vendor_cmd = example_vendor_cmd,
};

const FemuPluginDesc *femu_plugin_init(void)
{
    return &example_desc;
}
