/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Tier-2 runtime loader and dispatch wrappers for FemuPolicyOps plugins.
 */

#ifndef FEMU_PLUGIN_LOADER_H
#define FEMU_PLUGIN_LOADER_H

#include <pthread.h>
#include "inc/femu-plugin.h"

typedef struct FemuPluginStats {
    uint64_t victim_calls;
    uint64_t classify_calls;
    uint64_t cache_calls;
    uint64_t preempt_calls;
    uint64_t vendor_calls;
} FemuPluginStats;

typedef struct FemuPluginInstance {
    void                 *dl_handle;
    const FemuPluginDesc *desc;
    void                 *ctx;
    pthread_mutex_t       lock;
    char                  path[256];
    char                  name[64];
    char                  version[32];
    char                  arg[256];
    FemuPluginStats       stats;
} FemuPluginInstance;

FemuPluginInstance *femu_plugin_load(const char *so_path,
                                     const FemuPluginDeviceInfo *info,
                                     char **err_out);
void femu_plugin_unload(FemuPluginInstance *inst);

const char *femu_plugin_name(const FemuPluginInstance *inst);
const char *femu_plugin_version(const FemuPluginInstance *inst);

int  femu_plugin_select_victim(FemuPluginInstance *inst,
                               const FemuVictimCand *cands, size_t ncands,
                               uint64_t now_ns, bool force);
int  femu_plugin_classify_write(FemuPluginInstance *inst,
                                const FemuWriteHint *hint);
bool femu_plugin_admit_cache(FemuPluginInstance *inst,
                             const FemuCacheCand *cand);
int  femu_plugin_decide_preempt(FemuPluginInstance *inst,
                                const FemuPreemptCand *cand);
bool femu_plugin_handle_vendor_cmd(FemuPluginInstance *inst,
                                   FemuVendorCmd *cmd);
void femu_plugin_get_stats(const FemuPluginInstance *inst,
                           FemuPluginStats *out);

#endif /* FEMU_PLUGIN_LOADER_H */
