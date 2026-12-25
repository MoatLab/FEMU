/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Tier-2 dynamic shared-library loader for FemuPolicyOps v1 plugins.
 * Compiles identically inside QEMU and standalone libfemu-core binaries.
 */

#include "qemu/osdep.h"
#include <dlfcn.h>
#include <limits.h>
#include <sys/stat.h>
#include "femu-plugin-loader.h"

static void set_plugin_err(char **err_out, const char *fmt, ...)
    G_GNUC_PRINTF(2, 3);

static void set_plugin_err(char **err_out, const char *fmt, ...)
{
    va_list ap;
    va_list ap_copy;
    int need;
    char *buf;

    if (!err_out) {
        return;
    }
    va_start(ap, fmt);
    va_copy(ap_copy, ap);
    need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) {
        va_end(ap_copy);
        *err_out = NULL;
        return;
    }
    buf = malloc((size_t)need + 1);
    if (buf) {
        vsnprintf(buf, (size_t)need + 1, fmt, ap_copy);
    }
    va_end(ap_copy);
    *err_out = buf;
}

FemuPluginInstance *femu_plugin_load(const char *so_path,
                                     const FemuPluginDeviceInfo *info,
                                     char **err_out)
{
    void *handle;
    void *sym;
    FemuPluginEntryFn entry;
    const FemuPluginDesc *desc;
    FemuPluginInstance *inst;
    FemuPluginDeviceInfo local_info;
    char err_buf[256] = { 0 };
    char resolved[PATH_MAX];
    struct stat st;
    const char *allow_dir = getenv("FEMU_PLUGIN_DIR");

    if (err_out) {
        *err_out = NULL;
    }
    if (!so_path || !*so_path) {
        set_plugin_err(err_out, "policy_plugin path is empty");
        return NULL;
    }
    if (!realpath(so_path, resolved) || stat(resolved, &st) != 0 ||
        !S_ISREG(st.st_mode)) {
        set_plugin_err(err_out,
                       "policy_plugin '%s' must be an existing regular file",
                       so_path);
        return NULL;
    }
    if (allow_dir && *allow_dir) {
        char base[PATH_MAX];
        size_t blen;

        if (!realpath(allow_dir, base)) {
            set_plugin_err(err_out, "FEMU_PLUGIN_DIR '%s' is invalid",
                           allow_dir);
            return NULL;
        }
        blen = strlen(base);
        if (strncmp(resolved, base, blen) != 0 ||
            (resolved[blen] != '/' && resolved[blen] != '\0')) {
            set_plugin_err(err_out,
                           "policy_plugin '%s' escapes FEMU_PLUGIN_DIR '%s'",
                           resolved, base);
            return NULL;
        }
    }

    dlerror();
    handle = dlopen(resolved, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char *dle = dlerror();

        set_plugin_err(err_out, "failed to load plugin '%s': %s",
                       so_path, dle ? dle : "unknown dlopen error");
        return NULL;
    }

    dlerror();
    sym = dlsym(handle, FEMU_PLUGIN_ENTRY_SYM);
    if (!sym) {
        const char *dle = dlerror();

        set_plugin_err(err_out, "plugin '%s' missing symbol '%s': %s",
                       so_path, FEMU_PLUGIN_ENTRY_SYM,
                       dle ? dle : "not found");
        dlclose(handle);
        return NULL;
    }

    memcpy(&entry, &sym, sizeof(entry));
    desc = entry();
    if (!desc) {
        set_plugin_err(err_out, "plugin '%s': %s returned NULL",
                       so_path, FEMU_PLUGIN_ENTRY_SYM);
        dlclose(handle);
        return NULL;
    }
    if (desc->abi_version != FEMU_PLUGIN_ABI_VERSION) {
        set_plugin_err(err_out,
                       "plugin '%s' ABI version %u != expected %u",
                       so_path, desc->abi_version, FEMU_PLUGIN_ABI_VERSION);
        dlclose(handle);
        return NULL;
    }
    if (!desc->name || !*desc->name) {
        set_plugin_err(err_out, "plugin '%s' has empty descriptor name",
                       so_path);
        dlclose(handle);
        return NULL;
    }

    memset(&local_info, 0, sizeof(local_info));
    if (info) {
        local_info = *info;
    }
    local_info.abi_version = FEMU_PLUGIN_ABI_VERSION;

    inst = calloc(1, sizeof(*inst));
    if (!inst) {
        set_plugin_err(err_out, "out of memory allocating plugin instance");
        dlclose(handle);
        return NULL;
    }
    inst->dl_handle = handle;
    inst->desc = desc;
    pthread_mutex_init(&inst->lock, NULL);
    snprintf(inst->path, sizeof(inst->path), "%.255s", resolved);
    snprintf(inst->name, sizeof(inst->name), "%s", desc->name);
    snprintf(inst->version, sizeof(inst->version), "%s",
             desc->version ? desc->version : "0.0");
    if (local_info.arg) {
        snprintf(inst->arg, sizeof(inst->arg), "%s", local_info.arg);
    }

    if (desc->init) {
        inst->ctx = desc->init(&local_info, err_buf, sizeof(err_buf));
        if (!inst->ctx) {
            set_plugin_err(err_out, "plugin '%s' init failed: %s",
                           inst->name,
                           err_buf[0] ? err_buf : "init returned NULL");
            pthread_mutex_destroy(&inst->lock);
            free(inst);
            dlclose(handle);
            return NULL;
        }
    }
    return inst;
}

void femu_plugin_unload(FemuPluginInstance *inst)
{
    if (!inst) {
        return;
    }
    if (inst->desc && inst->desc->exit) {
        pthread_mutex_lock(&inst->lock);
        inst->desc->exit(inst->ctx);
        pthread_mutex_unlock(&inst->lock);
    }
    pthread_mutex_destroy(&inst->lock);
    if (inst->dl_handle) {
        dlclose(inst->dl_handle);
    }
    free(inst);
}

const char *femu_plugin_name(const FemuPluginInstance *inst)
{
    return inst ? inst->name : "none";
}

const char *femu_plugin_version(const FemuPluginInstance *inst)
{
    return inst ? inst->version : "0.0";
}

int femu_plugin_select_victim(FemuPluginInstance *inst,
                              const FemuVictimCand *cands, size_t ncands,
                              uint64_t now_ns, bool force)
{
    int idx;

    if (!inst || !inst->desc || !inst->desc->select_victim || !ncands) {
        return -1;
    }
    pthread_mutex_lock(&inst->lock);
    inst->stats.victim_calls++;
    idx = inst->desc->select_victim(inst->ctx, cands, ncands, now_ns, force);
    pthread_mutex_unlock(&inst->lock);
    if (idx < 0 || (size_t)idx >= ncands) {
        return -1;
    }
    return idx;
}

int femu_plugin_classify_write(FemuPluginInstance *inst,
                               const FemuWriteHint *hint)
{
    int cls;

    if (!inst || !inst->desc || !inst->desc->classify_write || !hint) {
        return FEMU_PLUGIN_CLASS_DEFAULT;
    }
    pthread_mutex_lock(&inst->lock);
    inst->stats.classify_calls++;
    cls = inst->desc->classify_write(inst->ctx, hint);
    pthread_mutex_unlock(&inst->lock);
    if (cls < FEMU_PLUGIN_CLASS_DATA || cls > FEMU_PLUGIN_CLASS_GC) {
        return FEMU_PLUGIN_CLASS_DEFAULT;
    }
    return cls;
}

bool femu_plugin_admit_cache(FemuPluginInstance *inst,
                             const FemuCacheCand *cand)
{
    bool ok;

    if (!inst || !inst->desc || !inst->desc->admit_cache || !cand) {
        return true;
    }
    pthread_mutex_lock(&inst->lock);
    inst->stats.cache_calls++;
    ok = inst->desc->admit_cache(inst->ctx, cand);
    pthread_mutex_unlock(&inst->lock);
    return ok;
}

int femu_plugin_decide_preempt(FemuPluginInstance *inst,
                               const FemuPreemptCand *cand)
{
    int dec;

    if (!inst || !inst->desc || !inst->desc->decide_preempt || !cand) {
        return FEMU_PLUGIN_PREEMPT_DEFAULT;
    }
    pthread_mutex_lock(&inst->lock);
    inst->stats.preempt_calls++;
    dec = inst->desc->decide_preempt(inst->ctx, cand);
    pthread_mutex_unlock(&inst->lock);
    if (dec != FEMU_PLUGIN_PREEMPT_WAIT && dec != FEMU_PLUGIN_PREEMPT_ALLOW) {
        return FEMU_PLUGIN_PREEMPT_DEFAULT;
    }
    return dec;
}

bool femu_plugin_handle_vendor_cmd(FemuPluginInstance *inst,
                                   FemuVendorCmd *cmd)
{
    int rc;

    if (!inst || !inst->desc || !inst->desc->handle_vendor_cmd || !cmd) {
        return false;
    }
    pthread_mutex_lock(&inst->lock);
    cmd->handled = false;
    rc = inst->desc->handle_vendor_cmd(inst->ctx, cmd);
    if (rc == 0 && cmd->handled) {
        inst->stats.vendor_calls++;
        pthread_mutex_unlock(&inst->lock);
        return true;
    }
    pthread_mutex_unlock(&inst->lock);
    return false;
}

void femu_plugin_get_stats(const FemuPluginInstance *inst,
                           FemuPluginStats *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (inst) {
        pthread_mutex_lock(&((FemuPluginInstance *)inst)->lock);
        *out = inst->stats;
        pthread_mutex_unlock(&((FemuPluginInstance *)inst)->lock);
    }
}
