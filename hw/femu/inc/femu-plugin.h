/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Tier-1 public runtime plugin ABI (FemuPolicyOps v1).
 *
 * Pure standard C11 header (no QEMU or GLib headers) so external researchers
 * can compile out-of-tree shared libraries (.so) against this single header
 * and load them into QEMU (-device femu,policy_plugin=...) or standalone
 * libfemu-core runners (femu-model, femu-hostd, femu-nvmf).
 *
 * A plugin exports a single C symbol:
 *   const FemuPluginDesc *femu_plugin_init(void);
 *
 * Threading & safety rules:
 * - Hooks run on the FTL thread (or standalone caller thread) and must not
 *   sleep, take blocking locks, or touch guest memory directly.
 * - Optional hooks may be NULL to keep FEMU's built-in policy behavior.
 */

#ifndef FEMU_INC_PLUGIN_H
#define FEMU_INC_PLUGIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FEMU_PLUGIN_ABI_VERSION  1U
#define FEMU_PLUGIN_ENTRY_SYM    "femu_plugin_init"

/* Write placement classes returned by classify_write() */
enum {
    FEMU_PLUGIN_CLASS_DEFAULT = -1,
    FEMU_PLUGIN_CLASS_DATA    = 0,
    FEMU_PLUGIN_CLASS_LOG     = 1,
    FEMU_PLUGIN_CLASS_HOT     = 2,
    FEMU_PLUGIN_CLASS_GC      = 3,
};

/* Preemption decisions returned by decide_preempt() */
enum {
    FEMU_PLUGIN_PREEMPT_DEFAULT = -1,
    FEMU_PLUGIN_PREEMPT_WAIT    = 0,
    FEMU_PLUGIN_PREEMPT_ALLOW   = 1,
};

/* Device geometry and config passed once to FemuPluginDesc.init() */
typedef struct FemuPluginDeviceInfo {
    uint32_t abi_version;
    uint32_t page_bytes;
    uint64_t devsz_mb;
    int32_t  nchs;
    int32_t  luns_per_ch;
    int32_t  pls_per_lun;
    int32_t  pgs_per_blk;
    int32_t  blks_per_pl;
    int32_t  tt_lines;
    bool     fdp_enabled;
    const char *arg;
} FemuPluginDeviceInfo;

/* Candidate victim line snapshot passed to select_victim() */
typedef struct FemuVictimCand {
    int32_t  line_id;
    int32_t  vpc;
    int32_t  ipc;
    int32_t  pgs_per_line;
    uint32_t erase_cnt;
    uint32_t pad;
    uint64_t close_time_ns;
    uint64_t open_time_ns;
    uint64_t close_seq;
    uint64_t stream_tag;
} FemuVictimCand;

/* Host/GC write context passed to classify_write() */
typedef struct FemuWriteHint {
    uint64_t lpn;
    uint64_t slba;
    uint32_t nlb;
    uint32_t nsid;
    uint16_t stream_id;
    uint16_t placement_id;
    int32_t  io_type;
    uint64_t now_ns;
    bool     is_overwrite;
} FemuWriteHint;

/* Read-cache admission candidate passed to admit_cache() */
typedef struct FemuCacheCand {
    uint64_t lpn;
    uint32_t nsid;
    uint32_t cache_used;
    uint32_t cache_cap;
    bool     is_read;
    uint64_t now_ns;
} FemuCacheCand;

/* NAND die preemption context passed to decide_preempt() */
typedef struct FemuPreemptCand {
    uint32_t ch;
    uint32_t lun;
    uint8_t  cur_op;
    uint8_t  incoming_op;
    uint16_t pad;
    uint32_t suspends_done;
    uint64_t remaining_ns;
    uint64_t now_ns;
} FemuPreemptCand;

/* Custom vendor NVMe I/O opcode (0xc0..0xff) passed to handle_vendor_cmd() */
typedef struct FemuVendorCmd {
    uint8_t  opcode;
    uint8_t  flags;
    uint16_t cid;
    uint32_t nsid;
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
    uint64_t now_ns;
    uint32_t data_len;
    void    *data;
    /* Outputs populated by the plugin when handled is set true */
    uint16_t status;
    uint16_t out_pad;
    uint32_t cqe_dw0;
    uint64_t modeled_lat_ns;
    bool     handled;
} FemuVendorCmd;

/* Plugin descriptor returned by femu_plugin_init() */
typedef struct FemuPluginDesc {
    uint32_t    abi_version;
    uint32_t    reserved;
    const char *name;
    const char *version;

    void *(*init)(const FemuPluginDeviceInfo *info, char *err_buf,
                  size_t err_len);
    void  (*exit)(void *ctx);

    int   (*select_victim)(void *ctx, const FemuVictimCand *cands,
                           size_t ncands, uint64_t now_ns, bool force);
    int   (*classify_write)(void *ctx, const FemuWriteHint *hint);
    bool  (*admit_cache)(void *ctx, const FemuCacheCand *cand);
    int   (*decide_preempt)(void *ctx, const FemuPreemptCand *cand);
    int   (*handle_vendor_cmd)(void *ctx, FemuVendorCmd *cmd);
} FemuPluginDesc;

typedef const FemuPluginDesc *(*FemuPluginEntryFn)(void);

/* Prototype exported by every FemuPolicyOps v1 plugin shared library. */
const FemuPluginDesc *femu_plugin_init(void);

#endif /* FEMU_INC_PLUGIN_H */
