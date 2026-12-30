/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Tier-3 QEMU NVMe controller <-> BBSSD FTL adapter declarations.
 * Core Tier-2 model files include only ftl.h and ftl-internal.h, never this
 * header or nvme.h.
 */

#ifndef FEMU_BBSSD_FTL_QEMU_H
#define FEMU_BBSSD_FTL_QEMU_H

#include "../nvme.h"
#include "ftl.h"

static inline FemuCtrl *ssd_ctrl(const struct ssd *ssd)
{
    return (FemuCtrl *)ssd->ctrl_opaque;
}

/* Consume at most one qtest placement count, even during a QOM reset. */
static inline bool ssd_test_place_fail(struct ssd *ssd)
{
    FemuCtrl *n = ssd_ctrl(ssd);
    uint32_t *count;
    uint32_t v;

    if (!n) {
        return false;
    }
    if (unlikely(qatomic_read(&n->test_place_skip))) {
        count = &n->test_place_skip;
    } else if (unlikely(qatomic_read(&n->test_place_fail))) {
        count = &n->test_place_fail;
    } else {
        return false;
    }
    do {
        v = qatomic_read(count);
    } while (v && qatomic_cmpxchg(count, v, v - 1) != v);
    return v && count == &n->test_place_fail;
}

static inline NvmeNamespace *ssd_ns(const struct ssd *ssd)
{
    return (NvmeNamespace *)ssd->ns_opaque;
}

static inline void ssd_set_ctrl(struct ssd *ssd, FemuCtrl *n)
{
    ssd->ctrl_opaque = n;
}

static inline void ssd_set_ns(struct ssd *ssd, NvmeNamespace *ns)
{
    ssd->ns_opaque = ns;
}

int bb_check_geometry(FemuCtrl *n, Error **errp);
int bb_pd_wl_pages(FemuCtrl *n);
int bb_gc_forced_lines(FemuCtrl *n);
bool bb_gc_base_spare(FemuCtrl *n);
int bb_gc_open_lines(FemuCtrl *n);
void bb_gc_levels(FemuCtrl *n, NvmeNamespace *ns, BbGcLevels *lv);
void bb_warn_gc_levels(FemuCtrl *n, NvmeNamespace *ns);
uint64_t bb_line_data_pgs(const BbCtrlParams *p);
uint64_t bb_eol_line_pgs(const BbCtrlParams *p);
uint64_t bb_eol_reserve_lines(FemuCtrl *n);
uint32_t bb_fdp_lines_per_ru(FemuCtrl *n);
uint64_t bb_fdp_eol_units(FemuCtrl *n);
uint64_t bb_fdp_eol_reserve(FemuCtrl *n);
bool bb_tp_physical(FemuCtrl *n);
uint64_t bb_tier_pool_lines(FemuCtrl *n);
int bb_fdp_slc_blk_pgs(FemuCtrl *n);
uint64_t bb_fdp_slc_units(FemuCtrl *n);
bool bb_tier_check_props(FemuCtrl *n, Error **errp);
void bb_tier_idle(FemuCtrl *n);
void bb_tier_upkeep(FemuCtrl *n);
int bb_tp_reserve_lines(FemuCtrl *n, NvmeNamespace *ns);
uint64_t bb_fdp_forced_units(FemuCtrl *n, uint64_t units);
uint64_t bb_fdp_reserve_units(FemuCtrl *n, NvmeNamespace *ns,
                              uint64_t units);
void bb_fdp_gc_levels(FemuCtrl *n, NvmeNamespace *ns, uint64_t units,
                      BbGcLevels *lv);
int bb_check_capacity(FemuCtrl *n, NvmeNamespace *ns, Error **errp);
uint64_t bb_ftl_bytes(FemuCtrl *n, NvmeNamespace *ns);
int bb_check_gc_frontier(FemuCtrl *n, const char *mode, Error **errp);
int bb_check_gc_idle(FemuCtrl *n, const char *mode, Error **errp);
void bb_plm_idle(FemuCtrl *n);
int bb_check_rber(FemuCtrl *n, const char *mode, Error **errp);
void bb_gc_idle(FemuCtrl *n);
void bb_coordinated_idle(FemuCtrl *n);
void bb_buffer_idle(FemuCtrl *n);
int bb_init_fdp(FemuCtrl *n, NvmeNamespace *ns, const char *mode,
                Error **errp);

bool ftl_tier_init(struct ssd *ssd, FemuCtrl *n);
void ftl_tier_publish(struct ssd *ssd, FemuCtrl *n);

void ssd_durable_push(struct ssd *ssd, NvmeNamespace *ns, uint64_t lpn,
                      uint8_t *undo, uint8_t *state, int64_t done);
void ssd_page_restore(struct ssd *ssd, NvmeNamespace *ns, uint64_t lpn,
                      const uint8_t *undo, const uint8_t *state,
                      const uint8_t *keep);
uint64_t ssd_buffer_flush_ns(struct ssd *ssd, NvmeNamespace *ns,
                             uint64_t stime, bool *held);
int64_t ssd_durable_deadline_ns(struct ssd *ssd, NvmeNamespace *ns);
void ssd_durable_drop_ns(struct ssd *ssd, NvmeNamespace *ns);
uint64_t ssd_write_zeroes(struct ssd *ssd, NvmeRequest *req);
void ssd_deallocate_fdp_ns(struct ssd *ssd, NvmeNamespace *ns);
bool ssd_init(FemuCtrl *n, NvmeNamespace *ns, Error **errp);
void ssd_init_params(struct ssdparams *spp, FemuCtrl *n);

/* byte offset in the FTL of block 0 of @ns */
static inline uint64_t ssd_ns_byte_base(struct ssd *ssd, NvmeNamespace *ns)
{
    FemuCtrl *n = ssd_ctrl(ssd);

    if (!ns || (n && n->ns_channel_groups) ||
        (n && n->ns_mgmt &&
         (le16_to_cpu(n->id_ctrl.oacs) & NVME_OACS_NS_MGMT))) {
        return 0;
    }
    return ns->backend_offset;
}

static inline NvmeNamespace *ssd_lpn_ns(struct ssd *ssd, uint64_t lpn)
{
    FemuCtrl *n = ssd_ctrl(ssd);
    NvmeNamespace *ns;
    uint64_t at, base;
    uint32_t lo = 0;
    uint32_t hi = ssd->nr_ns_slices;

    if (!ssd->nr_ns_slices || !n) {
        return ssd_ns(ssd);
    }
    while (hi - lo > 1) {
        uint32_t mid = lo + (hi - lo) / 2;

        if (ssd->ns_slice_lo[mid] <= lpn) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ns = &n->namespaces[lo];
    at = lpn * (ssd->sp.pg_bytes ? ssd->sp.pg_bytes :
                (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg);
    base = ssd_ns_byte_base(ssd, ns);
    if (ns->allocated && ns->ssd == ssd && at >= base &&
        at - base < ns->size) {
        return ns;
    }
    return ssd_ns(ssd);
}

static inline uint64_t ssd_lba_byte_offset(struct ssd *ssd, NvmeRequest *req,
                                           uint64_t slba)
{
    uint8_t lbads = req->ns ? req->ns->lbaf.lbads : BDRV_SECTOR_BITS;

    return ssd_ns_byte_base(ssd, req->ns) + (slba << lbads);
}

static inline uint64_t ssd_shard_local_lpn(const struct ssd *ssd,
                                           uint64_t g_lpn)
{
    uint64_t mask = (uint64_t)ssd->shard_stripe_pgs - 1ULL;
    uint64_t stripe = g_lpn >> ssd->shard_stripe_pg_shift;
    uint64_t local_stripe = stripe >> ssd->shard_shift;

    return (local_stripe << ssd->shard_stripe_pg_shift) | (g_lpn & mask);
}

static inline void ssd_lpn_range(struct ssd *ssd, NvmeRequest *req,
                                 uint64_t slba, uint64_t nlb,
                                 uint64_t *start_lpn, uint64_t *end_lpn)
{
    uint8_t lbads = req->ns ? req->ns->lbaf.lbads : BDRV_SECTOR_BITS;
    uint64_t off = ssd_lba_byte_offset(ssd, req, slba);
    uint64_t last = off + (nlb << lbads) - 1;
    uint8_t sh = ssd->sp.pg_shift;
    uint64_t s;
    uint64_t e;

    if (likely(sh)) {
        s = off >> sh;
        e = last >> sh;
    } else {
        uint64_t pg = ssd->sp.pg_bytes ? ssd->sp.pg_bytes :
                      (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;

        s = off / pg;
        e = last / pg;
    }
    if (unlikely(ssd->nr_shards > 1)) {
        s = ssd_shard_local_lpn(ssd, s);
        e = ssd_shard_local_lpn(ssd, e);
    }
    *start_lpn = s;
    *end_lpn = e;
}

static inline bool ssd_lpn_range_full(struct ssd *ssd, NvmeRequest *req,
                                      uint64_t slba, uint64_t nlb,
                                      uint64_t *start_lpn, uint64_t *end_lpn)
{
    uint64_t pg = ssd->sp.pg_bytes ? ssd->sp.pg_bytes :
                  (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;
    uint8_t lbads = req->ns ? req->ns->lbaf.lbads : BDRV_SECTOR_BITS;
    uint64_t off = ssd_lba_byte_offset(ssd, req, slba);
    uint8_t sh = ssd->sp.pg_shift;
    uint64_t first = sh ? ((off + pg - 1) >> sh) : DIV_ROUND_UP(off, pg);
    uint64_t past = sh ? ((off + (nlb << lbads)) >> sh) :
                    ((off + (nlb << lbads)) / pg);
    uint64_t s;
    uint64_t e;

    if (past <= first) {
        return false;
    }
    s = first;
    e = past - 1;
    if (unlikely(ssd->nr_shards > 1)) {
        s = ssd_shard_local_lpn(ssd, s);
        e = ssd_shard_local_lpn(ssd, e);
    }
    *start_lpn = s;
    *end_lpn = e;
    return true;
}

static inline void ssd_count_partial_pages(struct ssd *ssd, NvmeRequest *req,
                                           uint64_t slba, uint64_t nlb)
{
    uint8_t lbads = req->ns ? req->ns->lbaf.lbads : BDRV_SECTOR_BITS;
    uint64_t start = ssd_lba_byte_offset(ssd, req, slba);
    uint64_t end = start + (nlb << lbads);
    uint8_t sh = ssd->sp.pg_shift;

    if (!nlb) {
        return;
    }
    if (likely(sh)) {
        uint64_t mask = ssd->sp.pg_bytes - 1;
        uint64_t s_rem = start & mask;
        uint64_t e_rem = end & mask;

        if (s_rem && ssd->unaligned_writes != UINT64_MAX) {
            qatomic_set(&ssd->unaligned_writes, ssd->unaligned_writes + 1);
        }
        if ((start >> sh) == ((end - 1) >> sh)) {
            ssd->partial_page_writes += (s_rem || e_rem);
            return;
        }
        ssd->partial_page_writes += (s_rem != 0) + (e_rem != 0);
        return;
    }
    {
        uint64_t pg = ssd->sp.pg_bytes ? ssd->sp.pg_bytes :
                      (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;

        if (start % pg && ssd->unaligned_writes != UINT64_MAX) {
            qatomic_set(&ssd->unaligned_writes, ssd->unaligned_writes + 1);
        }
        if (start / pg == (end - 1) / pg) {
            ssd->partial_page_writes += start % pg || end % pg;
            return;
        }
        ssd->partial_page_writes += (start % pg != 0) + (end % pg != 0);
    }
}

uint64_t ssd_read(struct ssd *ssd, NvmeRequest *req);
bool bb_inline_supported(struct ssd *ssd);
bool bb_try_inline_read(NvmeRequest *req, int poller);

/* Short writes spanning multiple pages must bypass the page buffer. */
static inline bool ssd_write_snap_all(struct ssd *ssd, NvmeRequest *req,
                                      uint32_t nlb)
{
    return ssd_ctrl(ssd)->awupf_lbas && req->write_data &&
           nlb <= ssd_ctrl(ssd)->awupf_lbas;
}

static inline bool ssd_write_txn(struct ssd *ssd, NvmeRequest *req,
                                 uint32_t nlb, uint64_t first, uint64_t last)
{
    return first != last && ssd_write_snap_all(ssd, req, nlb);
}

uint64_t ssd_write(struct ssd *ssd, NvmeRequest *req);
uint64_t ssd_trim(struct ssd *ssd, NvmeRequest *req);

void ssd_init_fdp_params(struct ssdparams *spp, FemuCtrl *n);
bool femu_fdp_ssd_init_reclaim_group(FemuCtrl *n, struct ssd *ssd);
bool femu_fdp_ssd_init_ru_handles(FemuCtrl *n, struct ssd *ssd);
void femu_fdp_ssd_publish(FemuCtrl *n, struct ssd *ssd);
void ssd_buffer_wbf_range(struct ssd *ssd, uint64_t first, uint64_t last);
void ssd_buffer_wbf_mark(struct ssd *ssd, NvmeRequest *req,
                         struct buffer_entry *entry);
void ssd_buffer_wbf_fail(struct ssd *ssd, struct buffer_entry *entry);
void fdp_buffer_destage_cut(struct ssd *ssd, uint32_t count, uint64_t stime);
void ssd_buffer_write_data(struct ssd *ssd, NvmeRequest *req, uint64_t lpn,
                           struct buffer_entry *entry);
uint64_t ssd_write_fdp(struct ssd *ssd, NvmeRequest *req);
uint64_t ssd_write_zeroes_fdp_style(FemuCtrl *n, NvmeRequest *req);
void ssd_fdp_count_unprogrammed(FemuCtrl *n, NvmeRequest *req, uint64_t nlb);
uint64_t fdp_buffer_destage_update(struct ssd *ssd, NvmeRequest *req,
                                   bool *held);
void ssd_fdp_update_ruhs(FemuCtrl *n, NvmeRequest *req);
uint64_t ssd_trim_fdp_style(FemuCtrl *n, NvmeRequest *req);

#endif /* FEMU_BBSSD_FTL_QEMU_H */
