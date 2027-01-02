/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Common physical geometry for the standalone engine and the QEMU FTL. */
#ifndef FEMU_FTL_GEOMETRY_H
#define FEMU_FTL_GEOMETRY_H

#include "ftl.h"

typedef struct FtlGeometry {
    int secsz;
    int secs_per_pg;
    int pgs_per_blk;
    int blks_per_pl;
    int pls_per_lun;
    int luns_per_ch;
    int nchs;
} FtlGeometry;

/*
 * CXL uses one plane per LUN and 4 KiB pages. Keep two working lines
 * beyond the forced GC reserve and at least 7% spare media for copies.
 */
static inline bool ftl_cxl_spare(uint64_t pages, uint64_t line,
                                 uint32_t high, uint32_t blocks)
{
    uint64_t reserve = (uint64_t)((1 - high / 100.0) * blocks);

    return blocks >= reserve + 2 &&
           line * (blocks - reserve - 2) * 100 >= pages * 107;
}

/*
 * Zero blocks selects automatic sizing. Bound every product before
 * narrowing the result or changing the caller's configuration.
 */
static inline bool ftl_cxl_geometry(uint64_t bytes, uint32_t channels,
                                    uint32_t luns, uint32_t pages_per_block,
                                    uint32_t *blocks, uint32_t background,
                                    uint32_t high, uint64_t channel_ns,
                                    bool ftl, char *err, size_t len)
{
    uint64_t pages = bytes / 4096;
    uint64_t line, limit, count;
    uint32_t need;

    if (!channels || channels > (1U << CH_BITS) ||
        !luns || luns > (1U << LUN_BITS) ||
        !pages_per_block || pages_per_block > (1U << PG_BITS) ||
        *blocks > (1U << BLK_BITS) || !background || high < background ||
        high > 100 || channel_ns > 1000000000ULL) {
        snprintf(err, len, "invalid NAND geometry, GC thresholds or timing");
        return false;
    }
    line = (uint64_t)channels * luns * pages_per_block;
    limit = MIN(1ULL << BLK_BITS, INT_MAX / 8 / line);
    count = *blocks ? *blocks : DIV_ROUND_UP(pages * 5 / 4, line) + 4;
    if (count > limit || count < 2 || line * count < pages) {
        snprintf(err, len, "NAND geometry must cover media and fit FTL limits");
        return false;
    }
    need = count;
    if (ftl) {
        while (need < limit && !ftl_cxl_spare(pages, line, high, need)) {
            need++;
        }
        if (!ftl_cxl_spare(pages, line, high, need)) {
            snprintf(err, len,
                     "NAND geometry leaves too little over-provisioning "
                     "for garbage collection at any blocks-per-plane; raise "
                     "gc-threshold-high or use fewer pages per line");
            return false;
        }
        if (*blocks && need > *blocks) {
            snprintf(err, len,
                     "NAND geometry leaves too little over-provisioning "
                     "for garbage collection: blocks-per-plane must be at least "
                     "%u with gc-threshold-high=%u", need, high);
            return false;
        }
    }
    *blocks = need;
    return true;
}

static inline uint32_t femu_fdp_unit_lines(uint64_t runs, uint32_t groups,
                                           uint32_t blocks, uint32_t channels,
                                           uint32_t luns, uint32_t planes,
                                           uint32_t pages, uint32_t sectors,
                                           uint32_t sector_size)
{
    __uint128_t bytes = (__uint128_t)channels * luns * planes * pages *
                        sectors * sector_size / MAX(groups, 1U);
    uint64_t lines = bytes ? runs / bytes : 0;

    return lines && lines <= blocks ? lines : 1;
}

static inline void ftl_geometry_apply(struct ssdparams *spp,
                                      const FtlGeometry *geometry)
{
    spp->secsz = geometry->secsz;
    spp->secs_per_pg = geometry->secs_per_pg;
    spp->pgs_per_blk = geometry->pgs_per_blk;
    spp->blks_per_pl = geometry->blks_per_pl;
    spp->pls_per_lun = geometry->pls_per_lun;
    spp->luns_per_ch = geometry->luns_per_ch;
    spp->nchs = geometry->nchs;
}

/* A flat run of dies must fit the rectangular write pointer window. */
static inline bool femu_fdp_groups_fit(int nchs, int luns, uint32_t nrg)
{
    return nchs > 0 && luns > 0 && nrg &&
           (nchs % nrg == 0 ||
            (nrg % nchs == 0 && luns % (nrg / nchs) == 0));
}

/*
 * The dies of reclaim group @g of @nrg: in the flat order ch x luns_per_ch +
 * lun, the dies [g x D / nrg, (g + 1) x D / nrg). Realize checked that they
 * form whole channels, or LUNs of one channel.
 */
static inline void femu_fdp_rg_window(const struct ssdparams *spp, int nrg,
                                      int g, FemuReclaimGroup *rg)
{
    int per = spp->nchs * spp->luns_per_ch / nrg;
    int d0 = g * per;

    rg->ch0 = d0 / spp->luns_per_ch;
    rg->lun0 = d0 % spp->luns_per_ch;
    if (per >= spp->luns_per_ch) {
        rg->nch = per / spp->luns_per_ch;
        rg->nlun = spp->luns_per_ch;
    } else {
        rg->nch = 1;
        rg->nlun = per;
    }
}

/* A forced threshold below 100% reserves at least one reclaim unit. */
static inline uint64_t femu_fdp_forced_units(int high, uint64_t units)
{
    uint64_t kept = (uint64_t)((1.0 - high / 100.0) * units);

    return !kept && high < 100 ? 1 : kept;
}

/* Check before converting occupancy percentages to unsigned free counts. */
static inline bool ftl_gc_check_thresholds(int background, int forced,
                                           char *err, size_t size)
{
    if (background < 1 || background > 100 || forced < 1 || forced > 100) {
        snprintf(err, size, "gc_thres_pcent and gc_thres_pcent_high "
                 "must be in [1, 100], got %d and %d", background, forced);
        return false;
    }
    if (forced < background) {
        snprintf(err, size, "gc_thres_pcent_high (%d) must not be "
                 "below gc_thres_pcent (%d)", forced, background);
        return false;
    }
    return true;
}

/*
 * Apply the ordinary line-count rule first. The controller may override
 * the idle and forced counts for its configured reserve policy.
 */
static inline void ftl_gc_apply_thresholds(struct ssdparams *spp,
                                           int background, int forced)
{
    spp->gc_thres_pcent = background / 100.0;
    spp->gc_thres_pcent_high = forced / 100.0;
    spp->gc_thres_lines = (int)((1.0 - spp->gc_thres_pcent) * spp->tt_lines);
    spp->gc_idle_lines = spp->gc_thres_lines;
    spp->gc_thres_lines_high =
        (int)((1.0 - spp->gc_thres_pcent_high) * spp->tt_lines);
}

static inline bool ftl_geometry_check(const FtlGeometry *p, char *err,
                                      size_t size)
{
    const struct {
        const char *name;
        int value;
        int max;              /* 0 = no PPA field bound, only positivity */
    } axes[] = {
        { "secsz",       p->secsz,       0 },
        { "secs_per_pg", p->secs_per_pg, 1 << SEC_BITS },
        { "pgs_per_blk", p->pgs_per_blk, 1 << PG_BITS  },
        { "blks_per_pl", p->blks_per_pl, 1 << BLK_BITS },
        { "pls_per_lun", p->pls_per_lun, 1 << PL_BITS  },
        { "luns_per_ch", p->luns_per_ch, 1 << LUN_BITS },
        { "nchs",        p->nchs,        1 << CH_BITS  },
    };
    uint64_t line_pgs;
    uint64_t tt_blks;
    uint64_t pg_bytes;
    uint64_t tt_secs;

    for (size_t i = 0; i < sizeof(axes) / sizeof(axes[0]); i++) {
        if (axes[i].value <= 0) {
            snprintf(err, size, "%s must be greater than 0, got %d",
                        axes[i].name, axes[i].value);
            return false;
        }
        /*
         * An index runs 0..value-1, so a count equal to the field's capacity
         * still addresses within the field; only a larger count aliases.
         */
        if (axes[i].max && axes[i].value > axes[i].max) {
            snprintf(err, size, "%s value %d exceeds the %d addressable "
                        "by its PPA field", axes[i].name, axes[i].value,
                        axes[i].max);
            return false;
        }
    }

    /*
     * Device-wide counts are 64-bit. Each line, FDP unit and block id stays
     * 32-bit, so a line, the block count and the page bytes have a limit.
     * Each product below fits in 64 bits after the per-axis limits above.
     */
    line_pgs = (uint64_t)p->nchs * p->luns_per_ch * p->pls_per_lun *
               p->pgs_per_blk;
    tt_blks = (uint64_t)p->nchs * p->luns_per_ch * p->pls_per_lun *
              p->blks_per_pl;
    pg_bytes = (uint64_t)p->secsz * p->secs_per_pg;
    tt_secs = line_pgs * p->secs_per_pg * p->blks_per_pl;
    if (line_pgs * p->secs_per_pg > INT_MAX) {
        snprintf(err, size, "a line has %" PRIu64 " sectors, more "
                    "than %d; reduce secs_per_pg, pgs_per_blk, "
                    "pls_per_lun, luns_per_ch or nchs, and raise blks_per_pl "
                    "to keep the capacity",
                    line_pgs * p->secs_per_pg, INT_MAX);
        return false;
    }
    if (tt_blks > INT_MAX) {
        snprintf(err, size, "the geometry has %" PRIu64 " blocks, "
                    "more than %d; reduce blks_per_pl, pls_per_lun, "
                    "luns_per_ch or nchs, and raise pgs_per_blk to keep the "
                    "capacity", tt_blks, INT_MAX);
        return false;
    }
    if (pg_bytes > FEMU_MAX_PAGE_BYTES) {
        snprintf(err, size, "a page has %" PRIu64 " bytes, more "
                    "than %d; reduce secsz or secs_per_pg", pg_bytes,
                    FEMU_MAX_PAGE_BYTES);
        return false;
    }
    if (tt_secs > FEMU_MAX_NAND_BYTES / p->secsz) {
        snprintf(err, size, "the geometry has more than %" PRIu64
                    " bytes of NAND; reduce secsz or a geometry axis",
                    FEMU_MAX_NAND_BYTES);
        return false;
    }

    return true;
}

/* Call after validating the axes and applying the frontend's parity mode. */
static inline void ftl_geometry_derive(struct ssdparams *spp)
{
    spp->pg_bytes = (uint64_t)spp->secsz * spp->secs_per_pg;
    spp->pg_shift = (spp->pg_bytes && !(spp->pg_bytes & (spp->pg_bytes - 1))) ?
                    (uint8_t)__builtin_ctzll(spp->pg_bytes) : 0;
    spp->secs_per_blk = spp->secs_per_pg * spp->pgs_per_blk;
    spp->secs_per_pl = (int64_t)spp->secs_per_blk * spp->blks_per_pl;
    spp->secs_per_lun = spp->secs_per_pl * spp->pls_per_lun;
    spp->secs_per_ch = spp->secs_per_lun * spp->luns_per_ch;
    spp->tt_secs = spp->secs_per_ch * spp->nchs;

    spp->pgs_per_pl = (int64_t)spp->pgs_per_blk * spp->blks_per_pl;
    spp->pgs_per_lun = spp->pgs_per_pl * spp->pls_per_lun;
    spp->pgs_per_ch = spp->pgs_per_lun * spp->luns_per_ch;
    spp->tt_pgs = spp->pgs_per_ch * spp->nchs;

    spp->blks_per_lun = spp->blks_per_pl * spp->pls_per_lun;
    spp->blks_per_ch = spp->blks_per_lun * spp->luns_per_ch;
    spp->tt_blks = (int64_t)spp->blks_per_ch * spp->nchs;

    spp->pls_per_ch = spp->pls_per_lun * spp->luns_per_ch;
    spp->tt_pls = spp->pls_per_ch * spp->nchs;

    spp->tt_luns = spp->luns_per_ch * spp->nchs;

    /*
     * A line is one block index taken across every channel, LUN and plane, so
     * there are as many lines as a plane has blocks. With one plane per LUN
     * these are the same numbers as before: blks_per_lun == blks_per_pl.
     */
    spp->blks_per_line = spp->tt_luns * spp->pls_per_lun;
    spp->pgs_per_line = spp->blks_per_line * spp->pgs_per_blk;
    /* rain_parity: one page of each row of the line holds parity */
    spp->line_data_pgs = spp->pgs_per_line -
                         (spp->rain_parity ? spp->pgs_per_line / spp->tt_luns
                                           : 0);
    spp->secs_per_line = spp->pgs_per_line * spp->secs_per_pg;
    spp->tt_lines = spp->blks_per_pl;
}

#endif /* FEMU_FTL_GEOMETRY_H */
