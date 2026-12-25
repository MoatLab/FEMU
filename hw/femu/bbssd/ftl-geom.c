/*
 * bbssd FTL geometry setup: derive the ssdparams from the device parameters and
 * allocate the channel / LUN / plane / block / page array that backs the FTL.
 * Split out of the ftl.c monolith; the timing and datapath live elsewhere.
 */
#include "qemu/osdep.h"
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-qemu.h"

/*
 * Free lines at or below which collection is forced. A second frontier (hot
 * data, a stream, or the log of a log-block mapping) takes lines by itself, so
 * it can take the last one while the data frontier, which collection writes
 * into, is nearly full. Keep a line back then, so collection always has one.
 */
int bb_gc_forced_lines(FemuCtrl *n)
{
    const BbCtrlParams *p = &n->bb_params;
    int lines = (int)((1 - p->gc_thres_pcent_high / 100.0) * p->blks_per_pl);

    if (!lines && (p->hot_cold_sep || n->streams ||
                   femu_mapping_name_uses_log_class(p->mapping_scheme))) {
        lines = 1;
    }
    /*
     * With translation pages on flash, one victim can roll both the data
     * pointer and the TP pointer over to a new line, and no TP traffic but
     * the move of a TP line may take these lines (ftl-map-tp.c).
     */
    if (bb_tp_physical(n) && lines < 2) {
        lines = 2;
    }
    /* one free line for the data pointer and one for the collection one */
    if (p->gc_frontier && lines < 2) {
        lines = 2;
    }
    return lines;
}

/* gc_thres_base takes unset, auto, raw or spare */
bool bb_gc_base_valid(const char *base)
{
    return !base || !*base || !strcmp(base, "auto") || !strcmp(base, "raw") ||
           !strcmp(base, "spare");
}

/*
 * Whether the GC percentages count spare lines. raw counts every line, as
 * FEMU always did; auto takes spare once op_pcent sizes the spare.
 */
bool bb_gc_base_spare(FemuCtrl *n)
{
    const char *base = n->bb_params.gc_thres_base;

    if (base && !strcmp(base, "spare")) {
        return true;
    }
    if (base && !strcmp(base, "raw")) {
        return false;
    }
    return (BBSSD(n) || CSD(n)) && n->op_pcent;
}

/* gc_thres_base=spare set by name: such a device refuses a small spare */
static bool bb_gc_base_named_spare(FemuCtrl *n)
{
    const char *base = n->bb_params.gc_thres_base;

    return base && !strcmp(base, "spare");
}

/* write pointers that can each hold a line open at once */
int bb_gc_open_lines(FemuCtrl *n)
{
    const BbCtrlParams *p = &n->bb_params;
    int open = 1;                       /* the data pointer */

    if (n->streams) {
        open += n->streams_max + 1;     /* a pointer per stream, and GC's */
    }
    if (p->hot_cold_sep) {
        open += 1;
    }
    if (p->gc_frontier) {
        open += 1;
    }
    if (femu_mapping_name_uses_log_class(p->mapping_scheme)) {
        open += 1;
    }
    return open;
}

/* @pcent of @avail spare units, counted as free units: (100 - pcent) % */
static int64_t bb_gc_spare_share(int64_t avail, int pcent)
{
    return avail > 0 ? avail * (100 - pcent) / 100 : 0;
}

/*
 * bb_gc_levels - the GC levels of the FTL of @ns, in free lines
 *
 * The raw base keeps the expressions ssd_init_params() always used. The
 * spare base takes the percentages of the lines left once every namespace
 * of the FTL is full, as SSD models such as MQSim size the free pool. A
 * pool sized from all the NAND can take nearly the whole spare of a small
 * op_pcent, and every victim is then nearly full. The forced level keeps
 * at least one line per open pointer, so each can roll over once.
 */
void bb_gc_levels(FemuCtrl *n, NvmeNamespace *ns, BbGcLevels *lv)
{
    const BbCtrlParams *p = &n->bb_params;
    uint64_t page = (uint64_t)p->secs_per_pg * p->secsz;
    uint64_t data = bb_line_data_pgs(p);
    int64_t lines = (int64_t)p->blks_per_pl -
                    (n->blk_pe_limit ? n->spare_lines : 0);
    int64_t user = 0;
    int64_t hi = 0;
    int64_t bg;
    int64_t idle;

    lines -= (int64_t)bb_eol_reserve_lines(n) + bb_tp_reserve_lines(n, ns) +
             (int64_t)bb_tier_pool_lines(n);
    if (page && data) {
        user = DIV_ROUND_UP(DIV_ROUND_UP(bb_ftl_bytes(n, ns), page), data);
    }
    /* under FDP the reclaim units are the pool: bb_fdp_gc_levels() */
    lv->spare = bb_gc_base_spare(n) &&
                !(n->subsys && n->subsys->endgrp.fdp.enabled);
    lv->fallback = false;
    lv->need = 0;
    lv->open = bb_gc_open_lines(n);
    lv->avail = lines - user;
    if (lv->spare) {
        hi = MAX(bb_gc_spare_share(lv->avail, p->gc_thres_pcent_high),
                 lv->open);
        /* TP lines: the floor bb_gc_forced_lines() keeps (ftl-map-tp.c) */
        if (bb_tp_physical(n)) {
            hi = MAX(hi, 2);
        }
        lv->need = hi + lv->open + 2;
        /*
         * auto must not refuse a device the raw levels accept, so a spare
         * too small for the spare levels keeps the raw ones.
         */
        if (lv->avail < lv->need && !bb_gc_base_named_spare(n)) {
            lv->spare = false;
            lv->fallback = true;
        }
    }
    if (!lv->spare) {
        lv->hi = bb_gc_forced_lines(n);
        lv->bg = (int)((1 - p->gc_thres_pcent / 100.0) * p->blks_per_pl);
        lv->idle = p->gc_idle_pcent ?
            (int)((1 - p->gc_idle_pcent / 100.0) * p->blks_per_pl) : lv->bg;
        return;
    }
    bg = MAX(bb_gc_spare_share(lv->avail, p->gc_thres_pcent), hi + 1);
    idle = p->gc_idle_pcent ?
           MAX(bb_gc_spare_share(lv->avail, p->gc_idle_pcent), hi + 1) : bg;
    lv->hi = hi;
    lv->bg = bg;
    lv->idle = idle;
}

/*
 * "base hi bg avail open": the levels the FTL applies, with the spare and
 * the open pointers they were derived from (x-gc-lines). Under FDP, the
 * free units of reclaim group 0.
 */
char *ssd_gc_levels_report(struct ssd *ssd)
{
    BbGcLevels lv;

    /* FDP: the units of reclaim group 0 */
    if (ssd->fdp_enabled) {
        bb_fdp_gc_levels(ssd_ctrl(ssd), ssd_ns(ssd), ssd->rg[0].tt_nru, &lv);
        return g_strdup_printf("%s %" PRIu64 " %" PRIu64 " %" PRId64 " %d",
                               lv.spare ? "spare" : "raw",
                               ssd->rg[0].ru_mgmt->gc_thres_rus_high,
                               ssd->rg[0].ru_mgmt->gc_thres_rus, lv.avail,
                               lv.open);
    }
    bb_gc_levels(ssd_ctrl(ssd), ssd_ns(ssd), &lv);
    return g_strdup_printf("%s %d %d %" PRId64 " %d",
                           lv.spare ? "spare" : "raw",
                           ssd->sp.gc_thres_lines_high,
                           ssd->sp.gc_thres_lines, lv.avail, lv.open);
}

/*
 * Lines held erased for read-only end of life: enough for the most pages
 * the admitted writes may hold at once, which is at least the largest write
 * any one command can make. Zero unless eol_admit is on.
 */
uint64_t bb_line_data_pgs(const BbCtrlParams *p)
{
    uint64_t dies, rows, members;

    if (p->nchs <= 0 || p->luns_per_ch <= 0 ||
        p->pls_per_lun <= 0 || p->pgs_per_blk <= 0) {
        return 0;
    }
    dies = (uint64_t)p->nchs * p->luns_per_ch;
    rows = (uint64_t)p->pls_per_lun * p->pgs_per_blk;
    /* a die failed from the start (failed_die) is out of every line */
    members = dies - (p->failed_die >= 0 ? 1 : 0);

    if (!p->rain_parity || members < 2) {
        return dies * rows;
    }
    return rows * (members - 1);
}

/*
 * The data pages of the line the end-of-life reserve is sized by. With
 * rain_parity, dies fail down to two members, so a line opened after the
 * last of them holds one data page a row; the reserve must hold the
 * admitted writes at every failure count, for the RAIN and the wear end
 * of life alike. Without EOL admission there is no reserve.
 */
uint64_t bb_eol_line_pgs(const BbCtrlParams *p)
{
    if (p->rain_parity) {
        if (p->pls_per_lun <= 0 || p->pgs_per_blk <= 0) {
            return 0;
        }
        return (uint64_t)p->pls_per_lun * p->pgs_per_blk;
    }
    return bb_line_data_pgs(p);
}

/*
 * rain_parity: the spare space left after @nfail die failures, in percent.
 * @lines can hold data and @need pages hold the namespace; a line opened
 * after e failures holds @rows * (@dies - e - 1) data pages.
 *
 *   spare % = 100 * (cap(nfail) - need) / (cap(0) - need)
 */
uint8_t bb_rain_spare(int64_t lines, int64_t rows, int dies, int nfail,
                      int64_t need)
{
    int64_t cap0 = lines * rows * (dies - 1);
    int64_t cap = lines * rows * (dies - nfail - 1);

    if (!nfail || cap0 <= need) {
        return 100;
    }
    if (cap <= need) {
        return 0;
    }
    return 100 * (cap - need) / (cap0 - need);
}

uint64_t bb_eol_reserve_lines(FemuCtrl *n)
{
    const BbCtrlParams *p = &n->bb_params;
    uint64_t page = (uint64_t)p->secs_per_pg * p->secsz;
    uint64_t line = bb_eol_line_pgs(p);
    uint64_t pages;

    /* under FDP the reclaim groups hold the reserve (bb_fdp_eol_units) */
    if (!n->eol_admit || !page || !line ||
        (n->subsys && n->subsys->params.fdp.enabled)) {
        return 0;
    }
    /* a command may start part way into a page and end part way into one */
    pages = DIV_ROUND_UP(femu_eol_max_bytes(n), page) + 1;
    return DIV_ROUND_UP(pages, line);
}

/* Capacity validation rejects fractional and oversized units. */
uint32_t bb_fdp_lines_per_ru(FemuCtrl *n)
{
    const BbCtrlParams *p = &n->bb_params;
    uint64_t runs = n->subsys->params.fdp.runs;
    uint64_t bytes = (uint64_t)p->nchs * p->luns_per_ch * p->pls_per_lun *
                     p->pgs_per_blk * p->secs_per_pg * p->secsz /
                     MAX(n->subsys->endgrp.fdp.nrg, 1);
    uint64_t lines = bytes ? runs / bytes : 0;

    return lines && lines <= p->blks_per_pl ? lines : 1;
}

/*
 * Under FDP, the units the admitted writes may fill: the credit cap is this
 * many units of pages. Each reclaim group holds this many erased units plus
 * one per handle for the read-only end of life, since a host may place every
 * admitted page in one group and each handle may take a unit at its first
 * page. Zero unless eol_admit is on.
 */
uint64_t bb_fdp_eol_units(FemuCtrl *n)
{
    const BbCtrlParams *p = &n->bb_params;
    uint64_t page = (uint64_t)p->secs_per_pg * p->secsz;
    uint64_t unit;

    if (!n->eol_admit || !n->subsys || !n->subsys->params.fdp.enabled ||
        !page) {
        return 0;
    }
    unit = (uint64_t)p->nchs * p->luns_per_ch * p->pls_per_lun *
           p->pgs_per_blk / MAX(n->subsys->endgrp.fdp.nrg, 1);
    if (!unit) {
        return 0;
    }
    unit *= bb_fdp_lines_per_ru(n);
    return DIV_ROUND_UP(DIV_ROUND_UP(femu_eol_max_bytes(n), page) + 1, unit);
}

/* the erased units each reclaim group holds back for the end of life */
uint64_t bb_fdp_eol_reserve(FemuCtrl *n)
{
    uint64_t units = bb_fdp_eol_units(n);

    return units ? units + n->subsys->endgrp.fdp.nruh : 0;
}

/*
 * mapping=dftl keeps its translation pages on flash unless FDP is on: the
 * reclaim units own every free line there, so FDP keeps the timing-only
 * model. Realize and ssd_init() ask the same question here.
 */
bool bb_tp_physical(FemuCtrl *n)
{
    const char *map = n->bb_params.mapping_scheme;

    return map && !strcmp(map, "dftl") &&
           !(n->subsys && n->subsys->params.fdp.enabled);
}

/*
 * Lines the translation pages of @ns take beyond the forced reserve: the
 * live TPs, rounded up to whole lines, and the TP pointer's open line. A TP
 * holds page_size / 8 mappings; one more TP covers a namespace that does
 * not start on a TP boundary. Realize, the wear floor and the reserve rule
 * of ftl-map-tp.c all use this count.
 */
int bb_tp_reserve_lines(FemuCtrl *n, NvmeNamespace *ns)
{
    const BbCtrlParams *p = &n->bb_params;
    uint64_t page = (uint64_t)p->secs_per_pg * p->secsz;
    uint64_t per_line = (uint64_t)p->nchs * p->luns_per_ch * p->pls_per_lun *
                        p->pgs_per_blk;
    uint64_t per_tp = MAX(page / sizeof(uint64_t), 1);
    uint64_t tps;

    if (!bb_tp_physical(n) || !page || !per_line) {
        return 0;
    }
    tps = DIV_ROUND_UP(DIV_ROUND_UP(ns->size, page), per_tp) + 1;
    return DIV_ROUND_UP(tps, per_line) + 1;
}

/*
 * Free reclaim units, out of @units, at or below which placement collection is
 * forced. Collection moves a victim into a frontier that can fill part way
 * through, and with no free unit to follow it the victim stays where it is:
 * so it has to start while one is left, and a percentage that rounds to none
 * keeps one back. A threshold of 100 forces it only once no unit is free.
 */
uint64_t bb_fdp_forced_units(FemuCtrl *n, uint64_t units)
{
    int high = n->bb_params.gc_thres_pcent_high;
    uint64_t kept = (uint64_t)((1 - high / 100.0) * units);

    if (!kept && high < 100) {
        kept = 1;
    }
    return kept;
}

/*
 * The units of each reclaim group placement keeps out of the namespace: one
 * open per handle, one more per persistently isolated handle to collect into
 * (the initially isolated handle collects into its open one), and the free
 * units forced collection keeps. @units is the group's pool.
 */
uint64_t bb_fdp_reserve_units(FemuCtrl *n, NvmeNamespace *ns,
                              uint64_t units)
{
    BbGcLevels lv;

    bb_fdp_gc_levels(n, ns, units, &lv);
    return lv.open + lv.hi;
}

/*
 * bb_fdp_gc_levels - the GC levels of one reclaim group, in free units
 * @units: the group's pool
 *
 * The rule of bb_gc_levels() for units. A host may place every namespace
 * in one group (Base 2.3, 8.1.11), so the spare of a group is its pool
 * less the units that hold all of them. The forced level keeps a unit per
 * handle, since each handle's open unit can roll over once. auto keeps
 * the raw levels when the spare is too small, as bb_gc_levels() does.
 */
void bb_fdp_gc_levels(FemuCtrl *n, NvmeNamespace *ns, uint64_t units,
                      BbGcLevels *lv)
{
    const BbCtrlParams *p = &n->bb_params;
    uint64_t nruh = n->subsys->endgrp.fdp.nruh;
    uint64_t page = (uint64_t)p->secs_per_pg * p->secsz;
    uint64_t unit = (uint64_t)p->nchs * p->luns_per_ch * p->pls_per_lun *
                    p->pgs_per_blk / MAX(n->subsys->endgrp.fdp.nrg, 1);
    int64_t user = 0;
    int64_t hi = 0;

    unit *= bb_fdp_lines_per_ru(n);
    if (page && unit) {
        user = DIV_ROUND_UP(DIV_ROUND_UP(bb_ftl_bytes(n, ns), page), unit);
    }
    lv->spare = bb_gc_base_spare(n);
    lv->fallback = false;
    lv->need = 0;
    lv->open = nruh + nruh - (n->subsys->params.fdp.isolation_mode ? 1 : 0);
    lv->avail = (int64_t)units - (int64_t)bb_fdp_eol_reserve(n) -
                (int64_t)bb_fdp_slc_units(n) - user;
    if (lv->spare) {
        /*
         * nruh, not open: forced collection runs before each host page
         * that may take a unit, and one pass relocates one victim, so it
         * opens at most one collect unit before its erase frees one.
         */
        hi = MAX(bb_gc_spare_share(lv->avail, p->gc_thres_pcent_high),
                 (int64_t)nruh);
        lv->need = hi + lv->open + 2;
        if (lv->avail < lv->need && !bb_gc_base_named_spare(n)) {
            lv->spare = false;
            lv->fallback = true;
        }
    }
    if (!lv->spare) {
        lv->hi = bb_fdp_forced_units(n, units);
        lv->bg = (uint64_t)((1 - p->gc_thres_pcent / 100.0) * units);
        lv->idle = lv->bg;
        return;
    }
    lv->hi = hi;
    lv->bg = MAX(bb_gc_spare_share(lv->avail, p->gc_thres_pcent), hi + 1);
    lv->idle = lv->bg;
}

/*
 * Pages per wordline for the program disturb edge term: the pages per
 * wordline of nand_cell_type (1 SLC to 4 QLC), else cell_pages as ssd_init()
 * settles it (3 when only pgtype_lat is set), else one. A synthetic grouping
 * of contiguous pages; the page pairing tables give page types, not
 * wordlines.
 */
int bb_pd_wl_pages(FemuCtrl *n)
{
    const BbCtrlParams *p = &n->bb_params;

    /* Validate the edge region against the fewest wordlines per block. */
    if (p->nand_tiers) {
        for (int ft = QLC; ft >= SLC; ft--) {
            if (p->tier_lines[ft]) {
                return ft;
            }
        }
    }
    if (n->nand_cell_type >= SLC && n->nand_cell_type <= QLC) {
        return n->nand_cell_type;
    }
    if (p->cell_pages > 0) {
        return p->cell_pages;
    }
    return p->pgtype_lat ? 3 : 1;
}

/*
 * Validate the configured geometry before any of it is used to size an
 * allocation or drive the datapath.
 *
 * Two independent failure modes are reachable from the device parameters. An
 * axis of zero or less divides by zero on the datapath -- an LBA becomes a page
 * by dividing by secs_per_pg -- or allocates an empty array the FTL still
 * indexes. Separately, an axis that fits its own PPA field can still overflow
 * the counts of a line, of the blocks or of the bytes. Compute those in
 * 64-bit here and reject them, rather than letting ssd_init() allocate from a
 * wrapped count.
 */
int bb_check_geometry(FemuCtrl *n, Error **errp)
{
    const BbCtrlParams *p = &n->bb_params;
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
    int i;

    for (i = 0; i < (int)ARRAY_SIZE(axes); i++) {
        if (axes[i].value <= 0) {
            error_setg(errp, "FEMU bbssd: %s must be greater than 0, got %d",
                       axes[i].name, axes[i].value);
            return -1;
        }
        /*
         * An index runs 0..value-1, so a count equal to the field's capacity
         * still addresses within the field; only a larger count aliases.
         */
        if (axes[i].max && axes[i].value > axes[i].max) {
            error_setg(errp, "FEMU bbssd: %s value %d exceeds the %d addressable "
                       "by its PPA field", axes[i].name, axes[i].value,
                       axes[i].max);
            return -1;
        }
    }

    /*
     * The collection watermarks are percentages of the line count, and both
     * are turned into a line count by (1 - pcent/100) * tt_lines. Outside
     * [1, 100] that expression is negative, and converting a negative double
     * to the unsigned the reserve calculation uses is undefined; on this
     * compiler it produced a reserve of nearly 2^64 and a message about
     * needing 18446744073709551614 free lines. A high watermark below the low
     * one also means forced collection starts before background collection,
     * which is not what either is for.
     */
    if (p->gc_thres_pcent < 1 || p->gc_thres_pcent > 100 ||
        p->gc_thres_pcent_high < 1 || p->gc_thres_pcent_high > 100) {
        error_setg(errp, "FEMU bbssd: gc_thres_pcent and gc_thres_pcent_high "
                   "must be in [1, 100], got %d and %d", p->gc_thres_pcent,
                   p->gc_thres_pcent_high);
        return -1;
    }
    if (p->gc_thres_pcent_high < p->gc_thres_pcent) {
        error_setg(errp, "FEMU bbssd: gc_thres_pcent_high (%d) must not be "
                   "below gc_thres_pcent (%d); the forced watermark is reached "
                   "after the background one, not before",
                   p->gc_thres_pcent_high, p->gc_thres_pcent);
        return -1;
    }

    /* the page-type model has multiplier rows for one to five bits per cell */
    if (p->cell_pages < 0 || p->cell_pages > NAND_MEDIA_MAX_PGTYPE - 1) {
        error_setg(errp, "FEMU bbssd: cell_pages must be in [0, %d]",
                   NAND_MEDIA_MAX_PGTYPE - 1);
        return -1;
    }

    /* the per-cell-type page tables index by page number within the block */
    if (n->nand_cell_type && p->pgs_per_blk > MAX_SUPPORTED_PAGES_PER_BLOCK) {
        error_setg(errp, "FEMU bbssd: nand_cell_type supports at most %d "
                   "pgs_per_blk", MAX_SUPPORTED_PAGES_PER_BLOCK);
        return -1;
    }

    /* the other FDP strategy numbers fall back to greedy or never collect */
    if (p->gc_strategy != GC_GLOBAL_GREEDY && p->gc_strategy != GC_GLOBAL_CB &&
        p->gc_strategy != GC_GLOBAL_RAND &&
        p->gc_strategy != GC_NOISY_RUH_CUSTOM &&
        p->gc_strategy != GC_PLACEMENT) {
        error_setg(errp, "FEMU bbssd: gc_strategy must be %d (greedy), %d "
                   "(cost-benefit), %d (random), %d (per-handle) "
                   "or %d (placement)",
                   GC_GLOBAL_GREEDY, GC_GLOBAL_CB, GC_GLOBAL_RAND,
                   GC_NOISY_RUH_CUSTOM, GC_PLACEMENT);
        return -1;
    }

    if (p->read_reclaim_limit < 0) {
        error_setg(errp, "FEMU bbssd: read_reclaim_limit must not be negative");
        return -1;
    }

    /*
     * The fine pass follows the order of pages in a block, so it needs the
     * single-page path of the line allocator: no program or read batches,
     * no copyback, no FDP or KV allocator, no pSLC lines, no log mappings.
     */
    if (p->pass2_stage_pages && !p->prog_pass2_ns) {
        error_setg(errp, "FEMU bbssd: pass2_stage_pages requires "
                   "prog_pass2_ns > 0");
        return -1;
    }
    if (p->ldpc_decoders > 64 || (p->ldpc_decoders && !p->rber_ppb)) {
        error_setg(errp, "FEMU bbssd: ldpc_decoders must be 0 to 64 and "
                   "requires rber_ppb > 0");
        return -1;
    }
    if (p->vth_tracker && *p->vth_tracker) {
        if (strcmp(p->vth_tracker, "off") &&
            strcmp(p->vth_tracker, "online") &&
            strcmp(p->vth_tracker, "oracle")) {
            error_setg(errp, "FEMU bbssd: vth_tracker must be off, online "
                       "or oracle");
            return -1;
        }
        if (strcmp(p->vth_tracker, "off") && !p->rber_ppb) {
            error_setg(errp, "FEMU bbssd: vth_tracker requires rber_ppb > 0");
            return -1;
        }
    }
    if (p->prog_pass2_ns < 0 || p->prog_pass2_lag > 16 ||
        (p->prog_pass2_lag && !p->prog_pass2_ns) ||
        (p->prog_pass2_ns &&
         (p->mp_program || p->mp_read || p->onfi_cache_read ||
          p->gc_copyback || KVSSD(n) ||
          (n->subsys && n->subsys->params.fdp.enabled) ||
          (p->tier_mode && strcmp(p->tier_mode, "off")) ||
          (p->mapping_scheme && *p->mapping_scheme &&
           strcmp(p->mapping_scheme, "page") &&
           strcmp(p->mapping_scheme, "dftl"))))) {
        error_setg(errp, "FEMU bbssd: prog_pass2_ns must not be negative, "
                   "prog_pass2_lag is 0 to 16 and needs it, and neither "
                   "works with mp_program, mp_read, onfi_cache_read, "
                   "gc_copyback, KV, FDP, the pSLC tier or a mapping other "
                   "than page or dftl");
        return -1;
    }
    /*
     * HMB holds the mapping table of a DRAM-less drive, so it needs the
     * DFTL cache it stands in for, with translation pages on flash.
     */
    if (n->hmb_ns < 0 || n->hmb_mb > 65536 ||
        (n->hmb_mb && (!p->mapping_scheme ||
                       strcmp(p->mapping_scheme, "dftl") || KVSSD(n) ||
                       nvme_ns_shared(n) ||
                       (n->subsys && n->subsys->params.fdp.enabled)))) {
        error_setg(errp, "FEMU bbssd: hmb_mb is at most 65536 and needs "
                   "mapping=dftl without FDP, KV or shared namespaces; "
                   "hmb_ns must not be negative");
        return -1;
    }
    /*
     * Die parity: a stripe is one page per die, so two dies at least; its
     * hooks sit in the single-page media path, which batches skip; FDP
     * windows and the KV allocator do not follow the stripe.
     */
    if (p->parity_xor_ns < 0 || p->failed_die < -1 ||
        p->failed_die >= p->nchs * p->luns_per_ch ||
        ((p->parity_xor_ns || p->failed_die >= 0) &&
         !p->die_parity && !p->rain_parity) ||
        ((p->die_parity || p->rain_parity) &&
         (p->nchs * p->luns_per_ch < 2 || p->mp_program || p->mp_read ||
          p->onfi_cache_read || p->gc_copyback || KVSSD(n) ||
          n->namespace_modes || p->rber_ppb ||
          (p->mapping_scheme && *p->mapping_scheme &&
           strcmp(p->mapping_scheme, "page")) ||
          (n->subsys && n->subsys->params.fdp.enabled)))) {
        /*
         * The parity hook sits in the timed media path: translation pages
         * of DFTL can skip it, and degraded reads take no retry model, so
         * those are refused too; bb_flip() keeps GC timed.
         */
        error_setg(errp, "FEMU bbssd: die_parity and rain_parity need two "
                   "dies at least and "
                   "mapping=page, and does not work with mp_program, "
                   "mp_read, onfi_cache_read, gc_copyback, rber_ppb, KV, "
                   "namespace_modes or FDP; parity_xor_ns (0 or more) and failed_die (-1 to dies - "
                   "1) need die_parity");
        return -1;
    }
    /*
     * RAIN (rain_parity): the parity page of each stripe takes a page of
     * the line. Every line pointer must step past it, so the pointers
     * with their own allocators (Streams, the pSLC tier) are refused, and
     * so are the features that write pages outside the pointer order (pad
     * on age, wear levelling's swap) or that keep their own page state
     * (the fine pass, the durability journal, a saved FTL).
     */
    if (p->rain_rebuild && !p->rain_parity) {
        error_setg(errp, "FEMU bbssd: rain_rebuild needs rain_parity");
        return -1;
    }
    if (p->rain_parity < 0 || p->rain_parity > 1 ||
        (p->rain_parity &&
         (p->die_parity || p->prog_pass2_ns || p->wl_spread ||
          p->pd_open_close_sec || n->streams || n->durable_at_done ||
          p->gc_pace ||
          (p->failed_die >= 0 && p->nchs * p->luns_per_ch < 3) ||
          p->nchs * p->luns_per_ch > 1024 ||
          (p->tier_mode && strcmp(p->tier_mode, "off"))))) {
        /*
         * gc_pace sizes its budget by one line size; after a die failure
         * lines have two sizes.
         */
        error_setg(errp, "FEMU bbssd: rain_parity is 0 or 1, and does not "
                   "work with die_parity, prog_pass2_ns, wl_spread, "
                   "pd_open_close_sec, Streams, durable_at_done, gc_pace "
                   "or the pSLC tier; with failed_die it needs three dies, "
                   "and it takes at most 1024 dies");
        return -1;
    }
    /* the die that OCP event 0016h (NAND Die Offline) takes offline */
    if (p->inject_die < 0 || p->inject_die >= p->nchs * p->luns_per_ch) {
        error_setg(errp, "FEMU bbssd: inject_die must be 0 to dies - 1");
        return -1;
    }
    /*
     * read_prio moves queued array work; the bus phases of that work stay
     * booked at the old time, so it needs the plain channel model.
     */
    if (p->read_prio && (p->cmd_addr_lat || p->pg_xfer_lat ||
                         p->ch_xfer_lat || p->status_lat)) {
        error_setg(errp, "FEMU bbssd: read_prio needs the plain channel "
                   "model: no cmd_addr_lat, pg_xfer_lat, ch_xfer_lat or "
                   "status_lat");
        return -1;
    }
    /* a negative overhead would start a preempting read before it arrived */
    if ((p->pe_suspend_max || p->tresume_ns) && !p->pe_suspend) {
        error_setg(errp, "FEMU bbssd: pe_suspend_max and tresume_ns need "
                   "pe_suspend");
        return -1;
    }
    if (p->tresume_ns < 0) {
        error_setg(errp, "FEMU bbssd: tresume_ns must not be negative");
        return -1;
    }
    if (p->tsusp_ns < 0) {
        error_setg(errp, "FEMU bbssd: tsusp_ns must not be negative");
        return -1;
    }

    if (p->wl_spread < 0) {
        error_setg(errp, "FEMU bbssd: wl_spread must not be negative");
        return -1;
    }

    if (p->age_scale < 1) {
        error_setg(errp, "FEMU bbssd: age_scale must be 1 or more");
        return -1;
    }

    if (p->retention_limit_sec < 0) {
        error_setg(errp, "FEMU bbssd: retention_limit_sec must not be negative");
        return -1;
    }
    /*
     * A name the device does not have used to fall back to the default without
     * a word, so a misspelt scheme or policy ran a different one and a
     * measurement taken through it described something else entirely.
     */
    if (!femu_mapping_scheme_known(p->mapping_scheme)) {
        error_setg(errp, "FEMU bbssd: unknown mapping \"%s\"",
                   p->mapping_scheme);
        return -1;
    }
    if (!femu_ftl_policy_known(p->gc_policy)) {
        error_setg(errp, "FEMU bbssd: unknown gc_policy \"%s\"",
                   p->gc_policy);
        return -1;
    }
    if (p->cache_evict && p->cache_evict[0] &&
        strcmp(p->cache_evict, "clock") && strcmp(p->cache_evict, "random") &&
        strcmp(p->cache_evict, "lru") && strcmp(p->cache_evict, "arc")) {
        error_setg(errp, "FEMU bbssd: unknown cache_evict \"%s\"; use clock, "
                   "random, lru or arc", p->cache_evict);
        return -1;
    }

    if (p->buffer_size < 0) {
        error_setg(errp, "FEMU bbssd: buffer_size must not be negative");
        return -1;
    }
    /*
     * The write buffer starts writing pages back once it reaches
     * buffer_thres_pcent of its size, so a level above 100 would never be
     * reached and the buffer would grow without bound.
     */
    if (p->buffer_size > 0 &&
        (p->buffer_thres_pcent <= 0 || p->buffer_thres_pcent > 100)) {
        error_setg(errp, "FEMU bbssd: buffer_thres_pcent must be between 1 and "
                   "100, got %d", p->buffer_thres_pcent);
        return -1;
    }

    if (p->dram_hit_ns < 0) {
        error_setg(errp, "FEMU bbssd: dram_hit_ns must not be negative");
        return -1;
    }
    if (p->l2p_dram_ns < 0 ||
        (p->l2p_dram_ns && (p->onfi_cache_read ||
                            (n->subsys && n->subsys->params.fdp.enabled)))) {
        error_setg(errp, "FEMU bbssd: l2p_dram_ns must not be negative, and "
                   "does not work with onfi_cache_read or FDP");
        return -1;
    }
    /*
     * mapping=coarse-iu maps power-of-two Indirection Units (2..64 pages)
     * that divide pgs_per_blk, and supports finite write-buffer sub-IU
     * coalescing. Under page/dftl/hybrid/fast, iu_pages > 1 runs direct-path
     * RMW only and refuses buffer_size.
     */
    {
        bool is_coarse = p->mapping_scheme &&
                         !strcmp(p->mapping_scheme, "coarse-iu");

        if (is_coarse) {
            if (p->iu_pages < 2 || p->iu_pages > 64 ||
                !is_power_of_2((uint64_t)p->iu_pages) ||
                (p->pgs_per_blk % p->iu_pages) != 0) {
                error_setg(errp, "FEMU bbssd: mapping=coarse-iu requires "
                           "iu_pages to be a power of two from 2 to 64 that "
                           "divides pgs_per_blk");
                return -1;
            }
            if (KVSSD(n) || (p->tier_mode && strcmp(p->tier_mode, "off"))) {
                error_setg(errp, "FEMU bbssd: mapping=coarse-iu is not "
                           "supported with KV or tier_mode");
                return -1;
            }
        }
        if (p->iu_pages < 0 || p->iu_pages > 64 ||
            (p->iu_pages > 1 && ((!is_coarse && p->buffer_size > 0) ||
                                 n->streams || p->mp_program ||
                                 (n->blk_pe_limit && n->eol_read_only) ||
                                 (n->subsys &&
                                  n->subsys->params.fdp.enabled)))) {
            error_setg(errp, "FEMU bbssd: iu_pages is 0 to 64, and above 1 "
                       "not with buffer_size (unless mapping=coarse-iu), "
                       "streams, mp_program, end-of-life read-only or FDP");
            return -1;
        }
    }
    /*
     * Idle write-back runs down to a level below the foreground one. It
     * runs on one controller's FTL thread, so not on shared namespaces. A
     * power cut does not undo the programs it booked, so not with power_loss.
     */
    if (p->buffer_adaptive && !p->buffer_low_pcent) {
        error_setg(errp, "FEMU bbssd: buffer_adaptive needs buffer_low_pcent");
        return -1;
    }
    if (p->buffer_low_pcent &&
        (p->buffer_size <= 0 || p->buffer_low_pcent < 0 ||
         p->buffer_low_pcent >= p->buffer_thres_pcent ||
         nvme_ns_shared(n) || n->power_loss)) {
        error_setg(errp, "FEMU bbssd: buffer_low_pcent needs buffer_size, "
                   "must be below buffer_thres_pcent, and does not work "
                   "with shared namespaces or power_loss, got %d",
                   p->buffer_low_pcent);
        return -1;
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
        error_setg(errp, "FEMU bbssd: a line has %" PRIu64 " sectors, more "
                   "than %d; reduce secs_per_pg, pgs_per_blk, "
                   "pls_per_lun, luns_per_ch or nchs, and raise blks_per_pl "
                   "to keep the capacity",
                   line_pgs * p->secs_per_pg, INT_MAX);
        return -1;
    }
    if (tt_blks > INT_MAX) {
        error_setg(errp, "FEMU bbssd: the geometry has %" PRIu64 " blocks, "
                   "more than %d; reduce blks_per_pl, pls_per_lun, "
                   "luns_per_ch or nchs, and raise pgs_per_blk to keep the "
                   "capacity", tt_blks, INT_MAX);
        return -1;
    }
    if (pg_bytes > FEMU_MAX_PAGE_BYTES) {
        error_setg(errp, "FEMU bbssd: a page has %" PRIu64 " bytes, more "
                   "than %d; reduce secsz or secs_per_pg", pg_bytes,
                   FEMU_MAX_PAGE_BYTES);
        return -1;
    }
    if (tt_secs > FEMU_MAX_NAND_BYTES / p->secsz) {
        error_setg(errp, "FEMU bbssd: the geometry has more than %" PRIu64
                   " bytes of NAND; reduce secsz or a geometry axis",
                   FEMU_MAX_NAND_BYTES);
        return -1;
    }

    return 0;
}

static void check_params(struct ssdparams *spp)
{
    /*
     * we are using a general write pointer increment method now, no need to
     * force luns_per_ch and nchs to be power of 2
     */

}

void ssd_init_params(struct ssdparams *spp, FemuCtrl *n)
{
    spp->secsz = n->bb_params.secsz; /* 512 */
    spp->secs_per_pg = n->bb_params.secs_per_pg; /* 8 */
    spp->pgs_per_blk = n->bb_params.pgs_per_blk; /* 256 */
    spp->blks_per_pl = n->bb_params.blks_per_pl; /* 256 16GB */
    spp->pls_per_lun = n->bb_params.pls_per_lun; /* 1 */
    spp->luns_per_ch = n->bb_params.luns_per_ch; /* 8 */
    spp->nchs = n->bb_params.nchs; /* 8 */

    spp->pg_rd_lat = n->bb_params.pg_rd_lat;
    spp->pg_wr_lat = n->bb_params.pg_wr_lat;
    spp->blk_er_lat = n->bb_params.blk_er_lat;
    spp->ch_xfer_lat = n->bb_params.ch_xfer_lat;

    /* optional richer NAND timing model (all 0 = off, flat per-page latency) */
    spp->cell_pages = n->bb_params.cell_pages;
    spp->pgtype_lat = n->bb_params.pgtype_lat;
    spp->ecc_step_ns = n->bb_params.ecc_step_ns;
    spp->ecc_retention_sec = n->bb_params.ecc_retention_sec;
    spp->cmd_addr_lat = n->bb_params.cmd_addr_lat;
    spp->pg_xfer_lat = n->bb_params.pg_xfer_lat;
    spp->status_lat = n->bb_params.status_lat;
    spp->tplpbsy = n->bb_params.tplpbsy;
    spp->tplrbsy = n->bb_params.tplrbsy;
    spp->tplebsy = n->bb_params.tplebsy;
    /*
     * A parameter page gives the mode when onfi_mode is -1, and the spare
     * bytes and address cycles always. Without one, a profile takes 2
     * column and 3 row cycles.
     */
    spp->onfi_mode = n->bb_params.onfi_mode;
    spp->onfi_spare_bytes = n->bb_params.onfi_spare_bytes;
    spp->onfi_col_cycles = 2;
    spp->onfi_row_cycles = 3;
    spp->onfi_luns_per_target = 1;
    spp->onfi_cb_parity = false;
    if (n->bb_params.onfi_page_loaded) {
        if (spp->onfi_mode < 0) {
            spp->onfi_mode = n->bb_params.onfi_page_mode;
        }
        spp->onfi_spare_bytes = n->bb_params.onfi_page_spare;
        spp->onfi_col_cycles = n->bb_params.onfi_page_col;
        spp->onfi_row_cycles = n->bb_params.onfi_page_row;
        spp->onfi_luns_per_target = MAX(n->bb_params.onfi_page_luns, 1);
        spp->onfi_cb_parity = n->bb_params.onfi_page_parity;
    }
    spp->onfi_mts = n->bb_params.onfi_mts;
    spp->onfi_tccs_ns = n->bb_params.onfi_tccs_ns;
    spp->onfi_sca = n->bb_params.onfi_sca != 0;
    spp->onfi_cache_read = n->bb_params.onfi_cache_read != 0 &&
                           spp->onfi_mode >= 0;
    spp->onfi_bus_guards = n->bb_params.onfi_bus_guards &&
                           spp->onfi_mode >= 0;
    spp->trcbsy = n->bb_params.trcbsy;
    spp->pe_suspend = n->bb_params.pe_suspend;
    spp->tsusp_ns = n->bb_params.tsusp_ns;
    spp->pe_suspend_max = n->bb_params.pe_suspend_max;
    spp->suspend_max_shift_ns = n->bb_params.suspend_max_shift_ns;
    spp->read_prio = n->bb_params.read_prio;
    spp->read_bypass_max = n->bb_params.read_bypass_max;
    spp->preempt_policy = NAND_PREEMPT_LEGACY;
    if (n->bb_params.nand_preempt_policy &&
        *n->bb_params.nand_preempt_policy) {
        if (!strcmp(n->bb_params.nand_preempt_policy, "host")) {
            spp->preempt_policy = NAND_PREEMPT_HOST;
        } else if (!strcmp(n->bb_params.nand_preempt_policy, "sq-priority")) {
            spp->preempt_policy = NAND_PREEMPT_SQ_PRIO;
        }
    }
    spp->prog_mode = n->bb_params.prog_pass2_ns > 0 ?
                     FEMU_PROG_TWO_PASS : FEMU_PROG_PAGE;
    if (n->bb_params.prog_mode && *n->bb_params.prog_mode) {
        if (!strcmp(n->bb_params.prog_mode, "two-pass")) {
            spp->prog_mode = FEMU_PROG_TWO_PASS;
        } else if (!strcmp(n->bb_params.prog_mode, "oneshot-buffered")) {
            spp->prog_mode = FEMU_PROG_ONESHOT_BUF;
        } else if (!strcmp(n->bb_params.prog_mode, "oneshot-latched")) {
            spp->prog_mode = FEMU_PROG_ONESHOT_LATCH;
        }
    }
    spp->prog_oneshot = spp->prog_mode >= FEMU_PROG_ONESHOT_BUF;
    spp->oneshot_prog_ns = n->bb_params.oneshot_prog_ns;
    spp->oneshot_latch_ns = n->bb_params.oneshot_latch_ns;
    spp->oneshot_flush_ms = n->bb_params.oneshot_flush_ms;
    spp->prog_pass2_ns = n->bb_params.prog_pass2_ns;
    spp->prog_pass2_lag = MAX(n->bb_params.prog_pass2_lag, 1);
    spp->pass2_stage_pages = n->bb_params.pass2_stage_pages;
    spp->ldpc_decoders = n->bb_params.ldpc_decoders;
    spp->vth_tracker_mode = 0;
    if (n->bb_params.vth_tracker && *n->bb_params.vth_tracker) {
        if (!strcmp(n->bb_params.vth_tracker, "online")) {
            spp->vth_tracker_mode = 1;
        } else if (!strcmp(n->bb_params.vth_tracker, "oracle")) {
            spp->vth_tracker_mode = 2;
        }
    }
    spp->wl_pages = bb_pd_wl_pages(n);
    spp->die_parity = n->bb_params.die_parity;
    spp->rain_parity = n->bb_params.rain_parity;
    spp->rain_rebuild = n->bb_params.rain_rebuild;
    spp->parity_xor_ns = n->bb_params.parity_xor_ns;
    spp->failed_die = n->bb_params.failed_die;
    spp->tresume_ns = n->bb_params.tresume_ns;
    spp->trim_lat_ns = n->bb_params.trim_lat_ns;
    /* with one plane there is nothing to combine, so the flag stays clear */
    spp->mp_program = n->bb_params.mp_program && spp->pls_per_lun > 1;
    spp->mp_read = n->bb_params.mp_read && spp->pls_per_lun > 1;
    /* only where multi-plane commands exist; femu_check_multiplane_props warns */
    spp->plane_first = n->bb_params.plane_first && spp->pls_per_lun > 1 &&
                       (BBSSD(n) || CSD(n)) &&
                       !(n->subsys && n->subsys->params.fdp.enabled);

    /* DRAM write buffer */
    spp->buffer_size = n->bb_params.buffer_size;
    spp->buffer_thres_pcent = n->bb_params.buffer_thres_pcent / 100.0;
    spp->buffer_adaptive = n->bb_params.buffer_adaptive;
    spp->buffer_low_pcent = n->bb_params.buffer_low_pcent / 100.0;
    spp->iu_pages = MAX(n->bb_params.iu_pages, 1);
    spp->l2p_dram_ns = n->bb_params.l2p_dram_ns;
    spp->dram_hit_ns = n->bb_params.dram_hit_ns;
    spp->fw_gc_page_ns = n->bb_params.fw_gc_page_ns;
    spp->hot_window_lines = n->bb_params.hot_window_lines;
    spp->hot_cold_sep = n->bb_params.hot_cold_sep;
    spp->gc_frontier = n->bb_params.gc_frontier;
    spp->read_reclaim_limit = n->bb_params.read_reclaim_limit;
    spp->retention_limit_sec = n->bb_params.retention_limit_sec;
    spp->age_scale = n->bb_params.age_scale;
    spp->wl_spread = n->bb_params.wl_spread;
    spp->gc_adaptive = n->bb_params.gc_adaptive;
    spp->gc_pace = n->bb_params.gc_pace;
    spp->gc_copyback = n->bb_params.gc_copyback;
    spp->gc_erase_order = n->bb_params.gc_erase_order;
    spp->pd_edge_wls = n->bb_params.pd_edge_wls;
    spp->pd_edge_tiers = n->bb_params.pd_edge_tiers;
    spp->pd_open_tiers = n->bb_params.pd_open_tiers;
    spp->pd_open_age = n->bb_params.pd_open_age;
    spp->rber_ppb = n->bb_params.rber_ppb;
    spp->rber_timing_only = n->bb_params.rber_timing_only;
    spp->rber_pe_double = n->bb_params.rber_pe_double;
    spp->rber_age_double_sec = n->bb_params.rber_age_double_sec;
    spp->rber_read_double = n->bb_params.rber_read_double;
    spp->rber_write_temp_c = n->bb_params.rber_write_temp_c;
    spp->rber_read_temp_c = n->bb_params.rber_read_temp_c;
    spp->ldpc_soft_steps = n->bb_params.ldpc_soft_steps;
    spp->ldpc_soft_step_ns = n->bb_params.ldpc_soft_step_ns;
    spp->ecc_cw_bytes = n->bb_params.ecc_cw_bytes;
    spp->ecc_hard_bits = n->bb_params.ecc_hard_bits;
    spp->ecc_soft_bits = n->bb_params.ecc_soft_bits;
    spp->rr_steps = n->bb_params.rr_steps;
    spp->rr_gain = n->bb_params.rr_gain;
    spp->rr_floor_pct = n->bb_params.rr_floor_pct;
    spp->rr_soft_senses = n->bb_params.rr_soft_senses;
    spp->rr_set_ns = n->bb_params.rr_set_ns;
    spp->ecc_hard_cw_ns = n->bb_params.ecc_hard_cw_ns;
    spp->ecc_soft_cw_ns = n->bb_params.ecc_soft_cw_ns;
    spp->rr_soft_ns = n->bb_params.rr_soft_ns;
    spp->pd_open_read_limit = n->bb_params.pd_open_read_limit;
    spp->pd_open_close_sec = n->bb_params.pd_open_close_sec;
    spp->read_hit_cnt = 0;
    spp->read_cnt = 0;
    spp->write_hit_cnt = 0;
    spp->write_cnt = 0;

    /* calculated values */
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

    spp->pls_per_ch =  spp->pls_per_lun * spp->luns_per_ch;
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

    spp->gc_thres_pcent = n->bb_params.gc_thres_pcent/100.0;
    spp->gc_thres_lines = (int)((1 - spp->gc_thres_pcent) * spp->tt_lines);
    /* the same occupancy rule as gc_thres_pcent, for idle collection */
    spp->gc_idle_lines = n->bb_params.gc_idle_pcent ?
        (int)((1 - n->bb_params.gc_idle_pcent / 100.0) * spp->tt_lines) :
        spp->gc_thres_lines;
    spp->gc_bg_invalid_pcent = n->bb_params.gc_bg_invalid_pcent;
    spp->gc_thres_pcent_high = n->bb_params.gc_thres_pcent_high/100.0;
    spp->gc_thres_lines_high = bb_gc_forced_lines(n);
    spp->enable_gc_delay = true;


    check_params(spp);
}

/* the page states are one byte per page (ssd->pg_states) */
QEMU_BUILD_BUG_ON(sizeof(struct nand_page) != 1);

static bool ssd_init_nand_blk(struct ssd *ssd, struct nand_block *blk)
{
    blk->npgs = ssd->sp.pgs_per_blk;
    /*
     * A slice of ssd->pg_states, which owns it. A spare swap moves the
     * slice with the block, so nothing may compute it from the slot.
     */
    ftl_assert(ssd->pg_states_used + blk->npgs <= ssd->sp.tt_pgs);
    blk->pg = &ssd->pg_states[ssd->pg_states_used];
    ssd->pg_states_used += blk->npgs;
    blk->ipc = 0;
    blk->vpc = 0;
    blk->erase_cnt = 0;
    blk->wp = 0;
    return true;
}

static bool ssd_init_nand_plane(struct ssd *ssd, struct nand_plane *pl)
{
    pl->nblks = ssd->sp.blks_per_pl;
    pl->blk = ssd_alloc(ssd, FEMU_MEM_MEDIA, pl->nblks,
                        sizeof(struct nand_block), "NAND blocks");
    if (!pl->blk) {
        return false;
    }
    for (int i = 0; i < pl->nblks; i++) {
        if (!ssd_init_nand_blk(ssd, &pl->blk[i])) {
            return false;
        }
    }
    return true;
}

static bool ssd_init_nand_lun(struct ssd *ssd, struct nand_lun *lun)
{
    lun->npls = ssd->sp.pls_per_lun;
    lun->pl = ssd_alloc(ssd, FEMU_MEM_MEDIA, lun->npls,
                        sizeof(struct nand_plane), "NAND planes");
    if (!lun->pl) {
        return false;
    }
    for (int i = 0; i < lun->npls; i++) {
        if (!ssd_init_nand_plane(ssd, &lun->pl[i])) {
            return false;
        }
    }
    lun->next_lun_avail_time = 0;
    lun->busy = false;
    return true;
}

/*
 * Build the NAND tree of one channel, charged to @ssd. On false a part is
 * missing, and ssd_free_ch() frees the parts that exist.
 */
bool ssd_init_ch(struct ssd *ssd, struct ssd_channel *ch)
{
    ch->nluns = ssd->sp.luns_per_ch;
    ch->lun = ssd_alloc(ssd, FEMU_MEM_MEDIA, ch->nluns,
                        sizeof(struct nand_lun), "NAND LUNs");
    if (!ch->lun) {
        return false;
    }
    for (int i = 0; i < ch->nluns; i++) {
        if (!ssd_init_nand_lun(ssd, &ch->lun[i])) {
            return false;
        }
    }
    ch->next_ch_avail_time = 0;
    ch->busy = 0;
    return true;
}

/* release what ssd_init_ch() built, in the reverse order */
void ssd_free_ch(struct ssd_channel *ch, struct ssdparams *spp,
                 FemuMemAcct *mem)
{
    int lun, pl;

    if (!ch->lun) {
        return;
    }
    for (lun = 0; lun < ch->nluns; lun++) {
        struct nand_lun *l = &ch->lun[lun];

        if (!l->pl) {
            continue;
        }
        for (pl = 0; pl < l->npls; pl++) {
            struct nand_plane *p = &l->pl[pl];

            if (!p->blk) {
                continue;
            }
            femu_mem_release(mem, FEMU_MEM_MEDIA,
                             sizeof(struct nand_block) * p->nblks);
            g_free(p->blk);
        }
        femu_mem_release(mem, FEMU_MEM_MEDIA,
                         sizeof(struct nand_plane) * l->npls);
        g_free(l->pl);
    }
    femu_mem_release(mem, FEMU_MEM_MEDIA, sizeof(struct nand_lun) * ch->nluns);
    g_free(ch->lun);
    ch->lun = NULL;
}
