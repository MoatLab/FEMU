#ifndef __FEMU_BBSSD_FTL_INTERNAL_H
#define __FEMU_BBSSD_FTL_INTERNAL_H

#include "ftl.h"
#include "ftl-tier.h"
#include "ftl-index.h"

/* geometry / validity / resource accessors -- hot-path inlines */
static inline void check_addr(int a, int max)
{
    ftl_assert(a >= 0 && a < max);
}

/* point a write pointer at the first page of @line, on its first die */
static inline void ssd_wp_reset(struct write_pointer *wpp, struct line *line)
{
    wpp->curline = line;
    wpp->ch = wpp->ch0;
    wpp->lun = wpp->lun0;
    wpp->pl = 0;
    wpp->pg = 0;
    wpp->blk = line->id;
}

/*
 * Move a write pointer to the next page of its line: channel first, then LUN,
 * then plane, then page. With plane_first the plane comes first, so pages in
 * a row fill the planes of one LUN and form one multi-plane command. Returns
 * true when the step wrapped past page @pgs - 1 of each block, leaving the
 * pointer at page 0 for the caller to retire the line.
 */
static inline bool ssd_wp_step_raw(struct ssdparams *spp,
                                   struct write_pointer *wpp, int pgs)
{
    /* the dies of the pointer's window; with none set, every die */
    int ch_end = wpp->nch ? wpp->ch0 + wpp->nch : spp->nchs;
    int lun_end = wpp->nlun ? wpp->lun0 + wpp->nlun : spp->luns_per_ch;

    if (spp->plane_first) {
        check_addr(wpp->pl, spp->pls_per_lun);
        if (++wpp->pl < spp->pls_per_lun) {
            return false;
        }
        wpp->pl = 0;
    }
    check_addr(wpp->ch, spp->nchs);
    if (++wpp->ch < ch_end) {
        return false;
    }
    wpp->ch = wpp->ch0;
    check_addr(wpp->lun, spp->luns_per_ch);
    if (++wpp->lun < lun_end) {
        return false;
    }
    wpp->lun = wpp->lun0;
    if (!spp->plane_first) {
        check_addr(wpp->pl, spp->pls_per_lun);
        if (++wpp->pl < spp->pls_per_lun) {
            return false;
        }
        wpp->pl = 0;
    }
    check_addr(wpp->pg, pgs);
    if (++wpp->pg < pgs) {
        return false;
    }
    wpp->pg = 0;
    return true;
}

/*
 * rain_parity: row r = pg * pls_per_lun + pl of a line is one stripe, one
 * page per member die. A line opened after e dies failed (epoch e) leaves
 * those dies out. Members are ranked in pointer order t = lun * nchs + ch;
 * the parity of row r is the member of rank S - 1 - r % S (S members), so
 * row 0 has parity last and a pointer that starts a line starts on data.
 *
 *          t0 t1 t2 t3            epoch 1, t1 failed (S = 3):
 *   row 0:  D  D  D  P              row 0:  D  x  D  P
 *   row 1:  D  D  P  D              row 1:  D  x  P  D
 */
static inline int ssd_rain_members(const struct ssdparams *spp, int epoch)
{
    return spp->tt_luns - epoch;
}

/* the pointer-order position of the member of rank @k */
static inline int ssd_rain_unrank(const struct ssdparams *spp, int epoch,
                                  int k)
{
    return spp->rain_rank[(size_t)epoch * spp->tt_luns + k];
}

static inline int ssd_rain_parity_t(const struct ssdparams *spp, int epoch,
                                    int pl, int pg)
{
    int s = ssd_rain_members(spp, epoch);
    int r = pg * spp->pls_per_lun + pl;

    return ssd_rain_unrank(spp, epoch, s - 1 - r % s);
}

/* a page of a line opened at @epoch that holds no data: parity, or out */
static inline bool ssd_rain_skip(const struct ssdparams *spp, int epoch,
                                 int ch, int lun, int pl, int pg)
{
    int t = lun * spp->nchs + ch;

    return spp->rain_parity &&
           (spp->rain_fidx[t] < epoch ||
            t == ssd_rain_parity_t(spp, epoch, pl, pg));
}

static inline int ssd_wp_epoch(const struct write_pointer *wpp)
{
    return wpp->curline ? wpp->curline->rain_epoch : 0;
}

/*
 * Step to the next page that can hold data: with rain_parity the parity
 * member of each row is stepped over. Returns true when the line wrapped.
 */
static inline bool ssd_wp_step_lim(struct ssdparams *spp,
                                   struct write_pointer *wpp, int pgs)
{
    do {
        if (ssd_wp_step_raw(spp, wpp, pgs)) {
            return true;
        }
    } while (ssd_rain_skip(spp, ssd_wp_epoch(wpp), wpp->ch, wpp->lun,
                           wpp->pl, wpp->pg));
    return false;
}

/* a pointer at the start of its line: move it to the first data page */
static inline void ssd_wp_first(struct ssdparams *spp,
                                struct write_pointer *wpp)
{
    if (ssd_rain_skip(spp, ssd_wp_epoch(wpp), wpp->ch, wpp->lun, wpp->pl,
                      wpp->pg)) {
        ssd_wp_step_lim(spp, wpp, spp->pgs_per_blk);
    }
}

/* die_parity or rain_parity: a stripe has parity, a failed die reads */
static inline bool ssd_parity_on(const struct ssdparams *spp)
{
    return spp->die_parity || spp->rain_parity;
}

/* the pages of @line that hold data: all but the parity pages */
static inline int ssd_line_data_pgs(struct ssd *ssd, struct line *line)
{
    struct ssdparams *spp = &ssd->sp;

    if (!spp->rain_parity) {
        return spp->pgs_per_line;
    }
    return spp->pls_per_lun * spp->pgs_per_blk *
           (ssd_rain_members(spp, line->rain_epoch) - 1);
}

/* step a write pointer over a line whose blocks take every page */
static inline bool ssd_wp_step(struct ssdparams *spp, struct write_pointer *wpp)
{
    return ssd_wp_step_lim(spp, wpp, spp->pgs_per_blk);
}

/* fold the id of a collected line or reclaim unit into the victim digest */
/*
 * rain_parity: the lines that can hold data. The forced GC lines, the open
 * pointers, the end-of-life reserve and the retired lines never do. The
 * failure check and the spare figure both count these.
 */
static inline int ssd_rain_usable_lines(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    int open = 1 + (spp->hot_cold_sep ? 1 : 0) + (spp->gc_frontier ? 1 : 0);

    /* spare pool lines only replace worn-out blocks: no data */
    return spp->tt_lines - ssd->spare_lines - spp->gc_thres_lines_high -
           open - ssd->eol_reserve_lines - ssd->lm.retired_line_cnt;
}

/* rain_parity: LUN @ch/@lun failed for good (rain_fidx), not OCP 0016h */
static inline bool ssd_rain_lun_failed(struct ssd *ssd, int ch, int lun)
{
    return ssd->sp.rain_parity &&
           ssd->sp.rain_fidx[lun * ssd->sp.nchs + ch] != INT_MAX;
}

int ssd_wear_floor(struct ssd *ssd, int nfail);
uint8_t ssd_spare_locked(struct ssd *ssd);

uint8_t ssd_rain_spare_at(struct ssd *ssd, int nfail);

static inline void ftl_note_victim(struct ssd *ssd, uint64_t id)
{
    ssd->victim_digest = (ssd->victim_digest ^ (id + 1)) *
                         0x100000001b3ULL;
}

static inline bool valid_ppa(struct ssd *ssd, struct ppa *ppa)
{
    struct ssdparams *spp = &ssd->sp;
    int ch = ppa->g.ch;
    int lun = ppa->g.lun;
    int pl = ppa->g.pl;
    int blk = ppa->g.blk;
    int pg = ppa->g.pg;
    int sec = ppa->g.sec;

    if (ch >= 0 && ch < spp->nchs && lun >= 0 && lun < spp->luns_per_ch && pl >=
        0 && pl < spp->pls_per_lun && blk >= 0 && blk < spp->blks_per_pl && pg
        >= 0 && pg < spp->pgs_per_blk && sec >= 0 && sec < spp->secs_per_pg)
        return true;

    return false;
}

static inline bool valid_lpn(struct ssd *ssd, uint64_t lpn)
{
    return (lpn < ssd->sp.tt_pgs);
}

static inline bool mapped_ppa(struct ppa *ppa)
{
    return !(ppa->ppa == UNMAPPED_PPA);
}

/* Only the channel timeline is shared. The dies stay namespace-local. */
static inline struct ssd *ssd_bus_owner(struct ssd *ssd)
{
    NandMedia *bus = ssd->media.cfg.shared_bus;

    return bus && !bus->cfg.timeline->lock_channel ?
           bus->cfg.timeline_opaque : ssd;
}

static inline struct ssd_channel *get_ch(struct ssd *ssd, struct ppa *ppa)
{
    return &(ssd->ch[ppa->g.ch]);
}

static inline struct nand_lun *get_lun(struct ssd *ssd, struct ppa *ppa)
{
    struct ssd_channel *ch = get_ch(ssd, ppa);
    return &(ch->lun[ppa->g.lun]);
}

static inline struct nand_plane *get_pl(struct ssd *ssd, struct ppa *ppa)
{
    struct nand_lun *lun = get_lun(ssd, ppa);
    return &(lun->pl[ppa->g.pl]);
}

static inline struct nand_block *get_blk(struct ssd *ssd, struct ppa *ppa)
{
    struct nand_plane *pl = get_pl(ssd, ppa);
    return &(pl->blk[ppa->g.blk]);
}

/*
 * How long a line's data has sat programmed at @now, in ns, aged age_scale
 * times faster than wall time so a lifetime study runs in hours. Only the
 * physics of data age reads this: I/O timing and collection order do not.
 * A line still being written has no age yet.
 */
static inline uint64_t ssd_data_age_ns(struct ssd *ssd, uint64_t close_time,
                                       uint64_t now)
{
    uint64_t age;
    uint64_t scale = ssd->sp.age_scale > 1 ? ssd->sp.age_scale : 1;

    now += ssd->age_off;
    if (!close_time || now <= close_time) {
        return 0;
    }
    age = now - close_time;
    return age > UINT64_MAX / scale ? UINT64_MAX : age * scale;
}

/* the reclaim group of the die @ppa names, with more than one group */
static inline int ssd_ppa_rg(struct ssd *ssd, struct ppa *ppa)
{
    return (ppa->g.ch * ssd->sp.luns_per_ch + ppa->g.lun) / ssd->rg_dies;
}

static inline struct line *get_line(struct ssd *ssd, struct ppa *ppa)
{
    if (unlikely(ssd->rg_lines)) {
        return &ssd->rg_lines[ssd_ppa_rg(ssd, ppa) * ssd->sp.blks_per_pl +
                              ppa->g.blk];
    }
    return &(ssd->lm.lines[ppa->g.blk]);
}

/*
 * The dies a line spans: those of its reclaim group for a group line,
 * every die otherwise.
 */
static inline void ssd_line_dies(struct ssd *ssd, struct line *line,
                                 int *ch0, int *ch1, int *lun0, int *lun1)
{
    if (ssd->rg_lines && line >= ssd->rg_lines &&
        line < ssd->rg_lines + ssd->nrg * ssd->sp.blks_per_pl) {
        FemuReclaimGroup *rg = &ssd->rg[line->rg];

        *ch0 = rg->ch0;
        *ch1 = rg->ch0 + rg->nch;
        *lun0 = rg->lun0;
        *lun1 = rg->lun0 + rg->nlun;
        return;
    }
    *ch0 = 0;
    *ch1 = ssd->sp.nchs;
    *lun0 = 0;
    *lun1 = ssd->sp.luns_per_ch;
}

static inline struct nand_page *get_pg(struct ssd *ssd, struct ppa *ppa)
{
    struct nand_block *blk = get_blk(ssd, ppa);
    return &(blk->pg[ppa->g.pg]);
}

/*
 * Search a closed block in physical order. A short pSLC block only uses
 * its first limit pages. Keep the dense case to a single status load.
 */
static inline int next_valid_page(const struct nand_block *blk, int pg,
                                  int limit)
{
    const uint8_t *found;

    QEMU_BUILD_BUG_ON(sizeof(struct nand_page) != 1);
    ftl_assert(pg >= 0 && limit <= blk->npgs);
    if (pg >= limit || !blk->vpc) {
        return limit;
    }
    if (blk->pg[pg].status == PG_VALID) {
        return pg;
    }
    found = memchr(blk->pg + pg, PG_VALID, limit - pg);
    return found ? found - (const uint8_t *)blk->pg : limit;
}

/*
 * Cursor and PPA name the same page in a block-major walk. Advance to
 * the next live page or to the next block. The caller consumes the page
 * only after a successful move, so a stalled pass can retry it.
 */
static inline bool gc_seek_valid(struct ssd *ssd, struct ppa *ppa, int limit,
                                 int *cursor)
{
    int pg = next_valid_page(get_blk(ssd, ppa), ppa->g.pg, limit);

    *cursor += pg - ppa->g.pg;
    if (pg == limit) {
        return false;
    }
    ppa->g.pg = pg;
    return true;
}

/*
 * mapping accessors (maptbl / rmap) -- hot-path inlines. The tables hold
 * the inverse of each entry, so the all-ones empty values are stored as 0.
 */
QEMU_BUILD_BUG_ON(UNMAPPED_PPA != ~0ULL || INVALID_LPN != ~0ULL);

#define SSD_LAZY_MIN (1024 * 1024)
#define SSD_LEAF_BYTES 65536
#define SSD_MAP_CHUNK_ENTRIES (4096 / sizeof(uint64_t))
#define SSD_LEAF_ENTRIES (SSD_LEAF_BYTES / sizeof(uint64_t))
#define SSD_LEAF_IMPLICIT_SEQ 0xffffU
QEMU_BUILD_BUG_ON(sizeof(struct ppa) != sizeof(uint64_t));
QEMU_BUILD_BUG_ON(SSD_LEAF_ENTRIES >= SSD_LEAF_IMPLICIT_SEQ);

static inline struct ppa ssd_implicit_seq_ppa_raw(const struct ssd *ssd,
                                                  uint64_t lpn)
{
    const struct ssdparams *spp = &ssd->sp;
    struct ppa ppa = { .ppa = 0 };
    uint64_t blk = lpn / (uint64_t)spp->pgs_per_line;
    uint64_t rem = lpn % (uint64_t)spp->pgs_per_line;

    ppa.g.blk = blk;
    if (spp->plane_first) {
        uint64_t pl_ch = (uint64_t)spp->pls_per_lun * spp->nchs;

        ppa.g.pl = rem % (uint64_t)spp->pls_per_lun;
        ppa.g.ch = (rem / (uint64_t)spp->pls_per_lun) % (uint64_t)spp->nchs;
        ppa.g.lun = (rem / pl_ch) % (uint64_t)spp->luns_per_ch;
        ppa.g.pg = rem / (uint64_t)spp->tt_pls;
    } else {
        ppa.g.ch = rem % (uint64_t)spp->nchs;
        ppa.g.lun = (rem / (uint64_t)spp->nchs) % (uint64_t)spp->luns_per_ch;
        ppa.g.pl = (rem / (uint64_t)spp->tt_luns) % (uint64_t)spp->pls_per_lun;
        ppa.g.pg = rem / (uint64_t)spp->tt_pls;
    }
    return ppa;
}

static inline struct ppa ssd_implicit_seq_ppa(const struct ssd *ssd,
                                              uint64_t lpn)
{
    if (lpn >= ssd->seq_fill_lpns) {
        return (struct ppa) { .ppa = UNMAPPED_PPA };
    }
    return ssd_implicit_seq_ppa_raw(ssd, lpn);
}

static inline uint64_t ssd_implicit_seq_lpn(const struct ssd *ssd,
                                            const struct ppa *ppa)
{
    const struct ssdparams *spp = &ssd->sp;
    uint64_t rem;
    uint64_t lpn;

    if (spp->plane_first) {
        rem = (((uint64_t)ppa->g.pg * spp->luns_per_ch + ppa->g.lun) *
               spp->nchs + ppa->g.ch) * spp->pls_per_lun + ppa->g.pl;
    } else {
        rem = (((uint64_t)ppa->g.pg * spp->pls_per_lun + ppa->g.pl) *
               spp->luns_per_ch + ppa->g.lun) * spp->nchs + ppa->g.ch;
    }
    lpn = (uint64_t)ppa->g.blk * spp->pgs_per_line + rem;
    return lpn < ssd->seq_fill_lpns ? lpn : INVALID_LPN;
}

void ssd_materialize_leaf(struct ssd *ssd, bool reverse, uint64_t leaf);

/* Bulk replacements bypass ssd_map_store and its per-chunk dirty bits. */
static inline void ssd_checkpoint_maps_drop(struct ssd *ssd)
{
    ssd->checkpoint_map_offset = 0;
    g_clear_pointer(&ssd->map_dirty, g_free);
    g_clear_pointer(&ssd->saved_maps, g_free);
    g_clear_pointer(&ssd->map_crc, g_free);
}

/* The FTL owns both directories. Empty entries are represented by zero. */
static inline void ssd_map_store(struct ssd *ssd, bool reverse, uint64_t idx,
                                 uint64_t value)
{
    uint64_t *slot = reverse ? &ssd->rmap[idx] : &ssd->maptbl[idx].ppa;

    if (unlikely(ssd->map_dirty)) {
        uint64_t pos = idx + (reverse ? ssd->sp.tt_pgs : 0);

        ssd->map_dirty[pos / SSD_MAP_CHUNK_ENTRIES] = 1;
    }
    if (unlikely(ssd->map_live)) {
        uint64_t leaf = idx / SSD_LEAF_ENTRIES;
        uint16_t *live = ssd->map_live + (reverse ? ssd->map_leaves : 0);

        if (unlikely(live[leaf] == SSD_LEAF_IMPLICIT_SEQ)) {
            ssd_materialize_leaf(ssd, reverse, leaf);
        }
        if (!*slot && !value) {
            return;
        }
        if (!*slot) {
            live[leaf]++;
        } else if (!value && !--live[leaf]) {
            /* Clear first so locked mappings work even if discard fails. */
            *slot = 0;
#ifdef CONFIG_LINUX
            void *base = reverse ? (void *)ssd->rmap : (void *)ssd->maptbl;
            uint64_t off = leaf * SSD_LEAF_BYTES;
            uint64_t left = ssd->sp.tt_pgs * sizeof(*slot) - off;

            madvise((uint8_t *)base + off, MIN(left, SSD_LEAF_BYTES),
                    MADV_DONTNEED);
#endif
            return;
        }
    }
    *slot = value;
}

static inline struct ppa get_maptbl_ent(struct ssd *ssd, uint64_t lpn)
{
    if (unlikely(ssd->map_live)) {
        uint16_t st = ssd->map_live[lpn / SSD_LEAF_ENTRIES];

        if (!st) {
            return (struct ppa) { .ppa = UNMAPPED_PPA };
        }
        if (unlikely(st == SSD_LEAF_IMPLICIT_SEQ)) {
            return ssd_implicit_seq_ppa(ssd, lpn);
        }
    }
    return (struct ppa) { .ppa = ~ssd->maptbl[lpn].ppa };
}

static inline void set_maptbl_ent(struct ssd *ssd, uint64_t lpn, struct ppa *ppa)
{
    ftl_assert(lpn < ssd->sp.tt_pgs);
    ssd_map_store(ssd, false, lpn, ~ppa->ppa);
    /*
     * Every change of a mapping counts here, so a path that changes one
     * without telling the translation pages leaves a version x-ftl-check
     * finds neither dirty nor pending.
     */
    if (unlikely(ssd->tp_on)) {
        ssd->tp_ver[lpn / ssd->cmt.lpn_per_tp]++;
    }
}

/* an rmap value naming a translation page; INVALID_LPN carries the tag bit */
static inline bool rmap_is_tp(uint64_t owner)
{
    return owner != INVALID_LPN && (owner & TP_RMAP_TAG);
}

/* a part of the FTL now holds @bytes of @cat, in place of what it held */
static inline void ssd_mem_hold(struct ssd *ssd, uint64_t *held,
                                FemuMemCat cat, uint64_t bytes)
{
    femu_mem_resize(&ssd->mem, cat, *held, bytes);
    *held = bytes;
}

bool ssd_alloc_refused(struct ssd *ssd, const char *what, uint64_t bytes);
bool ssd_take(struct ssd *ssd, uint64_t bytes, const char *what);
void ssd_give(struct ssd *ssd, uint64_t bytes);
void *ssd_try_alloc(struct ssd *ssd, uint64_t nmemb, size_t size,
                    const char *what);
void *ssd_try_scratch(struct ssd *ssd, uint64_t nmemb, size_t size,
                      const char *what);
void *ssd_alloc(struct ssd *ssd, FemuMemCat cat, uint64_t nmemb, size_t size,
                const char *what);
void ssd_release(struct ssd *ssd, FemuMemCat cat, void *p, uint64_t nmemb,
                 size_t size);
void *ssd_alloc_lazy(struct ssd *ssd, FemuMemCat cat, uint64_t nmemb,
                     size_t size, const char *what);
void ssd_zero_lazy(void *p, size_t bytes);
void ssd_release_lazy(struct ssd *ssd, FemuMemCat cat, void *p,
                      uint64_t nmemb, size_t size);
pqueue_t *ssd_pqueue_new(struct ssd *ssd, size_t n, pqueue_cmp_pri_f cmppri,
                         pqueue_get_pri_f getpri, pqueue_set_pri_f setpri,
                         pqueue_get_pos_f getpos, pqueue_set_pos_f setpos,
                         const char *what);

static inline uint64_t ppa2pgidx(struct ssd *ssd, struct ppa *ppa)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t pgidx;

    pgidx = ftl_page_index(ppa->g.ch, ppa->g.lun, ppa->g.pl, ppa->g.blk,
                           ppa->g.pg, spp->pgs_per_ch, spp->pgs_per_lun,
                           spp->pgs_per_pl, spp->pgs_per_blk);

    ftl_assert(pgidx < spp->tt_pgs);

    return pgidx;
}

static inline uint64_t get_rmap_ent(struct ssd *ssd, struct ppa *ppa)
{
    uint64_t pgidx = ppa2pgidx(ssd, ppa);

    if (unlikely(ssd->map_live)) {
        uint16_t st = ssd->map_live[ssd->map_leaves +
                                    pgidx / SSD_LEAF_ENTRIES];

        if (!st) {
            return INVALID_LPN;
        }
        if (unlikely(st == SSD_LEAF_IMPLICIT_SEQ)) {
            return ssd_implicit_seq_lpn(ssd, ppa);
        }
    }
    return ~ssd->rmap[pgidx];
}

/* set rmap[page_no(ppa)] -> lpn */
static inline void set_rmap_ent(struct ssd *ssd, uint64_t lpn, struct ppa *ppa)
{
    uint64_t pgidx = ppa2pgidx(ssd, ppa);

    ssd_map_store(ssd, true, pgidx, ~lpn);
}

/* geometry setup (hw/femu/bbssd/ftl-geom.c) */
bool ssd_init_ch(struct ssd *ssd, struct ssd_channel *ch);

/* page mapping table init + mapping-scheme registry (hw/femu/bbssd/ftl-map.c) */
bool ssd_init_maptbl(struct ssd *ssd);
bool ssd_init_rmap(struct ssd *ssd);
const struct femu_mapping_ops *femu_mapping_scheme_lookup(const char *name);
bool femu_mapping_scheme_uses_cmt(const struct femu_mapping_ops *ops);

/* DFTL cached mapping table cost model (hw/femu/bbssd/ftl-map-cmt.c) */
bool cmt_init(struct ssd *ssd, uint32_t cache_mb);
uint64_t cmt_touch(struct ssd *ssd, uint64_t lpn, uint64_t stime, bool is_write);
uint64_t cmt_access(struct ssd *ssd, uint64_t lpn, uint64_t stime,
                    bool is_write);
int32_t cmt_slot_of(struct ssd *ssd, uint64_t tp);
void cmt_drop_all(struct ssd *ssd);

/* translation pages on flash (hw/femu/bbssd/ftl-map-tp.c) */
bool tp_init(struct ssd *ssd);
void tp_free(struct ssd *ssd);
bool tp_program(struct ssd *ssd, uint64_t tp, bool reserve, uint64_t stime,
                bool timed, uint64_t *done);
uint64_t tp_read(struct ssd *ssd, uint64_t tp, uint64_t stime, bool timed);
void tp_note(struct ssd *ssd, uint64_t lpn);
void tp_pending_drop(struct ssd *ssd, uint64_t tp);
bool tp_pending(struct ssd *ssd, uint64_t tp);
uint64_t tp_publish(struct ssd *ssd, uint64_t stime, bool timed);
void tp_hmb_reconcile(struct ssd *ssd);
uint64_t tp_publish_n(struct ssd *ssd, uint64_t stime, bool timed,
                      uint64_t max);
bool tp_move(struct ssd *ssd, struct ppa *old_ppa);
void tp_discard_all(struct ssd *ssd);
uint64_t tp_check(struct ssd *ssd, uint64_t *tp_pages);

/*
 * Data-remanence experiment logging (debug; off unless FEMU_EXP_LOG / FEMU_DUMP_LPN
 * are set). Shared by the datapath, GC, and init; the code and state live in
 * hw/femu/bbssd/ftl-exp.c.
 */
extern bool exp_log_enabled;
extern uint8_t exp_watch_blk[];   /* block (line) id -> carries the marker? */
extern uint64_t exp_dump_lpn;
extern bool exp_dump_lpn_set;
void exp_load_cfg(void);
bool exp_lpn_watched(uint64_t lpn);
void exp_watch_lpn_add(uint64_t lpn);
void femu_dbg_dump_lpn(struct ssd *ssd, uint64_t lpn);
void femu_dbg_scan_secret(struct ssd *ssd, const char *tag);
bool femu_dbg_lpn_has_secret(struct ssd *ssd, uint64_t lpn);
#define EXP_LOG(fmt, ...) do { \
    if (exp_log_enabled) \
        fprintf(stderr, "[EXP] " fmt, ## __VA_ARGS__); \
} while (0)
#define PPA_FMT "ch=%u lun=%u pl=%u blk=%u pg=%u"
#define PPA_ARG(p) (unsigned)(p)->g.ch, (unsigned)(p)->g.lun, \
                   (unsigned)(p)->g.pl, (unsigned)(p)->g.blk, (unsigned)(p)->g.pg

bool ssd_out_of_lines(struct ssd *ssd);
bool ssd_pass2_staged(struct ssd *ssd, struct ppa *ppa);
bool ssd_oneshot_init(struct ssd *ssd);
void ssd_oneshot_free(struct ssd *ssd);
bool ssd_oneshot_staged(struct ssd *ssd, const struct ppa *ppa);
uint64_t ssd_oneshot_seal_line(struct ssd *ssd, struct line *line,
                               uint64_t stime);
uint64_t ssd_oneshot_seal_range(struct ssd *ssd, uint64_t start_lpn,
                                uint64_t end_lpn, uint64_t stime);
uint64_t ssd_oneshot_seal_all(struct ssd *ssd, uint64_t stime);
uint64_t ssd_oneshot_seal_for_victim(struct ssd *ssd, int victim_line_id,
                                     uint64_t stime);
void ssd_oneshot_drop_all(struct ssd *ssd);
bool ssd_oneshot_power_loss(struct ssd *ssd);
void ssd_fdp_note_pad_pages(struct ssd *ssd, struct line *line, uint64_t pads);
void ssd_fdp_invalidate_page(struct ssd *ssd, struct ppa *ppa);
void ssd_wp_skip_nonfree(struct ssd *ssd, struct line *line);
bool ssd_host_out_of_lines(struct ssd *ssd);

/*
 * Whether a background pass may take a victim with @inv invalid pages of
 * @total. The rule as first built is an eighth, in whole pages.
 * gc_bg_invalid_pcent sets another share, compared with no division.
 */
static inline bool ssd_bg_share_ok(struct ssd *ssd, int inv, int total)
{
    uint8_t pcent = ssd->sp.gc_bg_invalid_pcent;

    if (!pcent) {
        return inv >= total / 8;
    }
    return (int64_t)inv * 100 >= (int64_t)total * pcent;
}

/*
 * The same for a line. With gc_bg_invalid_pcent a line with no valid page
 * always passes: its erase costs no copy.
 */
static inline bool ssd_bg_line_ok(struct ssd *ssd, struct line *line)
{
    if (ssd->sp.gc_bg_invalid_pcent && !line->vpc) {
        return true;
    }
    return ssd_bg_share_ok(ssd, line->ipc, ssd_line_data_pgs(ssd, line));
}

/* GC trigger predicates (used by the datapath and GC) */
static inline bool should_gc(struct ssd *ssd)
{
    return (ssd->lm.free_line_cnt <= ssd->sp.gc_thres_lines);
}

static inline bool should_gc_high(struct ssd *ssd)
{
    return (ssd->lm.free_line_cnt <= ssd->sp.gc_thres_lines_high);
}

/* reclaim group @g is at or below its forced collection threshold */
static inline bool fdp_rg_short(struct ssd *ssd, uint16_t g)
{
    return ssd->rg[g].ru_mgmt->free_ru_cnt <=
           ssd->rg[g].ru_mgmt->gc_thres_rus_high;
}

/* line management + garbage collection (hw/femu/bbssd/ftl-line-gc.c) */
void ssd_free_line_append(struct line_mgmt *lm, struct line *line);
struct line *get_next_free_line(struct ssd *ssd);
bool ssd_init_lines(struct ssd *ssd);
void ssd_init_write_pointer(struct ssd *ssd);
void ssd_init_write_buffer(struct ssd *ssd);
struct ppa ssd_stream_page(struct ssd *ssd, unsigned slot, uint64_t tag);
void ssd_stream_advance(struct ssd *ssd, unsigned slot);
void ssd_advance_write_pointer(struct ssd *ssd);
void ssd_advance_tp_pointer(struct ssd *ssd);
void ssd_close_pointer(struct ssd *ssd, struct write_pointer *wp);
struct ppa get_new_page(struct ssd *ssd);
struct ppa get_new_page_class(struct ssd *ssd, int klass);
void ssd_advance_write_pointer_class(struct ssd *ssd, int klass);
void mark_page_invalid(struct ssd *ssd, struct ppa *ppa);
void mark_page_valid(struct ssd *ssd, struct ppa *ppa);
void mark_block_free(struct ssd *ssd, struct ppa *ppa);
uint64_t ssd_erase_lun_block(struct ssd *ssd, int ch, int lun, int blk,
                             bool charge, int64_t stime);
void mark_line_free(struct ssd *ssd, struct ppa *ppa);
uint64_t gc_read_page(struct ssd *ssd, struct ppa *ppa);
uint64_t ssd_merge_copy(struct ssd *ssd, struct ppa *old_ppa,
                        struct ppa *new_ppa);
void ssd_gc_fence(struct ssd *ssd, struct ppa *src, struct ppa *dst,
                  uint64_t end);
uint64_t ssd_gc_erase_start(struct ssd *ssd, struct line *victim,
                            uint64_t *fence);
bool ssd_gc_pass_begin(struct ssd *ssd);
void ssd_gc_pass_end(struct ssd *ssd, bool opened);
uint64_t ssd_gc_fw_slot(struct ssd *ssd, uint64_t ready);
uint64_t ssd_gc_fw_slot_after(struct ssd *ssd, uint64_t ready);
void ssd_gc_fw_take(struct ssd *ssd, uint64_t end);
void ssd_gc_fw_check(struct ssd *ssd, uint64_t ready, uint64_t end,
                     uint64_t at, uint64_t done);
void ssd_gc_copy_seen(struct ssd *ssd, struct line *line, struct ppa *dst);
void ssd_gc_erase_check(struct ssd *ssd, struct line *line, uint64_t start);
void ssd_gc_test_hold(struct ssd *ssd);
/* how a mode marks pages when collection moves one (ssd_gc_move_page) */
struct ssd_gc_move_ops {
    void (*mark_valid)(struct ssd *ssd, struct ppa *ppa, void *dest);
    void (*mark_invalid)(struct ssd *ssd, struct ppa *ppa);
};
void ssd_gc_move_page(struct ssd *ssd, uint64_t lpn, struct ppa *old_ppa,
                      struct ppa *new_ppa, const struct ssd_gc_move_ops *ops,
                      void *dest);
void ssd_comp_ext_relocate(struct ssd *ssd, struct ppa *old_ppa,
                           struct ppa *new_ppa);
void ssd_gc_charge_move(struct ssd *ssd, struct ppa *old_ppa,
                        struct ppa *new_ppa, uint64_t ready);
void ssd_gc_charge_copyback(struct ssd *ssd, struct ppa *old_ppa,
                            struct ppa *new_ppa);
int do_gc(struct ssd *ssd, bool force);
int do_read_reclaim(struct ssd *ssd);
uint64_t ssd_pad_line(struct ssd *ssd, struct line *line, uint64_t stime);
void ssd_pd_close_aged(struct ssd *ssd, uint64_t stime);
void ssd_fdp_pd_close_aged(struct ssd *ssd, uint64_t stime);
uint8_t ssd_fdp_wear_spare(struct ssd *ssd);
void ssd_fdp_release_eol_reserve(struct ssd *ssd);
void femu_fdp_ssd_init_eol_reserve(struct ssd *ssd);
void ssd_pel_wear(struct ssd *ssd);
void ssd_wear_events(struct ssd *ssd, uint8_t spare, uint64_t overworn);
int do_wear_level(struct ssd *ssd);
void ssd_pace_program(struct ssd *ssd);
void ssd_pace_tick(struct ssd *ssd);
const struct femu_ftl_policy_ops *femu_ftl_policy_lookup(const char *name);
uint64_t ftl_gc_rand(struct ssd *ssd);

/* log-block & coarse-IU mapping schemes */
extern const struct femu_mapping_ops femu_mapping_hybrid_ops;
extern const struct femu_mapping_ops femu_mapping_fast_ops;
extern const struct femu_mapping_ops femu_mapping_coarse_iu_ops;

static inline bool ssd_is_coarse_iu(const struct ssd *ssd)
{
    return ssd && ssd->mapping == &femu_mapping_coarse_iu_ops;
}

/* coarse-IU mapping helpers (hw/femu/bbssd/ftl-map-coarse.c) */
uint64_t ssd_coarse_tt_ius(const struct ssd *ssd);
struct ppa ssd_coarse_base_ppa(const struct ssd *ssd, uint64_t liu);
uint64_t ssd_coarse_sub_valid(const struct ssd *ssd, uint64_t liu);
uint64_t ssd_coarse_rmap_get(const struct ssd *ssd, uint64_t piu);
uint64_t ssd_coarse_ppa_to_piu(const struct ssd *ssd, const struct ppa *base);
struct ppa ssd_coarse_piu_to_ppa(const struct ssd *ssd, uint64_t piu);
bool ssd_coarse_leaf_empty(const struct ssd *ssd, uint64_t lpn,
                           uint64_t *next_lpn);
void ssd_coarse_reset_maps(struct ssd *ssd);
void ssd_coarse_restore_iu(struct ssd *ssd, uint64_t liu,
                           const struct ppa *base_ppa, uint64_t sub_valid);
uint64_t ssd_coarse_program_iu(struct ssd *ssd, uint64_t liu,
                               uint64_t write_mask, uint64_t stime,
                               bool *placed);
bool ssd_coarse_clean_one_block(struct ssd *ssd, struct ppa *ppa);
void ssd_coarse_check_mapping(struct ssd *ssd, uint64_t *mapped,
                              uint64_t *lost, uint64_t *orphans,
                              uint64_t *tp_pages, uint64_t *tp_bad);
void ssd_coarse_init_wp(struct ssd *ssd);

/* Shared FTL slices are packed in namespace order. */
static inline uint32_t ssd_ns_slice_index(struct ssd *ssd, uint64_t lpn)
{
    uint32_t lo = 0;
    uint32_t hi = ssd->nr_ns_slices;

    while (hi - lo > 1) {
        uint32_t mid = lo + (hi - lo) / 2;

        if (ssd->ns_slice_lo[mid] <= lpn) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return lo;
}

/* One namespace owning the whole FTL needs no separate slice counters. */
static inline struct ssd_ns_ctr *ssd_ns_ctr_of(struct ssd *ssd, uint64_t lpn)
{
    return ssd->nr_ns_slices ?
           &ssd->ns_ctr[ssd_ns_slice_index(ssd, lpn)] : NULL;
}

/* a host write that ran forced collection before it got room counts once */
static inline void ssd_note_gc_stall(struct ssd *ssd, uint64_t passes_before)
{
    if (ssd->gc_stall_passes != passes_before) {
        ssd->gc_stalled_writes++;
    }
}

/* DRAM write buffer (hw/femu/bbssd/ftl-datapath.c), shared with FDP */
void ssd_buffer_index_init(struct ssd *ssd);
bool ssd_buffer_enabled(struct ssd *ssd);
void ssd_buffer_limits(struct ssd *ssd, int *watermark, int *batch);
struct buffer_entry *ssd_buffer_accept(struct ssd *ssd, uint64_t lpn,
                                       struct buffer_entry *entry,
                                       size_t mask_words, uint64_t ready_ns);
void ssd_buffer_remove(struct ssd *ssd, struct buffer_entry *entry);
struct buffer_entry *ssd_buffer_lookup(struct ssd *ssd, uint64_t lpn);
void ssd_buffer_discard_range(struct ssd *ssd, uint64_t first, uint64_t last);
uint64_t ssd_buffer_hit_lat(struct ssd *ssd);
uint64_t ssd_buffer_dram_lat(struct ssd *ssd, uint64_t lpn, uint64_t stime);
void ssd_read_check_wear(struct ssd *ssd, struct ppa *ppa, uint64_t stime);

/* optional DRAM read cache (hw/femu/bbssd/ftl-cache.c) */
bool rcache_init(struct ssd *ssd, uint32_t read_cache_mb,
                 uint32_t evict_policy);
uint64_t rcache_touch(struct ssd *ssd, uint64_t lpn, uint64_t stime);
void rcache_reserve_write(struct ssd *ssd, uint64_t lpn);
void rcache_invalidate(struct ssd *ssd, uint64_t lpn);
void rcache_drop_all(struct ssd *ssd);

/* Flexible Data Placement (hw/femu/bbssd/ftl-fdp.c) */
void femu_fdp_ssd_free(struct ssd *ssd);
void femu_fdp_ssd_mem_charge(struct ssd *ssd);
void rcache_destroy(struct ssd *ssd);
void cmt_destroy(struct ssd *ssd);
void ssd_free_lines(struct ssd *ssd);
void ssd_free_ch(struct ssd_channel *ch, struct ssdparams *spp,
                 FemuMemAcct *mem);
int do_gc_fdp_style(struct ssd *ssd, uint16_t rgid, uint16_t ruhid, bool force);
uint64_t fdp_buffer_destage(struct ssd *ssd, int budget, uint64_t stime);
#ifndef FEMU_SSD_HYBRID_STATS_DECL
#define FEMU_SSD_HYBRID_STATS_DECL
void ssd_hybrid_stats(struct ssd *ssd, uint64_t *switches,
                      uint64_t *full, uint64_t *erases);
#endif

#endif /* __FEMU_BBSSD_FTL_INTERNAL_H */
