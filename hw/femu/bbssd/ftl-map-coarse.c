/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Coarse Indirection-Unit (IU) FTL mapping scheme (mapping="coarse-iu").
 *
 * High-capacity QLC/TLC enterprise SSDs (30-122+ TB) map logical space in
 * 16-256 KiB Indirection Units (iu_pages = 2..64 power-of-two flash pages)
 * rather than 4 KiB pages, reducing L2P and reverse-map DRAM metadata by
 * iu_pages-fold. Each physical IU occupies iu_pages contiguous pages inside
 * one NAND block, tracked by one base PPA, one sub-IU validity bitmask, and
 * one per-IU reverse-ownership entry.
 */

#include "qemu/osdep.h"
#include "ftl.h"
#include "ftl-internal.h"

struct femu_map_coarse {
    uint64_t tt_ius;
    uint32_t iu_pages;
    uint32_t iu_shift;
    uint32_t ius_per_blk;
    uint64_t ius_per_pl;
    uint64_t ius_per_lun;
    uint64_t ius_per_ch;
    size_t   sub_bytes;
    uint64_t iu_leaves;
    uint16_t *leaf_live;    /* forward then reverse live counts per 64K leaf */
    uint64_t *l2p;          /* ~base_ppa.ppa per logical IU; 0 = unmapped */
    void     *sub_valid;    /* per-logical-IU valid sub-page bitmask */
    uint64_t *rmap;         /* ~liu per physical IU; 0 = ~INVALID_LPN */
};

static inline struct femu_map_coarse *coarse_priv(const struct ssd *ssd)
{
    return (struct femu_map_coarse *)ssd->map_priv;
}

static inline uint64_t coarse_full_mask(uint32_t iu_pages)
{
    return iu_pages >= 64 ? UINT64_MAX : ((1ULL << iu_pages) - 1);
}

static inline uint64_t coarse_sub_get(const struct femu_map_coarse *cm,
                                      uint64_t liu)
{
    switch (cm->sub_bytes) {
    case 1:
        return ((const uint8_t *)cm->sub_valid)[liu];
    case 2:
        return ((const uint16_t *)cm->sub_valid)[liu];
    case 4:
        return ((const uint32_t *)cm->sub_valid)[liu];
    default:
        return ((const uint64_t *)cm->sub_valid)[liu];
    }
}

static inline void coarse_sub_set(struct femu_map_coarse *cm, uint64_t liu,
                                  uint64_t mask)
{
    switch (cm->sub_bytes) {
    case 1:
        ((uint8_t *)cm->sub_valid)[liu] = (uint8_t)mask;
        break;
    case 2:
        ((uint16_t *)cm->sub_valid)[liu] = (uint16_t)mask;
        break;
    case 4:
        ((uint32_t *)cm->sub_valid)[liu] = (uint32_t)mask;
        break;
    default:
        ((uint64_t *)cm->sub_valid)[liu] = mask;
        break;
    }
}

uint64_t ssd_coarse_tt_ius(const struct ssd *ssd)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);

    return cm ? cm->tt_ius : 0;
}

uint64_t ssd_coarse_ppa_to_piu(const struct ssd *ssd, const struct ppa *base)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);
    uint64_t iu_in_blk = (uint64_t)base->g.pg >> cm->iu_shift;

    return (uint64_t)base->g.ch * cm->ius_per_ch +
           (uint64_t)base->g.lun * cm->ius_per_lun +
           (uint64_t)base->g.pl * cm->ius_per_pl +
           (uint64_t)base->g.blk * cm->ius_per_blk + iu_in_blk;
}

struct ppa ssd_coarse_piu_to_ppa(const struct ssd *ssd, uint64_t piu)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);
    const struct ssdparams *spp = &ssd->sp;
    struct ppa ppa = { .ppa = 0 };
    uint64_t iu_in_blk = piu % cm->ius_per_blk;

    ppa.g.pg = (uint64_t)(iu_in_blk << cm->iu_shift);
    ppa.g.blk = (piu / cm->ius_per_blk) % (uint64_t)spp->blks_per_pl;
    ppa.g.pl = (piu / cm->ius_per_pl) % (uint64_t)spp->pls_per_lun;
    ppa.g.lun = (piu / cm->ius_per_lun) % (uint64_t)spp->luns_per_ch;
    ppa.g.ch = piu / cm->ius_per_ch;
    return ppa;
}

struct ppa ssd_coarse_base_ppa(const struct ssd *ssd, uint64_t liu)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);

    if (!cm || liu >= cm->tt_ius) {
        return (struct ppa) { .ppa = UNMAPPED_PPA };
    }
    if (cm->leaf_live && !cm->leaf_live[liu / SSD_LEAF_ENTRIES]) {
        return (struct ppa) { .ppa = UNMAPPED_PPA };
    }
    return (struct ppa) { .ppa = ~cm->l2p[liu] };
}

uint64_t ssd_coarse_sub_valid(const struct ssd *ssd, uint64_t liu)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);

    if (!cm || liu >= cm->tt_ius) {
        return 0;
    }
    if (cm->leaf_live && !cm->leaf_live[liu / SSD_LEAF_ENTRIES]) {
        return 0;
    }
    return coarse_sub_get(cm, liu);
}

uint64_t ssd_coarse_rmap_get(const struct ssd *ssd, uint64_t piu)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);

    if (!cm || piu >= cm->tt_ius) {
        return INVALID_LPN;
    }
    if (cm->leaf_live &&
        !cm->leaf_live[cm->iu_leaves + piu / SSD_LEAF_ENTRIES]) {
        return INVALID_LPN;
    }
    return ~cm->rmap[piu];
}

bool ssd_coarse_leaf_empty(const struct ssd *ssd, uint64_t lpn,
                           uint64_t *next_lpn)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);
    uint64_t liu;
    uint64_t leaf;

    if (!cm || !cm->leaf_live) {
        return false;
    }
    liu = lpn >> cm->iu_shift;
    if (liu >= cm->tt_ius) {
        return false;
    }
    leaf = liu / SSD_LEAF_ENTRIES;
    if (cm->leaf_live[leaf] != 0) {
        return false;
    }
    *next_lpn = ((leaf + 1) * SSD_LEAF_ENTRIES) << cm->iu_shift;
    return true;
}

static void coarse_l2p_store(struct femu_map_coarse *cm, uint64_t liu,
                             const struct ppa *base_ppa, uint64_t mask)
{
    uint64_t raw = (mask && base_ppa) ? ~base_ppa->ppa : 0;
    uint64_t *slot = &cm->l2p[liu];

    ftl_assert(liu < cm->tt_ius);
    if (cm->leaf_live) {
        uint64_t leaf = liu / SSD_LEAF_ENTRIES;

        if (!*slot && !raw) {
            return;
        }
        if (!*slot) {
            cm->leaf_live[leaf]++;
        } else if (!raw && !--cm->leaf_live[leaf]) {
            *slot = 0;
            coarse_sub_set(cm, liu, 0);
#ifdef CONFIG_LINUX
            {
                uint64_t off = leaf * SSD_LEAF_BYTES;
                uint64_t left = cm->tt_ius * sizeof(uint64_t) - off;
                size_t sub_leaf = SSD_LEAF_ENTRIES * cm->sub_bytes;
                size_t pgsz = qemu_real_host_page_size();

                madvise((uint8_t *)cm->l2p + off, MIN(left, SSD_LEAF_BYTES),
                        MADV_DONTNEED);
                if (sub_leaf % pgsz == 0 &&
                    cm->tt_ius * cm->sub_bytes >= SSD_LAZY_MIN) {
                    uint64_t soff = leaf * sub_leaf;
                    uint64_t sleft = cm->tt_ius * cm->sub_bytes - soff;

                    madvise((uint8_t *)cm->sub_valid + soff,
                            MIN(sleft, (uint64_t)sub_leaf), MADV_DONTNEED);
                }
            }
#endif
            return;
        }
    }
    *slot = raw;
    coarse_sub_set(cm, liu, raw ? mask : 0);
}

static void coarse_rmap_store(struct femu_map_coarse *cm, uint64_t piu,
                              uint64_t liu)
{
    uint64_t raw = ~liu;
    uint64_t *slot = &cm->rmap[piu];

    ftl_assert(piu < cm->tt_ius);
    if (cm->leaf_live) {
        uint64_t leaf = piu / SSD_LEAF_ENTRIES;
        uint16_t *live = cm->leaf_live + cm->iu_leaves;

        if (!*slot && !raw) {
            return;
        }
        if (!*slot) {
            live[leaf]++;
        } else if (!raw && !--live[leaf]) {
            *slot = 0;
#ifdef CONFIG_LINUX
            {
                uint64_t off = leaf * SSD_LEAF_BYTES;
                uint64_t left = cm->tt_ius * sizeof(uint64_t) - off;

                madvise((uint8_t *)cm->rmap + off, MIN(left, SSD_LEAF_BYTES),
                        MADV_DONTNEED);
            }
#endif
            return;
        }
    }
    *slot = raw;
}

void ssd_coarse_reset_maps(struct ssd *ssd)
{
    struct femu_map_coarse *cm = coarse_priv(ssd);

    ssd_zero_lazy(cm->l2p, cm->tt_ius * sizeof(*cm->l2p));
    ssd_zero_lazy(cm->rmap, cm->tt_ius * sizeof(*cm->rmap));
    ssd_zero_lazy(cm->sub_valid, cm->tt_ius * cm->sub_bytes);
    if (cm->leaf_live) {
        memset(cm->leaf_live, 0, 2 * cm->iu_leaves * sizeof(*cm->leaf_live));
    }
}

void ssd_coarse_restore_iu(struct ssd *ssd, uint64_t liu,
                           const struct ppa *base_ppa, uint64_t sub_valid)
{
    struct femu_map_coarse *cm = coarse_priv(ssd);
    uint64_t piu;

    if (!cm || liu >= cm->tt_ius) {
        return;
    }
    if (!base_ppa || !mapped_ppa((struct ppa *)base_ppa) || !sub_valid) {
        coarse_l2p_store(cm, liu, NULL, 0);
        return;
    }
    piu = ssd_coarse_ppa_to_piu(ssd, base_ppa);
    coarse_l2p_store(cm, liu, base_ppa, sub_valid);
    coarse_rmap_store(cm, piu, liu);
}

static struct write_pointer *coarse_wp_of(struct ssd *ssd, int klass)
{
    switch (klass) {
    case FEMU_MAP_CLASS_HOT:
        return &ssd->hot_wp;
    case FEMU_MAP_CLASS_GC:
        return &ssd->gc_wp;
    default:
        return &ssd->wp;
    }
}

void ssd_coarse_init_wp(struct ssd *ssd)
{
    ftl_assert((ssd->wp.pg % ssd->sp.iu_pages) == 0);
}

/*
 * Mark all iu_pages physical pages of one Physical IU on @base_ppa and
 * advance @klass's write pointer to the next Physical IU boundary.
 */
static void coarse_place_piu(struct ssd *ssd, struct femu_map_coarse *cm,
                             int klass, const struct ppa *base_ppa,
                             uint64_t valid_mask)
{
    struct ssdparams *spp = &ssd->sp;
    struct write_pointer *wpp = coarse_wp_of(ssd, klass);
    struct line *old_line = wpp->curline;
    struct nand_block *blk = get_blk(ssd, (struct ppa *)base_ppa);
    struct line *line = get_line(ssd, (struct ppa *)base_ppa);
    int base_pg = base_ppa->g.pg;

    ftl_assert((base_pg % (int)cm->iu_pages) == 0);
    for (uint32_t s = 0; s < cm->iu_pages; s++) {
        struct ppa sub = *base_ppa;

        sub.g.pg = base_pg + (int)s;
        if ((valid_mask >> s) & 1ULL) {
            mark_page_valid(ssd, &sub);
        } else {
            ftl_assert(blk->pg[sub.g.pg].status == PG_FREE);
            blk->pg[sub.g.pg].status = PG_INVALID;
            blk->ipc++;
            blk->wp++;
            line->ipc++;
        }
    }

    ssd_advance_write_pointer_class(ssd, klass);
    if (wpp->curline == old_line && wpp->pg != base_pg) {
        if (base_pg + (int)cm->iu_pages < spp->pgs_per_blk) {
            wpp->pg = base_pg + (int)cm->iu_pages;
        } else {
            wpp->ch = spp->nchs - 1;
            wpp->lun = spp->luns_per_ch - 1;
            wpp->pl = spp->pls_per_lun - 1;
            wpp->pg = spp->pgs_per_blk - 1;
            ssd_advance_write_pointer_class(ssd, klass);
        }
    }
}

static void coarse_invalidate_old_iu(struct ssd *ssd,
                                     struct femu_map_coarse *cm,
                                     const struct ppa *old_base,
                                     uint64_t old_valid)
{
    uint64_t old_piu;

    if (!mapped_ppa((struct ppa *)old_base) || !old_valid) {
        return;
    }
    for (uint32_t s = 0; s < cm->iu_pages; s++) {
        if ((old_valid >> s) & 1ULL) {
            struct ppa sub = *old_base;

            sub.g.pg += (int)s;
            mark_page_invalid(ssd, &sub);
        }
    }
    old_piu = ssd_coarse_ppa_to_piu(ssd, old_base);
    coarse_rmap_store(cm, old_piu, INVALID_LPN);
}

static int coarse_choose_class(struct ssd *ssd, const struct ppa *old_base,
                               uint64_t old_valid)
{
    bool hot;

    if (!ssd->sp.hot_cold_sep) {
        return FEMU_MAP_CLASS_DATA;
    }
    hot = mapped_ppa((struct ppa *)old_base) && old_valid != 0;
    if (hot && ssd->sp.hot_window_lines) {
        struct line *line = get_line(ssd, (struct ppa *)old_base);

        hot = line == ssd->wp.curline || line == ssd->hot_wp.curline ||
              line == ssd->gc_wp.curline ||
              ssd->lm.next_close_seq - line->close_seq <=
              ssd->sp.hot_window_lines;
    }
    return hot ? FEMU_MAP_CLASS_HOT : FEMU_MAP_CLASS_DATA;
}

uint64_t ssd_coarse_program_iu(struct ssd *ssd, uint64_t liu,
                               uint64_t write_mask, uint64_t stime,
                               bool *placed)
{
    struct femu_map_coarse *cm = coarse_priv(ssd);
    uint64_t mask_cap;
    struct ppa old_base;
    struct ppa new_base;
    uint64_t old_valid;
    uint64_t rmw_mask;
    uint64_t new_valid;
    uint64_t rd_lat = 0;
    uint64_t prog_lat = 0;
    uint64_t t0;
    uint64_t pstart;
    FemuWaitParts best = { 0 };
    FemuWaitParts rd_best = { 0 };
    int klass;

    *placed = false;
    if (!cm || liu >= cm->tt_ius) {
        return 0;
    }
    mask_cap = coarse_full_mask(cm->iu_pages);
    write_mask &= mask_cap;
    if (!write_mask) {
        *placed = true;
        return 0;
    }

    if (ssd->wc_on) {
        memset(&ssd->wc_last, 0, sizeof(ssd->wc_last));
    }
    t0 = stime ? stime : ssd_now(ssd);
    old_base = ssd_coarse_base_ppa(ssd, liu);
    old_valid = mapped_ppa(&old_base) ? ssd_coarse_sub_valid(ssd, liu) : 0;
    rmw_mask = old_valid & ~write_mask;
    new_valid = write_mask | rmw_mask;

    /* Partial-IU RMW: read flash-resident sibling sub-pages first. */
    for (uint32_t s = 0; rmw_mask && s < cm->iu_pages; s++) {
        if ((rmw_mask >> s) & 1ULL) {
            struct ppa rppa = old_base;
            struct nand_cmd rcmd = {
                .type = GC_IO,
                .cmd = NAND_READ,
                .stime = t0,
            };
            uint64_t rlat;

            rppa.g.pg += (int)s;
            rlat = ssd_advance_status(ssd, &rppa, &rcmd);
            if (ssd->wc_on) {
                femu_wait_parts_branch(&rd_lat, &rd_best, rlat, &ssd->wc_last);
            } else if (rlat > rd_lat) {
                rd_lat = rlat;
            }
        }
    }

    if (ssd_host_out_of_lines(ssd)) {
        if (ssd->wc_on) {
            ssd->wc_last = rd_best;
        }
        return (uint64_t)ssd->sp.l2p_dram_ns + rd_lat;
    }

    klass = coarse_choose_class(ssd, &old_base, old_valid);
    new_base = get_new_page_class(ssd, klass);
    if (!mapped_ppa(&new_base)) {
        if (ssd->wc_on) {
            ssd->wc_last = rd_best;
        }
        return (uint64_t)ssd->sp.l2p_dram_ns + rd_lat;
    }

    for (uint32_t s = 0; s < cm->iu_pages; s++) {
        if ((write_mask >> s) & 1ULL) {
            rcache_invalidate(ssd, (liu << cm->iu_shift) + s);
        }
    }

    coarse_invalidate_old_iu(ssd, cm, &old_base, old_valid);
    coarse_place_piu(ssd, cm, klass, &new_base, new_valid);
    coarse_l2p_store(cm, liu, &new_base, new_valid);
    coarse_rmap_store(cm, ssd_coarse_ppa_to_piu(ssd, &new_base), liu);
    *placed = true;

    pstart = t0 + (uint64_t)ssd->sp.l2p_dram_ns + rd_lat;
    for (uint32_t s = 0; s < cm->iu_pages; s++) {
        struct ppa wppa;
        struct nand_cmd swr = { 0 };
        uint64_t wlat;

        if (!((new_valid >> s) & 1ULL)) {
            continue;
        }
        wppa = new_base;
        wppa.g.pg += (int)s;
        swr.type = USER_IO;
        swr.cmd = NAND_WRITE;
        swr.stime = pstart;
        wlat = ssd_advance_status(ssd, &wppa, &swr);
        if (ssd->wc_on) {
            femu_wait_parts_branch(&prog_lat, &best, wlat, &ssd->wc_last);
        } else if (wlat > prog_lat) {
            prog_lat = wlat;
        }
        ssd->nand_write_pages++;
        if (unlikely(ssd->nr_ns_slices)) {
            ssd_ns_ctr_of(ssd, (liu << cm->iu_shift) + s)->nand_write_pages++;
        }
        if ((rmw_mask >> s) & 1ULL) {
            ssd->iu_rmw_pages++;
        }
        if (ssd->sp.gc_pace) {
            ssd_pace_program(ssd);
        }
    }

    if (ssd->wc_on) {
        if (rd_lat) {
            for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
                best.ns[c] += rd_best.ns[c];
            }
        }
        ssd->wc_last = best;
    }
    return (uint64_t)ssd->sp.l2p_dram_ns + rd_lat + prog_lat;
}

bool ssd_coarse_clean_one_block(struct ssd *ssd, struct ppa *ppa)
{
    struct femu_map_coarse *cm = coarse_priv(ssd);
    struct ssdparams *spp = &ssd->sp;
    struct nand_block *blk = get_blk(ssd, ppa);
    int step = (int)cm->iu_pages;

    for (int base_pg = 0; base_pg < spp->pgs_per_blk; base_pg += step) {
        uint64_t live_mask = 0;
        uint64_t ready = 0;
        struct ppa old_base = *ppa;
        struct ppa new_base;
        uint64_t old_piu;
        uint64_t liu;
        int klass = FEMU_MAP_CLASS_DATA;

        if (!blk->vpc) {
            break;
        }
        for (uint32_t s = 0; s < cm->iu_pages; s++) {
            if (blk->pg[base_pg + (int)s].status == PG_VALID) {
                live_mask |= (1ULL << s);
            }
        }
        if (!live_mask) {
            continue;
        }

        old_base.g.pg = base_pg;
        old_piu = ssd_coarse_ppa_to_piu(ssd, &old_base);
        liu = ssd_coarse_rmap_get(ssd, old_piu);
        if (liu >= cm->tt_ius) {
            ftl_err("coarse-iu: valid IU at " PPA_FMT " has no owner\n",
                    PPA_ARG(&old_base));
            return false;
        }

        for (uint32_t s = 0; s < cm->iu_pages; s++) {
            if ((live_mask >> s) & 1ULL) {
                struct ppa rppa = old_base;
                uint64_t rdone;

                rppa.g.pg += (int)s;
                rdone = gc_read_page(ssd, &rppa);
                if (rdone > ready) {
                    ready = rdone;
                }
            }
        }

        if (spp->gc_frontier && !ssd->wl_active) {
            new_base = get_new_page_class(ssd, FEMU_MAP_CLASS_GC);
            if (mapped_ppa(&new_base)) {
                klass = FEMU_MAP_CLASS_GC;
            }
        }
        if (klass == FEMU_MAP_CLASS_DATA) {
            if (!ssd->wp.curline && ssd->lm.free_line_cnt) {
                new_base = get_new_page_class(ssd, FEMU_MAP_CLASS_DATA);
            } else {
                new_base = get_new_page(ssd);
            }
        }
        if (!mapped_ppa(&new_base)) {
            return false;
        }

        coarse_invalidate_old_iu(ssd, cm, &old_base, live_mask);
        coarse_place_piu(ssd, cm, klass, &new_base, live_mask);
        coarse_l2p_store(cm, liu, &new_base, live_mask);
        coarse_rmap_store(cm, ssd_coarse_ppa_to_piu(ssd, &new_base), liu);

        for (uint32_t s = 0; s < cm->iu_pages; s++) {
            if ((live_mask >> s) & 1ULL) {
                struct ppa osub = old_base;
                struct ppa nsub = new_base;

                osub.g.pg += (int)s;
                nsub.g.pg += (int)s;
                ssd->gc_write_pages++;
                if (unlikely(ssd->nr_ns_slices)) {
                    ssd_ns_ctr_of(ssd, (liu << cm->iu_shift) + s)
                        ->gc_write_pages++;
                }
                ssd_gc_charge_move(ssd, &osub, &nsub, ready);
            }
        }
    }

    ftl_assert(!blk->vpc);
    return !blk->vpc;
}

void ssd_coarse_check_mapping(struct ssd *ssd, uint64_t *mapped,
                              uint64_t *lost, uint64_t *orphans,
                              uint64_t *tp_pages, uint64_t *tp_bad)
{
    struct femu_map_coarse *cm = coarse_priv(ssd);
    struct ssdparams *spp = &ssd->sp;
    struct ppa ppa = { .ppa = 0 };

    *mapped = *lost = *orphans = *tp_pages = *tp_bad = 0;
    if (!cm) {
        return;
    }

    for (uint64_t liu = 0; liu < cm->tt_ius; liu++) {
        struct ppa base;
        uint64_t valid;
        uint64_t piu;

        if (cm->leaf_live && (liu % SSD_LEAF_ENTRIES) == 0 &&
            !cm->leaf_live[liu / SSD_LEAF_ENTRIES]) {
            liu += SSD_LEAF_ENTRIES - 1;
            continue;
        }
        base = ssd_coarse_base_ppa(ssd, liu);
        valid = ssd_coarse_sub_valid(ssd, liu);
        if (!mapped_ppa(&base) || !valid) {
            if (mapped_ppa(&base) != (valid != 0)) {
                (*lost)++;
            }
            continue;
        }
        if ((base.g.pg % (int)cm->iu_pages) != 0) {
            (*lost) += ctpop64(valid);
            continue;
        }
        piu = ssd_coarse_ppa_to_piu(ssd, &base);
        for (uint32_t s = 0; s < cm->iu_pages; s++) {
            struct ppa sub = base;

            if (!((valid >> s) & 1ULL)) {
                continue;
            }
            (*mapped)++;
            sub.g.pg += (int)s;
            if (((liu << cm->iu_shift) + s) >= (uint64_t)spp->tt_pgs ||
                !valid_ppa(ssd, &sub) ||
                get_pg(ssd, &sub)->status != PG_VALID ||
                ssd_coarse_rmap_get(ssd, piu) != liu) {
                (*lost)++;
            }
        }
    }

    for (int ch = 0; ch < spp->nchs; ch++) {
        ppa.g.ch = ch;
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            ppa.g.lun = lun;
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                ppa.g.pl = pl;
                for (int b = 0; b < spp->blks_per_pl; b++) {
                    struct nand_block *blk =
                        &ssd->ch[ch].lun[lun].pl[pl].blk[b];

                    if (!blk->vpc && !blk->wp) {
                        continue;
                    }
                    ppa.g.blk = b;
                    for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
                        struct ppa base;
                        uint32_t sub;
                        uint64_t piu;
                        uint64_t liu;

                        if (blk->pg[pg].status != PG_VALID) {
                            continue;
                        }
                        base = ppa;
                        sub = (uint32_t)(pg % (int)cm->iu_pages);
                        base.g.pg = pg - (int)sub;
                        piu = ssd_coarse_ppa_to_piu(ssd, &base);
                        liu = ssd_coarse_rmap_get(ssd, piu);
                        if (liu >= cm->tt_ius ||
                            ssd_coarse_base_ppa(ssd, liu).ppa != base.ppa ||
                            !((ssd_coarse_sub_valid(ssd, liu) >> sub) & 1ULL)) {
                            (*orphans)++;
                        }
                    }
                }
            }
        }
    }
}

static bool femu_map_coarse_init(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct femu_map_coarse *cm;

    if (spp->iu_pages < 2 || spp->iu_pages > 64 ||
        !is_power_of_2((uint64_t)spp->iu_pages) ||
        (spp->pgs_per_blk % spp->iu_pages) != 0) {
        return false;
    }
    cm = ssd_alloc(ssd, FEMU_MEM_MAPPING, 1, sizeof(*cm),
                   "coarse-iu state");
    if (!cm) {
        return false;
    }
    cm->iu_pages = (uint32_t)spp->iu_pages;
    cm->iu_shift = (uint32_t)ctz32(cm->iu_pages);
    cm->tt_ius = (uint64_t)spp->tt_pgs >> cm->iu_shift;
    cm->ius_per_blk = (uint32_t)spp->pgs_per_blk >> cm->iu_shift;
    cm->ius_per_pl = (uint64_t)cm->ius_per_blk * spp->blks_per_pl;
    cm->ius_per_lun = cm->ius_per_pl * spp->pls_per_lun;
    cm->ius_per_ch = cm->ius_per_lun * spp->luns_per_ch;
    cm->sub_bytes = cm->iu_pages <= 8 ? 1 :
                    cm->iu_pages <= 16 ? 2 :
                    cm->iu_pages <= 32 ? 4 : 8;

    ssd->map_priv = cm;

#ifdef CONFIG_LINUX
    if (ssd->sparse_maps && cm->tt_ius >= SSD_LAZY_MIN / sizeof(uint64_t) &&
        SSD_LEAF_BYTES % qemu_real_host_page_size() == 0) {
        cm->iu_leaves = DIV_ROUND_UP(cm->tt_ius, SSD_LEAF_ENTRIES);
        cm->leaf_live = ssd_alloc(ssd, FEMU_MEM_MAPPING, 2 * cm->iu_leaves,
                                  sizeof(*cm->leaf_live),
                                  "coarse-iu directory");
        if (!cm->leaf_live) {
            return false;
        }
    }
#endif

    cm->l2p = ssd_alloc_lazy(ssd, FEMU_MEM_MAPPING, cm->tt_ius,
                             sizeof(uint64_t), "coarse-iu L2P");
    cm->sub_valid = ssd_alloc_lazy(ssd, FEMU_MEM_MAPPING, cm->tt_ius,
                                   cm->sub_bytes, "coarse-iu submask");
    cm->rmap = ssd_alloc_lazy(ssd, FEMU_MEM_MAPPING, cm->tt_ius,
                              sizeof(uint64_t), "coarse-iu rmap");
    return cm->l2p && cm->sub_valid && cm->rmap;
}

static void femu_map_coarse_exit(struct ssd *ssd)
{
    struct femu_map_coarse *cm = coarse_priv(ssd);

    if (!cm) {
        return;
    }
    ssd_release_lazy(ssd, FEMU_MEM_MAPPING, cm->rmap, cm->tt_ius,
                     sizeof(uint64_t));
    ssd_release_lazy(ssd, FEMU_MEM_MAPPING, cm->sub_valid, cm->tt_ius,
                     cm->sub_bytes);
    ssd_release_lazy(ssd, FEMU_MEM_MAPPING, cm->l2p, cm->tt_ius,
                     sizeof(uint64_t));
    ssd_release(ssd, FEMU_MEM_MAPPING, cm->leaf_live, 2 * cm->iu_leaves,
                sizeof(*cm->leaf_live));
    ssd_release(ssd, FEMU_MEM_MAPPING, cm, 1, sizeof(*cm));
    ssd->map_priv = NULL;
}

static struct ppa femu_map_coarse_translate(struct ssd *ssd, uint64_t lpn)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);
    uint64_t liu;
    uint32_t sub;
    struct ppa base;

    if (!cm) {
        return (struct ppa) { .ppa = UNMAPPED_PPA };
    }
    liu = lpn >> cm->iu_shift;
    sub = (uint32_t)(lpn & (cm->iu_pages - 1));
    if (liu >= cm->tt_ius) {
        return (struct ppa) { .ppa = UNMAPPED_PPA };
    }
    base = ssd_coarse_base_ppa(ssd, liu);
    if (!mapped_ppa(&base) ||
        !((ssd_coarse_sub_valid(ssd, liu) >> sub) & 1ULL)) {
        return (struct ppa) { .ppa = UNMAPPED_PPA };
    }
    base.g.pg += (int)sub;
    return base;
}

static struct map_write_plan femu_map_coarse_prepare_write(struct ssd *ssd,
                                                           uint64_t lpn,
                                                           int io_type)
{
    const struct femu_map_coarse *cm = coarse_priv(ssd);
    uint64_t liu = cm ? (lpn >> cm->iu_shift) : 0;
    struct ppa old = ssd_coarse_base_ppa(ssd, liu);
    uint64_t valid = ssd_coarse_sub_valid(ssd, liu);

    (void)io_type;
    return (struct map_write_plan) {
        .target_class = coarse_choose_class(ssd, &old, valid),
    };
}

static void femu_map_coarse_commit_write(struct ssd *ssd, uint64_t lpn,
                                         struct ppa *new_ppa)
{
    /*
     * Physical IU placement runs through ssd_coarse_program_iu(); satisfy the
     * femu_mapping_ops contract if a caller updates one sub-page directly.
     */
    struct femu_map_coarse *cm = coarse_priv(ssd);
    uint64_t liu;
    uint32_t sub;
    struct ppa base;

    if (!cm || !new_ppa) {
        return;
    }
    liu = lpn >> cm->iu_shift;
    sub = (uint32_t)(lpn & (cm->iu_pages - 1));
    base = *new_ppa;
    base.g.pg -= (int)sub;
    coarse_l2p_store(cm, liu, &base, 1ULL << sub);
    coarse_rmap_store(cm, ssd_coarse_ppa_to_piu(ssd, &base), liu);
}

static void femu_map_coarse_gc_relocate(struct ssd *ssd, uint64_t lpn,
                                        struct ppa *old_ppa,
                                        struct ppa *new_ppa)
{
    (void)old_ppa;
    femu_map_coarse_commit_write(ssd, lpn, new_ppa);
}

static void femu_map_coarse_trim(struct ssd *ssd, uint64_t lpn)
{
    struct femu_map_coarse *cm = coarse_priv(ssd);
    uint64_t liu;
    uint32_t sub;
    struct ppa base;
    uint64_t valid;

    if (!cm) {
        return;
    }
    liu = lpn >> cm->iu_shift;
    sub = (uint32_t)(lpn & (cm->iu_pages - 1));
    if (liu >= cm->tt_ius) {
        return;
    }
    base = ssd_coarse_base_ppa(ssd, liu);
    valid = ssd_coarse_sub_valid(ssd, liu);
    if (!mapped_ppa(&base) || !((valid >> sub) & 1ULL)) {
        return;
    }
    {
        struct ppa sub_ppa = base;

        sub_ppa.g.pg += (int)sub;
        mark_page_invalid(ssd, &sub_ppa);
    }
    valid &= ~(1ULL << sub);
    if (!valid) {
        uint64_t piu = ssd_coarse_ppa_to_piu(ssd, &base);

        coarse_l2p_store(cm, liu, NULL, 0);
        coarse_rmap_store(cm, piu, INVALID_LPN);
    } else {
        coarse_l2p_store(cm, liu, &base, valid);
    }
}

const struct femu_mapping_ops femu_mapping_coarse_iu_ops = {
    .name               = "coarse-iu",
    .uses_cmt           = false,
    .uses_log_class     = false,
    .reclaim_per_page   = false,
    .init               = femu_map_coarse_init,
    .exit               = femu_map_coarse_exit,
    .translate          = femu_map_coarse_translate,
    .prepare_write      = femu_map_coarse_prepare_write,
    .commit_write       = femu_map_coarse_commit_write,
    .gc_relocate_commit = femu_map_coarse_gc_relocate,
    .trim               = femu_map_coarse_trim,
};
