/*
 * bbssd FTL page-mapping: forward (maptbl) and reverse (rmap) table setup, plus
 * the pluggable L2P mapping-scheme registry. The flat maptbl/rmap here stay the
 * source of truth; "page" (default) translates directly and "dftl" adds the
 * demand-cache cost model in ftl-map-cmt.c. Split out of ftl.c.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "ftl.h"
#include "ftl-internal.h"

bool ssd_init_maptbl(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;

    if (ssd_is_coarse_iu(ssd)) {
        return true;
    }
#ifdef CONFIG_LINUX
    if (ssd->sparse_maps && spp->tt_pgs >= SSD_LAZY_MIN / sizeof(uint64_t) &&
        SSD_LEAF_BYTES % qemu_real_host_page_size() == 0) {
        ssd->map_leaves = DIV_ROUND_UP(spp->tt_pgs, SSD_LEAF_ENTRIES);
        ssd->map_live = ssd_alloc(ssd, FEMU_MEM_MAPPING, 2 * ssd->map_leaves,
                                  sizeof(*ssd->map_live), "map directory");
        if (!ssd->map_live) {
            return false;
        }
    }
#endif
    ssd->maptbl = ssd_alloc_lazy(ssd, FEMU_MEM_MAPPING, spp->tt_pgs,
                                 sizeof(struct ppa), "L2P table");
    return ssd->maptbl != NULL;
}

bool ssd_init_rmap(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;

    if (ssd_is_coarse_iu(ssd)) {
        return true;
    }
    ssd->rmap = ssd_alloc_lazy(ssd, FEMU_MEM_MAPPING, spp->tt_pgs,
                               sizeof(uint64_t), "reverse map");
    return ssd->rmap != NULL;
}

static struct ppa map_pgidx_to_ppa(const struct ssd *ssd, uint64_t idx)
{
    const struct ssdparams *spp = &ssd->sp;
    struct ppa ppa = { .ppa = 0 };

    ppa.g.pg = idx % (uint64_t)spp->pgs_per_blk;
    ppa.g.blk = (idx / (uint64_t)spp->pgs_per_blk) % (uint64_t)spp->blks_per_pl;
    ppa.g.pl = (idx / (uint64_t)spp->pgs_per_pl) % (uint64_t)spp->pls_per_lun;
    ppa.g.lun = (idx / (uint64_t)spp->pgs_per_lun) % (uint64_t)spp->luns_per_ch;
    ppa.g.ch = idx / (uint64_t)spp->pgs_per_ch;
    return ppa;
}

void ssd_materialize_leaf(struct ssd *ssd, bool reverse, uint64_t leaf)
{
    uint64_t first = leaf * SSD_LEAF_ENTRIES;
    uint64_t end = MIN(first + SSD_LEAF_ENTRIES, (uint64_t)ssd->sp.tt_pgs);
    uint16_t *live = ssd->map_live + (reverse ? ssd->map_leaves : 0);
    uint16_t count = 0;

    if (!ssd->map_live || leaf >= ssd->map_leaves ||
        live[leaf] != SSD_LEAF_IMPLICIT_SEQ) {
        return;
    }
    for (uint64_t k = first; k < end; k++) {
        uint64_t raw;

        if (!reverse) {
            struct ppa ppa = ssd_implicit_seq_ppa(ssd, k);

            raw = ~ppa.ppa;
            if (raw) {
                ssd->maptbl[k].ppa = raw;
                count++;
            }
        } else {
            struct ppa ppa = map_pgidx_to_ppa(ssd, k);
            uint64_t lpn = ssd_implicit_seq_lpn(ssd, &ppa);

            raw = ~lpn;
            if (raw) {
                ssd->rmap[k] = raw;
                count++;
            }
        }
    }
    live[leaf] = count;
}

/*
 * Pluggable L2P mapping schemes. A scheme is a vtable (femu_mapping_ops),
 * name-selected by the mapping device property like the gc_policy registry. The
 * interface is a translate (read) plus a prepare/commit write split and a
 * GC-relocation commit. "page" is the original full-DRAM mapping (bit-identical);
 * "dftl" reuses the same flat updates but sets uses_cmt so the datapath charges
 * the demand-cache cost from ftl-map-cmt.c.
 */

/*
 * page/dftl translate: the flat L2P lookup. Any dftl cache cost is charged at the
 * call site via cmt_touch, which keeps this path bit-identical.
 */
static struct ppa femu_map_page_translate(struct ssd *ssd, uint64_t lpn)
{
    return get_maptbl_ent(ssd, lpn);
}

/*
 * page/dftl prepare_write: the data class, or hot/cold separated when asked.
 * An already-mapped page is an overwrite, the cheapest signal that it will be
 * overwritten again; keeping those in their own lines means a line fills with
 * pages that die together, so GC victims are mostly invalid rather than mixed.
 */
static struct map_write_plan femu_map_page_prepare_write(struct ssd *ssd,
                                                         uint64_t lpn, int io_type)
{
    struct ppa old;
    bool hot;

    (void)io_type;

    if (!ssd->sp.hot_cold_sep) {
        return (struct map_write_plan){ .target_class = FEMU_MAP_CLASS_DATA };
    }

    old = get_maptbl_ent(ssd, lpn);
    hot = mapped_ppa(&old);
    if (hot && ssd->sp.hot_window_lines) {
        struct line *line = get_line(ssd, &old);

        /*
         * Open lines may retain a sequence from a previous erase cycle.
         * The most recently closed line is one behind next_close_seq.
         */
        hot = line == ssd->wp.curline || line == ssd->hot_wp.curline ||
              line == ssd->gc_wp.curline ||
              ssd->lm.next_close_seq - line->close_seq <=
              ssd->sp.hot_window_lines;
    }
    return (struct map_write_plan){
        .target_class = hot ? FEMU_MAP_CLASS_HOT : FEMU_MAP_CLASS_DATA,
    };
}

/*
 * page/dftl commit_write: invalidate the old mapping, then point lpn at new_ppa.
 * This is the verbatim flat-L2P update from the original ssd_write.
 */
static void femu_map_page_commit_write(struct ssd *ssd, uint64_t lpn,
                                       struct ppa *new_ppa)
{
    struct ppa old = get_maptbl_ent(ssd, lpn);

    if (mapped_ppa(&old)) {
        mark_page_invalid(ssd, &old);
        set_rmap_ent(ssd, INVALID_LPN, &old);
    }
    set_maptbl_ent(ssd, lpn, new_ppa);
    set_rmap_ent(ssd, lpn, new_ppa);
}

/*
 * page/dftl gc_relocate_commit: point lpn at the GC-relocated ppa. This is the
 * verbatim maptbl/rmap update from the original gc_write_page.
 */
static void femu_map_page_gc_relocate_commit(struct ssd *ssd, uint64_t lpn,
                                             struct ppa *old_ppa,
                                             struct ppa *new_ppa)
{
    (void)old_ppa;
    set_maptbl_ent(ssd, lpn, new_ppa);
    set_rmap_ent(ssd, lpn, new_ppa);
}

/*
 * dftl: the page updates, plus a note to the translation page that holds
 * the mapping, so it is written back or published (ftl-map-tp.c). Without
 * translation pages on flash (FDP) the note does nothing.
 */
static void femu_map_dftl_commit_write(struct ssd *ssd, uint64_t lpn,
                                       struct ppa *new_ppa)
{
    femu_map_page_commit_write(ssd, lpn, new_ppa);
    tp_note(ssd, lpn);
}

static void femu_map_dftl_gc_relocate_commit(struct ssd *ssd, uint64_t lpn,
                                             struct ppa *old_ppa,
                                             struct ppa *new_ppa)
{
    femu_map_page_gc_relocate_commit(ssd, lpn, old_ppa, new_ppa);
    tp_note(ssd, lpn);
}

static const struct femu_mapping_ops femu_mapping_page_ops = {
    .name          = "page",
    .uses_cmt      = false,
    .translate     = femu_map_page_translate,
    .prepare_write = femu_map_page_prepare_write,
    .commit_write  = femu_map_page_commit_write,
    .gc_relocate_commit = femu_map_page_gc_relocate_commit,
};

static const struct femu_mapping_ops femu_mapping_dftl_ops = {
    .name          = "dftl",
    .uses_cmt      = true,
    .translate     = femu_map_page_translate,
    .prepare_write = femu_map_page_prepare_write,
    .commit_write  = femu_map_dftl_commit_write,
    .gc_relocate_commit = femu_map_dftl_gc_relocate_commit,
};

/*
 * Every scheme the mapping property can name. Schemes that keep their own
 * state live in their own files. Callers compare ssd->mapping with these
 * addresses, so the list holds the tables themselves, not copies.
 */
static const struct femu_mapping_ops * const femu_mapping_list[] = {
    &femu_mapping_page_ops,
    &femu_mapping_dftl_ops,
    &femu_mapping_hybrid_ops,
    &femu_mapping_fast_ops,
    &femu_mapping_coarse_iu_ops,
};

static const struct femu_mapping_ops *femu_mapping_find(const char *name)
{
    for (size_t i = 0; name && i < ARRAY_SIZE(femu_mapping_list); i++) {
        if (!strcmp(name, femu_mapping_list[i]->name)) {
            return femu_mapping_list[i];
        }
    }
    return NULL;
}

/*
 * Resolve a mapping name to its ops; default to page for NULL/unknown. A
 * table that breaks the rules of ftl-ops.h is a bug, so it stops QEMU.
 */
const struct femu_mapping_ops *femu_mapping_scheme_lookup(const char *name)
{
    const struct femu_mapping_ops *ops = femu_mapping_find(name);
    const char *why = NULL;

    for (size_t i = 0; i < ARRAY_SIZE(femu_mapping_list); i++) {
        if (!femu_mapping_ops_check(femu_mapping_list[i], &why)) {
            error_report("femu: mapping scheme %s: %s",
                         femu_mapping_list[i]->name ?
                         femu_mapping_list[i]->name : "?", why);
            abort();
        }
    }
    return ops ? ops : &femu_mapping_page_ops;
}

/*
 * Is this a scheme the device has? The lookup falls back to page mapping for a
 * name it does not know, which is the right behaviour once realize has accepted
 * the configuration and the wrong behaviour before: a misspelt scheme ran a
 * different one without a word.
 */
bool femu_mapping_scheme_known(const char *name)
{
    if (!name || !name[0]) {
        return true;                    /* unset means the default */
    }
    return femu_mapping_find(name);
}

bool femu_mapping_name_uses_log_class(const char *name)
{
    return femu_mapping_scheme_lookup(name)->uses_log_class;
}

bool femu_mapping_scheme_uses_cmt(const struct femu_mapping_ops *ops)
{
    return ops && ops->uses_cmt;
}
