#include "qemu/osdep.h"
#include "qemu/cutils.h"
#ifdef HAVE_FEMU_LZ4
#include <lz4.h>
#endif
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-qemu.h"
#include "../femu-writes.h"
#include "../csd/csd.h"






/*
 * Give every block its erase limit: blk_pe_limit, moved by up to blk_pe_spread
 * percent either way. Each limit is a function of the seed and the block's
 * position alone, so a seed gives the same limits whatever runs first.
 */
static void ssd_init_wear(struct ssd *ssd, FemuCtrl *n, NvmeNamespace *ns)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t limit = n->blk_pe_limit;
    uint64_t off = limit * n->blk_pe_spread / 100;
    uint64_t idx = 0;

    ssd->overworn_blocks = 0;
    ssd->wl_credit = 0;
    ssd->wl_relocations = 0;
    ssd->wl_pages = 0;
    ssd->pace_line = NULL;
    ssd->pace_failed = false;
    ssd->pace_gen = 0;
    ssd->pace_copies = 0;
    ssd->pace_lines = 0;
    ssd->pace_takeovers = 0;
    ssd->wl_on = false;
    ssd->age_off = 0;
    ssd->erase_fail_ppm = limit ? n->erase_fail_ppm : 0;
    ssd->erase_fails = 0;
    ssd->partial_page_writes = 0;
    ssd->unaligned_writes = 0;
    ssd->grown_bad_blocks = 0;
    ssd->sacrificed_blocks = 0;
    ssd->spare_lines = limit ? n->spare_lines : 0;
    ssd->wear_on = limit != 0;
    ssd->wear_pe_total = 0;
    /* rain_read_only ends the life of the media at a die failure */
    ssd->eol_ro_mode = (ssd->wear_on || n->bb_params.rain_read_only) &&
                       n->eol_admit;
    ssd->media_ro = false;
    /* bb_check_capacity() kept the reserve below 2^31 pages */
    ssd->eol_reserve_lines = ssd->eol_ro_mode ?
                             (int)bb_eol_reserve_lines(n) : 0;
    ssd->eol_cap = (uint64_t)ssd->eol_reserve_lines *
                   bb_eol_line_pgs(&n->bb_params);
    ssd->fdp_eol_reserve = 0;
    if (ssd->eol_ro_mode && n->subsys && n->subsys->params.fdp.enabled) {
        /* each reclaim group holds the reserve; the cap is in its units */
        ssd->eol_cap = bb_fdp_eol_units(n) * (spp->pgs_per_line /
                       MAX(n->subsys->endgrp.fdp.nrg, 1)) *
                       bb_fdp_lines_per_ru(n);
        ssd->fdp_eol_reserve = bb_fdp_eol_reserve(n);
    }
    ssd->eol_word = 0;
    ssd->wear_lock_on = ssd->wear_on || ssd->eol_ro_mode;
    if (ssd->wear_lock_on) {
        qemu_mutex_init(&ssd->wear_lock);
    }
    for (int ch = 0; ch < spp->nchs; ch++) {
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                struct nand_plane *plane = &ssd->ch[ch].lun[lun].pl[pl];

                plane->spares_used = 0;
                for (int b = 0; b < spp->blks_per_pl; b++, idx++) {
                    struct nand_block *blk = &plane->blk[b];
                    uint64_t x = n->blk_pe_seed +
                                 (idx + 1) * 0x9e3779b97f4a7c15ULL;
                    uint64_t v;

                    /* splitmix64 */
                    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
                    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
                    x ^= x >> 31;
                    v = limit - off + x % (2 * off + 1);
                    blk->pe_limit = limit ? MAX(MIN(v, UINT32_MAX), 1) : 0;
                    /*
                     * Early life (blk_early_ppm): a cohort of weak blocks
                     * dies after at most blk_early_pe erases. Two hashes in
                     * their own domains pick the cohort and the bound.
                     */
                    if (limit && n->blk_early_ppm &&
                        ftl_ppm_hit(ftl_mix64(n->blk_pe_seed ^
                                              0x6561726c79636f68ULL ^
                                              (idx + 1) * 0x9e3779b97f4a7c15ULL),
                                    n->blk_early_ppm)) {
                        uint64_t e = 1 + ftl_mix64(n->blk_pe_seed ^
                                         0x6561726c7962646eULL ^
                                         (idx + 1) * 0xd6e8feb86659fd93ULL) %
                                         n->blk_early_pe;

                        blk->pe_limit = MIN(blk->pe_limit, e);
                    }
                    blk->overworn = false;
                    blk->failed = false;
                    blk->uid = idx;
                    ssd->wear_pe_total += blk->pe_limit;
                }
            }
        }
    }

    /*
     * Under FDP the units of each group retire, and a group keeps what
     * bb_check_capacity() asks of it, since a host may place every
     * namespace in one group (Base 2.3, 8.1.11): the units the namespaces
     * fill, the units it keeps for handles and collection, and one more.
     */
    if (n->subsys && n->subsys->params.fdp.enabled) {
        NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
        uint32_t lines = bb_fdp_lines_per_ru(n);
        uint64_t pool = (spp->tt_lines - ssd->spare_lines) / lines;
        uint64_t unit = spp->pgs_per_line / MAX(endgrp->fdp.nrg, 1) * lines;
        uint64_t pages = DIV_ROUND_UP(bb_ftl_bytes(n, ns),
                                      (uint64_t)spp->secsz * spp->secs_per_pg);

        if (endgrp->fdp.nru) {
            pool = MIN(pool, endgrp->fdp.nru);
        }
        ssd->wear_floor_lines = DIV_ROUND_UP(pages, unit) +
                                bb_fdp_reserve_units(n, ns, pool) + 1;
        return;
    }
    /*
     * rain_parity: failed_die is in rain_nfail already. The spare is the
     * room left against the room at realization.
     */
    ssd->wear_floor_lines = ssd_wear_floor(ssd, spp->rain_nfail);
    ssd->wear_start_lines = spp->tt_lines - ssd->spare_lines -
                            ssd->eol_reserve_lines - ssd->wear_floor_lines;
}

/*
 * The lines retirement keeps after @nfail die failures: the lines the
 * namespace needs at the line size of that epoch (rain_parity), the free
 * lines forced collection keeps, the data write pointer's line and one
 * more, and the collection write pointer's line with gc_frontier.
 *
 *   rain_parity: data pages a line = rows * (members(nfail) - 1)
 */
int ssd_wear_floor(struct ssd *ssd, int nfail)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t page = (uint64_t)spp->secsz * spp->secs_per_pg;
    uint64_t data = spp->line_data_pgs;

    if (spp->rain_parity) {
        data = (uint64_t)spp->pls_per_lun * spp->pgs_per_blk *
               (ssd_rain_members(spp, nfail) - 1);
    }
    uint64_t bytes = bb_ftl_bytes(ssd_ctrl(ssd), ssd_ns(ssd));

    return DIV_ROUND_UP(DIV_ROUND_UP(bytes, page), data) +
           spp->gc_thres_lines_high + 2 + (spp->gc_frontier ? 1 : 0) +
           bb_tp_reserve_lines(ssd_ctrl(ssd), ssd_ns(ssd));
}

/*
 * The slice table of an FTL that several namespaces share: under shared_ftl
 * or FDP, each fixed namespace places at its backend offset.
 */
static bool ssd_init_ns_slices(FemuCtrl *n, struct ssd *ssd)
{
    uint64_t pg = (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;
    bool fdp = n->subsys && n->subsys->endgrp.fdp.enabled;

    ssd->nr_ns_slices = 0;
    if (n->num_namespaces < 2 || !(n->shared_ftl || fdp) || !pg) {
        return true;
    }
    ssd->ns_slice_lo = ssd_try_alloc(ssd, n->num_namespaces, sizeof(uint64_t),
                                     "namespace slices");
    ssd->ns_ctr = ssd->ns_slice_lo ?
                  ssd_try_alloc(ssd, n->num_namespaces,
                                sizeof(struct ssd_ns_ctr),
                                "namespace counters") : NULL;
    ssd->stats_ns_pub = ssd->ns_ctr ?
                        ssd_try_alloc(ssd, 3 * (uint64_t)n->num_namespaces,
                                      sizeof(uint64_t),
                                      "namespace stats copies") : NULL;
    if (!ssd->stats_ns_pub) {
        return false;
    }
    for (uint32_t i = 0; i < n->num_namespaces; i++) {
        ssd->ns_slice_lo[i] = n->namespaces[i].backend_offset / pg;
    }
    ssd_mem_hold(ssd, &ssd->mem_held.ns_slices, FEMU_MEM_OTHER,
                 (4 * sizeof(uint64_t) + sizeof(struct ssd_ns_ctr)) *
                 n->num_namespaces);
    ssd->nr_ns_slices = n->num_namespaces;
    return true;
}

/*
 * True when the FTL allocation @what of @bytes must fail: a qtest set
 * x-ftl-fail-at to the number of this allocation. Records @what for the
 * error of ssd_init(). Counts every allocation of one controller, so a
 * test can reach each one in turn.
 */
bool ssd_alloc_refused(struct ssd *ssd, const char *what, uint64_t bytes)
{
    FemuCtrl *n = ssd_ctrl(ssd);

    if (!n || !n->test_ftl_fail_at ||
        ++n->test_ftl_allocs != n->test_ftl_fail_at) {
        return false;
    }
    ssd->alloc_fail = what;
    ssd->alloc_fail_bytes = bytes;
    ssd->alloc_injected = true;
    return true;
}

/*
 * Take @bytes for @what from the mem_limit of the realize that builds this
 * FTL. False, with @what recorded for ssd_init(), when they pass it.
 */
bool ssd_take(struct ssd *ssd, uint64_t bytes, const char *what)
{
    FemuMemBudget *b = ssd_ctrl(ssd) ? &ssd_ctrl(ssd)->budget : NULL;

    if (!femu_mem_take(b, bytes, what)) {
        ssd->alloc_fail = what;
        ssd->alloc_fail_bytes = bytes;
        ssd->alloc_limited = true;
        return false;
    }
    if (b && b->active) {
        ssd->budget_taken += bytes;
    }
    return true;
}

/* an array that ssd_take() counted went away before realize ended */
void ssd_give(struct ssd *ssd, uint64_t bytes)
{
    if (ssd_ctrl(ssd) && ssd_ctrl(ssd)->budget.active) {
        bytes = MIN(bytes, ssd->budget_taken);
        femu_mem_give(&ssd_ctrl(ssd)->budget, bytes);
        ssd->budget_taken -= bytes;
    }
}

/*
 * ssd_try_alloc - a zeroed array of @nmemb entries of @size bytes
 *
 * Returns NULL, with @what recorded for ssd_init(), when the size
 * overflows, when the host has no memory, or when x-ftl-fail-at refuses
 * it. Charges nothing: a part that holds several arrays charges their sum
 * with ssd_mem_hold() once it is whole, so a part that fails halfway
 * holds no charge.
 */
void *ssd_try_alloc(struct ssd *ssd, uint64_t nmemb, size_t size,
                    const char *what)
{
    uint64_t bytes;
    void *p;

    if (size && nmemb > SIZE_MAX / size) {
        ssd->alloc_fail = what;
        ssd->alloc_fail_bytes = UINT64_MAX;
        return NULL;
    }
    bytes = nmemb * size;
    if (ssd_alloc_refused(ssd, what, bytes) || !ssd_take(ssd, bytes, what)) {
        return NULL;
    }
    p = g_try_malloc0(bytes);
    if (!p && bytes) {
        ssd_give(ssd, bytes);
        ssd->alloc_fail = what;
        ssd->alloc_fail_bytes = bytes;
        return NULL;
    }
    return p;
}

/*
 * ssd_try_scratch - ssd_try_alloc() for an array freed before realize
 * ends. x-ftl-fail-at counts it, and mem_limit does not.
 */
void *ssd_try_scratch(struct ssd *ssd, uint64_t nmemb, size_t size,
                      const char *what)
{
    uint64_t bytes;
    void *p;

    if (size && nmemb > SIZE_MAX / size) {
        ssd->alloc_fail = what;
        ssd->alloc_fail_bytes = UINT64_MAX;
        return NULL;
    }
    bytes = nmemb * size;
    if (ssd_alloc_refused(ssd, what, bytes)) {
        return NULL;
    }
    p = g_try_malloc0(bytes);
    if (!p && bytes) {
        ssd->alloc_fail = what;
        ssd->alloc_fail_bytes = bytes;
    }
    return p;
}

/*
 * ssd_alloc - ssd_try_alloc(), and on success a charge of the bytes to
 * @cat. Free the array with ssd_release() and the same @cat, @nmemb and
 * @size.
 */
void *ssd_alloc(struct ssd *ssd, FemuMemCat cat, uint64_t nmemb, size_t size,
                const char *what)
{
    void *p = ssd_try_alloc(ssd, nmemb, size, what);

    if (p) {
        femu_mem_charge(&ssd->mem, cat, nmemb * size);
    }
    return p;
}

void ssd_release(struct ssd *ssd, FemuMemCat cat, void *p, uint64_t nmemb,
                 size_t size)
{
    if (p) {
        femu_mem_release(&ssd->mem, cat, nmemb * size);
        g_free(p);
    }
}

/*
 * A table this large or larger gets its own anonymous mapping. The kernel
 * then backs a host page only when a store touches it, whatever the state
 * of the heap. A smaller table comes from the heap. Under mlockall() with
 * MCL_FUTURE and no MCL_ONFAULT (-overcommit mem-lock=on) the kernel fills
 * the whole mapping at mmap() time, so the saving is lost there.
 */


/*
 * ssd_alloc_lazy - ssd_alloc() for a large table of zero bytes that the
 * FTL fills as the guest writes. Free it with ssd_release_lazy() and the
 * same @cat, @nmemb and @size.
 */
void *ssd_alloc_lazy(struct ssd *ssd, FemuMemCat cat, uint64_t nmemb,
                     size_t size, const char *what)
{
    uint64_t bytes;
    void *p;

    if (size && nmemb > SIZE_MAX / size) {
        ssd->alloc_fail = what;
        ssd->alloc_fail_bytes = UINT64_MAX;
        return NULL;
    }
    bytes = nmemb * size;
    if (bytes < SSD_LAZY_MIN) {
        return ssd_alloc(ssd, cat, nmemb, size, what);
    }
    if (ssd_alloc_refused(ssd, what, bytes) || !ssd_take(ssd, bytes, what)) {
        return NULL;
    }
    p = femu_mmap_anon(bytes, true);
    if (p != MAP_FAILED && ssd_ctrl(ssd) && ssd_ctrl(ssd)->numa_local_memory &&
        !backend_bind_node(p, bytes, ssd_ctrl(ssd)->io_numa_node)) {
        munmap(p, bytes);
        p = MAP_FAILED;
    }
    if (p == MAP_FAILED) {
        ssd_give(ssd, bytes);
        ssd->alloc_fail = what;
        ssd->alloc_fail_bytes = bytes;
        return NULL;
    }
    femu_mem_charge(&ssd->mem, cat, bytes);
    return p;
}

/*
 * Reset an entire ssd_alloc_lazy allocation without replacing it or
 * changing NUMA policy. Only private anonymous mappings on Linux provide
 * zero-fill after discard. Locked mappings can refuse MADV_DONTNEED.
 */
void ssd_zero_lazy(void *p, size_t bytes)
{
    uint8_t *data = p;

#ifdef CONFIG_LINUX
    if (bytes >= SSD_LAZY_MIN && madvise(p, bytes, MADV_DONTNEED) == 0) {
        return;
    }
#endif
    while (bytes) {
        size_t part = MIN(bytes, SSD_LEAF_BYTES);

        if (!buffer_is_zero(data, part)) {
            memset(data, 0, part);
        }
        data += part;
        bytes -= part;
    }
}

void ssd_release_lazy(struct ssd *ssd, FemuMemCat cat, void *p,
                      uint64_t nmemb, size_t size)
{
    uint64_t bytes = nmemb * size;

    if (!p) {
        return;
    }
    if (bytes < SSD_LAZY_MIN) {
        ssd_release(ssd, cat, p, nmemb, size);
        return;
    }
    femu_mem_release(&ssd->mem, cat, bytes);
    munmap(p, bytes);
}

/* pqueue_init() of @n entries, refused as ssd_try_alloc() refuses */
pqueue_t *ssd_pqueue_new(struct ssd *ssd, size_t n, pqueue_cmp_pri_f cmppri,
                         pqueue_get_pri_f getpri, pqueue_set_pri_f setpri,
                         pqueue_get_pos_f getpos, pqueue_set_pos_f setpos,
                         const char *what)
{
    uint64_t bytes = (uint64_t)(n + 1) *
                     (sizeof(void *) + sizeof(pqueue_pri_t));
    pqueue_t *q;

    /* the charge of a heap, pqueue_bytes(), counts its header too */
    if (ssd_alloc_refused(ssd, what, bytes) ||
        !ssd_take(ssd, sizeof(pqueue_t) + bytes, what)) {
        return NULL;
    }
    q = pqueue_init(n, cmppri, getpri, setpri, getpos, setpos);
    if (!q) {
        ssd_give(ssd, sizeof(pqueue_t) + bytes);
        ssd->alloc_fail = what;
        ssd->alloc_fail_bytes = bytes;
    }
    return q;
}

static bool ssd_init_fail(struct ssd *ssd, Error **errp)
{
    if (ssd->alloc_limited) {
        femu_mem_budget_error(&ssd_ctrl(ssd)->budget, errp);
    } else if (ssd->alloc_injected) {
        error_setg(errp, "FEMU: injected failure of FTL allocation %u (%s)",
                   ssd_ctrl(ssd)->test_ftl_allocs, ssd->alloc_fail);
    } else if (ssd->alloc_fail_bytes == UINT64_MAX) {
        error_setg(errp, "FEMU: the FTL %s are too large to address",
                   ssd->alloc_fail);
    } else if (!ssd->alloc_fail_bytes) {
        error_setg(errp, "FEMU: the host has no memory for the FTL %s; "
                   "lower the device size or turn off the feature that "
                   "needs them", ssd->alloc_fail);
    } else {
        error_setg(errp, "FEMU: the host has no memory for the FTL %s "
                   "(%" PRIu64 " bytes); lower the device size or turn "
                   "off the feature that needs them",
                   ssd->alloc_fail, ssd->alloc_fail_bytes);
    }
    ssd_free(ssd);
    return false;
}

/*
 * io_causes: the scope of wait causes (design T3.2 step B). Each option
 * here adds a dependency or a duration that the cause rules do not
 * follow. Returns the first one set, or NULL.
 */
static const char *ssd_wait_unsupported(struct ssd *ssd, FemuCtrl *n,
                                        NvmeNamespace *ns)
{
    const struct ssdparams *spp = &ssd->sp;
    const NandMedia *m = &ssd->media;
    const char *map = n->bb_params.mapping_scheme;

    if (!ns || !NS_BBSSD(ns)) {
        return "a namespace mode other than bbssd";
    }
    if (nvme_ns_shared(n) || n->cxl_dev) {
        return "a shared or CXL-linked namespace";
    }
    if (ssd->fdp_enabled) {
        return "fdp";
    }
    /*
     * tp_on is set later; dftl qualifies when its TPs live on flash. The
     * log schemes charge a merge to the command that runs it.
     */
    if (map && *map && strcmp(map, "page") && strcmp(map, "hybrid") &&
        strcmp(map, "fast") && !bb_tp_physical(n)) {
        return "a mapping other than page, dftl, hybrid or fast";
    }
    if (m->cfg.policy.channel_mode == NAND_CH_STAGED || m->ca_res) {
        return "channel bus phases (bus, ONFI or SCA timing)";
    }
    if (m->susp) {
        return "pe_suspend or read_prio";
    }
    if (m->cfg.timing.tplpbsy_ns || m->cfg.timing.tplrbsy_ns ||
        m->cfg.timing.tplebsy_ns) {
        return "tplpbsy, tplrbsy or tplebsy";
    }
    if (spp->mp_program || spp->mp_read || spp->onfi_cache_read) {
        return "mp_program, mp_read or onfi_cache_read";
    }
    if (spp->rain_parity || spp->die_parity) {
        return "rain_parity or die_parity";
    }
    if (ssd_durable_on(ssd)) {
        return "durable_at_done";
    }
    if (ssd->tier) {
        return "tier_mode";
    }
    if (spp->iu_pages > 1 && !ssd_is_coarse_iu(ssd)) {
        return "iu_pages";
    }
    return NULL;
}

static bool ssd_wait_init(struct ssd *ssd, FemuCtrl *n, NvmeNamespace *ns,
                          Error **errp)
{
    const char *why = ssd_wait_unsupported(ssd, n, ns);
    uint64_t bytes = nand_media_owner_bytes(&ssd->media);

    if (why) {
        error_setg(errp, "io_causes is not supported with %s", why);
        return false;
    }
    if (!ssd_take(ssd, bytes, "io_causes owner table")) {
        femu_mem_budget_error(&n->budget, errp);
        return false;
    }
    if (nand_media_track(&ssd->media)) {
        ssd_give(ssd, bytes);
        error_setg(errp, "FEMU: the host has no memory for the io_causes "
                   "owner table");
        return false;
    }
    ssd_mem_hold(ssd, &ssd->mem_held.media, FEMU_MEM_MEDIA,
                 nand_media_bytes(&ssd->media));
    ssd->wc_on = true;
    return true;
}

uint64_t ssd_host_now(const struct ssd *ssd)
{
    FemuCtrl *n = ssd ? ssd_ctrl(ssd) : NULL;

    return n ? (uint64_t)femu_dev_now(n) : ssd->model_now_ns;
}

static uint64_t bb_dram_access(void *opaque, uint64_t addr, uint64_t bytes,
                               uint64_t stime)
{
    return femu_ctrl_dram_access((FemuCtrl *)opaque, addr, bytes, stime);
}

static double bb_retention_factor(void *opaque, uint64_t now, uint64_t span)
{
    return femu_retention_factor((FemuCtrl *)opaque, now, span);
}

/*
 * ssd_init - build the FTL of @ns into the zeroed ns->ssd
 *
 * Returns false, with @errp set, when an allocation fails. Then the FTL
 * holds no memory and no charge; the caller frees the struct and clears
 * every pointer to it.
 */
bool ssd_init(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    struct ssd *ssd = ns->ssd;
    struct ssdparams *spp = &ssd->sp;

    ftl_assert(ssd);
    ssd_set_ctrl(ssd, n);
    ssd_set_ns(ssd, ns);
    ssd->dram_access = (n && n->dram_banks > 0) ? bb_dram_access : NULL;
    ssd->rber_age_temp_k = n ? n->bb_params.rber_age_temp_k : 0;
    ssd->rber_age_pe = n ? n->bb_params.rber_age_pe : 0;
    ssd->rr_depth_ns = n ? n->bb_params.rr_depth_ns : 0;
    ssd->rrl_enabled = n ? n->rrl : false;
    ssd->rrl_level_ptr = n ? &n->rrl_level : NULL;
    ssd->retention_factor = n ? bb_retention_factor : NULL;
    ssd->mbe_base = (n && n->mbe) ? (uint8_t *)n->mbe->logical_space : NULL;
    ssd->mbe_size = (n && n->mbe) ? (uint64_t)n->mbe->size : 0;
    ssd->policy_plugin = n ? n->policy_plugin_inst : NULL;
    ssd->sparse_maps = n->sparse_maps;
    ssd->shared_data_cache = n->bb_params.shared_data_cache;
    ssd->test_cmt_slots = n->test_cmt_slots;
    ssd->lba_shift = ns ? ns->lbaf.lbads : 9;
    ssd->ns_size_bytes = ns ? ns->size : 0;
    ssd->mem_id = femu_mem_next_id();

    /* read the data-remanence experiment env vars once (debug only, off by default) */
    exp_load_cfg();

    ssd_init_params(spp, n);
    /* gc_thres_base=spare: bbssd and CSD lines; KV keeps the raw levels */
    if (bb_gc_base_spare(n) && (NS_BBSSD(ns) || NS_CSD(ns))) {
        BbGcLevels lv;

        bb_gc_levels(n, ns, &lv);
        if (lv.spare) {
            spp->gc_thres_lines = lv.bg;
            spp->gc_thres_lines_high = lv.hi;
            spp->gc_idle_lines = lv.idle;
        }
    }
    if (!ssd_rain_init(ssd)) {
        return ssd_init_fail(ssd, errp);
    }
    /*
     * failed_die counts only with parity: the CXL SSD builds its FTL
     * from a zeroed controller. A namespace made while an injected die is
     * offline loses it too; only an ocp=on controller injects. RAIN keeps
     * its failures in its own list, so there fail_die is the injection only.
     */
    ssd->fail_die = spp->die_parity ? spp->failed_die + 1 : 0;
    if (n->ocp) {
        qemu_mutex_lock(&n->ocp_inj_lock);
        if (n->ocp_inj_set && !n->ocp_inj_reads) {
            ssd->fail_die = n->bb_params.inject_die + 1;
        }
        qemu_mutex_unlock(&n->ocp_inj_lock);
    }
    /*
     * The controller mode allowed plane_first; a KV namespace on it keeps the
     * default order, because KV counts the room left in a line by that order.
     */
    if (!NS_BBSSD(ns) && !NS_CSD(ns)) {
        spp->plane_first = false;
        /* KV reads a value one page at a time, never as one command */
        spp->onfi_cache_read = false;
        /* KV packing keeps its own DRAM time, pg_rd_lat / 16 */
        spp->dram_hit_ns = 0;
    }

    /* initialize ssd internal layout architecture */
    ssd->ch = ssd_alloc(ssd, FEMU_MEM_MEDIA, spp->nchs,
                        sizeof(struct ssd_channel), "NAND channels");
    if (!ssd->ch) {
        return ssd_init_fail(ssd, errp);
    }
    ssd->pg_states = ssd_alloc_lazy(ssd, FEMU_MEM_MEDIA, spp->tt_pgs,
                                    sizeof(struct nand_page),
                                    "NAND page states");
    if (!ssd->pg_states) {
        return ssd_init_fail(ssd, errp);
    }
    ssd->pg_states_used = 0;
    for (int i = 0; i < spp->nchs; i++) {
        if (!ssd_init_ch(ssd, &ssd->ch[i])) {
            return ssd_init_fail(ssd, errp);
        }
    }

    /*
     * Validate the optional NAND cell type before the media layer or the datapath
     * indexes the per-type tables with it. Only SLC..QLC have populated tables and
     * page-type pairing; anything else (including PLC) falls back to flat timing.
     */
    if (n->nand_cell_type &&
        (n->nand_cell_type < SLC || n->nand_cell_type > QLC)) {
        ftl_err("nand_cell_type %u out of range (1 SLC..4 QLC); using flat timing\n",
                n->nand_cell_type);
        n->nand_cell_type = 0;
    }
    /*
     * The pgtype_lat program model needs a bits-per-cell count to pick a
     * multiplier row and to fold the page number into a page type; default it to
     * TLC when the model is on but cell_pages was left unset, so the page type
     * and the multiplier row stay consistent.
     */
    if (spp->pgtype_lat && spp->cell_pages < 1) {
        spp->cell_pages = 3; /* TLC */
    }
    spp->pd_wl_pages = bb_pd_wl_pages(n);

    /* factory bad-block count, reported via SMART available_spare; clamp to the
     * total block count so a misconfigured value cannot exceed 100% depletion */
    ssd->debug_ftl = n->debug_ftl;

    /*
     * Turn a parts-per-million rate into a 1-in-N period, clamped so a non-zero
     * rate always injects something. Zero leaves injection off.
     */
    ssd->err_read_unc_period = 0;
    ssd->err_read_counter = 0;
    ssd->err_read_injected = 0;
    if (n->err_read_unc_ppm) {
        ssd->err_read_unc_period = 1000000u / n->err_read_unc_ppm;
        if (ssd->err_read_unc_period < 1) {
            ssd->err_read_unc_period = 1;
        }
    }
    ssd->err_write_fail_period = 0;
    ssd->err_write_counter = 0;
    ssd->err_write_injected = 0;
    if (n->err_write_fail_ppm) {
        ssd->err_write_fail_period = 1000000u / n->err_write_fail_ppm;
        if (ssd->err_write_fail_period < 1) {
            ssd->err_write_fail_period = 1;
        }
    }
    ssd->host_write_pages = 0;
    ssd->nand_write_pages = 0;
    ssd->gc_write_pages = 0;
    seqlock_init(&ssd->stats_seq);
    if (!ssd_init_ns_slices(n, ssd) || !ssd_durable_init(ssd)) {
        return ssd_init_fail(ssd, errp);
    }
    ssd->gc_copyback_pages = 0;
    ssd->gc_fw_free = 0;
    ssd->gc_fw_pages = 0;
    ssd->gc_fw_ns = 0;
    ssd->gc_fw_short = 0;
    ssd->gc_fw_gap_min = 0;
    ssd->gc_fw_gap_max = 0;
    ssd->gc_fw_gaps = 0;
    ssd->gc_copy_unsafe = 0;
    ssd->merge_end = 0;
    ssd->victim_digest = 0;
    ssd->forced_gc_timed = 0;
    ssd->forced_gc_end = 0;

    ssd->bad_blocks = n->nand_bad_blocks;
    if (spp->tt_blks > 0 && ssd->bad_blocks > spp->tt_blks) {
        ssd->bad_blocks = spp->tt_blks;
    }

    /*
     * An explicit rating wins; otherwise take the one the cell type implies.
     * A device configured with neither keeps zero and reports no life estimate.
     */
    ssd->total_erases = 0;
    ssd->rated_pe_cycles = n->pe_cycles_rated ? n->pe_cycles_rated :
                           get_rated_pe_cycles(n->nand_cell_type);
    ssd->tier_pe_total = 0;
    ssd->mixed_nand = n->bb_params.nand_tiers && *n->bb_params.nand_tiers;
    if (ssd->mixed_nand) {
        uint64_t planes = spp->tt_blks / spp->blks_per_pl;

        for (int ft = SLC; ft <= QLC; ft++) {
            uint32_t cycles = n->pe_cycles_rated ?
                              n->pe_cycles_rated : get_rated_pe_cycles(ft);

            ssd->tier_pe_total += planes * n->bb_params.tier_lines[ft] *
                                  cycles;
        }
    }
    ssd_init_wear(ssd, n, ns);

    /* the pSLC tier, before the media layer takes its timing row */
    if (!ftl_tier_init(ssd, n)) {
        return ssd_init_fail(ssd, errp);
    }

    /* configure the NAND media-layer timing (reads spp, points at ssd->ch) */
    if (!bb_nand_media_init(ssd)) {
        return ssd_init_fail(ssd, errp);
    }
    if (n->io_causes && !ssd_wait_init(ssd, n, ns, errp)) {
        ssd_free(ssd);
        return false;
    }

    ssd->mapping = femu_mapping_scheme_lookup(n->bb_params.mapping_scheme);
    /*
     * A key-value namespace maps keys to values itself and never reads the
     * block L2P: 8 bytes per physical page it would not use.
     */
    if ((!ns || !NS_KVSSD(ns)) && !ssd_init_maptbl(ssd)) {
        return ssd_init_fail(ssd, errp);
    }

    if (!ssd_init_rmap(ssd)) {
        return ssd_init_fail(ssd, errp);
    }

    /* the policy orders the victim queue, so resolve it before the lines */
    ssd->policy = femu_ftl_policy_lookup(n->bb_params.gc_policy);
    ssd->gc_rng = n->gc_seed;
    ssd->rber_rng = n->bb_params.rber_seed;
    if (n->bb_params.rber_ppb) {
        ftl_rber_init_tables();
    }
    if (ssd->sp.vth_tracker_mode == 1) {
        ssd->vth_blk_step = g_malloc0((size_t)ssd->sp.tt_blks);
    }
    ssd->inline_compress_mode = 0;
    ssd->compress_ratio_pct = n->compress_ratio_pct ? n->compress_ratio_pct :
                              100;
    ssd->inline_dedup = n->inline_dedup;
    ssd->comp_last_ppa.ppa = UNMAPPED_PPA;
    if (n->inline_compress && !strcmp(n->inline_compress, "fixed")) {
        ssd->inline_compress_mode = 1;
    } else if (n->inline_compress && !strcmp(n->inline_compress, "lz4")) {
        ssd->inline_compress_mode = 2;
    }
    if (ssd->inline_compress_mode && (!ns || !NS_KVSSD(ns)) &&
        ssd->sp.tt_pgs > 0) {
        ssd->comp_ext = ssd_alloc(ssd, FEMU_MEM_MAPPING, ssd->sp.tt_pgs,
                                  sizeof(*ssd->comp_ext),
                                  "inline compression extents");
        ssd->comp_head = ssd_alloc(ssd, FEMU_MEM_MAPPING, ssd->sp.tt_pgs,
                                   sizeof(*ssd->comp_head),
                                   "inline compression page heads");
        if (!ssd->comp_ext || !ssd->comp_head) {
            return ssd_init_fail(ssd, errp);
        }
        memset(ssd->comp_head, 0xff,
               (size_t)ssd->sp.tt_pgs * sizeof(*ssd->comp_head));
#ifdef HAVE_FEMU_LZ4
        if (ssd->inline_compress_mode == 2) {
            int cap = LZ4_compressBound((int)ssd_page_size(ssd));

            if (cap > 0) {
                ssd->lz4_scratch = g_try_malloc((size_t)cap);
                if (ssd->lz4_scratch) {
                    ssd->lz4_scratch_cap = cap;
                }
            }
        }
#endif
    }
    if (ssd->inline_dedup && (!ns || !NS_KVSSD(ns)) && ssd->sp.tt_pgs > 0) {
        uint64_t cap = 1024;
        uint64_t want = (uint64_t)ssd->sp.tt_pgs * 2ULL;

        if (want > (1ULL << 20)) {
            want = 1ULL << 20;
        }
        while (cap < want) {
            cap <<= 1;
        }
        ssd->dedup_tbl = ssd_alloc(ssd, FEMU_MEM_MAPPING, cap,
                                   sizeof(*ssd->dedup_tbl),
                                   "inline dedup table");
        ssd->dedup_mask = (uint32_t)(cap - 1);
        ssd->dedup_owner = ssd_alloc(ssd, FEMU_MEM_MAPPING, ssd->sp.tt_pgs,
                                     sizeof(*ssd->dedup_owner),
                                     "inline dedup owners");
        ssd->dedup_refcnt = ssd_alloc(ssd, FEMU_MEM_MAPPING, ssd->sp.tt_pgs,
                                      sizeof(*ssd->dedup_refcnt),
                                      "inline dedup refcounts");
        if (!ssd->dedup_tbl || !ssd->dedup_owner || !ssd->dedup_refcnt) {
            return ssd_init_fail(ssd, errp);
        }
    }

    if (!ssd_init_lines(ssd)) {
        return ssd_init_fail(ssd, errp);
    }
    if (unlikely(ssd->tier)) {
        ftl_tier_take_lines(ssd);
    }

    /* schemes that keep private state allocate it here; page/dftl keep it NULL */
    ssd->map_priv = NULL;
    if (ssd->mapping->init && !ssd->mapping->init(ssd)) {
        return ssd_init_fail(ssd, errp);
    }
    uint32_t map_cache_mb = n->mapping_cache_mb;
    if (femu_mapping_scheme_uses_cmt(ssd->mapping) && map_cache_mb == 0) {
        map_cache_mb = 4; /* default dftl cache when no explicit size given */
    }
    /*
     * An explicit cache size models demand paging of hybrid log mappings.
     * Hybrid keeps its own block allocator. Only DFTL owns physical TPs.
     */
    if (!femu_mapping_scheme_uses_cmt(ssd->mapping) &&
        ssd->mapping != &femu_mapping_hybrid_ops) {
        map_cache_mb = 0;
    }
    if (!cmt_init(ssd, map_cache_mb)) {
        return ssd_init_fail(ssd, errp);
    }
    /*
     * With dftl and no FDP the translation pages live on flash. FDP keeps
     * the timing-only model: its reclaim units own every free line.
     */
    ssd->tp_on = false;
    if (ssd->cmt.capacity && bb_tp_physical(n) &&
        (NS_BBSSD(ns) || NS_CSD(ns)) && !tp_init(ssd)) {
        return ssd_init_fail(ssd, errp);
    }

    /*
     * Optional DRAM read cache (opt-in via read_cache_mb; 0 = off, bit-identical
     * default). cache_evict selects the eviction policy.
     */
    uint32_t rc_evict = 0; /* 0 = CLOCK (default) */
    if (n->bb_params.cache_evict) {
        if (!strcmp(n->bb_params.cache_evict, "random")) {
            rc_evict = 1;
        } else if (!strcmp(n->bb_params.cache_evict, "lru")) {
            rc_evict = 2;
        } else if (!strcmp(n->bb_params.cache_evict, "arc")) {
            rc_evict = 3; /* scan-resistant 2Q-style */
        }
    }
    if (!rcache_init(ssd, n->read_cache_mb, rc_evict)) {
        return ssd_init_fail(ssd, errp);
    }
    if (!ssd_oneshot_init(ssd)) {
        return ssd_init_fail(ssd, errp);
    }

    /* FDP vs non-FDP init path */
    ssd->persist_incremental_cache = n->persist_incremental &&
                                     !n->persist_load_only;
    ssd->fdp_enabled = (n->subsys != NULL &&
                        n->subsys->params.fdp.enabled);
    ssd->fdp_debug = (getenv("FEMU_FDP_DEBUG") != NULL);

    if (ssd->fdp_enabled) {
        ssd_init_fdp_params(spp, n);
        ftl_log("FDP: initializing reclaim groups\n");
        if (!femu_fdp_ssd_init_reclaim_group(n, ssd)) {
            return ssd_init_fail(ssd, errp);
        }
        ftl_log("FDP: initializing RU handles\n");
        if (!femu_fdp_ssd_init_ru_handles(n, ssd)) {
            return ssd_init_fail(ssd, errp);
        }
    }

    /* The FTL thread collects one victim at a time, in one group. */
    if (spp->gc_copyback) {
        ssd->copyback_slots = ssd->fdp_enabled ?
            ssd->rg_dies * spp->pls_per_lun * spp->lines_per_ru :
            spp->blks_per_line;
        ssd->copyback_next = ssd_alloc(ssd, FEMU_MEM_MEDIA,
                                        ssd->copyback_slots, sizeof(int),
                                        "copyback cursors");
        if (!ssd->copyback_next) {
            return ssd_init_fail(ssd, errp);
        }
    }

    if (n->ftl_inline && n->ftl_workers <= 1 && BBSSD(n) &&
        !n->namespace_modes && n->num_namespaces == 1 &&
        !n->migratable && bb_inline_supported(ssd) &&
        !n->persist_ftl && !nvme_ns_shared(n) && !n->ns_mgmt) {
        ssd->inline_slots = n->nr_io_queues;
        ssd->inline_reads = ssd_alloc(ssd, FEMU_MEM_MEDIA,
                                      ssd->inline_slots,
                                      sizeof(*ssd->inline_reads),
                                      "BBSSD inline read counts");
        if (!ssd->inline_reads) {
            return ssd_init_fail(ssd, errp);
        }
        /* The plane arrays stay in place until all pollers stop. */
        if (femu_poller_count(n) == ssd->inline_slots) {
            ssd->inline_blocks = ssd_alloc(ssd, FEMU_MEM_MEDIA, spp->tt_pls,
                                           sizeof(*ssd->inline_blocks),
                                           "inline block pointers");
            if (!ssd->inline_blocks) {
                return ssd_init_fail(ssd, errp);
            }
            for (int i = 0; i < spp->tt_pls; i++) {
                int die = i / spp->pls_per_lun;
                int ch = die / spp->luns_per_ch;
                int lun = die % spp->luns_per_ch;
                int pl = i % spp->pls_per_lun;

                ssd->inline_blocks[i] = ssd->ch[ch].lun[lun].pl[pl].blk;
            }
        }
    }

    if (ssd->fdp_enabled) {
        /* the last step that can fail is done: now the subsystem sees it */
        femu_fdp_ssd_publish(n, ssd);
        femu_fdp_ssd_mem_charge(ssd);
        femu_fdp_ssd_init_eol_reserve(ssd);
        /* no line write pointer under FDP, but the buffer is shared */
        ssd_init_write_buffer(ssd);
        ftl_log("FDP: init complete (nrg=%lu, nruhs=%lu)\n",
                ssd->nrg, ssd->nruhs);
    } else {
        /* non-FDP: use single write pointer */
        ssd_init_write_pointer(ssd);
        if (ssd_is_coarse_iu(ssd)) {
            ssd_coarse_init_wp(ssd);
        }
    }
    /* no FTL thread runs this FTL yet: the first copy is the empty one */
    ssd_stats_publish(ssd);

    /* the controller flags wait for a whole FTL */
    ftl_tier_publish(ssd, n);
    /* bbssd and CSD both build here; either may write back while idle */
    if (n->bb_params.buffer_low_pcent) {
        n->buffer_bg = true;
    }
    if (ssd->sp.prog_oneshot && ssd->sp.oneshot_flush_ms) {
        n->oneshot_idle = true;
    }
    return true;
}

/*
 * Write-amplification factor scaled by 1000, so it needs no floating point on
 * the read path: pages written to NAND, translation and pad pages included,
 * over pages the host wrote. Reads 1000
 * (a factor of 1.0) before the host has written anything.
 *
 * The denominator is what the host wrote, not what reached the media, so a
 * write buffer that absorbs repeated writes to the same page shows up as the
 * reduction in amplification that it is. With no buffer configured the two are
 * equal and this is the same ratio it has always been.
 */
uint32_t ssd_waf_x1000(struct ssd *ssd)
{
    uint64_t host = ssd->host_write_pages;
    __uint128_t total = femu_media_pages(ssd->nand_write_pages,
                                         ssd->gc_write_pages,
                                         ssd->map_write_pages,
                                         ssd->pd_pad_pages, ssd->parity_pages);

    return host ? femu_waf_milli32(total, host) : 1000;
}

/* struct ssd is opaque outside the FTL, so the raw counters need accessors */
uint64_t ssd_host_write_pages(struct ssd *ssd)
{
    return ssd->host_write_pages;
}

uint64_t ssd_gc_write_pages(struct ssd *ssd)
{
    return ssd->gc_write_pages;
}

uint64_t ssd_nand_write_pages(struct ssd *ssd)
{
    return ssd->nand_write_pages;
}

/* translation page programs and reads, with TPs on flash; 0 otherwise */
uint64_t ssd_map_write_pages(struct ssd *ssd)
{
    return ssd->map_write_pages;
}

uint64_t ssd_map_read_pages(struct ssd *ssd)
{
    return ssd->map_read_pages;
}

/*
 * Every page the media read: each plane of a multi-plane read, retry
 * passes, copyback sources, and collection reads also when untimed.
 */
uint64_t ssd_media_read_pages(struct ssd *ssd)
{
    return ssd_plane_ops(ssd, NAND_MEDIA_READ) +
           qatomic_read(&ssd->gc_untimed_reads);
}

/* host reads that needed more than the first hard decode */
uint64_t ssd_recovered_reads(struct ssd *ssd)
{
    return qatomic_read(&ssd->rber_recovered);
}

/* reads that completed with an unrecovered read error */
uint64_t ssd_read_errors(struct ssd *ssd)
{
    return qatomic_read(&ssd->err_read_injected);
}

/* reads of the offline die that its stripe answered (OCP SMART-5) */
uint64_t ssd_degraded_reads(struct ssd *ssd)
{
    return qatomic_read(&ssd->degraded_reads);
}

/*
 * Take @die offline (OCP event 0016h), or with -1 bring back the die of
 * failed_die. The FTL thread reads it on every media read.
 */
void ssd_set_offline_die(struct ssd *ssd, int die)
{
    int base = ssd->sp.die_parity ? ssd->sp.failed_die : -1;

    qatomic_set(&ssd->fail_die, 1 + (die >= 0 ? die : base));
}

/*
 * Block figures of OCP C0h: retired blocks (worn out and sacrificed), the
 * highest erase count of any block, the lowest of the blocks in service,
 * the free lines and the blocks in one line.
 */
void ssd_ocp_blocks(struct ssd *ssd, FemuOcpBlocks *o)
{
    struct ssdparams *spp = &ssd->sp;
    uint32_t hi = 0, lo = UINT32_MAX;
    uint64_t sum = 0;

    if (ssd->wear_lock_on) {
        qemu_mutex_lock(&ssd->wear_lock);
    }
    o->bad = ssd->grown_bad_blocks + ssd->sacrificed_blocks;
    for (int ch = 0; ch < spp->nchs; ch++) {
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                struct nand_plane *p = &ssd->ch[ch].lun[lun].pl[pl];

                for (int b = 0; b < spp->blks_per_pl; b++) {
                    struct nand_block *blk = &p->blk[b];
                    bool worn = ssd_blk_dead(blk);
                    uint32_t ec = qatomic_read(&blk->erase_cnt);

                    hi = MAX(hi, ec);
                    sum += ec;
                    /*
                     * a block of a retired line, or worn out, is bad; a
                     * failed die is out of service but keeps its history
                     */
                    if (b < ssd->lm.tt_lines &&
                        !qatomic_read(&ssd->lm.lines[b].retired) && !worn &&
                        !ssd_rain_lun_failed(ssd, ch, lun)) {
                        lo = MIN(lo, ec);
                    }
                }
            }
        }
    }
    o->free_lines = qatomic_read(&ssd->lm.free_line_cnt);
    /* lines that hold no valid page but wait in the lists for collection */
    o->empty_lines = 0;
    for (int l = 0; l < ssd->lm.tt_lines; l++) {
        struct line *line = &ssd->lm.lines[l];

        if (!qatomic_read(&line->retired) && qatomic_read(&line->vpc) == 0 &&
            qatomic_read(&line->ipc) > 0) {
            o->empty_lines++;
        }
    }
    if (ssd->wear_lock_on) {
        qemu_mutex_unlock(&ssd->wear_lock);
    }
    o->max_pe = hi;
    o->min_pe = lo == UINT32_MAX ? 0 : lo;
    o->erase_sum = sum;
    o->dies = (uint64_t)spp->nchs * spp->luns_per_ch;
    o->blocks = o->dies * spp->pls_per_lun * spp->blks_per_pl;
    o->blocks_per_line = (uint64_t)spp->nchs * spp->luns_per_ch *
                         spp->pls_per_lun;
}

/* translation pages collection relocated, also in ssd_map_write_pages() */
uint64_t ssd_tp_moves(struct ssd *ssd)
{
    return ssd->tp_moves;
}

/* translation pages with changes that are neither on flash nor cached */
uint64_t ssd_tp_pending_count(struct ssd *ssd)
{
    return ssd->tp_on ? bitmap_count_one(ssd->tp_pending, ssd->n_tps) : 0;
}

/*
 * The mapping of @lpn: "ch lun pl blk pg", "unmapped", or "range" past
 * the logical pages. The caller has paused the FTL.
 */
char *ssd_probe_lpn(struct ssd *ssd, uint64_t lpn)
{
    struct ppa ppa;

    if (lpn >= ssd->sp.tt_pgs) {
        return g_strdup("range");
    }
    ppa = ssd->mapping->translate(ssd, lpn);
    if (!mapped_ppa(&ppa)) {
        return g_strdup("unmapped");
    }
    return g_strdup_printf("%d %d %d %d %d", (int)ppa.g.ch, (int)ppa.g.lun,
                           (int)ppa.g.pl, (int)ppa.g.blk, (int)ppa.g.pg);
}

/*
 * Check the mapping against the media. @lost counts logical pages whose
 * mapping names a page that does not hold them: one not valid, or one the
 * reverse map gives to another page. @orphans counts valid data pages that
 * no mapping names. @tp_pages and @tp_bad are the valid translation pages
 * and the TP rules they break (see tp_check()). Collection that erases a block it has not emptied leaves the
 * first; a relocated copy left marked valid leaves the second.
 */
void ssd_check_mapping(struct ssd *ssd, uint64_t *mapped, uint64_t *lost,
                       uint64_t *orphans, uint64_t *tp_pages, uint64_t *tp_bad)
{
    struct ssdparams *spp = &ssd->sp;
    struct ppa owner;
    uint64_t lpn;
    struct ppa ppa;

    if (ssd_is_coarse_iu(ssd)) {
        ssd_coarse_check_mapping(ssd, mapped, lost, orphans, tp_pages,
                                 tp_bad);
        return;
    }

    *mapped = *lost = *orphans = 0;
    for (lpn = 0; lpn < spp->tt_pgs; lpn++) {
        if (ssd->map_live && (lpn % SSD_LEAF_ENTRIES) == 0 &&
            !ssd->map_live[lpn / SSD_LEAF_ENTRIES]) {
            lpn += SSD_LEAF_ENTRIES - 1;
            continue;
        }
        ppa = get_maptbl_ent(ssd, lpn);
        if (!mapped_ppa(&ppa)) {
            continue;
        }
        (*mapped)++;
        /* data on a parity page (rain_parity) breaks the stripe too */
        if (get_pg(ssd, &ppa)->status != PG_VALID ||
            get_rmap_ent(ssd, &ppa) != lpn ||
            ssd_rain_skip(spp, get_line(ssd, &ppa)->rain_epoch, ppa.g.ch,
                          ppa.g.lun, ppa.g.pl, ppa.g.pg)) {
            (*lost)++;
        }
    }

    ppa.ppa = 0;
    for (int ch = 0; ch < spp->nchs; ch++) {
        ppa.g.ch = ch;
        for (int lun = 0; lun < spp->luns_per_ch; lun++) {
            ppa.g.lun = lun;
            for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                ppa.g.pl = pl;
                for (int blk = 0; blk < spp->blks_per_pl; blk++) {
                    struct nand_block *bptr;

                    ppa.g.blk = blk;
                    bptr = get_blk(ssd, &ppa);
                    if (!bptr->vpc && !bptr->wp) {
                        continue;
                    }
                    for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
                        ppa.g.pg = pg;
                        if (get_pg(ssd, &ppa)->status != PG_VALID) {
                            continue;
                        }
                        lpn = get_rmap_ent(ssd, &ppa);
                        /* translation pages: tp_check() below */
                        if (rmap_is_tp(lpn)) {
                            continue;
                        }
                        owner.ppa = UNMAPPED_PPA;
                        if (lpn < spp->tt_pgs) {
                            owner = get_maptbl_ent(ssd, lpn);
                        }
                        *orphans += owner.ppa != ppa.ppa;
                    }
                }
            }
        }
    }
    *tp_bad = tp_check(ssd, tp_pages);
}

/* Lines rewritten because a block of theirs passed the read stress limit. */
/*
 * Copy: read every source range, then program the destination as one write.
 * The write cannot start before its data has been read, so it is issued when
 * the slowest read ends, and the latency is that read plus the write.
 */
/*
 * Read every source range of a Copy or Memory Copy and return when the slowest
 * read ends. Each range names its namespace in cattr. A range from another
 * namespace is read from that one's media, at that one's place in the backing
 * store, which is what the request's namespace stands for while the read is
 * charged. A namespace without media (NoSSD, memory) costs nothing to read.
 */
static uint64_t ssd_read_ranges(FemuCtrl *n, struct ssd *ssd, NvmeRequest *req)
{
    NvmeNamespace *dns = req->ns;
    uint64_t rlat = 0;
    bool failed;

    for (int i = 0; i < req->dsm_nr_ranges; i++) {
        uint32_t snsid = le32_to_cpu(req->dsm_ranges[i].cattr);
        struct ssd *from = ssd;
        uint64_t lat;

        if (!ssd || (snsid && snsid != dns->id)) {
            NvmeNamespace *source = nvme_ns(n, snsid);

            if (!source || !source->ssd ||
                !(NS_BBSSD(source) || NS_CSD(source))) {
                continue;
            }
            from = source->ssd;
            req->ns = source;
        }
        req->slba = le64_to_cpu(req->dsm_ranges[i].slba);
        req->nlb = le32_to_cpu(req->dsm_ranges[i].nlb);
        /* x-opal: a source the MBR shadow served reads no media */
        if (!req->nlb) {
            req->ns = dns;
            continue;
        }
        failed = req->status != NVME_SUCCESS;
        lat = ssd_read(from, req);
        req->ns = dns;
        rlat = MAX(rlat, lat);
        /* Dword 0 names the first source range that failed (NVM 3.3.2.5) */
        if (!failed && req->status != NVME_SUCCESS) {
            req->cqe.n.result = cpu_to_le32(i);
        }
    }
    return rlat;
}

/* a Memory Copy into the memory namespace: only its reads touch media */
uint64_t bb_ftl_read_ranges(FemuCtrl *n, NvmeRequest *req)
{
    return ssd_read_ranges(n, NULL, req);
}

static uint64_t ssd_copy(FemuCtrl *n, struct ssd *ssd, NvmeRequest *req)
{
    uint64_t dslba = req->slba;
    uint32_t dnlb = req->nlb;
    uint64_t stime = req->stime;
    uint64_t rlat;
    uint64_t wlat;

    rlat = ssd_read_ranges(n, ssd, req);
    /* a Copy of format 4h may move no bytes at all */
    if (!dnlb) {
        return rlat;
    }
    req->slba = dslba;
    req->nlb = dnlb;
    req->stime = stime + rlat;
    if (ssd->fdp_enabled) {
        wlat = ssd_write_fdp(ssd, req);
    } else {
        wlat = ssd_write(ssd, req);
    }
    req->stime = stime;

    return rlat + wlat;
}

uint64_t ssd_read_reclaims(struct ssd *ssd)
{
    return ssd->read_reclaims;
}

/* the program disturb actions: open-block refreshes, pad pages, pad closes */
void ssd_pd_stats(struct ssd *ssd, uint64_t *reclaims, uint64_t *pads,
                  uint64_t *closes)
{
    *reclaims = ssd->pd_open_reclaims;
    *pads = ssd->pd_pad_pages;
    *closes = ssd->pd_pad_closes;
}

static void ssd_wear_lock(struct ssd *ssd)
{
    if (ssd->wear_lock_on) {
        qemu_mutex_lock(&ssd->wear_lock);
    }
}

static void ssd_wear_unlock(struct ssd *ssd)
{
    if (ssd->wear_lock_on) {
        qemu_mutex_unlock(&ssd->wear_lock);
    }
}

uint64_t ssd_overworn_blocks(struct ssd *ssd)
{
    uint64_t v;

    ssd_wear_lock(ssd);
    v = ssd->overworn_blocks;
    ssd_wear_unlock(ssd);
    return v;
}

uint64_t ssd_grown_bad_blocks(struct ssd *ssd)
{
    uint64_t v;

    ssd_wear_lock(ssd);
    v = ssd->grown_bad_blocks;
    ssd_wear_unlock(ssd);
    return v;
}

uint64_t ssd_wl_relocations(struct ssd *ssd)
{
    return ssd->wl_relocations;
}

uint64_t ssd_wl_pages(struct ssd *ssd)
{
    return ssd->wl_pages;
}

uint64_t ssd_gc_copyback_pages(struct ssd *ssd)
{
    return ssd->gc_copyback_pages;
}

/* fw_gc_page_ns: the moves that took a firmware slot, and its total time */
void ssd_gc_fw_stats(struct ssd *ssd, uint64_t *pages, uint64_t *ns)
{
    *pages = qatomic_read(&ssd->gc_fw_pages);
    *ns = qatomic_read(&ssd->gc_fw_ns);
}

void ssd_pace_stats(struct ssd *ssd, uint64_t *copies, uint64_t *lines,
                    uint64_t *takeovers)
{
    *copies = ssd->pace_copies;
    *lines = ssd->pace_lines;
    *takeovers = ssd->pace_takeovers;
}

uint64_t ssd_partial_page_writes(struct ssd *ssd)
{
    return ssd->partial_page_writes;
}

uint64_t ssd_unaligned_writes(struct ssd *ssd)
{
    return qatomic_read(&ssd->unaligned_writes);
}

/* the three ways a host write waits for the device to make room */
void ssd_stall_stats(struct ssd *ssd, uint64_t *writes, uint64_t *passes,
                     uint64_t *destages)
{
    *writes = ssd->gc_stalled_writes;
    *passes = ssd->gc_stall_passes;
    *destages = ssd->buffer_full_destages;
}

bool ssd_inline_enabled(const struct ssd *ssd)
{
    return ssd && ssd->inline_reads;
}

/* Each inline command reads exactly one host page and one media page. */
uint64_t ssd_inline_reads(struct ssd *ssd)
{
    uint64_t sum = 0;

    for (uint32_t i = 0; i < ssd->inline_slots; i++) {
        sum += qatomic_read(&ssd->inline_reads[i].pages);
    }
    return sum;
}

/* @op is a NandMediaOp: read, program or erase */
uint64_t ssd_plane_ops(struct ssd *ssd, int op)
{
    return qatomic_read(&ssd->media_plane_ops[op]) +
           (op == NAND_MEDIA_READ ? ssd_inline_reads(ssd) : 0);
}

/*
 * End-of-life admission, on the poller, before a write-class command changes
 * anything. One word holds the read-only bit, the admitted requests and the
 * pages they may still program. Pages in use never pass eol_cap, which the
 * reserve lines hold erased; and the FTL sets the read-only bit with one
 * atomic OR, after which no admission can succeed. So the writes admitted
 * before it always have room to finish without collection. A command that
 * does not fit now waits in its queue, unchanged.
 */
#define SSD_EOL_RO      (1ULL << 63)
#define SSD_EOL_REQ     (1ULL << 32)
#define SSD_EOL_PAGES   0xffffffffULL

int ssd_eol_admit(struct ssd *ssd, uint32_t pages)
{
    uint64_t w = qatomic_read(&ssd->eol_word);

    for (;;) {
        uint64_t old;

        if (w & SSD_EOL_RO) {
            return FEMU_EOL_READ_ONLY;
        }
        if ((w & SSD_EOL_PAGES) + pages > ssd->eol_cap) {
            return FEMU_EOL_WAIT;
        }
        old = qatomic_cmpxchg(&ssd->eol_word, w, w + SSD_EOL_REQ + pages);
        if (old == w) {
            return FEMU_EOL_ADMITTED;
        }
        w = old;
    }
}

void ssd_eol_release(struct ssd *ssd, uint32_t pages)
{
    qatomic_sub(&ssd->eol_word, SSD_EOL_REQ + pages);
}

/*
 * The pages a command of @bytes may program: it can start part way into a
 * page. Never more than the reserve, so a command that is too large waits
 * for an empty device instead of for ever; validation then refuses it
 * before it changes anything.
 */
uint32_t ssd_eol_cost(struct ssd *ssd, uint64_t bytes)
{
    uint64_t page = (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;

    if (!bytes) {
        return 0;
    }
    return MIN(DIV_ROUND_UP(bytes, page) + 1, ssd->eol_cap);
}

/* the media is read-only: the end of life (eol_read_only) */
bool ssd_media_read_only(struct ssd *ssd)
{
    return qatomic_read(&ssd->eol_word) & SSD_EOL_RO;
}

/* admitted write-class requests the FTL has not finished */
uint32_t ssd_eol_requests(struct ssd *ssd)
{
    return (qatomic_read(&ssd->eol_word) & ~SSD_EOL_RO) >> 32;
}

uint64_t ssd_retired_lines(struct ssd *ssd)
{
    uint64_t v;

    ssd_wear_lock(ssd);
    v = ssd->lm.retired_line_cnt;
    ssd_wear_unlock(ssd);
    return v;
}

/* Bytes in one NAND page, for counters the host wants in bytes. */
uint32_t ssd_page_size(struct ssd *ssd)
{
    if (likely(ssd->sp.pg_bytes)) {
        return (uint32_t)ssd->sp.pg_bytes;
    }
    return (uint32_t)ssd->sp.secs_per_pg * (uint32_t)ssd->sp.secsz;
}

/*
 * Media and data integrity errors, as SMART counts them: the reads and writes
 * the device failed and reported to the host. Only fault insertion produces
 * them, so a device with none configured reports none.
 */
uint64_t ssd_media_errors(struct ssd *ssd)
{
    return ssd->err_read_injected + ssd->err_write_injected;
}

/* Lines rewritten because their data had sat programmed past the retention limit. */
uint64_t ssd_retention_refreshes(struct ssd *ssd)
{
    return ssd->retention_refreshes;
}

/*
 * Write buffer effectiveness. The hit counts are the pages the buffer answered
 * without touching the media: a read it still held, and a write that superseded
 * a page it already held and so owed no extra program. Reported against the
 * host totals so the ratio is computable, since the buffer is only configured
 * on some devices and a zero denominator means it was never exercised.
 */
uint64_t ssd_buffer_reads(struct ssd *ssd)
{
    return ssd->sp.read_cnt + ssd_inline_reads(ssd);
}

uint64_t ssd_buffer_read_hits(struct ssd *ssd)
{
    return ssd->sp.read_hit_cnt;
}

uint64_t ssd_buffer_writes(struct ssd *ssd)
{
    return ssd->sp.write_cnt;
}

uint64_t ssd_buffer_write_hits(struct ssd *ssd)
{
    return ssd->sp.write_hit_cnt;
}

/*
 * The most-read block since its last erase. A device rewrites data before read
 * stress accumulates far enough to cost it; this is the number that decision
 * would be made on.
 */
uint64_t ssd_max_block_reads(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t most = 0;
    int ch, lun, pl, blk;

    /* Live log reads sample each block once. The layout stays fixed. */
    for (ch = 0; ch < spp->nchs; ch++) {
        for (lun = 0; lun < spp->luns_per_ch; lun++) {
            for (pl = 0; pl < spp->pls_per_lun; pl++) {
                struct nand_plane *plane = &ssd->ch[ch].lun[lun].pl[pl];

                for (blk = 0; blk < spp->blks_per_pl; blk++) {
                    uint64_t reads = qatomic_read(&plane->blk[blk].read_cnt);

                    most = MAX(most, reads);
                }
            }
        }
    }

    return most;
}

/*
 * SMART available_spare: 100% on a healthy device, reduced by the factory
 * bad-block fraction (bad_blocks / tt_blks) as bad blocks consume the
 * over-provisioned reserve. A reported value only -- placement is unaffected.
 */
/*
 * SMART percentage_used: the average program/erase cycles a block has taken,
 * as a percentage of what the media is rated for. The specification allows
 * values above 100 and caps the reported figure at 255. Zero when the device
 * was given no endurance rating, which means no estimate rather than a new
 * device -- a new device also reports zero, and the two are indistinguishable
 * in this field by design.
 */
uint8_t ssd_percentage_used(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t denom, pct;

    /*
     * With per-block limits, measure against what every block, spares
     * included, was given at start. The denominator never shrinks, so
     * the figure only grows.
     */
    if (ssd->wear_on) {
        pct = ssd->total_erases * 100ull / ssd->wear_pe_total;
        return pct > 255 ? 255 : (uint8_t)pct;
    }
    if (ssd->tier_pe_total) {
        pct = ssd->total_erases * 100ull / ssd->tier_pe_total;
        return MIN(pct, 255);
    }
    if (!ssd->rated_pe_cycles || spp->tt_blks <= 0) {
        return 0;
    }
    /*
     * Divide once. Taking the average first threw the fraction away, so a
     * device half way through its first cycle across every block -- a third
     * of a ten-cycle rating, say -- still reported nothing used.
     */
    denom = (uint64_t)spp->tt_blks * ssd->rated_pe_cycles;
    pct = (ssd->total_erases * 100ull) / denom;

    return pct > 255 ? 255 : (uint8_t)pct;
}

/*
 * With blk_pe_limit, the spare is what is left to replace worn-out blocks:
 * the fewest spare blocks any plane has left, against spare_lines; without
 * spare lines, the lines retirement may still take, against those it could
 * take at start. No room to retire at start means nothing is used up.
 */
static uint8_t ssd_wear_spare(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    int64_t start = ssd->wear_start_lines;
    /* the floor rises at a die failure, so the room falls with it */
    int64_t left = (int64_t)lm->tt_lines - ssd->spare_lines -
                   ssd->eol_reserve_lines - ssd->wear_floor_lines -
                   lm->retired_line_cnt;
    int fewest = ssd->spare_lines;

    /* the media went read-only because nothing could replace a block */
    if (ssd->media_ro) {
        return 0;
    }
    if (ssd->fdp_enabled) {
        return ssd_fdp_wear_spare(ssd);
    }
    if (ssd->spare_lines) {
        for (int ch = 0; ch < spp->nchs; ch++) {
            for (int lun = 0; lun < spp->luns_per_ch; lun++) {
                /* a failed die needs no spare block again */
                if (ssd_rain_lun_failed(ssd, ch, lun)) {
                    continue;
                }
                for (int pl = 0; pl < spp->pls_per_lun; pl++) {
                    fewest = MIN(fewest, ssd->spare_lines -
                                 ssd->ch[ch].lun[lun].pl[pl].spares_used);
                }
            }
        }
        return fewest * 100 / ssd->spare_lines;
    }
    return start > 0 ? MIN(MAX(left, 0), start) * 100 / start : 100;
}

/* rain_parity: the spare space left after @nfail die failures */
uint8_t ssd_rain_spare_at(struct ssd *ssd, int nfail)
{
    struct ssdparams *spp = &ssd->sp;
    int64_t page = (int64_t)spp->secsz * spp->secs_per_pg;

    uint64_t bytes = bb_ftl_bytes(ssd_ctrl(ssd), ssd_ns(ssd));

    return bb_rain_spare(ssd_rain_usable_lines(ssd),
                         (int64_t)spp->pls_per_lun * spp->pgs_per_blk,
                         spp->tt_luns, nfail, DIV_ROUND_UP(bytes, page));
}

/*
 * The wear spare, capped by the RAIN spare with rain_parity. The caller
 * holds wear_lock: retirement changes both parts under it.
 */
uint8_t ssd_spare_locked(struct ssd *ssd)
{
    uint8_t spare = ssd_wear_spare(ssd);

    if (ssd->sp.rain_parity) {
        spare = MIN(spare, ssd_rain_spare_at(ssd, ssd->sp.rain_nfail));
    }
    return spare;
}

uint8_t ssd_available_spare(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t bad_pct;
    uint8_t rain;

    /* read-only media has no spare left (OCP 2.7 EOL-5) */
    if (spp->rain_parity && ssd_media_read_only(ssd)) {
        return 0;
    }
    if (ssd->wear_on) {
        uint8_t spare;

        qemu_mutex_lock(&ssd->wear_lock);
        spare = ssd_spare_locked(ssd);
        qemu_mutex_unlock(&ssd->wear_lock);
        return spare;
    }
    rain = spp->rain_parity ? ssd_rain_spare_at(ssd, spp->rain_nfail) : 100;
    if (ssd->bad_blocks == 0 || spp->tt_blks <= 0) {
        return rain;
    }
    bad_pct = ((uint64_t)ssd->bad_blocks * 100ull) / (uint64_t)spp->tt_blks;
    return MIN(rain, bad_pct >= 100 ? 0 : (uint8_t)(100 - bad_pct));
}

void ssd_wear_health(struct ssd *ssd, FemuWearHealth *h, bool need_spare)
{
    memset(h, 0, sizeof(*h));
    if (!ssd->wear_on && !need_spare) {
        return;
    }

    ssd_wear_lock(ssd);
    /* Spare may walk every plane or FDP group. Counter logs omit it. */
    if (need_spare) {
        h->spare = ssd->wear_on ? ssd_spare_locked(ssd) :
                   ssd_available_spare(ssd);
    }
    h->die_failed = ssd->sp.rain_parity && ssd->sp.rain_nfail > 0;
    h->media_ro = ssd->media_ro;
    if (ssd->wear_on) {
        h->overworn = ssd->overworn_blocks;
        h->grown_bad = ssd->grown_bad_blocks;
        h->erase_fails = ssd->erase_fails;
        h->retired = ssd->lm.retired_line_cnt;
    }
    ssd_wear_unlock(ssd);
}



/*
 * ssd_advance_status now lives in the NAND media-layer bridge
 * (hw/femu/bbssd/ftl-media.c), which runs the same flat per-LUN read/program/
 * erase timing through the uniform nand_media API.
 */




/*
 * Run one request against this namespace's bbssd FTL and return the latency to
 * charge it. The controller's FTL thread calls this once it has picked out the
 * namespace, so one controller can serve namespaces of different modes.
 */
/*
 * io_causes: a Read or Write takes the waits its latency came from. The
 * request counts as covered only if it also ends without an error, which
 * bb_ftl_process_req() decides at its end.
 */
static void ssd_wait_take(struct ssd *ssd, NvmeRequest *req)
{
    if (ssd->wc_on) {
        FemuReqCause *rc = nvme_req_cause(req);

        if (rc) {
            rc->wait = ssd->wc_last;
            req->wait_covered = true;
        }
    }
}

/*
 * plm, after a request: a stalled preparation tries again once the host
 * has written or deallocated a line of pages since the stall. It counts
 * plm_wr_total, since precon resets host_write_pages and a failed write
 * lowers it. Fewer pages cannot give a forced pass a line to free, and
 * a retry on each write would copy whole lines for nothing. In NDWIN a
 * paced or preparation step runs here when one is due, as background GC
 * does.
 */
static void ssd_plm_after_req(struct ssd *ssd)
{
    if (ssd->plm_stalled &&
        ssd->plm_wr_total + ssd->plm_trim_pages >=
        ssd->plm_stall_mark + ssd->sp.pgs_per_line) {
        qatomic_set(&ssd->plm_stalled, false);
    }
    if (ssd_plm_pace_due(ssd)) {
        ssd_plm_pace_step(ssd);
    } else if (ssd_plm_prep_due(ssd, ssd_now(ssd))) {
        ssd_plm_prep_step(ssd);
    }
}

/*
 * The Error Information entry of a media error that @req ends with, at
 * block @slba, and the SMART count of a returned read error. Nothing for
 * another status.
 */
static void ssd_media_error(FemuCtrl *n, struct ssd *ssd, NvmeNamespace *ns,
                            NvmeRequest *req, uint64_t slba)
{
    uint16_t sc = req->status & 0x7ff;

    if (sc != NVME_UNRECOVERED_READ && sc != NVME_WRITE_FAULT) {
        return;
    }
    if (sc == NVME_UNRECOVERED_READ) {
        qatomic_set(&ssd->err_read_injected, ssd->err_read_injected + 1);
    }
    nvme_set_error_page(n, req->sq->sqid, req->cmd.cid, sc,
                        offsetof(NvmeRwCmd, slba), slba, ns->id,
                        req->cmd.opcode, ns->csi);
}

/**
 * bbssd_fs_fail - end a command with the error a command line selected
 * @ns: the namespace of the command
 * @req: the command, which the FTL ran with success
 * @read: read-unc, which gives Unrecovered Read Error; false for
 *        write-fail, which gives Write Fault
 * @slba: the first block of the command, for the entry; a Write Zeroes
 *        leaves req->slba unset
 *
 * Runs on the FTL thread, in the step of @req. It gives the status,
 * SMART count and Error Information entry that err_read_unc_ppm and
 * err_write_fail_ppm give, so a host sees the same fault. The data the
 * command moved stays, as with those properties.
 */
void bbssd_fs_fail(NvmeNamespace *ns, NvmeRequest *req, bool read,
                   uint64_t slba)
{
    struct ssd *ssd = ns->ssd;

    if (read) {
        req->status = NVME_UNRECOVERED_READ | NVME_DNR;
    } else {
        req->status = NVME_WRITE_FAULT;
        ssd->err_write_injected++;
    }
    /* the waits the FTL noted no longer set what the host sees */
    req->wait_covered = false;
    ssd_media_error(ns->ctrl, ssd, ns, req, slba);
}

static uint64_t bb_ftl_process_req_ssd(FemuCtrl *n, NvmeNamespace *ns,
                                       struct ssd *ssd, NvmeRequest *req)
{
    uint64_t lat = 0;
    uint16_t status0;
    bool flush_held;

    if (!ssd) {
        return 0;
    }

    /*
     * A request that already failed validation in the I/O layer is only routed
     * through the FTL ring so the poller completes it with its carried error
     * status. Running an opcode handler without a validated range could
     * touch unrelated mapping state and overwrite the error. Leave
     * latency at zero and let the poller post the carried status.
     */
    if (req->status != NVME_SUCCESS && !nvme_req_media_checked(req)) {
        return 0;
    }
    status0 = req->status;
    ssd->pace_gen++;
    ssd->cur_host_prio = (NVME_CC_AMS(n->bar.cc) == 1 && req->sq) ?
                         (uint8_t)(4 - MIN(req->sq->qprio, 3)) : 2;

    if (n->streams) {
        qemu_mutex_lock(&n->streams_lock);
    }
    /* close frontiers left open too long before this request adds to them */
    if (ssd->sp.pd_open_close_sec) {
        if (ssd->fdp_enabled) {
            ssd_fdp_pd_close_aged(ssd, req->stime);
        } else {
            ssd_pd_close_aged(ssd, req->stime);
        }
    }
    if (unlikely(ssd->sp.prog_oneshot && ssd->sp.oneshot_flush_ms &&
                 ssd->prog_open_slots)) {
        ssd_oneshot_flush_idle(ssd, req->stime ? req->stime : ssd_now(ssd));
    }
    switch (req->cmd.opcode) {
    case NVME_CMD_FLUSH:
        /*
         * Commit what the write buffer is holding. The buffer is the only state
         * a bbssd namespace keeps back from the media, so a flush is a full
         * write-back of it, and the cost of programming those pages is charged
         * here -- which is where a real device charges it too.
         *
         * Handled here rather than in the I/O layer because the buffer, the
         * mapping and the line management belong to this thread; draining them
         * from the poller would race everything else the FTL is doing. The
         * request reaches the FTL ring like any other, so no extra plumbing is
         * needed to get here.
         *
         * What this guarantees: a completion is only posted after the FTL has
         * processed the request, so every write the host has seen complete is
         * already in the buffer by the time a later flush is dequeued, and the
         * write-back covers it. That is what the NVM Command Set asks of Flush.
         * It says nothing about writes still in flight on another poller ring,
         * which the host has not been told are complete and which the FTL
         * thread may not have reached yet -- those are unordered against this
         * flush, as they are against each other.
         *
         * Drained whether or not the cache is currently advertised or enabled:
         * if pages are being held back, a flush has to write them out. Doing
         * this only for an enabled cache would let the host disable the cache
         * and then be told a flush succeeded with pages still buffered.
         *
         * A write protected namespace has nothing buffered: the change to
         * that state destaged it. Its Flush has no effect (Figure 671).
         *
         * events_file flush-lie: success with no destage and no wait. The
         * buffer keeps its pages, so a cut rolls them back;
         * bbssd_lie_apply() marks them after this step.
         */
        if (unlikely(req->fs_lie) && bbssd_flush_lie(ns)) {
            break;
        }
        if (femu_wp(req->ns)) {
            break;
        }
        /* with working plp the buffer is power safe already (NVMe-IO-3) */
        if (femu_plp_ok(n)) {
            break;
        }
        lat = ssd_buffer_flush_ns(ssd, ns, req->stime, &flush_held);
        if (unlikely(ssd->sp.prog_oneshot)) {
            uint64_t os_lat = ssd_oneshot_seal_all(
                ssd, req->stime ? req->stime : ssd_now(ssd));

            lat = MAX(lat, os_lat);
        }
        /*
         * Pages the idle write-back or a cache disable took out may still be
         * programming. A suspend can move such a program past its booked end,
         * so wait for all media work while one is due.
         */
        if (ssd->buffer_bg_fence > req->stime) {
            uint64_t end = MAX(ssd->buffer_bg_fence, ssd_media_last_end(ssd));

            lat = MAX(lat, end - req->stime);
        }
        /*
         * pe_suspend: a read can also move the programs that this Flush
         * or a full buffer booked. Wait for their live end and seal the
         * LUNs, so the data is on the media when the Flush completes.
         */
        lat = MAX(lat, ssd_buffer_flush_seal(ssd, req->stime));
        /*
         * durable_at_done: a written page is durable when its program
         * ends, so the Flush completes no earlier than the last pending
         * one, also with an empty buffer. Later writes do not move it.
         */
        if (ssd_durable_on(ssd)) {
            int64_t end = ssd_durable_deadline_ns(ssd, ns);

            if (end > (int64_t)req->stime) {
                lat = MAX(lat, end - (int64_t)req->stime);
            }
        }
        /* for x-flush-check: when this Flush completes, in model time */
        if (ssd->sp.pe_suspend) {
            ssd->flush_done = MAX(ssd->flush_done, req->stime + lat);
        }
        /* pages still held had no room on the media: say so */
        if (flush_held) {
            req->status = NVME_CAP_EXCEEDED | NVME_DNR;
        }
        break;
    case NVME_CMD_WRITE_ZEROES:
        /* FDP keeps its own reclaim-unit accounting and needs its own path */
        if (ssd->fdp_enabled) {
            lat = ssd_write_zeroes_fdp_style(n, req);
        } else {
            lat = ssd_write_zeroes(ssd, req);
        }
        break;
    case NVME_CMD_WRITE:
        if (ssd->fdp_enabled) {
            lat = ssd_write_fdp(ssd, req);
        } else {
            lat = ssd_write(ssd, req);
            ssd_wait_take(ssd, req);
        }
        /* optional write fault on every Nth write, on the same principle */
        if (ssd->err_write_fail_period &&
            (++ssd->err_write_counter % ssd->err_write_fail_period) == 0) {
            req->status = NVME_WRITE_FAULT;
            ssd->err_write_injected++;
        }
        break;
    case NVME_CMD_CSD_NVM_TO_AFDM:
        if (NS_CSD(ns)) {
            lat = csd_ftl_nvm_to_afdm(n, req);
        }
        break;
    case NVME_CMD_COPY:
        lat = ssd_copy(n, ssd, req);
        break;
    case NVME_CMD_WRITE_UNCOR:
        /* no page is programmed, but the host bytes count under FDP */
        if (ssd->fdp_enabled) {
            ssd_fdp_count_unprogrammed(n, req, req->nlb);
        }
        break;
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY: {
        /*
         * Both read the media; neither takes a read fault of its own. A
         * failed check keeps its status, whatever the read reports.
         */
        uint16_t status = req->status;

        lat = ssd_read(ssd, req);
        if (status != NVME_SUCCESS) {
            req->status = status;
        }
        break;
    }
    case NVME_CMD_READ:
        lat = ssd_read(ssd, req);
        ssd_wait_take(ssd, req);
        /*
         * Optional media error on every Nth read. The counter makes a run
         * reproducible, unlike a random draw.
         */
        if (ssd->err_read_unc_period && req->status == NVME_SUCCESS &&
            (++ssd->err_read_counter % ssd->err_read_unc_period) == 0) {
            req->status = NVME_UNRECOVERED_READ | NVME_DNR;
        }
        break;
    case NVME_CMD_IO_MGMT_SEND:
        if (ssd->fdp_enabled && req->fdp_pids) {
            /*
             * Pages written before the update belong in the units the
             * named handles reference until it, so write those back first.
             * If one stays held, move no handle.
             */
            bool held;

            lat = fdp_buffer_destage_update(ssd, req, &held);
            if (held) {
                req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                break;
            }
            ssd_fdp_update_ruhs(n, req);
        }
        break;
    case NVME_CMD_DSM:
        /* A DSM hint has no deallocation list, even in FDP reset mode. */
        if (req->dsm_ranges && req->dsm_nr_ranges > 0) {
            lat = ssd->fdp_enabled ? ssd_trim_fdp_style(n, req) :
                                     ssd_trim(ssd, req);
        }
        break;
    default:
        ;
    }
    ssd->cur_host_prio = 0;

    /* background GC */
    if (ssd->fdp_enabled) {
        /*
         * One background pass in each reclaim group over its threshold: the
         * dies of a group collect on their own. The GC policy itself lives
         * in do_gc_fdp_style(), not here.
         */
        for (uint64_t g = 0; g < ssd->nrg; g++) {
            if (ssd->rg[g].ru_mgmt->free_ru_cnt <=
                ssd->rg[g].ru_mgmt->gc_thres_rus) {
                do_gc_fdp_style(ssd, g, 0, false);
            }
        }
        /* static pSLC units: fold one where a group has none free */
        fdp_slc_tick(ssd);
    } else if (ssd->sp.gc_pace) {
        ssd_pace_tick(ssd);
    } else if (should_gc(ssd) && likely(!ssd->plm_hold) &&
               !ssd_plm_paced(ssd)) {
        /*
         * A plm DTWIN holds it; a forced GC ends the DTWIN first (DEAT).
         * Paced GC takes its place in a plm NDWIN.
         */
        if (unlikely(ssd->precon_break)) {
            ssd->precon_skipped++;
        } else {
            do_gc(ssd, false);
        }
    }
    if (unlikely(ssd->plm)) {
        /*
         * x-plm-pace: the longest read, its wait on the LUN included. It
         * counts from the later of the submission and the last paced step
         * that booked media: the step books against its own now, so time
         * before that step is host delay, not GC.
         */
        if (req->cmd.opcode == NVME_CMD_READ) {
            uint64_t step = ssd->plm_pace_now;
            uint64_t pre = step > req->stime ? step - req->stime : 0;
            uint64_t wait = lat > pre ? lat - pre : 0;

            ssd->plm_rd_max = MAX(ssd->plm_rd_max, wait);
        }
        /* the DTWIN amounts: femu_plm_step() checks their limits */
        femu_plm_count(n, req);
        ssd_plm_after_req(ssd);
    }

    /* the pSLC tier's turn: a fold when its pool has no page left */
    if (unlikely(ssd->tier)) {
        ftl_tier_tick(ssd, req->stime + lat);
    }

    /*
     * Changes to translation pages that no victim or command published yet,
     * such as a write that found no room to evict: retry them here. A paced
     * victim keeps its own until it is done, so each TP goes out once.
     */
    if (ssd->tp_on && ssd->tp_fifo_cnt && !ssd->pace_line) {
        /* one clock for the batch, as for a collection pass */
        bool opened = ssd_gc_pass_begin(ssd);

        tp_publish(ssd, 0, ssd->sp.enable_gc_delay);
        ssd_gc_pass_end(ssd, opened);
    }

    /*
     * io_causes: a Flush waits only for buffer work (its write-back or the
     * fence of earlier ones), so all of it is buffer. Set here, from the
     * final latency, so the early exits of the Flush case count too.
     */
    if (ssd->wc_on && req->cmd.opcode == NVME_CMD_FLUSH) {
        FemuReqCause *rc = nvme_req_cause(req);

        if (rc) {
            memset(&rc->wait, 0, sizeof(rc->wait));
            rc->wait.ns[FEMU_WAIT_BUFFER] = lat;
            req->wait_covered = true;
        }
    }

    /*
     * A media error that this request ends with: count it and log it once,
     * by the final status. A Compare or Verify that failed its check keeps
     * that status, and its read error does not count as returned.
     */
    if (status0 == NVME_SUCCESS) {
        ssd_media_error(n, ssd, ns, req, req->slba);
    }

    /* io_causes: an error has no cause, whatever the media did */
    if (req->status != NVME_SUCCESS) {
        req->wait_covered = false;
    } else if (ssd->wc_on && req->wait_covered) {
        FemuReqCause *rc = nvme_req_cause(req);
        FemuDepMode dmode = (n && n->io_causes_detail) ?
                            FEMU_DEP_DETAILED : FEMU_DEP_AGGREGATE;

        if (rc) {
            rc->issue.id = ((uint64_t)(req->sq ? req->sq->sqid : 0) << 16) |
                           req->cqe.cid;
            rc->issue.arrival_ns = req->stime;
            rc->issue.sequence = n ? qatomic_fetch_inc(&n->next_issue_seq) + 1
                                   : 0;
            rc->issue.domain_id = ns ? ns->id : 0;
            rc->issue.flags = req->cmd.opcode;
            if (dmode == FEMU_DEP_DETAILED && n) {
                qemu_spin_lock(&n->dep_ring_lock);
                femu_wait_parts_finalize(&rc->wait, lat, &rc->issue, dmode,
                                         &n->dep_ring);
                qemu_spin_unlock(&n->dep_ring_lock);
            } else {
                femu_wait_parts_finalize(&rc->wait, lat, &rc->issue,
                                         FEMU_DEP_AGGREGATE, NULL);
            }
        }
    }

    if (n->streams) {
        qemu_mutex_unlock(&n->streams_lock);
    }
    return lat;
}

uint64_t bb_ftl_process_req(FemuCtrl *n, NvmeNamespace *ns, NvmeRequest *req)
{
    if (unlikely(ns && ns->nr_ssd_shards > 1)) {
        uint32_t S = ns->nr_ssd_shards;
        uint64_t maxlat = 0;

        if (!req->ftl_multi_shard) {
            uint16_t sid = req->ftl_shard < S ? req->ftl_shard : 0;

            return bb_ftl_process_req_ssd(n, ns, ns->ssd_shards[sid], req);
        }
        if (req->cmd.opcode == NVME_CMD_FLUSH) {
            for (uint32_t s = 0; s < S; s++) {
                uint64_t l = bb_ftl_process_req_ssd(n, ns, ns->ssd_shards[s],
                                                    req);

                if (l > maxlat) {
                    maxlat = l;
                }
            }
            return maxlat;
        }
        if (req->cmd.opcode == NVME_CMD_COPY) {
            NvmeDsmRange *orig_ranges = req->dsm_ranges;
            uint32_t orig_nr = req->dsm_nr_ranges;
            uint64_t orig_slba = req->slba;
            uint32_t orig_nlb = req->nlb;
            int64_t orig_stime = req->stime;
            uint8_t orig_op = req->cmd.opcode;
            uint8_t lbads = ns->lbaf.lbads;
            uint64_t stripe_lbas = (1ULL << ns->shard_stripe_shift) >> lbads;
            uint64_t rlat = 0;
            uint64_t wlat = 0;

            req->cmd.opcode = NVME_CMD_READ;
            for (uint32_t r = 0; orig_ranges && r < orig_nr; r++) {
                uint64_t cur = le64_to_cpu(orig_ranges[r].slba);
                uint64_t rem = le32_to_cpu(orig_ranges[r].nlb);

                while (rem > 0) {
                    uint64_t st = cur / stripe_lbas;
                    uint64_t st_end = (st + 1ULL) * stripe_lbas;
                    uint64_t chunk = MIN(rem, st_end - cur);
                    uint32_t sid = (uint32_t)(st & (S - 1U));
                    bool failed = req->status != NVME_SUCCESS;
                    uint64_t l;

                    req->slba = cur;
                    req->nlb = (uint32_t)chunk;
                    l = bb_ftl_process_req_ssd(n, ns, ns->ssd_shards[sid],
                                               req);
                    if (l > rlat) {
                        rlat = l;
                    }
                    if (!failed && req->status != NVME_SUCCESS) {
                        req->cqe.n.result = cpu_to_le32(r);
                    }
                    cur += chunk;
                    rem -= chunk;
                }
            }
            if (orig_nlb > 0) {
                uint64_t cur = orig_slba;
                uint64_t rem = orig_nlb;

                req->cmd.opcode = NVME_CMD_WRITE;
                req->stime = orig_stime + (int64_t)rlat;
                while (rem > 0) {
                    uint64_t st = cur / stripe_lbas;
                    uint64_t st_end = (st + 1ULL) * stripe_lbas;
                    uint64_t chunk = MIN(rem, st_end - cur);
                    uint32_t sid = (uint32_t)(st & (S - 1U));
                    uint64_t l;

                    req->slba = cur;
                    req->nlb = (uint32_t)chunk;
                    l = bb_ftl_process_req_ssd(n, ns, ns->ssd_shards[sid],
                                               req);
                    if (l > wlat) {
                        wlat = l;
                    }
                    cur += chunk;
                    rem -= chunk;
                }
            }
            req->cmd.opcode = orig_op;
            req->slba = orig_slba;
            req->nlb = orig_nlb;
            req->stime = orig_stime;
            req->dsm_ranges = orig_ranges;
            req->dsm_nr_ranges = orig_nr;
            return rlat + wlat;
        }
        if (req->cmd.opcode == NVME_CMD_DSM && req->dsm_ranges &&
            req->dsm_nr_ranges > 0) {
            NvmeDsmRange *orig_ranges = req->dsm_ranges;
            uint32_t orig_nr = req->dsm_nr_ranges;
            uint32_t orig_attr = req->dsm_attributes;
            uint8_t lbads = ns->lbaf.lbads;
            uint64_t stripe_lbas = (1ULL << ns->shard_stripe_shift) >> lbads;

            for (uint32_t r = 0; r < orig_nr; r++) {
                uint64_t cur = le64_to_cpu(orig_ranges[r].slba);
                uint64_t rem = le32_to_cpu(orig_ranges[r].nlb);

                while (rem > 0) {
                    uint64_t st = cur / stripe_lbas;
                    uint64_t st_end = (st + 1ULL) * stripe_lbas;
                    uint64_t chunk = MIN(rem, st_end - cur);
                    NvmeDsmRange *sub = g_new(NvmeDsmRange, 1);
                    uint32_t sid = (uint32_t)(st & (S - 1U));
                    uint64_t l;

                    sub->cattr = orig_ranges[r].cattr;
                    sub->nlb = cpu_to_le32((uint32_t)chunk);
                    sub->slba = cpu_to_le64(cur);
                    req->dsm_ranges = sub;
                    req->dsm_nr_ranges = 1;
                    req->dsm_attributes = orig_attr;
                    l = bb_ftl_process_req_ssd(n, ns, ns->ssd_shards[sid],
                                               req);
                    if (req->dsm_ranges == sub) {
                        nvme_req_release_dsm(req);
                    }
                    if (l > maxlat) {
                        maxlat = l;
                    }
                    cur += chunk;
                    rem -= chunk;
                }
            }
            g_free(orig_ranges);
            req->dsm_ranges = NULL;
            req->dsm_nr_ranges = 0;
            req->dsm_attributes = 0;
            return maxlat;
        }
        if (req->nlb > 0) {
            uint64_t orig_slba = req->slba;
            uint32_t orig_nlb = req->nlb;
            bool is_wz = (req->cmd.opcode == NVME_CMD_WRITE_ZEROES);
            NvmeRwCmd *rw = (NvmeRwCmd *)&req->cmd;
            uint64_t orig_rw_slba = rw->slba;
            uint16_t orig_rw_nlb = rw->nlb;
            uint8_t lbads = ns->lbaf.lbads;
            uint64_t stripe_lbas = (1ULL << ns->shard_stripe_shift) >> lbads;
            uint64_t cur = orig_slba;
            uint64_t rem = orig_nlb;

            while (rem > 0) {
                uint64_t st = cur / stripe_lbas;
                uint64_t st_end = (st + 1ULL) * stripe_lbas;
                uint64_t chunk = MIN(rem, st_end - cur);
                uint32_t sid = (uint32_t)(st & (S - 1U));
                uint64_t l;

                req->slba = cur;
                req->nlb = (uint32_t)chunk;
                if (is_wz) {
                    rw->slba = cpu_to_le64(cur);
                    rw->nlb = cpu_to_le16((uint16_t)(chunk - 1));
                }
                l = bb_ftl_process_req_ssd(n, ns, ns->ssd_shards[sid], req);
                if (l > maxlat) {
                    maxlat = l;
                }
                cur += chunk;
                rem -= chunk;
            }
            req->slba = orig_slba;
            req->nlb = orig_nlb;
            if (is_wz) {
                rw->slba = orig_rw_slba;
                rw->nlb = orig_rw_nlb;
            }
            return maxlat;
        }
        return bb_ftl_process_req_ssd(n, ns, ns->ssd_shards[0], req);
    }
    return bb_ftl_process_req_ssd(n, ns, ns->ssd, req);
}

/*
 * ssd_free - release everything ssd_init() built, in the reverse order
 *
 * Every mode that allocates an ns->ssd runs it through ssd_init(), so one
 * teardown serves bbssd, CSD and KV. The struct itself belongs to whichever
 * mode allocated it, and that mode frees it after calling this.
 */
void ssd_free(struct ssd *ssd)
{
    struct ssdparams *spp;
    int i;

    if (!ssd) {
        return;
    }
    QEMU_BUILD_BUG_ON(sizeof(struct nand_block) > 48);
    ssd_release(ssd, FEMU_MEM_MEDIA, ssd->inline_blocks, ssd->sp.tt_pls,
                sizeof(*ssd->inline_blocks));
    ssd->inline_blocks = NULL;
    ssd_release(ssd, FEMU_MEM_MEDIA, ssd->inline_reads, ssd->inline_slots,
                sizeof(*ssd->inline_reads));
    ssd->inline_reads = NULL;
    ssd->inline_slots = 0;
    free(ssd->plugin_vcands);
    free(ssd->plugin_vptrs);
    ssd->plugin_vcands = NULL;
    ssd->plugin_vptrs = NULL;
    ssd->plugin_vcap = 0;
    spp = &ssd->sp;

    /*
     * Guarded on the pointers rather than fdp_enabled: KV builds the same
     * structures without setting the flag, and freeing nothing is cheap.
     */
    femu_fdp_ssd_free(ssd);

    if (ssd->mapping && ssd->mapping->exit) {
        ssd->mapping->exit(ssd);
    }

    g_clear_pointer(&ssd->vth_blk_step, g_free);
    g_clear_pointer(&ssd->lz4_scratch, g_free);
    ssd->lz4_scratch_cap = 0;
    ssd_release(ssd, FEMU_MEM_MAPPING, ssd->comp_head, spp->tt_pgs,
                sizeof(*ssd->comp_head));
    ssd->comp_head = NULL;
    ssd_release(ssd, FEMU_MEM_MAPPING, ssd->comp_ext, spp->tt_pgs,
                sizeof(*ssd->comp_ext));
    ssd->comp_ext = NULL;
    if (ssd->dedup_tbl) {
        ssd_release(ssd, FEMU_MEM_MAPPING, ssd->dedup_tbl,
                    (uint64_t)ssd->dedup_mask + 1ULL,
                    sizeof(*ssd->dedup_tbl));
        ssd->dedup_tbl = NULL;
    }
    ssd_release(ssd, FEMU_MEM_MAPPING, ssd->dedup_owner, spp->tt_pgs,
                sizeof(*ssd->dedup_owner));
    ssd->dedup_owner = NULL;
    ssd_release(ssd, FEMU_MEM_MAPPING, ssd->dedup_refcnt, spp->tt_pgs,
                sizeof(*ssd->dedup_refcnt));
    ssd->dedup_refcnt = NULL;
    ssd->dedup_mask = 0;
    rcache_destroy(ssd);
    ssd_oneshot_free(ssd);
    tp_free(ssd);
    cmt_destroy(ssd);
    ftl_tier_free(ssd);
    ssd_free_lines(ssd);
    ssd_release(ssd, FEMU_MEM_MEDIA, ssd->copyback_next, ssd->copyback_slots,
                sizeof(int));
    ssd->copyback_next = NULL;
    g_clear_pointer(&ssd->plm_pace_cur, g_free);
    ssd_free_write_buffer(ssd);

    ssd_release(ssd, FEMU_MEM_MAPPING, ssd->map_live, 2 * ssd->map_leaves,
                sizeof(*ssd->map_live));
    ssd->map_live = NULL;
    ssd->map_leaves = 0;
    ssd_release_lazy(ssd, FEMU_MEM_MAPPING, ssd->rmap, spp->tt_pgs,
                     sizeof(uint64_t));
    ssd->rmap = NULL;
    ssd_checkpoint_maps_drop(ssd);
    ssd_release_lazy(ssd, FEMU_MEM_MAPPING, ssd->maptbl, spp->tt_pgs,
                     sizeof(struct ppa));
    ssd->maptbl = NULL;
    ssd_durable_free(ssd);
    ssd_rain_free(ssd);
    ssd_mem_hold(ssd, &ssd->mem_held.ns_slices, FEMU_MEM_OTHER, 0);
    g_clear_pointer(&ssd->ns_slice_lo, g_free);
    g_clear_pointer(&ssd->ns_ctr, g_free);
    g_clear_pointer(&ssd->stats_ns_pub, g_free);
    ssd->nr_ns_slices = 0;

    ssd_mem_hold(ssd, &ssd->mem_held.media, FEMU_MEM_MEDIA, 0);
    nand_media_destroy(&ssd->media);
    ssd_mem_hold(ssd, &ssd->mem_held.die_stat, FEMU_MEM_MEDIA, 0);
    g_clear_pointer(&ssd->media.die_stat, g_free);
    if (ssd->wear_lock_on) {
        qemu_mutex_destroy(&ssd->wear_lock);
        ssd->wear_lock_on = false;
    }
    ssd->wear_on = false;

    if (ssd->ch) {
        for (i = 0; i < spp->nchs; i++) {
            ssd_free_ch(&ssd->ch[i], spp, &ssd->mem);
        }
        femu_mem_release(&ssd->mem, FEMU_MEM_MEDIA,
                         sizeof(struct ssd_channel) * spp->nchs);
        g_free(ssd->ch);
        ssd->ch = NULL;
    }
    ssd_release_lazy(ssd, FEMU_MEM_MEDIA, ssd->pg_states, spp->tt_pgs,
                     sizeof(struct nand_page));
    ssd->pg_states = NULL;
    femu_mem_check_empty(&ssd->mem, "an FTL");
}

/* The device must be quiescent, with all multi-plane batches closed. */
void ssd_reset_busy_times(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;

    for (int c = 0; c < spp->nchs; c++) {
        struct ssd_channel *ch = &ssd->ch[c];

        ssd_bus_owner(ssd)->ch[c].next_ch_avail_time = 0;
        ch->gc_endtime = 0;
        for (int l = 0; l < ch->nluns; l++) {
            struct nand_lun *lun = &ch->lun[l];

            lun->next_lun_avail_time = 0;
            lun->gc_endtime = 0;
            for (int p = 0; p < lun->npls; p++) {
                lun->pl[p].next_pl_avail_time = 0;
            }
        }
    }
    ssd->forced_gc_end = 0;
    ssd->buffer_bg_fence = 0;
    ssd->buffer_flush_fence = 0;
    ssd->buffer_unsealed = false;
    ssd->flush_done = 0;
    ssd->gc_fw_free = 0;
    ssd->merge_end = 0;
    ssd->gc_idle_busy = 0;
    ssd->gc_idle_fence = 0;
    ssd->last_prog_done = 0;
    if (ssd->tp_done) {
        memset(ssd->tp_done, 0, ssd->n_tps * sizeof(*ssd->tp_done));
    }
    nand_media_idle(&ssd->media);
}
