#include "zns.h"
#include "zns-math.h"


static inline struct ppa get_maptbl_ent(struct zns_ssd *zns, uint64_t lpn)
{
    return (struct ppa) { .ppa = ~zns->maptbl[lpn] };
}

static inline void set_maptbl_ent(struct zns_ssd *zns, uint64_t lpn, struct ppa *ppa)
{
    ftl_assert(lpn < zns->l2p_sz);
    zns->maptbl[lpn] = ~ppa->ppa;
}


static inline struct zns_ch *get_ch(struct zns_ssd *zns, struct ppa *ppa)
{
    return &(zns->ch[ppa->g.ch]);
}

static inline struct zns_fc *get_fc(struct zns_ssd *zns, struct ppa *ppa)
{
    struct zns_ch *ch = get_ch(zns, ppa);
    return &(ch->fc[ppa->g.fc]);
}

static inline struct zns_plane *get_plane(struct zns_ssd *zns, struct ppa *ppa)
{
    struct zns_fc *fc = get_fc(zns, ppa);
    return &(fc->plane[ppa->g.pl]);
}

static inline struct zns_blk *get_blk(struct zns_ssd *zns, struct ppa *ppa)
{
    struct zns_plane *pl = get_plane(zns, ppa);
    return &(pl->blk[ppa->g.blk]);
}

static void zns_advance_write_pointer(struct zns_ssd *zns, uint32_t zone_idx)
{
    if (zns->zone_wp_slot) {
        zns->zone_wp_slot[zone_idx]++;
    }
}

/* timeline-vtable thunks: pointers into the ZNS device's own per-resource state */
static uint64_t *zns_tl_ch_avail(void *opaque, uint32_t ch)
{
    struct zns_ssd *zns = opaque;
    return &zns->ch[ch].next_ch_avail_time;
}

static uint64_t *zns_tl_plane_avail(void *opaque, const NandLoc *loc)
{
    struct zns_ssd *zns = opaque;
    struct ppa ppa;

    ppa.ppa = 0;
    ppa.g.ch = loc->ch;
    ppa.g.fc = loc->lun;
    ppa.g.pl = loc->pl;
    return &get_plane(zns, &ppa)->next_plane_avail_time;
}

/*
 * lun_avail is consulted only with zns_lun_contention, which adds the LUN to
 * the plane accumulator. lock_lun and unlock_lun stay unset because a single
 * FTL thread drives the ZNS media.
 */
static uint64_t *zns_tl_lun_avail(void *opaque, const NandLoc *loc)
{
    struct zns_ssd *zns = opaque;
    return &zns->ch[loc->ch].fc[loc->lun].next_fc_avail_time;
}

static const NandTimelineOps zns_timeline_ops = {
    .ch_avail    = zns_tl_ch_avail,
    .lun_avail   = zns_tl_lun_avail,
    .plane_avail = zns_tl_plane_avail,
};

/*
 * A ZNS program writes one page of every type of a wordline at once, so its
 * single program time stays. (A flush after a partial eviction may start
 * mid-wordline; it still pays one program time, as before.) A read takes one page, whose type sets its
 * time: page pg has type pg % flash_type, as flash_type is the number of
 * pages in a wordline. The shared table gives the spread between types,
 * scaled so that their mean is the read latency of the flash type, which
 * zns_pg_rd_lat may set.
 */
static void zns_read_page_types(struct zns_ssd *zns, NandMediaConfig *cfg)
{
    int ft = zns->flash_type;
    int64_t sum = 0;
    int p;

    for (p = 0; p < ft; p++) {
        sum += get_page_read_latency(ft, p);
    }
    if (sum <= 0) {
        return;     /* no table: realize refuses this type */
    }
    for (p = 0; p < ft; p++) {
        cfg->timing.rd_table_ns[ft][p] =
            (int64_t)((double)zns->timing.pg_rd_lat[ft] *
                      get_page_read_latency(ft, p) * ft / sum + 0.5);
    }
}

/*
 * Configure the shared NAND media layer to reproduce the ZNS timing exactly:
 * the array is bound by the plane alone, which is what the enum's PLANE_ONLY
 * mode was named for, and the per-op latency comes from the same
 * per-flash-type values the device already carries. The channel bus is off
 * unless a bus phase is configured.
 * Page type is left at 0 so a flash type resolves to one latency, as before,
 * unless zns_page_types is set.
 */
static void zns_base_timing(struct zns_ssd *zns, NandMediaConfig *cfg)
{
    int ft;

    for (ft = 0; ft < NAND_MEDIA_MAX_FLASH; ft++) {
        cfg->timing.rd_table_ns[ft][0] = zns->timing.pg_rd_lat[ft];
        cfg->timing.wr_table_ns[ft][0] = zns->timing.pg_wr_lat[ft];
        cfg->timing.er_table_ns[ft] = zns->timing.blk_er_lat[ft];
    }
    if (zns->timing.page_types) {
        zns_read_page_types(zns, cfg);
    }
    /*
     * SLC zones take the SLC row. A user who lowers the native times below
     * the built-in SLC ones gets SLC times capped at the native ones.
     */
    nand_media_cap_row(&cfg->timing, SLC, zns->flash_type,
                       zns->timing.page_types ? zns->flash_type : 1);
    cfg->timing.cmd_addr_ns = zns->timing.cmd_addr_lat;
    cfg->timing.page_xfer_ns = zns->timing.pg_xfer_lat;
    cfg->timing.status_ns = zns->timing.status_lat;
}

/* Rebuild the SLC cap from the original SLC row on every profile change. */
void zns_refresh_profile(NvmeNamespace *ns)
{
    struct zns_ssd *zns = ns->zns;
    FemuCtrl *n = ns->ctrl;
    int ft = zns->flash_type;

    zns->timing.pg_rd_lat[ft] = n->zns_params.zns_pg_rd_lat;
    zns->timing.pg_wr_lat[ft] = n->zns_params.zns_pg_wr_lat;
    zns->timing.blk_er_lat[ft] = n->zns_params.zns_blk_er_lat;
    zns->timing.cmd_addr_lat = n->zns_params.zns_cmd_addr_lat;
    zns->timing.pg_xfer_lat = n->zns_params.zns_pg_xfer_lat;
    zns->timing.status_lat = n->zns_params.zns_status_lat;
    zns_base_timing(zns, &zns->media.cfg);
}

bool zns_nand_media_init(struct zns_ssd *zns, NandMedia *bus)
{
    NandMediaConfig cfg = {0};

    cfg.nchs = zns->num_ch;
    cfg.luns_per_ch = zns->num_lun;
    cfg.planes_per_lun = zns->num_plane;
    cfg.secs_per_page = ZNS_PAGE_SIZE / LOGICAL_PAGE_SIZE;

    zns_base_timing(zns, &cfg);
    /* the same wear tiers as bbssd; inert while ecc_step_ns is 0 */
    cfg.timing.ecc_step_ns = zns->timing.ecc_step_ns;
    cfg.timing.ecc_pe_per_tier = NAND_ECC_PE_PER_TIER;
    cfg.timing.ecc_retention_per_tier_sec = zns->timing.ecc_retention_sec;
    cfg.timing.ecc_max_tiers = NAND_ECC_MAX_TIERS;
    cfg.policy.ecc_on_read = true;
    cfg.policy.use_flat_timing = false;
    cfg.flash_row = zns->flash_type;
    /*
     * By default each plane runs on its own, as before. zns_lun_contention
     * also holds the LUN, so the planes of one die take turns.
     */
    cfg.policy.array_contend = zns->timing.lun_contention ?
                            NAND_CONTEND_LUN_AND_PLANE : NAND_CONTEND_PLANE_ONLY;
    /*
     * The bus phases select the staged channel model the same way bbssd does:
     * any non-zero phase turns it on, all zero keeps CH_OFF and the timing
     * bit-identical to before. The plane rule is unchanged either way.
     */
    cfg.policy.pe_suspend = zns->timing.pe_suspend;
    cfg.policy.page_deps = (zns->timing.pe_suspend != 0);
    cfg.timing.tsusp_ns = zns->timing.tsusp_ns;
    cfg.policy.channel_mode = (cfg.timing.cmd_addr_ns || cfg.timing.page_xfer_ns ||
                               cfg.timing.status_ns) ? NAND_CH_STAGED : NAND_CH_OFF;
    cfg.shared_bus = bus;
    cfg.timeline = &zns_timeline_ops;
    cfg.timeline_opaque = zns;

    return nand_media_try_init(&zns->media, &cfg) == 0;
}

/*
 * Map a ZNS read/program/erase onto the shared media layer. The rule, the
 * ordering and the latency values are the same ones the open-coded version
 * used, so the timing is unchanged.
 */
static uint64_t zns_advance_status(struct zns_ssd *zns, struct ppa *ppa,
                                   struct nand_cmd *ncmd)
{
    uint64_t stime = (ncmd->stime == 0) ?
        (zns->ctrl ? (uint64_t)femu_dev_now(zns->ctrl) :
                     (uint64_t)qemu_clock_get_ns(QEMU_CLOCK_REALTIME)) :
        ncmd->stime;
    struct zns_blk *blk = get_blk(zns, ppa);
    NandMediaOp op;
    NandLoc loc;

    switch (ncmd->cmd) {
    case NAND_READ:  op = NAND_MEDIA_READ;    break;
    case NAND_WRITE: op = NAND_MEDIA_PROGRAM; break;
    case NAND_ERASE: op = NAND_MEDIA_ERASE;   break;
    default:
        return 0;   /* unchanged: an unknown command costs nothing */
    }

    loc = (NandLoc) {
        .ch = ppa->g.ch,
        .lun = ppa->g.fc,
        .pl = ppa->g.pl,
        .blk = ppa->g.blk,
        .pg = ppa->g.pg,
        .flash_type = blk->nand_type,
        .page_type = zns->timing.page_types && ncmd->cmd == NAND_READ ?
                     ppa->g.pg % blk->nand_type : 0,
        .pe_cycles = blk->erase_cnt,
        .xfer_secs = ncmd->xfer_pages > 1 ?
                     ncmd->xfer_pages * zns->media.cfg.secs_per_page : 0,
    };

    if (op == NAND_MEDIA_READ && zns->timing.ecc_retention_sec) {
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

        if (now > blk->programmed_ns) {
            loc.age_sec = MIN((now - blk->programmed_ns) /
                              NANOSECONDS_PER_SECOND, UINT32_MAX);
        }
    }
    if (op == NAND_MEDIA_READ && zns->timing.ecc_disturb_reads) {
        loc.extra_tiers = MIN(blk->reads / zns->timing.ecc_disturb_reads,
                              NAND_ECC_MAX_TIERS);
        if (blk->reads < UINT32_MAX) {
            blk->reads++;
        }
    }
    return nand_media_op(&zns->media, &loc, op, stime).latency_ns;
}

/*
 * With zns_reset_by_fill, a reset skips a block that holds no programmed page:
 * it is still in the erased state, so a real device has nothing to erase.
 */
static bool zns_reset_skips(struct zns_ssd *zns, struct ppa *ppa)
{
    return zns->timing.reset_by_fill && get_blk(zns, ppa)->page_wp == 0;
}

/*
 * Erase block blk_idx on the planes of one LUN as one multi-plane operation
 * and count the wear on each block. Returns the latency from stime and adds
 * the number of erased blocks to *erased.
 */
static uint64_t zns_erase_lun(struct zns_ssd *zns, int ch, int lun,
                              uint32_t blk_idx, uint64_t stime,
                              uint64_t *erased)
{
    NandLoc locs[1 << PL_BITS];
    struct ppa ppa;
    int pl, n = 0;

    if (stime == 0) {
        stime = zns->ctrl ? (uint64_t)femu_dev_now(zns->ctrl) :
                            (uint64_t)qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    }
    for (pl = 0; pl < zns->num_plane; pl++) {
        ppa.ppa = 0;
        ppa.g.ch = ch;
        ppa.g.fc = lun;
        ppa.g.pl = pl;
        ppa.g.blk = blk_idx;
        if (zns_reset_skips(zns, &ppa)) {
            continue;
        }
        locs[n++] = (NandLoc) {
            .ch = ch,
            .lun = lun,
            .pl = pl,
            .blk = blk_idx,
            .flash_type = get_blk(zns, &ppa)->nand_type,
            .pe_cycles = get_blk(zns, &ppa)->erase_cnt,
        };
        get_blk(zns, &ppa)->erase_cnt++;
    }

    *erased += n;
    if (n == 0) {
        return 0;
    }
    return nand_media_multiplane(&zns->media, locs, n,
                                 NAND_MEDIA_ERASE, stime).latency_ns;
}

static inline bool valid_ppa(struct zns_ssd *zns, struct ppa *ppa)
{
    int ch = ppa->g.ch;
    int lun = ppa->g.fc;
    int pl = ppa->g.pl;
    int blk = ppa->g.blk;
    int pg = ppa->g.pg;
    int sub_pg = ppa->g.spg;

    if (ch >= 0 && ch < zns->num_ch && lun >= 0 && lun < zns->num_lun && pl >=
        0 && pl < zns->num_plane && blk >= 0 && blk < zns->num_blk && pg>=0 && pg < zns->num_page && sub_pg >= 0 && sub_pg < ZNS_PAGE_SIZE/LOGICAL_PAGE_SIZE)
        return true;

    return false;
}

static inline bool mapped_ppa(struct ppa *ppa)
{
    return !(ppa->ppa == UNMAPPED_PPA);
}

/*
 * The dies a zone owns: cpz channels from *ch_lo and lpz LUNs from *lun_lo,
 * all at block index *blk. The zones that share a block index sit on
 * different channel and LUN groups, num_ch/cpz * num_lun/lpz of them, so
 * the dies of one block index split evenly between them.
 */
static void zns_zone_span(struct zns_ssd *zns, uint32_t zone_idx,
                          uint32_t *ch_lo, uint32_t *lun_lo, uint32_t *blk)
{
    zns_math_zone_span(zone_idx, zns->num_ch, zns->num_lun,
                       zns->chnls_per_zone, zns->luns_per_zone,
                       ch_lo, lun_lo, blk);
}

/*
 * The media profile of a zone comes from its blocks, which share one NAND
 * mode. nand_type is the bits of each storage element, so it is also the
 * pages one wordline program takes.
 */
static int zns_zone_width(struct zns_ssd *zns, uint32_t zone_idx)
{
    uint32_t ch, lun, blk;

    zns_zone_span(zns, zone_idx, &ch, &lun, &blk);
    return zns->ch[ch].fc[lun].plane[0].blk[blk].nand_type;
}

/*
 * Pages a block can take: num_page in the native mode. A block in a mode of
 * fewer bits keeps its wordlines, each with fewer pages.
 */
static uint64_t zns_blk_pages(struct zns_ssd *zns, struct zns_blk *blk)
{
    return zns_math_blk_pages(zns->num_page, zns->flash_type, blk->nand_type);
}

/*
 * Put the blocks of zone @zone_idx, on every die and plane it owns, in SLC
 * mode. Returns the bytes the zone holds in that mode.
 */
uint64_t zns_ftl_set_slc(struct zns_ssd *zns, uint32_t zone_idx)
{
    uint32_t ch_lo, lun_lo, blk;
    uint64_t pages = 0;

    zns_zone_span(zns, zone_idx, &ch_lo, &lun_lo, &blk);
    for (uint64_t ch = ch_lo; ch < ch_lo + zns->chnls_per_zone; ch++) {
        for (uint64_t lun = lun_lo; lun < lun_lo + zns->luns_per_zone; lun++) {
            for (uint64_t pl = 0; pl < zns->num_plane; pl++) {
                struct zns_blk *b = &zns->ch[ch].fc[lun].plane[pl].blk[blk];

                b->nand_type = SLC;
                pages += zns_blk_pages(zns, b);
            }
        }
    }
    return pages * ZNS_PAGE_SIZE;
}

/* the zone's blocks run in SLC mode; set at init, so no lock is needed */
bool zns_ftl_zone_slc(struct zns_ssd *zns, uint32_t zone_idx)
{
    return zns_zone_width(zns, zone_idx) == SLC && zns->flash_type != SLC;
}

/* write cache entries that fill one stripe of the zone */
static uint64_t zns_zone_wc_cap(struct zns_ssd *zns, uint32_t zone_idx)
{
    return zns_math_zone_wc_cap(ZNS_PAGE_SIZE, LOGICAL_PAGE_SIZE,
                                zns_zone_width(zns, zone_idx),
                                zns->num_plane, zns->chnls_per_zone,
                                zns->luns_per_zone);
}

/*
 * The die of slot @slot of a zone. Channel order (the default) steps the
 * zone's channels first, then its LUNs; LUN order steps the LUNs first, so
 * consecutive slots share a channel.
 */
static void zns_zone_die(struct zns_ssd *zns, uint32_t zone_idx,
                         uint64_t slot, uint32_t *ch, uint32_t *lun,
                         uint32_t *blk)
{
    zns_math_zone_die(zone_idx, slot, zns->num_ch, zns->num_lun,
                      zns->chnls_per_zone, zns->luns_per_zone,
                      zns->zone_order_lun, ch, lun, blk);
}

/*
 * Place the next physical page for a write to zone_idx: the die of the
 * zone's next slot. The slot counter is per zone because zones fill
 * independently.
 */
static struct ppa get_new_page(struct zns_ssd *zns, uint32_t zone_idx)
{
    uint64_t slot = zns->zone_wp_slot ? zns->zone_wp_slot[zone_idx] : 0;
    uint32_t ch, lun, blk;
    struct ppa ppa;
    ppa.ppa = 0;
    zns_zone_die(zns, zone_idx, slot, &ch, &lun, &blk);
    ppa.g.ch = ch;
    ppa.g.fc = lun;
    ppa.g.blk = blk;
    ppa.g.V = 1; /* not padding page */
    if(!valid_ppa(zns,&ppa))
    {
        ftl_err("[Misao] invalid ppa: ch %u lun %u pl %u blk %u pg %u subpg  %u \n",ppa.g.ch,ppa.g.fc,ppa.g.pl,ppa.g.blk,ppa.g.pg,ppa.g.spg);
        ppa.ppa = UNMAPPED_PPA;
    }
    return ppa;
}

/*
 * Look up the write cache bound to a specific zone. Caches are keyed by the
 * zone a request actually targets: the previous key, the global active_zone,
 * is updated by the NVMe I/O thread on every write and read here by the FTL
 * thread, so under concurrent writers a request could be matched with (and
 * its LPNs appended to) a cache bound to a different zone, and any request
 * arriving while active_zone pointed at another zone evicted a cache on
 * nearly every command.
 */
static int zns_get_wcidx(struct zns_ssd *zns, uint64_t sblk)
{
    int i;

    for (i = 0; i < zns->cache.num_wc; i++) {
        if (zns->cache.write_cache[i].sblk == sblk) {
            return i;
        }
    }

    return -1;
}

static void zns_invalidate_zone_cache(struct zns_ssd *zns, uint32_t zone_idx)
{
    int i;

    for (i = 0; i < zns->cache.num_wc; i++) {
        if (zns->cache.write_cache[i].sblk == zone_idx) {
            #ifdef FEMU_DEBUG_ZFTL
            uint64_t discarded_entries = zns->cache.write_cache[i].used;
            #endif

            zns->cache.write_cache[i].used = 0;
            zns->cache.write_cache[i].sblk = INVALID_SBLK;

            ftl_debug("Invalidated write_cache[%d] for zone %u (%lu entries discarded)\n",
                     i, zone_idx, discarded_entries);
            return;
        }
    }
}

static void zns_invalidate_zone_mappings(struct zns_ssd *zns, uint32_t zone_idx,
                                         uint64_t zone_size_lbas, uint64_t lbasz)
{
    uint64_t zone_start_lba = zone_idx * zone_size_lbas;
    uint64_t zone_end_lba = (zone_idx + 1) * zone_size_lbas;
    uint64_t secs_per_pg = LOGICAL_PAGE_SIZE / lbasz;
    uint64_t start_lpn = zone_start_lba / secs_per_pg;
    uint64_t end_lpn = zone_end_lba / secs_per_pg;
    uint64_t end = MIN(end_lpn, zns->l2p_sz);
    uint64_t *map = zns->maptbl;

    if (start_lpn >= end) {
        return;
    }
#ifdef CONFIG_LINUX
    /*
     * On Linux discarded private anonymous pages read back as zero.
     * Only discard whole host pages owned by this zone. Clear shared
     * edges explicitly, including on hosts with 64 KiB pages.
     */
    size_t entries = qemu_real_host_page_size() / sizeof(*map);
    uint64_t first = ROUND_UP(start_lpn, entries);
    uint64_t last = ROUND_DOWN(end, entries);

    if (first < last &&
        !madvise(map + first, (last - first) * sizeof(*map), MADV_DONTNEED)) {
        memset(map + start_lpn, 0, (first - start_lpn) * sizeof(*map));
        start_lpn = last;
    }
#endif
    memset(map + start_lpn, 0, (end - start_lpn) * sizeof(*map));
}

static void zns_reset_block_state(struct zns_ssd *zns, uint32_t zone_idx)
{
    uint32_t blk_idx, ch_lo, lun_lo;
    int ch, lun, pl, ch_hi, lun_hi;
    struct ppa ppa;
    struct zns_blk *blk;

    /*
     * Address the same blocks get_new_page() writes: only the zone's own
     * channels and LUNs, at its block index. Any other block at that index
     * belongs to another zone.
     */
    zns_zone_span(zns, zone_idx, &ch_lo, &lun_lo, &blk_idx);
    ch_hi = ch_lo + zns->chnls_per_zone;
    lun_hi = lun_lo + zns->luns_per_zone;

    for (ch = ch_lo; ch < ch_hi; ch++) {
        for (lun = lun_lo; lun < lun_hi; lun++) {
            for (pl = 0; pl < zns->num_plane; pl++) {
                ppa.ppa = 0; /* clear rsv/unused bits before field writes */
                ppa.g.ch = ch;
                ppa.g.fc = lun;
                ppa.g.pl = pl;
                ppa.g.blk = blk_idx;
                ppa.g.pg = 0;
                ppa.g.spg = 0;

                if (!valid_ppa(zns, &ppa)) {
                    ftl_err("zone %u reset: invalid ppa ch %u lun %u pl %u "
                            "blk %u\n", zone_idx, ppa.g.ch, ppa.g.fc,
                            ppa.g.pl, ppa.g.blk);
                    continue;
                }
                blk = get_blk(zns, &ppa);
                blk->reads = 0;
                blk->programmed_ns = 0;
                blk->page_wp = 0;
            }
        }
    }

    if (zns->plane_base) {
        zns->plane_base[zone_idx] =
            (zns->plane_base[zone_idx] + 1) % zns->num_plane;
    }
    /* the zone starts filling from its first page again */
    if (zns->zone_wp_slot) {
        zns->zone_wp_slot[zone_idx] = 0;
    }
    if (zns->zone_wp_plane) {
        zns->zone_wp_plane[zone_idx] = 0;
    }

    ftl_debug("Reset block state for zone %u (all page_wp = 0)\n", zone_idx);
}

uint64_t zns_zone_reset(struct zns_ssd *zns, uint32_t zone_idx,
                        uint64_t zone_size_lbas, uint64_t lbasz, uint64_t stime)
{
    uint32_t blk_idx, ch_lo, lun_lo;
    int ch, lun, pl, ch_hi, lun_hi;
    struct ppa ppa;
    struct nand_cmd erase_cmd;
    uint64_t sublat, maxlat = 0;
    uint64_t total_blocks_erased = 0;

    /* erase the blocks the zone owns: see zns_reset_block_state() */
    zns_zone_span(zns, zone_idx, &ch_lo, &lun_lo, &blk_idx);
    ch_hi = ch_lo + zns->chnls_per_zone;
    lun_hi = lun_lo + zns->luns_per_zone;

    ftl_debug("=== Zone Reset Started for Zone %u ===\n", zone_idx);

    /* Step 1: Invalidate write cache (instant) */
    zns_invalidate_zone_cache(zns, zone_idx);

    /* Step 2: Invalidate L2P mappings (instant) */
    zns_invalidate_zone_mappings(zns, zone_idx, zone_size_lbas, lbasz);

    /*
     * Step 3: Simulate physical erase across all channels/LUNs/planes
     * (parallel). It runs before the block state is cleared, because
     * zns_reset_by_fill reads each block's page_wp to find what to erase.
     */
    erase_cmd.type = USER_IO;
    erase_cmd.cmd = NAND_ERASE;
    erase_cmd.stime = stime;

    for (ch = ch_lo; ch < ch_hi; ch++) {
        for (lun = lun_lo; lun < lun_hi; lun++) {
            if (zns->timing.lun_contention) {
                /*
                 * The die is held for the whole erase, so erase every plane
                 * in one multi-plane operation instead of num_plane in turn.
                 */
                sublat = zns_erase_lun(zns, ch, lun, blk_idx, stime,
                                       &total_blocks_erased);
                maxlat = (sublat > maxlat) ? sublat : maxlat;
                continue;
            }
            for (pl = 0; pl < zns->num_plane; pl++) {
                ppa.ppa = 0;
                ppa.g.ch = ch;
                ppa.g.fc = lun;
                ppa.g.pl = pl;
                ppa.g.blk = blk_idx;
                ppa.g.pg = 0;
                ppa.g.spg = 0;

                if (zns_reset_skips(zns, &ppa)) {
                    continue;
                }
                sublat = zns_advance_status(zns, &ppa, &erase_cmd);
                maxlat = (sublat > maxlat) ? sublat : maxlat;
                get_blk(zns, &ppa)->erase_cnt++;
                total_blocks_erased++;
            }
        }
    }

    qatomic_add(&zns->total_erases, total_blocks_erased);
    if (zns_zone_width(zns, zone_idx) != zns->flash_type) {
        qatomic_add(&zns->slc_erases, total_blocks_erased);
    }

    /* Step 4: Reset block state (instant) */
    zns_reset_block_state(zns, zone_idx);

    ftl_debug("Zone %u reset complete: erased %lu blocks across %d ch * %d lun * %d planes\n",
             zone_idx, total_blocks_erased, (int)zns->num_ch, (int)zns->num_lun, (int)zns->num_plane);
    ftl_debug("Maximum erase latency: %lu ns (%.2f ms)\n", maxlat, maxlat / 1000000.0);
    ftl_debug("=== Zone Reset Finished ===\n\n");

    return maxlat;
}

static uint64_t zns_read(NvmeNamespace *ns, NvmeRequest *req)
{
    struct zns_ssd *zns = ns->zns;
    uint64_t lba = req->slba;
    uint32_t nlb = req->nlb;
    uint64_t secs_per_pg = LOGICAL_PAGE_SIZE/zns->lbasz;
    uint64_t start_lpn = lba / secs_per_pg;
    uint64_t end_lpn = (lba + nlb - 1) / secs_per_pg;
    struct ppa ppa;
    uint64_t lpn;
    uint64_t sublat, maxlat = 0;

    /* normal IO read path */
    for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
        ppa = get_maptbl_ent(zns, lpn);
        if (zns->plane_base && mapped_ppa(&ppa)) {
            uint32_t zone = lpn * secs_per_pg / ns->zone_size;

            ppa.g.pl = (ppa.g.pl + zns->plane_base[zone]) % zns->num_plane;
        }
        if (!mapped_ppa(&ppa) || !valid_ppa(zns, &ppa)) {
            continue;
        }

        struct nand_cmd srd;
        srd.type = USER_IO;
        srd.cmd = NAND_READ;
        srd.stime = req->stime;

        /* A suspended restore cannot serve the data it is rewriting. */
        if (ns->ctrl->zns_params.zns_refresh_media) {
            uint32_t zone = lpn * secs_per_pg / ns->zone_size;

            if (test_bit(zone, zns->ftl_fin)) {
                srd.stime = MAX(srd.stime, zns->fin_done[zone]);
            }
        }
        sublat = zns_advance_status(zns, &ppa, &srd);
        sublat += srd.stime - req->stime;
        ftl_debug("[R] lpn:\t%lu\t<--ch:\t%u\tlun:\t%u\tpl:\t%u\tblk:\t%u\tpg:\t%u\tsubpg:\t%u\tlat\t%lu\n",lpn,ppa.g.ch,ppa.g.fc,ppa.g.pl,ppa.g.blk,ppa.g.pg,ppa.g.spg,sublat);
        maxlat = (sublat > maxlat) ? sublat : maxlat;
    }

    return maxlat;
}

static uint64_t zns_wc_flush(struct zns_ssd* zns, int wcidx, int type,uint64_t stime)
{
    struct zns_write_cache *wc = &zns->cache.write_cache[wcidx];
    uint32_t zone_idx = wc->sblk;
    const int spp = ZNS_PAGE_SIZE / LOGICAL_PAGE_SIZE;
    uint64_t dies = zns->chnls_per_zone * zns->luns_per_zone;
    uint64_t stall = 0;
    int i,j,p,subpage;
    struct ppa ppa;
    uint64_t lpn;
    int flash_type = zns_zone_width(zns, zone_idx);
    uint64_t sublat = 0, maxlat = 0;
    bool prog;

    /*
     * Resume at the plane where this zone's previous flush stopped: a
     * partial flush (eviction) fills only the first plane(s) of a die, and
     * restarting every flush at plane 0 piles the zone's pages onto its
     * plane-0 blocks, which then overrun num_page while the other planes'
     * blocks stay empty.
     */
    int start_pl = zns->zone_wp_plane ? zns->zone_wp_plane[zone_idx] : 0;
    uint64_t ready_ns = (zns->erase_ready_ns &&
                         zns->erase_ready_ns[zone_idx] > stime) ?
                        zns->erase_ready_ns[zone_idx] : stime;
    uint64_t wait_ns = ready_ns - stime;
    bool wl_align = zns->ctrl && zns->ctrl->zns_params.zns_wl_align;

    i = 0;
    while (i < wc->used) {
        int i0 = i;

        for (p = start_pl; p < zns->num_plane; p++) {
            int npg_prog = 0;

            /*
             * A partial cache (evicted before its stripe filled) programs
             * only the pages that hold data; the untouched planes and
             * pages of the stripe stay free for the zone's later writes.
             */
            if (i >= wc->used) {
                break;
            }
            /* new write */
            ppa = get_new_page(zns, zone_idx);
            ppa.g.pl = zns->plane_base ?
                zns_math_plane_phys(p, zns->plane_base[zone_idx],
                                    zns->num_plane) : p;
            prog = false;
            for (j = 0; j < flash_type && i < wc->used; j++) {
                /* a block can end inside a wordline: go on to the next plane */
                if (get_blk(zns, &ppa)->page_wp >=
                    zns_blk_pages(zns, get_blk(zns, &ppa))) {
                    break;
                }
                prog = true;
                npg_prog++;
                ppa.g.pg = get_blk(zns,&ppa)->page_wp;
                if (!ppa.g.pg && zns->timing.ecc_retention_sec) {
                    get_blk(zns, &ppa)->programmed_ns =
                        qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                }
                get_blk(zns, &ppa)->page_wp++;
                for (subpage = 0; subpage < spp && i + subpage < wc->used;
                     subpage++) {
                    lpn = wc->lpns[i + subpage];
                    ppa.g.spg = subpage;
                    struct ppa relative = ppa;

                    relative.g.pl = p;
                    set_maptbl_ent(zns, lpn, &relative);
                }
                /* Only programmed pages consume padding on eviction. */
                if (subpage < spp) {
                    uint64_t pad = zns_math_subpage_pad_bytes(
                        subpage, spp, LOGICAL_PAGE_SIZE);

                    qatomic_set(&zns->padding_bytes,
                                qatomic_read(&zns->padding_bytes) + pad);
                }
                i += spp;
            }
            if (wl_align && prog && npg_prog < flash_type) {
                struct zns_blk *ablk = get_blk(zns, &ppa);
                uint64_t lim = zns_blk_pages(zns, ablk);
                int pad_pgs = 0;

                while (npg_prog + pad_pgs < flash_type &&
                       ablk->page_wp < lim) {
                    ablk->page_wp++;
                    pad_pgs++;
                }
                if (pad_pgs) {
                    qatomic_set(&zns->padding_bytes,
                                qatomic_read(&zns->padding_bytes) +
                                (uint64_t)pad_pgs * ZNS_PAGE_SIZE);
                    npg_prog += pad_pgs;
                }
            }
            if (prog && ppa.g.V) {
                struct nand_cmd swr = {
                    .type = type,
                    .cmd = NAND_WRITE,
                    .xfer_pages = (uint32_t)npg_prog,
                    .stime = ready_ns,
                };
                /* get latency statistics */
                sublat = wait_ns + zns_advance_status(zns, &ppa, &swr);
                maxlat = (sublat > maxlat) ? sublat : maxlat;
            }
        }
        /* move to the next die only once every plane of this one is used */
        if (p == zns->num_plane) {
            zns_advance_write_pointer(zns, zone_idx);
            start_pl = 0;
        } else {
            start_pl = p;
        }
        /*
         * A full pass over the zone's dies placed nothing: every block of the
         * zone is full, as padded pages of partial flushes or rewrites used
         * the pages up. The rest gets no NAND page and reads as never
         * programmed; page_overruns counts its NAND pages.
         */
        stall = (i == i0) ? stall + 1 : 0;
        if (stall > dies) {
            struct ppa none = { .ppa = UNMAPPED_PPA };

            qatomic_set(&zns->page_overruns,
                        qatomic_read(&zns->page_overruns) +
                        DIV_ROUND_UP(wc->used - i, spp));
            for (; i < wc->used; i++) {
                set_maptbl_ent(zns, wc->lpns[i], &none);
            }
        }
    }
    if (zns->zone_wp_plane) {
        zns->zone_wp_plane[zone_idx] = start_pl;
    }
    wc->used = 0;
    /* a Finish of the zone waits for every program it started */
    zns->fin_done[zone_idx] = MAX(zns->fin_done[zone_idx], stime + maxlat);
    return maxlat;
}

/*
 * Program what the write cache of a zone finished in this generation still
 * holds, from @stime but not before the finish, and keep the latest end of
 * the generation's programs.
 */
static void zns_finish_flush(struct zns_ssd *zns, uint32_t zone_idx,
                             uint64_t stime)
{
    int wcidx = zns_get_wcidx(zns, zone_idx);
    uint64_t lat;

    if (!test_bit(zone_idx, zns->ftl_fin) || wcidx < 0 ||
        !zns->cache.write_cache[wcidx].used) {
        return;
    }
    stime = MAX(stime, zns->ftl_fin_ns[zone_idx]);
    lat = zns_wc_flush(zns, wcidx, USER_IO, stime);
    zns->fin_done[zone_idx] = MAX(zns->fin_done[zone_idx], stime + lat);
}

/*
 * Every LBA of sequential zone @zone has reached this thread. ZRWA rewrites
 * count twice, so a namespace with ZRWA also needs the finish mark that a
 * Full zone records; a conventional zone never fills.
 */
static bool zns_ftl_filled(NvmeNamespace *ns, struct zns_ssd *zns,
                           uint32_t zone)
{
    NvmeZone *z = &ns->zone_array[zone];

    return z->d.zt == NVME_ZONE_TYPE_SEQ_WRITE &&
           zns->ftl_lbas[zone] >= z->d.zcap &&
           (!ns->zrwa_size || test_bit(zone, zns->ftl_fin));
}

static bool zns_wc_holds(struct zns_write_cache *wc, uint64_t lpn)
{
    for (uint64_t k = wc->used; k > 0; k--) {
        if (wc->lpns[k - 1] == lpn) {
            return true;
        }
    }
    return false;
}

/* program the cache of finished @zone at the next command for another target */
static void zns_late_add(struct zns_ssd *zns, uint32_t zone, uint64_t ns)
{
    ZnsFinEvent ev = { .ns = ns, .zone = zone };
    guint k;

    for (k = 0; k < zns->ftl_late->len; k++) {
        if (g_array_index(zns->ftl_late, ZnsFinEvent, k).zone == zone) {
            g_array_index(zns->ftl_late, ZnsFinEvent, k).ns = ns;
            return;
        }
    }
    g_array_append_val(zns->ftl_late, ev);
}

static uint64_t zns_write(struct zns_ssd *zns, NvmeRequest *req)
{
    uint64_t lba = req->slba;
    uint32_t nlb = req->nlb;
    uint64_t secs_per_pg = LOGICAL_PAGE_SIZE/zns->lbasz;
    uint64_t start_lpn = lba / secs_per_pg;
    uint64_t end_lpn = (lba + nlb - 1) / secs_per_pg;
    uint64_t lpn;
    uint64_t sublat = 0, maxlat = 0;
    int i;
    NvmeNamespace *ns = req->ns;
    uint64_t req_zone = ns->zone_size_log2 > 0 ?
        req->slba >> ns->zone_size_log2 : req->slba / ns->zone_size;
    int wcidx = zns_get_wcidx(zns, req_zone);
    int32_t d;

    if(wcidx==-1)
    {
        /* take an empty cache; failing that, evict the fullest one */
        uint64_t t_used = 0;
        wcidx = -1;
        for (i = 0; i < zns->cache.num_wc; i++) {
            if (zns->cache.write_cache[i].used == 0) {
                t_used = 0;
                wcidx = i;
                break;
            }
            if (wcidx < 0 || zns->cache.write_cache[i].used > t_used) {
                t_used = zns->cache.write_cache[i].used;
                wcidx = i;
            }
        }
        if(t_used) maxlat = zns_wc_flush(zns,wcidx,USER_IO,req->stime);
        zns->cache.write_cache[wcidx].sblk = req_zone;
        /* the slot keeps its native size; this zone's stripe sets the flush */
        zns->cache.write_cache[wcidx].cap = zns_zone_wc_cap(zns, req_zone);
    }

    for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
        struct zns_write_cache *wc = &zns->cache.write_cache[wcidx];

        /*
         * The cache holds this LPN already (a write of part of a 4 KiB page,
         * a ZRWA or conventional rewrite): its entry stands for the new data
         * too. Writes in order add LPNs above top, so they skip the search.
         */
        if (wc->used && lpn <= wc->top && zns_wc_holds(wc, lpn)) {
            continue;
        }
        if(zns->cache.write_cache[wcidx].used==zns->cache.write_cache[wcidx].cap)
        {
            ftl_debug("[W] flush wc %d (%u/%u)\n",wcidx,(int)zns->cache.write_cache[wcidx].used,(int)zns->cache.write_cache[wcidx].cap);
            sublat = zns_wc_flush(zns,wcidx,USER_IO,req->stime);
            /* a finished zone's programs: its Finish waits for them too */
            if (test_bit(req_zone, zns->ftl_fin)) {
                zns->fin_done[req_zone] = MAX(zns->fin_done[req_zone],
                                              req->stime + sublat);
            }
            ftl_debug("[W] flush lat: %u\n", (int)sublat);
            maxlat = (sublat > maxlat) ? sublat : maxlat;
            sublat = 0;
        }
        if (!wc->used || lpn > wc->top) {
            wc->top = lpn;
        }
        zns->cache.write_cache[wcidx].lpns[zns->cache.write_cache[wcidx].used++]=lpn;
        sublat += SRAM_WRITE_LATENCY_NS; /* Simplified timing emulation */
        maxlat = (sublat > maxlat) ? sublat : maxlat;
        ftl_debug("[W] lpn:\t%lu\t-->wc cache:%u, used:%u\n",lpn,(int)wcidx,(int)zns->cache.write_cache[wcidx].used);
    }
    /*
     * The write that brings the zone's last LBA to this thread fills it, in
     * whatever order the queues deliver the writes: no later write joins its
     * stripe. Program the cache now, as a device does at Full; else the last
     * stripe waits for another zone to take the slot.
     */
    d = (int32_t)(req->zone_gen - zns->ftl_lbas_gen[req_zone]);
    if (d > 0) {
        zns->ftl_lbas_gen[req_zone] = req->zone_gen;
        zns->ftl_lbas[req_zone] = 0;
    }
    if (d >= 0) {
        zns->ftl_lbas[req_zone] += nlb;
    }
    if (zns_ftl_filled(ns, zns, req_zone) &&
        zns->cache.write_cache[wcidx].used) {
        sublat = zns_wc_flush(zns, wcidx, USER_IO, req->stime);
        zns->fin_done[req_zone] = MAX(zns->fin_done[req_zone],
                                      req->stime + sublat);
        maxlat = MAX(maxlat, sublat);
    }
    /*
     * The zone finished before this write reached the FTL thread. Writes
     * admitted before the finish may follow; the next command for another
     * target programs the cache, once, so the pages stay packed.
     */
    if (test_bit(req_zone, zns->ftl_fin)) {
        zns_late_add(zns, req_zone, req->stime);
    }
    return maxlat;
}

/*
 * Run one request against this namespace's zoned backend and return the latency
 * to charge it. The controller's FTL thread calls this once it has picked out
 * the namespace, so one controller can serve namespaces of different modes.
 */
/*
 * The media half of Zone Reset, deferred here by zns_zone_reset_state() so it
 * runs on the thread that owns the mapping table and the plane timelines. One
 * command may reset many zones; they share the planes, so the command ends
 * with the last erase rather than the sum of them.
 */
/*
 * Reset a zone for the reset that starts generation @gen. The number, not
 * +1: a deleted queue may have dropped a reset before this thread ran it.
 */
static uint64_t zns_zone_reset_gen(NvmeNamespace *ns, struct zns_ssd *zns,
                                   uint32_t zone_idx, uint32_t gen,
                                   uint64_t stime)
{
    uint64_t lat;

    lat = zns_zone_reset(zns, zone_idx, ns->zone_size, zns->lbasz, stime);
    if (zns->erase_ready_ns) {
        zns->erase_ready_ns[zone_idx] = stime + lat;
    }
    zns->ftl_gen[zone_idx] = gen;
    zns->ftl_wait_new = true;
    clear_bit(zone_idx, zns->ftl_fin);
    zns->fin_done[zone_idx] = 0;
    zns->ftl_lbas[zone_idx] = 0;
    zns->ftl_lbas_gen[zone_idx] = gen;

    /* the allocator restarts this zone from the first channel and LUN */
    if (zns->active_zone == zone_idx) {
        zns->wp.ch = 0;
        zns->wp.lun = 0;
    }
    return lat;
}

static const NvmeZoneChange *zns_changes(const NvmeZoneChanges *changes)
{
    return changes->nr == 1 ? &changes->one : changes->many;
}

static uint64_t zns_zone_reset_deferred(NvmeNamespace *ns, struct zns_ssd *zns,
                                        NvmeRequest *req)
{
    const NvmeZoneChange *resets = zns_changes(&req->zone_resets);
    uint64_t maxlat = 0;

    for (uint32_t i = 0; i < req->zone_resets.nr; i++) {
        uint64_t lat = zns_zone_reset_gen(ns, zns, resets[i].zone,
                                          resets[i].gen, req->stime);

        maxlat = MAX(maxlat, lat);
    }

    if (ns->ctrl->zns_params.zns_async_reset) {
        return ns->ctrl->zns_params.zns_reset_cmd_ns;
    }
    return maxlat;
}

/* Stage one block and erase it. Wear remains on the physical block. */
static uint64_t zns_stage_block(struct zns_ssd *zns, struct ppa *ppa,
                                uint64_t start)
{
    struct zns_blk *blk = get_blk(zns, ppa);
    struct nand_cmd cmd = { .cmd = NAND_READ, .stime = start };

    for (uint64_t pg = 0; pg < blk->page_wp; pg++) {
        ppa->g.pg = pg;
        cmd.stime += zns_advance_status(zns, ppa, &cmd);
    }
    cmd.cmd = NAND_ERASE;
    ppa->g.pg = 0;
    cmd.stime += zns_advance_status(zns, ppa, &cmd);
    blk->erase_cnt++;
    blk->reads = 0;
    blk->programmed_ns = 0;
    return cmd.stime;
}

static uint64_t zns_restore_block(struct zns_ssd *zns, struct ppa *ppa,
                                  uint64_t start)
{
    struct zns_blk *blk = get_blk(zns, ppa);
    struct nand_cmd cmd = { .cmd = NAND_WRITE, .stime = start };

    if (zns->timing.ecc_retention_sec) {
        blk->programmed_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    }
    for (uint64_t pg = 0; pg < blk->page_wp; pg += blk->nand_type) {
        ppa->g.pg = pg;
        cmd.stime += zns_advance_status(zns, ppa, &cmd);
    }
    return cmd.stime;
}

/* Move the mapping only after every die has staged its source pages. */
static void zns_refresh_zone(struct zns_ssd *zns,
                             const ZnsFinEvent *ev)
{
    uint32_t ch_lo, lun_lo, blk;
    uint64_t start, erased = 0;
    uint32_t zone = ev->zone;

    zns_finish_flush(zns, zone, ev->ns);
    start = MAX(ev->ns, zns->fin_done[zone]);
    zns_zone_span(zns, zone, &ch_lo, &lun_lo, &blk);
    for (uint32_t ch = ch_lo; ch < ch_lo + zns->chnls_per_zone; ch++) {
        for (uint32_t lun = lun_lo; lun < lun_lo + zns->luns_per_zone; lun++) {
            uint64_t pages[1 << PL_BITS];
            uint64_t ready = start;
            struct ppa ppa = { .ppa = 0 };

            for (uint32_t pl = 0; pl < zns->num_plane; pl++) {
                uint64_t done;

                ppa.g.ch = ch;
                ppa.g.fc = lun;
                ppa.g.pl = pl;
                ppa.g.blk = blk;
                ppa.g.pg = 0;
                pages[pl] = get_blk(zns, &ppa)->page_wp;
                if (!pages[pl]) {
                    continue;
                }
                done = zns_stage_block(zns, &ppa, start);
                erased++;
                if (zns->plane_base) {
                    ready = MAX(ready, done);
                    continue;
                }
                done = zns_restore_block(zns, &ppa, done);
                zns->fin_done[zone] = MAX(zns->fin_done[zone], done);
            }
            /* Per-die barrier before reusing a source as a destination. */
            for (uint32_t pl = 0; zns->plane_base && pl < zns->num_plane;
                 pl++) {
                ppa.g.pl = (pl + 1) % zns->num_plane;
                get_blk(zns, &ppa)->page_wp = pages[pl];
                if (pages[pl]) {
                    uint64_t done = zns_restore_block(zns, &ppa, ready);

                    zns->fin_done[zone] = MAX(zns->fin_done[zone], done);
                }
            }
        }
    }
    if (zns->plane_base && erased) {
        /*
         * Map entries use relative planes, including partially filled
         * stripes.
         */
        zns->plane_base[zone] = (zns->plane_base[zone] + 1) % zns->num_plane;
    }
    qatomic_add(&zns->total_erases, erased);
    if (zns_zone_width(zns, zone) != zns->flash_type) {
        qatomic_add(&zns->slc_erases, erased);
    }
}

static int zns_fin_cmp(const void *a, const void *b)
{
    const ZnsFinEvent *x = a;
    const ZnsFinEvent *y = b;

    if (x->ns != y->ns) {
        return x->ns < y->ns ? -1 : 1;
    }
    return x->zone < y->zone ? -1 : x->zone > y->zone;
}

#define ZNS_FIN_WAIT_MAX 64

/* by zone, the newest generation last */
static int zns_fin_zone_cmp(const void *a, const void *b)
{
    const ZnsFinEvent *x = a;
    const ZnsFinEvent *y = b;

    if (x->zone != y->zone) {
        return x->zone < y->zone ? -1 : 1;
    }
    return (int32_t)(x->gen - y->gen) < 0 ? -1 : x->gen != y->gen;
}

/*
 * Take the finish records in the order the zones finished. A record of
 * the generation this thread holds marks the zone finished and programs
 * its cache; the programs hold the planes, so later commands wait for
 * them. A record of a later generation waits for its reset; one of an
 * earlier generation is stale. Only resets a deleted queue dropped leave
 * records waiting for good, so each zone keeps its newest
 * ZNS_FIN_WAIT_MAX of them.
 */
static void zns_finish_drain(NvmeNamespace *ns, struct zns_ssd *zns)
{
    GArray *w = zns->fin_wait;
    guint keep = 0;

    if (qatomic_read(&zns->fin_any)) {
        QEMU_LOCK_GUARD(&zns->fin_lock);

        if (!w->len) {
            /* Hand the empty array back to the pollers without a copy. */
            w = zns->fin_ev;
            zns->fin_ev = zns->fin_wait;
            zns->fin_wait = w;
        } else {
            g_array_append_vals(w, zns->fin_ev->data, zns->fin_ev->len);
            g_array_set_size(zns->fin_ev, 0);
        }
        qatomic_set(&zns->fin_any, 0);
    } else if (!zns->ftl_wait_new || !w->len) {
        return;
    }
    zns->ftl_wait_new = false;
    if (w->len > 1) {
        qsort(w->data, w->len, sizeof(ZnsFinEvent), zns_fin_cmp);
    }
    for (guint i = 0; i < w->len; i++) {
        ZnsFinEvent *ev = &g_array_index(w, ZnsFinEvent, i);
        int32_t d = (int32_t)(ev->gen - zns->ftl_gen[ev->zone]);

        if (d > 0) {
            g_array_index(w, ZnsFinEvent, keep++) = *ev;
        } else if (d == 0 && ev->refresh) {
            zns_refresh_zone(zns, ev);
        } else if (d == 0 && !test_bit(ev->zone, zns->ftl_fin)) {
            set_bit(ev->zone, zns->ftl_fin);
            zns->ftl_fin_ns[ev->zone] = ev->ns;
            if (ev->fill && !zns_ftl_filled(ns, zns, ev->zone)) {
                /* a write of the zone is still to come: let it pack pages */
                zns_late_add(zns, ev->zone, ev->ns);
            } else {
                zns_finish_flush(zns, ev->zone, ev->ns);
            }
        }
    }
    g_array_set_size(w, keep);
    if (keep > ZNS_FIN_WAIT_MAX) {
        guint n = 0;

        qsort(w->data, keep, sizeof(ZnsFinEvent), zns_fin_zone_cmp);
        /* A record expires exactly when the 64th successor shares its zone. */
        for (guint i = 0; i < keep; i++) {
            ZnsFinEvent *ev = &g_array_index(w, ZnsFinEvent, i);

            if (keep - i > ZNS_FIN_WAIT_MAX &&
                ev[ZNS_FIN_WAIT_MAX].zone == ev->zone) {
                continue;
            }
            if (n != i) {
                g_array_index(w, ZnsFinEvent, n) = *ev;
            }
            n++;
        }
        g_array_set_size(w, n);
    }
}

/*
 * Program the caches that writes to finished zones filled, except the one
 * @req itself writes to: the writes of that zone may go on. A read programs
 * nothing, so writes on either side of it still share pages.
 */
static void zns_late_flush(struct zns_ssd *zns, NvmeRequest *req)
{
    GArray *late = zns->ftl_late;
    int64_t skip = -1;
    guint keep = 0;
    uint8_t op = req->cmd.opcode;

    if (!late->len || op == NVME_CMD_READ || op == NVME_CMD_COMPARE ||
        op == NVME_CMD_VERIFY) {
        return;
    }
    if (req->cmd.opcode == NVME_CMD_WRITE ||
        req->cmd.opcode == NVME_CMD_ZONE_APPEND) {
        NvmeNamespace *ns = req->ns;

        skip = ns->zone_size_log2 > 0 ? req->slba >> ns->zone_size_log2 :
               req->slba / ns->zone_size;
    }
    for (guint i = 0; i < late->len; i++) {
        ZnsFinEvent ev = g_array_index(late, ZnsFinEvent, i);

        if (ev.zone == skip) {
            g_array_index(late, ZnsFinEvent, keep++) = ev;
            continue;
        }
        zns_finish_flush(zns, ev.zone, ev.ns);
    }
    g_array_set_size(late, keep);
}

void zns_refresh_service(FemuCtrl *n)
{
    /* Clear before scanning so a concurrent publication requests a new pass. */
    qatomic_xchg(&n->zns_refresh_pending, 0);
    for (int i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (ns->allocated && ns->zns && qatomic_read(&ns->zns->fin_any)) {
            zns_finish_drain(ns, ns->zns);
        }
    }
}

uint64_t zns_ftl_process_req(NvmeNamespace *ns, NvmeRequest *req)
{
    struct zns_ssd *zns = ns->zns;
    uint64_t lat = 0;

    if (!zns) {
        return 0;
    }

    zns_finish_drain(ns, zns);
    zns_late_flush(zns, req);
    if (req->zone_finishes.nr) {
        const NvmeZoneChange *fin = zns_changes(&req->zone_finishes);

        /* a host Finish completes when the programs of its zones end */
        for (uint32_t i = 0; i < req->zone_finishes.nr; i++) {
            uint32_t zone = fin[i].zone;
            uint64_t done = zns->fin_done[zone];

            if (fin[i].gen == zns->ftl_gen[zone] &&
                done > req->stime) {
                lat = MAX(lat, done - req->stime);
            }
        }
        return lat;
    }

    /*
     * A zone the poller has already moved to Empty must be erased even when
     * the command as a whole failed part way through, or the descriptor reads
     * empty while the mapping still points at the old data.
     */
    if (req->zone_resets.nr) {
        lat = zns_zone_reset_deferred(ns, zns, req);
        /* finishes of the generations these resets start */
        zns_finish_drain(ns, zns);
        return lat;
    }

    if (req->status != NVME_SUCCESS && !nvme_req_media_checked(req)) {
        return 0;
    }

    switch (req->cmd.opcode) {
    case NVME_CMD_ZONE_APPEND:
        /* fall through: an append is a write once the zone has placed it */
    case NVME_CMD_WRITE:
        lat = zns_write(zns, req);
        break;
    case NVME_CMD_READ:
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY:
        lat = zns_read(ns, req);
        break;
    case NVME_CMD_DSM:
        lat = 0;
        break;
    default:
        ;
    }

    return lat;
}
