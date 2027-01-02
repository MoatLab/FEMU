/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Pure Tier-2 ZNS storage model engine (zftl_engine_* / zftl_submit).
 * Shares zns-math.h and nand-media.c with QEMU's ZNS mode with zero QEMU
 * frontend or BQL dependencies.
 */

#include "qemu/osdep.h"
#include "../inc/femu-model.h"
#include "../nand/nand.h"
#include "../nand/nand-media.h"
#include "zns-math.h"
#include "zns-timing.h"

#define ZENG_LOGICAL_PG  4096ULL
#define ZENG_PHYS_PG     16384ULL
#define ZENG_SPP         (ZENG_PHYS_PG / ZENG_LOGICAL_PG)
#define ZENG_NUM_WC      3
#define ZENG_SRAM_WR_NS  1000ULL

/*
 * Block ownership is constant until reset. Each dimension fits in a
 * byte and zero in slot denotes an unmapped logical page.
 */
typedef struct ZengPpa {
    uint32_t pg;
    uint8_t  ch;
    uint8_t  lun;
    uint8_t  pl;
    uint8_t  slot;  /* subpage + 1 */
} ZengPpa;

typedef struct ZengWriteCache {
    uint64_t  zone_idx;
    uint64_t  cap;
    uint64_t  used;
    uint64_t  top;
    uint64_t *lpns;
} ZengWriteCache;

struct FemuZnsEngine {
    FemuZnsConfig  cfg;
    NandMedia      media;
    uint64_t       size_bytes;
    uint64_t       zone_lbas;
    uint64_t       zone_cap_lbas;
    uint32_t       num_zones;
    uint32_t       num_blk;
    uint32_t       groups;
    uint64_t       num_page;
    uint64_t       l2p_sz;
    ZengPpa       *maptbl;
    uint64_t      *linear_pages;
    uint64_t      *explicit_end;
    uint64_t       pages_per_zone;
    uint64_t      *ch_avail;
    uint64_t      *lun_avail;
    uint64_t      *pl_avail;
    uint32_t      *blk_wp;
    uint32_t      *blk_erases;
    uint64_t      *zone_wp_lba;
    uint64_t      *zone_wp_slot;
    uint32_t      *zone_wp_plane;
    uint64_t      *zone_ftl_lbas;
    uint32_t      *zone_pblk;
    uint8_t       *plane_base;
    bool          *bound;
    uint64_t      *erase_ready;
    NandLoc       *erase_locs;
    uint64_t       padding_bytes;
    uint64_t       blocks_erased;
    uint32_t      *pblk_erases;
    uint8_t       *pblk_in_use;
    uint64_t       read_ops;
    uint64_t       write_ops;
    uint64_t       reset_ops;
    uint64_t       async_resets;
    uint64_t       wear_remaps;
    char           physical_digest[65];
    uint64_t       read_pages;
    uint64_t       mapped_read_pages;
    bool          *failed;
    uint64_t       page_overruns;
    ZengWriteCache *wc;
};

static uint64_t *zeng_ch_avail(void *opaque, uint32_t ch)
{
    FemuZnsEngine *e = opaque;

    return &e->ch_avail[ch];
}

static uint64_t *zeng_lun_avail(void *opaque, const NandLoc *loc)
{
    FemuZnsEngine *e = opaque;

    return &e->lun_avail[loc->ch * e->cfg.num_lun + loc->lun];
}

static uint64_t *zeng_plane_avail(void *opaque, const NandLoc *loc)
{
    FemuZnsEngine *e = opaque;
    size_t idx = ((size_t)loc->ch * e->cfg.num_lun + loc->lun) *
                 e->cfg.num_plane + loc->pl;

    return &e->pl_avail[idx];
}

static const NandTimelineOps zeng_timeline_ops = {
    .ch_avail = zeng_ch_avail,
    .lun_avail = zeng_lun_avail,
    .plane_avail = zeng_plane_avail,
};

static uint32_t *zeng_blk_wp_ptr(FemuZnsEngine *e, uint32_t ch, uint32_t lun,
                                 uint32_t pl, uint32_t blk)
{
    size_t idx = (((size_t)ch * e->cfg.num_lun + lun) * e->cfg.num_plane +
                  pl) * e->num_blk + blk;

    return &e->blk_wp[idx];
}

void femu_zns_config_default(FemuZnsConfig *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->devsz_mb = 256;
    cfg->lba_bytes = 512;
    cfg->zone_size_bytes = 0;
    cfg->zone_cap_bytes = 0;
    cfg->num_ch = 2;
    cfg->num_lun = 4;
    cfg->num_plane = 2;
    cfg->num_blk = 32;
    cfg->flash_type = QLC;
    /* Resolve default times after the caller selects the flash type. */
    cfg->blk_er_lat_ns = QLC_BLOCK_ERASE_LATENCY_NS;
}

FemuZnsEngine *zftl_engine_create(const FemuZnsConfig *cfg, char **err_out)
{
    FemuZnsConfig def;
    const FemuZnsConfig *c = cfg;
    FemuZnsEngine *e;
    NandMediaConfig mcfg;
    uint32_t num_blk;
    uint64_t num_page;
    uint64_t size_bytes;
    uint64_t zone_bytes;
    uint64_t cap_bytes;
    uint64_t wc_max;
    uint32_t channels, luns, groups;
    uint64_t physical_zone;

    if (!c) {
        femu_zns_config_default(&def);
        c = &def;
    }
    if ((c->lba_bytes != 512 && c->lba_bytes != 4096) ||
        !c->num_ch || !c->num_lun || !c->num_plane || !c->devsz_mb ||
        c->devsz_mb > (UINT64_MAX >> 20)) {
        if (err_out) {
            *err_out = strdup("invalid ZNS geometry");
        }
        return NULL;
    }
    if ((c->rotate_planes && c->num_plane < 2) ||
        (c->reset_cmd_ns && !c->async_reset) || c->tsusp_ns < 0 ||
        c->pg_rd_lat_ns < 0 || c->pg_wr_lat_ns < 0 || c->blk_er_lat_ns < 0 ||
        c->cmd_addr_lat_ns < 0 || c->pg_xfer_lat_ns < 0 ||
        c->status_lat_ns < 0) {
        if (err_out) {
            *err_out = strdup("invalid ZNS rotation, reset or timing settings");
        }
        return NULL;
    }
    if (c->flash_type != 0 &&
        (c->flash_type < SLC || c->flash_type > QLC ||
         c->flash_type >= NAND_MEDIA_MAX_FLASH)) {
        if (err_out) {
            *err_out = strdup("invalid ZNS flash_type (must be SLC..QLC)");
        }
        return NULL;
    }
    num_blk = c->num_blk ? c->num_blk : 32;
    size_bytes = c->devsz_mb << 20;
    num_page = size_bytes / ZENG_PHYS_PG /
               ((uint64_t)c->num_ch * c->num_lun * num_blk);
    channels = c->chnls_per_zone ? c->chnls_per_zone : c->num_ch;
    luns = c->luns_per_zone ? c->luns_per_zone : c->num_lun;
    if (!num_page || num_page > UINT32_MAX || c->num_ch % channels ||
        c->num_lun % luns || size_bytes / ZENG_LOGICAL_PG >
        SIZE_MAX / sizeof(ZengPpa)) {
        if (err_out) {
            *err_out = strdup("invalid ZNS block or zone stripe geometry");
        }
        return NULL;
    }
    groups = (c->num_ch / channels) * (c->num_lun / luns);
    uint64_t stripe = (uint64_t)channels * luns * c->num_plane * ZENG_PHYS_PG;

    if (num_page > UINT64_MAX / stripe) {
        if (err_out) {
            *err_out = strdup("ZNS physical zone size overflows");
        }
        return NULL;
    }
    physical_zone = stripe * num_page;
    zone_bytes = c->zone_size_bytes ? c->zone_size_bytes : physical_zone;
    cap_bytes = c->zone_cap_bytes ? c->zone_cap_bytes : zone_bytes;
    /* A reset must never erase another zone's blocks or logical page. */
    if (zone_bytes % ZENG_LOGICAL_PG || cap_bytes % c->lba_bytes ||
        size_bytes < zone_bytes || cap_bytes > zone_bytes ||
        cap_bytes > physical_zone ||
        size_bytes / zone_bytes > groups * num_blk ||
        c->num_wc > size_bytes / zone_bytes) {
        if (err_out) {
            *err_out = strdup("invalid ZNS size, capacity or "
                              "write cache count");
        }
        return NULL;
    }

    e = calloc(1, sizeof(*e));
    if (!e) {
        return NULL;
    }
    e->cfg = *c;
    e->groups = groups;
    e->cfg.chnls_per_zone = channels;
    e->cfg.luns_per_zone = luns;
    e->cfg.num_wc = c->num_wc ? c->num_wc : ZENG_NUM_WC;
    e->cfg.num_blk = (uint8_t)num_blk;
    e->cfg.zone_size_bytes = zone_bytes;
    e->cfg.zone_cap_bytes = cap_bytes;
    if (!e->cfg.flash_type) {
        e->cfg.flash_type = QLC;
    }
    if (!e->cfg.pg_rd_lat_ns) {
        e->cfg.pg_rd_lat_ns = e->cfg.flash_type == SLC ? 4000 :
                              e->cfg.flash_type == TLC ? 32000 : 85000;
    }
    if (!e->cfg.pg_wr_lat_ns) {
        e->cfg.pg_wr_lat_ns = e->cfg.flash_type == SLC ? 75000 :
                              e->cfg.flash_type == TLC ? 937500 : 12196000;
    }
    if (!e->cfg.blk_er_lat_ns) {
        e->cfg.blk_er_lat_ns = QLC_BLOCK_ERASE_LATENCY_NS;
    }

    e->size_bytes = size_bytes;
    e->zone_lbas = zone_bytes / c->lba_bytes;
    e->zone_cap_lbas = cap_bytes / c->lba_bytes;
    e->num_zones = (uint32_t)(e->size_bytes / zone_bytes);
    e->num_blk = num_blk;
    e->num_page = num_page;
    e->l2p_sz = e->size_bytes / ZENG_LOGICAL_PG;

    e->pages_per_zone = zone_bytes / ZENG_LOGICAL_PG;
    e->linear_pages = calloc(e->num_zones, sizeof(*e->linear_pages));
    e->explicit_end = calloc(e->num_zones, sizeof(*e->explicit_end));
    e->maptbl = calloc((size_t)e->l2p_sz, sizeof(ZengPpa));
    e->ch_avail = calloc(c->num_ch, sizeof(uint64_t));
    e->lun_avail = calloc((size_t)c->num_ch * c->num_lun, sizeof(uint64_t));
    e->pl_avail = calloc((size_t)c->num_ch * c->num_lun * c->num_plane,
                         sizeof(uint64_t));
    e->blk_wp = calloc((size_t)c->num_ch * c->num_lun * c->num_plane *
                       e->num_blk, sizeof(uint32_t));
    e->blk_erases = calloc((size_t)c->num_ch * c->num_lun * c->num_plane *
                           e->num_blk, sizeof(uint32_t));
    e->zone_wp_lba = calloc(e->num_zones, sizeof(uint64_t));
    e->zone_wp_slot = calloc(e->num_zones, sizeof(uint64_t));
    e->zone_wp_plane = calloc(e->num_zones, sizeof(uint32_t));
    e->zone_ftl_lbas = calloc(e->num_zones, sizeof(uint64_t));
    e->zone_pblk = calloc(e->num_zones, sizeof(uint32_t));
    e->plane_base = calloc(e->num_zones, sizeof(*e->plane_base));
    e->failed = calloc(e->num_zones, sizeof(*e->failed));
    e->bound = calloc(e->num_zones, sizeof(*e->bound));
    e->erase_ready = calloc(groups * num_blk, sizeof(*e->erase_ready));
    e->erase_locs = calloc(c->num_plane, sizeof(*e->erase_locs));
    e->wc = calloc(e->cfg.num_wc, sizeof(*e->wc));
    e->pblk_erases = calloc(groups * e->num_blk, sizeof(uint32_t));
    e->pblk_in_use = calloc(groups * e->num_blk, sizeof(uint8_t));
    if (!e->linear_pages || !e->explicit_end || !e->maptbl || !e->ch_avail ||
        !e->lun_avail || !e->pl_avail ||
        !e->blk_wp || !e->blk_erases || !e->zone_wp_lba ||
        !e->zone_wp_slot || !e->zone_wp_plane || !e->zone_ftl_lbas ||
        !e->plane_base || !e->bound || !e->failed || !e->erase_ready ||
        !e->erase_locs ||
        !e->wc || !e->zone_pblk || !e->pblk_erases || !e->pblk_in_use) {
        zftl_engine_destroy(e);
        return NULL;
    }
    for (uint32_t z = 0; z < e->num_zones; z++) {
        e->zone_wp_lba[z] = (uint64_t)z * e->zone_lbas;
        e->bound[z] = !c->wear_level;
        e->zone_pblk[z] = c->wear_level ? UINT32_MAX : z / groups;
        e->pblk_in_use[z] = e->bound[z];
    }
    {
        g_autofree gchar *desc = g_strdup_printf(
            "schema=2:mode=znssd:size_mb=%" PRIu64 ":lba=%u:zsz=%" PRIu64
            ":zcap=%" PRIu64 ":geo=%u:%u:%u:%u:ft=%u:lat=%" PRId64 ":%"
            PRId64 ":%" PRId64 ":async=%d:%" PRIu64 ":wl=%d"
            ":bus=%" PRId64 ":%" PRId64 ":%" PRId64 ":types=%d:lun=%d"
            ":stripe=%u:%u:%d:wc=%u:cross_read=%d"
            ":fill=%d:rotate=%d:align=%d:suspend=%d:%" PRId64,
            e->cfg.devsz_mb, e->cfg.lba_bytes, e->cfg.zone_size_bytes,
            e->cfg.zone_cap_bytes, e->cfg.num_ch, e->cfg.num_lun,
            e->cfg.num_plane, e->cfg.num_blk, e->cfg.flash_type,
            e->cfg.pg_rd_lat_ns, e->cfg.pg_wr_lat_ns, e->cfg.blk_er_lat_ns,
            e->cfg.async_reset ? 1 : 0, e->cfg.reset_cmd_ns,
            e->cfg.wear_level, e->cfg.cmd_addr_lat_ns, e->cfg.pg_xfer_lat_ns,
            e->cfg.status_lat_ns, e->cfg.page_types, e->cfg.lun_contention,
            channels, luns, e->cfg.zone_order_lun, e->cfg.num_wc,
            e->cfg.cross_zone_read, c->reset_by_fill, c->rotate_planes,
            c->wl_align, c->pe_suspend, c->tsusp_ns);
        g_autofree gchar *hex = g_compute_checksum_for_string(
            G_CHECKSUM_SHA256, desc, -1);

        snprintf(e->physical_digest, sizeof(e->physical_digest), "%s",
                 hex ? hex : "");
    }

    wc_max = zns_math_zone_wc_cap(ZENG_PHYS_PG, ZENG_LOGICAL_PG,
                                  e->cfg.flash_type, c->num_plane, channels,
                                  luns);
    for (uint32_t i = 0; i < e->cfg.num_wc; i++) {
        e->wc[i].zone_idx = ~(0ULL);
        e->wc[i].cap = wc_max;
        e->wc[i].lpns = calloc((size_t)wc_max, sizeof(uint64_t));
        if (!e->wc[i].lpns) {
            zftl_engine_destroy(e);
            return NULL;
        }
    }

    memset(&mcfg, 0, sizeof(mcfg));
    mcfg.nchs = c->num_ch;
    mcfg.luns_per_ch = c->num_lun;
    mcfg.planes_per_lun = c->num_plane;
    mcfg.flash_row = e->cfg.flash_type;
    mcfg.secs_per_page = ZENG_SPP;
    for (int p = 0; p < NAND_MEDIA_MAX_PGTYPE; p++) {
        mcfg.timing.rd_table_ns[e->cfg.flash_type][p] = e->cfg.pg_rd_lat_ns;
        mcfg.timing.wr_table_ns[e->cfg.flash_type][p] = e->cfg.pg_wr_lat_ns;
    }
    if (e->cfg.page_types) {
        zns_read_page_types(&mcfg, e->cfg.flash_type, e->cfg.pg_rd_lat_ns);
    }
    mcfg.timing.er_table_ns[e->cfg.flash_type] = e->cfg.blk_er_lat_ns;
    mcfg.timing.cmd_addr_ns = e->cfg.cmd_addr_lat_ns;
    mcfg.timing.page_xfer_ns = e->cfg.pg_xfer_lat_ns;
    mcfg.timing.status_ns = e->cfg.status_lat_ns;
    mcfg.policy.pe_suspend = c->pe_suspend;
    mcfg.policy.page_deps = c->pe_suspend;
    mcfg.timing.tsusp_ns = c->tsusp_ns;
    mcfg.policy.use_flat_timing = false;
    mcfg.policy.array_contend = e->cfg.lun_contention ?
        NAND_CONTEND_LUN_AND_PLANE : NAND_CONTEND_PLANE_ONLY;
    mcfg.policy.channel_mode = (mcfg.timing.cmd_addr_ns ||
                                mcfg.timing.page_xfer_ns ||
                                mcfg.timing.status_ns) ?
                               NAND_CH_STAGED : NAND_CH_OFF;
    mcfg.timeline = &zeng_timeline_ops;
    mcfg.timeline_opaque = e;
    if (nand_media_try_init(&e->media, &mcfg) != 0) {
        zftl_engine_destroy(e);
        return NULL;
    }
    return e;
}

/* Resolved geometry, including the default zone size and capacity. */
const FemuZnsConfig *zftl_engine_config(const FemuZnsEngine *eng)
{
    return &eng->cfg;
}

void zftl_engine_destroy(FemuZnsEngine *eng)
{
    if (!eng) {
        return;
    }
    nand_media_destroy(&eng->media);
    for (uint32_t i = 0; eng->wc && i < eng->cfg.num_wc; i++) {
        free(eng->wc[i].lpns);
    }
    free(eng->wc);
    free(eng->explicit_end);
    free(eng->linear_pages);
    free(eng->maptbl);
    free(eng->ch_avail);
    free(eng->lun_avail);
    free(eng->pl_avail);
    free(eng->blk_wp);
    free(eng->blk_erases);
    free(eng->zone_wp_lba);
    free(eng->zone_wp_slot);
    free(eng->zone_wp_plane);
    free(eng->zone_ftl_lbas);
    free(eng->plane_base);
    free(eng->failed);
    free(eng->bound);
    free(eng->erase_ready);
    free(eng->erase_locs);
    free(eng->zone_pblk);
    free(eng->pblk_erases);
    free(eng->pblk_in_use);
    free(eng);
}

static uint64_t zeng_media_op(FemuZnsEngine *e, uint32_t ch, uint32_t lun,
                              uint32_t pl, uint32_t blk, uint32_t pg,
                              NandMediaOp op, uint32_t xfer_pages,
                              uint64_t stime)
{
    NandLoc loc;

    memset(&loc, 0, sizeof(loc));
    loc.ch = ch;
    loc.lun = lun;
    loc.pl = pl;
    loc.blk = blk;
    loc.pg = pg;
    loc.flash_type = e->cfg.flash_type;
    if (op == NAND_MEDIA_PROGRAM) {
        zns_program_span(&loc, xfer_pages, ZENG_SPP);
    }
    loc.page_type = (e->cfg.page_types && op == NAND_MEDIA_READ) ?
                    (uint8_t)(pg % e->cfg.flash_type) : 0;
    return nand_media_op(&e->media, &loc, op, stime).latency_ns;
}

/*
 * A group has at most 255 units. Prefer ready blocks, then the shortest
 * wait, lowest maximum plane wear and finally the lowest block number.
 */
static uint64_t zeng_bind(FemuZnsEngine *e, uint32_t zone, uint64_t now)
{
    uint32_t group = zone % e->groups;
    uint32_t best = UINT32_MAX;
    uint64_t earliest = UINT64_MAX;

    if (e->bound[zone]) {
        return e->erase_ready[e->zone_pblk[zone] * e->groups + group];
    }
    for (uint32_t u = group; u < e->num_blk * e->groups; u += e->groups) {
        uint64_t ready = MAX(now, e->erase_ready[u]);

        if (!e->pblk_in_use[u] &&
            (best == UINT32_MAX || ready < earliest ||
             (ready == earliest && e->pblk_erases[u] < e->pblk_erases[best]))) {
            best = u;
            earliest = ready;
        }
    }
    /* Creation limits each group's zone count to its number of units. */
    g_assert(best != UINT32_MAX);
    if (e->zone_pblk[zone] != UINT32_MAX &&
        e->zone_pblk[zone] != best / e->groups) {
        e->wear_remaps++;
    }
    e->zone_pblk[zone] = best / e->groups;
    e->pblk_in_use[best] = 1;
    e->bound[zone] = true;
    return earliest;
}

/*
 * Complete stripes have a deterministic mapping. Keep just their length
 * until a partial eviction interrupts the sequence. Sequential zone writes
 * can revisit only the final logical page (a split 4 KiB write). Move that
 * page into the explicit suffix if the cache programs it a second time.
 */
static void zeng_map_explicit(FemuZnsEngine *e, uint32_t zone, uint64_t lpn,
                              ZengPpa ppa)
{
    uint64_t offset = lpn - zone * e->pages_per_zone;

    if (offset < e->linear_pages[zone]) {
        g_assert(offset + 1 == e->linear_pages[zone]);
        e->linear_pages[zone] = offset;
    }
    e->explicit_end[zone] = MAX(offset + 1, e->explicit_end[zone]);
    e->maptbl[lpn] = ppa;
}

static ZengPpa zeng_lookup(FemuZnsEngine *e, uint32_t zone, uint64_t lpn)
{
    uint64_t offset = lpn - zone * e->pages_per_zone;
    uint64_t page = offset / ZENG_SPP;
    uint64_t program = page / e->cfg.flash_type;
    uint64_t slot = program / e->cfg.num_plane;
    uint64_t dies = (uint64_t)e->cfg.chnls_per_zone * e->cfg.luns_per_zone;
    uint32_t ch, lun, blk;

    if (offset >= e->linear_pages[zone]) {
        return offset < e->explicit_end[zone] ? e->maptbl[lpn] :
                                               (ZengPpa) { 0 };
    }
    zns_math_zone_die(zone, slot, e->cfg.num_ch, e->cfg.num_lun,
                      e->cfg.chnls_per_zone, e->cfg.luns_per_zone,
                      e->cfg.zone_order_lun, &ch, &lun, &blk);
    return (ZengPpa) {
        .ch = ch, .lun = lun,
        .pl = zns_math_plane_phys(program % e->cfg.num_plane,
                                  e->plane_base[zone], e->cfg.num_plane),
        .pg = (slot / dies) * e->cfg.flash_type + page % e->cfg.flash_type,
        .slot = offset % ZENG_SPP + 1,
    };
}

static uint64_t zeng_wc_flush(FemuZnsEngine *e, int wcidx, uint64_t stime)
{
    ZengWriteCache *wc = &e->wc[wcidx];
    uint32_t zone_idx = (uint32_t)wc->zone_idx;
    uint32_t start_pl = e->zone_wp_plane[zone_idx];
    uint64_t dies = (uint64_t)e->cfg.chnls_per_zone * e->cfg.luns_per_zone;
    uint64_t stall = 0;
    uint64_t maxlat = 0;
    uint64_t i = 0;
    uint64_t prefix = e->linear_pages[zone_idx];
    uint64_t base = zone_idx * e->pages_per_zone;
    /*
     * A full cache covers one wordline on every plane of every die.
     * Leave short final wordlines and all irregular layouts explicit.
     */
    bool linear = !e->explicit_end[zone_idx] && wc->used == wc->cap &&
                  wc->lpns[0] == base + prefix &&
                  !start_pl && e->zone_wp_slot[zone_idx] % dies == 0 &&
                  e->zone_wp_slot[zone_idx] / dies == prefix / wc->cap &&
                  e->zone_wp_slot[zone_idx] / dies <
                  e->num_page / e->cfg.flash_type;
    uint64_t ready = zeng_bind(e, zone_idx, stime);
    uint64_t start = MAX(ready, stime);

    while (i < wc->used) {
        uint64_t i0 = i;
        uint32_t p;

        for (p = start_pl; p < e->cfg.num_plane; p++) {
            uint32_t ch, lun, blk;
            uint32_t pl = zns_math_plane_phys(p, e->plane_base[zone_idx],
                                               e->cfg.num_plane);
            uint32_t *wp_ptr;
            uint32_t last_pg = 0;
            uint32_t programmed = 0;

            if (i >= wc->used) {
                break;
            }
            zns_math_zone_die(zone_idx, e->zone_wp_slot[zone_idx],
                              e->cfg.num_ch, e->cfg.num_lun,
                              e->cfg.chnls_per_zone, e->cfg.luns_per_zone,
                              e->cfg.zone_order_lun, &ch, &lun, &blk);
            blk = e->zone_pblk[zone_idx];
            wp_ptr = zeng_blk_wp_ptr(e, ch, lun, pl, blk);
            for (uint8_t j = 0; j < e->cfg.flash_type && i < wc->used; j++) {
                if (*wp_ptr >= e->num_page) {
                    break;
                }
                programmed++;
                last_pg = *wp_ptr;
                (*wp_ptr)++;
                if (!linear) {
                    for (uint8_t sp = 0; sp < ZENG_SPP && i + sp < wc->used;
                         sp++) {
                        zeng_map_explicit(e, zone_idx, wc->lpns[i + sp],
                                          (ZengPpa) {
                            .ch = ch, .lun = lun, .pl = pl,
                            .pg = last_pg, .slot = sp + 1,
                        });
                    }
                }
                e->padding_bytes += zns_math_subpage_pad_bytes(
                    MIN(wc->used - i, ZENG_SPP), ZENG_SPP, ZENG_LOGICAL_PG);
                i += ZENG_SPP;
            }
            if (programmed) {
                uint64_t sub;

                if (e->cfg.wl_align) {
                    uint32_t pad = MIN(e->cfg.flash_type - programmed,
                                       e->num_page - *wp_ptr);

                    *wp_ptr += pad;
                    programmed += pad;
                    e->padding_bytes += pad * ZENG_PHYS_PG;
                }
                sub = start - stime +
                      zeng_media_op(e, ch, lun, pl, blk, *wp_ptr - programmed,
                                    NAND_MEDIA_PROGRAM, programmed, start);
                if (sub > maxlat) {
                    maxlat = sub;
                }
            }
        }
        if (p == e->cfg.num_plane) {
            e->zone_wp_slot[zone_idx]++;
            start_pl = 0;
        } else {
            start_pl = p;
        }
        stall = (i == i0) ? stall + 1 : 0;
        if (stall > dies) {
            /* Match controller overruns after repeated partial evictions. */
            e->failed[zone_idx] = true;
            if (linear) {
                e->linear_pages[zone_idx] += i;
                linear = false;
            }
            e->page_overruns += (wc->used - i + ZENG_SPP - 1) / ZENG_SPP;
            for (; i < wc->used; i++) {
                zeng_map_explicit(e, zone_idx, wc->lpns[i], (ZengPpa) { 0 });
            }
        }
    }
    if (linear) {
        e->linear_pages[zone_idx] += wc->used;
    }
    e->zone_wp_plane[zone_idx] = start_pl;
    wc->used = 0;
    return maxlat;
}

static uint64_t zeng_erase_lun(FemuZnsEngine *e, uint32_t ch, uint32_t lun,
                               uint32_t blk, uint32_t unit, uint64_t stime)
{
    uint64_t maxlat = 0;
    int n = 0;

    for (uint32_t pl = 0; pl < e->cfg.num_plane; pl++) {
        uint32_t *wp = zeng_blk_wp_ptr(e, ch, lun, pl, blk);
        uint32_t *wear = &e->blk_erases[wp - e->blk_wp];

        if (e->cfg.reset_by_fill && !*wp) {
            continue;
        }
        e->erase_locs[n++] = (NandLoc) {
            .ch = ch, .lun = lun, .pl = pl, .blk = blk,
            .flash_type = e->cfg.flash_type, .pe_cycles = *wear,
        };
        if (!e->cfg.lun_contention) {
            uint64_t lat = nand_media_op(&e->media, &e->erase_locs[n - 1],
                                         NAND_MEDIA_ERASE, stime).latency_ns;

            maxlat = MAX(maxlat, lat);
        }
        *wp = 0;
        (*wear)++;
        e->pblk_erases[unit] = MAX(e->pblk_erases[unit], *wear);
    }
    e->blocks_erased += n;
    if (n && e->cfg.lun_contention) {
        return nand_media_multiplane(&e->media, e->erase_locs, n,
                                     NAND_MEDIA_ERASE, stime).latency_ns;
    }
    return maxlat;
}

static uint64_t zeng_reset_one_zone(FemuZnsEngine *e, uint32_t zone_idx,
                                    uint64_t stime)
{
    uint64_t zslba = (uint64_t)zone_idx * e->zone_lbas;
    uint32_t ch_lo, lun_lo, blk;
    uint64_t maxlat = 0;

    /* Match the controller: an empty zone needs no media operation. */
    if (e->zone_wp_lba[zone_idx] == zslba) {
        return 0;
    }
    for (uint32_t i = 0; i < e->cfg.num_wc; i++) {
        if (e->wc[i].zone_idx == zone_idx) {
            e->wc[i].used = 0;
            e->wc[i].zone_idx = ~(0ULL);
        }
    }
    /*
     * The next explicit suffix is populated in logical order. Stale
     * entries beyond its end stay unreachable, even on an empty read.
     */
    e->failed[zone_idx] = false;
    e->linear_pages[zone_idx] = 0;
    e->explicit_end[zone_idx] = 0;

    if (e->bound[zone_idx]) {
        uint32_t group = zone_idx % e->groups;
        uint32_t unit = e->zone_pblk[zone_idx] * e->groups + group;

        zns_math_zone_span(zone_idx, e->cfg.num_ch, e->cfg.num_lun,
                           e->cfg.chnls_per_zone, e->cfg.luns_per_zone,
                           &ch_lo, &lun_lo, &blk);
        blk = e->zone_pblk[zone_idx];
        for (uint32_t ch = ch_lo; ch < ch_lo + e->cfg.chnls_per_zone; ch++) {
            for (uint32_t lun = lun_lo; lun < lun_lo + e->cfg.luns_per_zone;
                 lun++) {
                uint64_t lat = zeng_erase_lun(e, ch, lun, blk, unit, stime);

                maxlat = MAX(maxlat, lat);
            }
        }
        e->erase_ready[unit] = MAX(e->erase_ready[unit], stime + maxlat);
        if (e->cfg.wear_level) {
            e->pblk_in_use[unit] = 0;
            e->bound[zone_idx] = false;
        }
    }
    if (e->cfg.rotate_planes) {
        e->plane_base[zone_idx] =
            (e->plane_base[zone_idx] + 1) % e->cfg.num_plane;
    }
    e->zone_wp_lba[zone_idx] = zslba;
    e->zone_wp_slot[zone_idx] = 0;
    e->zone_wp_plane[zone_idx] = 0;
    e->zone_ftl_lbas[zone_idx] = 0;
    e->reset_ops++;
    if (e->cfg.async_reset) {
        e->async_resets++;
        return e->cfg.reset_cmd_ns;
    }
    return maxlat;
}

ZftlResult zftl_submit(FemuZnsEngine *eng, const FemuIssue *issue,
                       const ZftlIo *io)
{
    ZftlResult res;
    uint64_t secs_per_pg;
    uint64_t maxlat = 0;

    memset(&res, 0, sizeof(res));
    if (!eng || !issue || !io) {
        res.status = FEMU_MODEL_ERR_INVALID;
        return res;
    }
    secs_per_pg = ZENG_LOGICAL_PG / eng->cfg.lba_bytes;

    if (io->op == ZFTL_OP_RESET_ALL) {
        for (uint32_t z = 0; z < eng->num_zones; z++) {
            uint64_t l = zeng_reset_one_zone(eng, z, issue->arrival_ns);

            if (l > maxlat) {
                maxlat = l;
            }
        }
        res.latency_ns = maxlat;
        res.completion_ns = issue->arrival_ns + maxlat;
        return res;
    }

    uint64_t zidx = io->slba / eng->zone_lbas;
    if (zidx >= eng->num_zones) {
        res.status = FEMU_MODEL_ERR_LBA_RANGE;
        res.completion_ns = issue->arrival_ns;
        return res;
    }
    uint32_t zone_idx = (uint32_t)zidx;

    if ((io->op == ZFTL_OP_RESET_ZONE || io->op == ZFTL_OP_APPEND) &&
        io->slba % eng->zone_lbas) {
        res.status = FEMU_MODEL_ERR_INVALID;
        res.completion_ns = issue->arrival_ns;
        return res;
    }
    if (io->op == ZFTL_OP_RESET_ZONE) {
        maxlat = zeng_reset_one_zone(eng, zone_idx, issue->arrival_ns);
        res.latency_ns = maxlat;
        res.completion_ns = issue->arrival_ns + maxlat;
        return res;
    }

    if (!io->nlb || (io->op != ZFTL_OP_READ && io->op != ZFTL_OP_WRITE &&
                     io->op != ZFTL_OP_APPEND)) {
        res.status = FEMU_MODEL_ERR_INVALID;
        res.completion_ns = issue->arrival_ns;
        return res;
    }

    if (io->op == ZFTL_OP_READ) {
        /* The namespace exposes only complete zones. */
        uint64_t limit = (eng->cfg.cross_zone_read ? eng->num_zones :
                          zidx + 1) * eng->zone_lbas;
        uint64_t start_lpn;
        uint64_t end_lpn;

        if (io->nlb > limit - io->slba) {
            res.status = FEMU_MODEL_ERR_LBA_RANGE;
            res.completion_ns = issue->arrival_ns;
            return res;
        }
        start_lpn = io->slba / secs_per_pg;
        end_lpn = (io->slba + io->nlb - 1) / secs_per_pg;

        uint64_t mapped = 0;

        eng->read_ops++;
        eng->read_pages += end_lpn - start_lpn + 1;
        for (uint64_t lpn = start_lpn; lpn <= end_lpn && lpn < eng->l2p_sz;
             lpn++) {
            uint32_t zone = lpn / eng->pages_per_zone;
            ZengPpa p = zeng_lookup(eng, zone, lpn);

            if (!p.slot) {
                continue;
            }
            mapped++;
            uint64_t sub = zeng_media_op(eng, p.ch, p.lun, p.pl,
                                         eng->zone_pblk[zone], p.pg,
                                         NAND_MEDIA_READ, 1, issue->arrival_ns);
            if (sub > maxlat) {
                maxlat = sub;
            }
        }
        eng->mapped_read_pages += mapped;
    } else if (io->op == ZFTL_OP_WRITE || io->op == ZFTL_OP_APPEND) {
        uint64_t zbase = (uint64_t)zone_idx * eng->zone_lbas;
        uint64_t slba = io->op == ZFTL_OP_APPEND ?
                        eng->zone_wp_lba[zone_idx] : io->slba;
        uint64_t start_lpn;
        uint64_t end_lpn;
        uint64_t sublat = 0;
        int wcidx = -1;

        if (eng->failed[zone_idx]) {
            goto done;
        }
        if (slba != eng->zone_wp_lba[zone_idx] ||
            io->nlb > eng->zone_cap_lbas ||
            (slba - zbase) > eng->zone_cap_lbas - io->nlb) {
            res.status = FEMU_MODEL_ERR_LBA_RANGE;
            res.completion_ns = issue->arrival_ns;
            return res;
        }
        eng->write_ops++;
        res.appended_slba = slba;
        eng->zone_wp_lba[zone_idx] += io->nlb;
        start_lpn = slba / secs_per_pg;
        end_lpn = (slba + io->nlb - 1) / secs_per_pg;

        for (uint32_t i = 0; i < eng->cfg.num_wc; i++) {
            if (eng->wc[i].zone_idx == zone_idx) {
                wcidx = i;
                break;
            }
        }
        if (wcidx < 0) {
            uint64_t t_used = 0;

            for (uint32_t i = 0; i < eng->cfg.num_wc; i++) {
                if (eng->wc[i].used == 0) {
                    wcidx = i;
                    t_used = 0;
                    break;
                }
                if (wcidx < 0 || eng->wc[i].used > t_used) {
                    wcidx = i;
                    t_used = eng->wc[i].used;
                }
            }
            if (t_used > 0) {
                /*
                 * An overrun belongs to the evicted zone. This append
                 * still owns its new cache and its advanced write pointer.
                 */
                maxlat = zeng_wc_flush(eng, wcidx, issue->arrival_ns);
            }
            eng->wc[wcidx].zone_idx = zone_idx;
        }

        for (uint64_t lpn = start_lpn; lpn <= end_lpn; lpn++) {
            ZengWriteCache *wc = &eng->wc[wcidx];
            bool dup = false;

            if (wc->used && lpn <= wc->top) {
                for (uint64_t k = wc->used; k > 0; k--) {
                    if (wc->lpns[k - 1] == lpn) {
                        dup = true;
                        break;
                    }
                }
            }
            if (dup) {
                continue;
            }
            if (wc->used == wc->cap) {
                uint64_t fl = zeng_wc_flush(eng, wcidx, issue->arrival_ns);

                if (fl > maxlat) {
                    maxlat = fl;
                }
                if (eng->failed[zone_idx]) {
                    goto done;
                }
                sublat = 0;
            }
            if (!wc->used || lpn > wc->top) {
                wc->top = lpn;
            }
            wc->lpns[wc->used++] = lpn;
            sublat += ZENG_SRAM_WR_NS;
            if (sublat > maxlat) {
                maxlat = sublat;
            }
        }
        eng->zone_ftl_lbas[zone_idx] += io->nlb;
        if (eng->zone_ftl_lbas[zone_idx] >= eng->zone_cap_lbas &&
            eng->wc[wcidx].used > 0) {
            uint64_t fl = zeng_wc_flush(eng, wcidx, issue->arrival_ns);

            if (fl > maxlat) {
                maxlat = fl;
            }
        }
    }

done:
    if (io->op != ZFTL_OP_READ && eng->failed[zone_idx]) {
        res.status = FEMU_MODEL_ERR_CAP_EXCEEDED;
    }
    res.latency_ns = maxlat;
    res.completion_ns = issue->arrival_ns + maxlat;
    return res;
}

void zftl_engine_stats(const FemuZnsEngine *eng, FemuZnsStats *out)
{
    uint32_t emin = UINT32_MAX;
    uint32_t emax = 0;

    if (!eng || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->read_ops = eng->read_ops;
    out->write_ops = eng->write_ops;
    out->reset_ops = eng->reset_ops;
    out->async_resets = eng->async_resets;
    out->wear_remaps = eng->wear_remaps;
    out->read_pages = eng->read_pages;
    out->mapped_read_pages = eng->mapped_read_pages;
    out->page_overruns = eng->page_overruns;
    out->padding_bytes = eng->padding_bytes;
    out->blocks_erased = eng->blocks_erased;
    for (uint32_t z = 0; z < eng->num_zones; z++) {
        out->implicit_pages += eng->linear_pages[z];
        if (eng->explicit_end[z]) {
            out->explicit_pages += eng->explicit_end[z] - eng->linear_pages[z];
        }
    }
    for (uint32_t b = 0; b < eng->num_blk * eng->groups; b++) {
        if (eng->pblk_erases[b] < emin) {
            emin = eng->pblk_erases[b];
        }
        if (eng->pblk_erases[b] > emax) {
            emax = eng->pblk_erases[b];
        }
    }
    out->erase_min = (emin == UINT32_MAX) ? 0 : emin;
    out->erase_max = emax;
    snprintf(out->physical_digest, sizeof(out->physical_digest), "%s",
             eng->physical_digest);
}
