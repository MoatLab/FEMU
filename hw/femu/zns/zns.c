#include "qemu/osdep.h"
#include "./zns.h"
#include "zns-math.h"
#include "qemu/lockable.h"

#define MIN_DISCARD_GRANULARITY     (4 * KiB)
#define NVME_DEFAULT_ZONE_SIZE      (128 * MiB)

static inline uint32_t zns_zone_idx(NvmeNamespace *ns, uint64_t slba)
{

    return (ns->zone_size_log2 > 0 ? slba >> ns->zone_size_log2 : slba / ns->zone_size);
}

static inline NvmeZone *zns_get_zone_by_slba(NvmeNamespace *ns, uint64_t slba)
{
    uint32_t zone_idx = zns_zone_idx(ns, slba);

    assert(zone_idx < ns->num_zones);
    return &ns->zone_array[zone_idx];
}

/* the controller page size zns_start_ctrl asserts when converting ZASL */
#define ZNS_CTRL_PAGE_SIZE 4096

static int zns_init_zone_geometry(NvmeNamespace *ns, Error **errp)
{
    uint64_t zone_size, zone_cap;
    uint32_t lbasz = 1 << zns_ns_lbads(ns);

    if (ns->zone_size_bs) {
        zone_size = ns->zone_size_bs;
    } else {
        zone_size = NVME_DEFAULT_ZONE_SIZE;
    }

    if (ns->zone_cap_bs) {
        zone_cap = ns->zone_cap_bs;
    } else {
        zone_cap = zone_size;
    }

    if (zone_cap > zone_size) {
        error_setg(errp, "zone capacity %luB > zone size %luB", zone_cap, zone_size);
        return -1;
    }
    if (zone_size < lbasz) {
        error_setg(errp, "zone size %luB too small, must >= %uB", zone_size, lbasz);
        return -1;
    }
    if (zone_cap < lbasz) {
        error_setg(errp, "zone capacity %luB too small, must >= %uB", zone_cap, lbasz);
        return -1;
    }

    ns->zone_size = zone_size / lbasz;
    ns->zone_capacity = zone_cap / lbasz;
    ns->num_zones = ns->size / lbasz / ns->zone_size;

    if (ns->num_zones == 0) {
        error_setg(errp, "the device is too small to hold a single zone of %"
                   PRIu64 " logical blocks", ns->zone_size);
        return -1;
    }

    /*
     * A zone reset encodes the zone's block index into ppa.g.blk and indexes the
     * per-plane block array (get_blk() in zftl.c), so the geometry has to supply
     * a block for every zone. Full-width zones take one block each; narrower
     * zones share a block index between the zones that sit on different
     * channel and LUN groups. Integer truncation of the derived
     * pages-per-block can otherwise leave more zones than blocks, and a later
     * reset would write past the block array.
     */
    {
        uint64_t groups = ns->zns->num_ch / ns->zns->chnls_per_zone *
                          (ns->zns->num_lun / ns->zns->luns_per_zone);
        uint64_t zones_per_blk = groups ? groups : 1;

        if (ns->num_zones > ns->zns->num_blk * zones_per_blk) {
            error_setg(errp, "FEMU zns: %u zones exceed %" PRIu64 " blocks per "
                       "plane (%" PRIu64 " zone(s) per block) -- raise zns_num_blk "
                       "or the device size", ns->num_zones, ns->zns->num_blk,
                       zones_per_blk);
            return -1;
        }
    }

    /*
     * A write cache serves one zone, so a count the user asks for above the
     * zone count names caches that can never be used. Only an explicit count
     * is held to this: the default of three predates the property, and a
     * device with fewer zones than that has always come up with it.
     */
    if (ns->ctrl->zns_params.zns_num_wc > ns->num_zones) {
        error_setg(errp, "zns_num_wc value %u exceeds the number of zones %u",
                   ns->ctrl->zns_params.zns_num_wc, ns->num_zones);
        return -1;
    }
    if (ns->max_open_zones > ns->num_zones) {
        error_setg(errp, "max_open_zones value %u exceeds the number of zones %u",
                   ns->max_open_zones, ns->num_zones);
        return -1;
    }
    if (ns->max_active_zones > ns->num_zones) {
        error_setg(errp, "max_active_zones value %u exceeds the number of zones %u",
                   ns->max_active_zones, ns->num_zones);
        return -1;
    }
    /*
     * An open zone is always active, so the open limit cannot exceed the active
     * limit (both zero-based "unlimited" values are skipped).
     */
    if (ns->max_open_zones && ns->max_active_zones &&
        ns->max_open_zones > ns->max_active_zones) {
        error_setg(errp, "max_open_zones value %u exceeds max_active_zones %u",
                   ns->max_open_zones, ns->max_active_zones);
        return -1;
    }

    /*
     * ZRWA is advertised through Identify fields narrower than the properties
     * that set them: zrwas and zrwafg are 16 bits. A larger value would be
     * advertised truncated while the write path kept enforcing the full one, so
     * the device would accept writes across a window it told the host was
     * smaller. The window also has to be a whole number of flush granules,
     * since the write pointer only ever advances in granule units, and a zone
     * cannot hold a ZRWA unless there is at least one resource to hold.
     */
    if (ns->zrwa_size) {
        if (ns->zrwa_size > 0xffff) {
            error_setg(errp, "zns_zrwa_size %" PRIu64 " exceeds the %u the "
                       "Identify zrwas field can report", ns->zrwa_size, 0xffff);
            return -1;
        }
        if (!ns->zrwafg_size || ns->zrwafg_size > 0xffff) {
            error_setg(errp, "zns_zrwafg_size must be between 1 and %u when "
                       "ZRWA is enabled, got %" PRIu64, 0xffff, ns->zrwafg_size);
            return -1;
        }
        if (ns->zrwa_size % ns->zrwafg_size) {
            error_setg(errp, "zns_zrwa_size %" PRIu64 " must be a multiple of "
                       "zns_zrwafg_size %" PRIu64, ns->zrwa_size,
                       ns->zrwafg_size);
            return -1;
        }
        if (!ns->zrwa_num) {
            error_setg(errp, "zns_zrwa_num must be non-zero when ZRWA is "
                       "enabled");
            return -1;
        }
        /* ZNS 1.4, 5.7: or a flush could never fill the zone */
        if (ns->zone_capacity % ns->zrwafg_size) {
            error_setg(errp, "zone capacity of %" PRIu64 " blocks must be a "
                       "multiple of zns_zrwafg_size %" PRIu64,
                       ns->zone_capacity, ns->zrwafg_size);
            return -1;
        }
    } else if (ns->zrwafg_size || ns->zrwa_num) {
        error_setg(errp, "zns_zrwafg_size and zns_zrwa_num have no effect "
                   "without zns_zrwa_size");
        return -1;
    }

    /*
     * ZASL is reported to the host as a power-of-two count of controller pages,
     * so a size that is not one would be rounded down and the device would
     * enforce a smaller Zone Append limit than was configured. The controller
     * page size is fixed at 4 KiB here (zns_start_ctrl asserts it), and the
     * conversion runs at controller enable, where a failure has nowhere to be
     * reported -- so check the property now.
     */
    if (ns->ctrl && ns->ctrl->zns_params.zns_zasl_bs) {
        uint32_t zasl_bs = ns->ctrl->zns_params.zns_zasl_bs;
        uint32_t pages = zasl_bs / ZNS_CTRL_PAGE_SIZE;

        if (zasl_bs < ZNS_CTRL_PAGE_SIZE || zasl_bs % ZNS_CTRL_PAGE_SIZE ||
            (pages & (pages - 1))) {
            error_setg(errp, "zns_zasl_bs %u must be a power-of-two multiple "
                       "of the %u byte controller page size", zasl_bs,
                       ZNS_CTRL_PAGE_SIZE);
            return -1;
        }
    }

    if (ns->zd_extension_size) {
        if (ns->zd_extension_size & 0x3f) {
            error_setg(errp, "zone descriptor extension size must be multiples of 64B");
            return -1;
        }
        if ((ns->zd_extension_size >> 6) > 0xff) {
            error_setg(errp, "zone descriptor extension size is too large");
            return -1;
        }
    }

    return 0;
}

static void zns_zrwa_release(NvmeNamespace *ns, NvmeZone *zone);

static void zns_free_wear_groups(struct zns_ssd *zns)
{
    if (!zns->wear_groups) {
        return;
    }
    for (uint32_t g = 0; g < zns->num_wear_groups; g++) {
        g_free(zns->wear_groups[g].ready);
        g_free(zns->wear_groups[g].erasing);
    }
    g_free(zns->wear_groups);
    zns->wear_groups = NULL;
    zns->num_wear_groups = 0;
}

static void zns_init_zoned_state(NvmeNamespace *ns)
{
    uint64_t start = 0, zone_size = ns->zone_size;
    uint64_t capacity = ns->num_zones * zone_size;
    NvmeZone *zone;
    int i;

    /* a config may not mark more conventional zones than the namespace has */
    if (ns->num_conv_zones > ns->num_zones) {
        ns->num_conv_zones = ns->num_zones;
    }

    ns->zone_array = g_new0(NvmeZone, ns->num_zones);
    memset(ns->zns->zone_states, 0, sizeof(ns->zns->zone_states));
    /* per-zone placement progress; zones fill independently of one another */
    g_free(ns->zns->zone_wp_slot);
    ns->zns->zone_wp_slot = g_new0(uint64_t, ns->num_zones);
    g_free(ns->zns->plane_base);
    ns->zns->plane_base = ns->ctrl->zns_params.zns_rotate_planes ?
        g_new0(uint8_t, ns->num_zones) : NULL;
    g_free(ns->zns->zone_wp_plane);
    ns->zns->zone_wp_plane = g_new0(uint8_t, ns->num_zones);
    g_free(ns->zns->zone_density);
    ns->zns->zone_density = g_new0(uint8_t, ns->num_zones);
    for (i = 0; i < (int)ns->num_zones; i++) {
        ns->zns->zone_density[i] = (uint8_t)ns->zns->flash_type;
    }
    g_free(ns->zns->zgen);
    ns->zns->zgen = g_new0(uint32_t, ns->num_zones);
    g_free(ns->zns->ftl_gen);
    ns->zns->ftl_gen = g_new0(uint32_t, ns->num_zones);
    g_free(ns->zns->ftl_fin);
    ns->zns->ftl_fin = bitmap_new(ns->num_zones);
    g_free(ns->zns->ftl_fin_ns);
    ns->zns->ftl_fin_ns = g_new0(uint64_t, ns->num_zones);
    g_free(ns->zns->fin_done);
    ns->zns->fin_done = g_new0(uint64_t, ns->num_zones);
    g_free(ns->zns->erase_ready_ns);
    ns->zns->erase_ready_ns = (ns->ctrl->zns_params.zns_async_reset ||
                               ns->ctrl->zns_params.zns_wear_level) ?
        g_new0(uint64_t, ns->num_zones) : NULL;
    g_free(ns->zns->last_reset_end);
    ns->zns->last_reset_end = g_new0(uint64_t, ns->num_zones);
    g_free(ns->zns->ftl_lbas);
    ns->zns->ftl_lbas = g_new0(uint64_t, ns->num_zones);
    g_free(ns->zns->ftl_lbas_gen);
    ns->zns->ftl_lbas_gen = g_new0(uint32_t, ns->num_zones);
    zns_free_wear_groups(ns->zns);
    g_free(ns->zns->bound_blk);
    ns->zns->bound_blk = NULL;
    ns->zns->wear_level = ns->ctrl->zns_params.zns_wear_level;
    if (ns->zns->wear_level) {
        uint64_t ch_groups = ns->zns->num_ch / ns->zns->chnls_per_zone;
        uint64_t groups = ch_groups *
                          (ns->zns->num_lun / ns->zns->luns_per_zone);
        uint32_t G = (uint32_t)(groups ? groups : 1);

        ns->zns->num_wear_groups = G;
        ns->zns->bound_blk = g_new(int32_t, ns->num_zones);
        for (i = 0; i < (int)ns->num_zones; i++) {
            ns->zns->bound_blk[i] = -1;
        }
        ns->zns->wear_groups = g_new0(ZnsWearGroup, G);
        for (uint32_t g = 0; g < G; g++) {
            ns->zns->wear_groups[g].cap = (uint32_t)ns->zns->num_blk;
            ns->zns->wear_groups[g].ready =
                g_new0(ZnsPhysUnit, ns->zns->num_blk);
            ns->zns->wear_groups[g].erasing =
                g_new0(ZnsPhysUnit, ns->zns->num_blk);
        }
        zns_ftl_rebuild_wear_pools(ns->zns, ns->num_zones);
    }
    if (!ns->zns->fin_ev) {
        qemu_mutex_init(&ns->zns->fin_lock);
        ns->zns->fin_ev = g_array_new(false, false, sizeof(ZnsFinEvent));
        ns->zns->fin_wait = g_array_new(false, false, sizeof(ZnsFinEvent));
        ns->zns->ftl_late = g_array_new(false, false, sizeof(ZnsFinEvent));
    }
    g_array_set_size(ns->zns->fin_ev, 0);
    g_array_set_size(ns->zns->fin_wait, 0);
    g_array_set_size(ns->zns->ftl_late, 0);
    ns->zns->fin_any = 0;
    ns->zns->ftl_wait_new = false;
    if (ns->zd_extension_size) {
        ns->zd_extensions = g_malloc0((size_t)ns->zd_extension_size *
                                      ns->num_zones);
    }

    QTAILQ_INIT(&ns->exp_open_zones);
    QTAILQ_INIT(&ns->imp_open_zones);
    QTAILQ_INIT(&ns->closed_zones);
    QTAILQ_INIT(&ns->full_zones);

    zone = ns->zone_array;
    for (i = 0; i < ns->num_zones; i++, zone++) {
        if (start + zone_size > capacity) {
            zone_size = capacity - start;
        }
        /* the leading num_conv_zones are conventional (random-write) */
        zone->d.zt = (i < ns->num_conv_zones) ? NVME_ZONE_TYPE_CONVENTIONAL :
                                                NVME_ZONE_TYPE_SEQ_WRITE;
        zns_set_zone_state(ns, zone, NVME_ZONE_STATE_EMPTY);
        zone->d.za = 0;
        zone->d.zcap = ns->zone_capacity;
        zone->d.zslba = start;
        zone->d.wp = start;
        zone->w_ptr = start;
        start += zone_size;
    }

    ns->zone_size_log2 = 0;
    if (is_power_of_2(ns->zone_size)) {
        ns->zone_size_log2 = 63 - clz64(ns->zone_size);
    }
}

static void zns_init_zone_identify(FemuCtrl *n, NvmeNamespace *ns, int lba_index)
{
    NvmeIdNsZoned *id_ns_z;

    zns_init_zoned_state(ns);

    id_ns_z = g_malloc0(sizeof(NvmeIdNsZoned));

    /* MAR/MOR are zeroes-based, 0xffffffff means no limit */
    id_ns_z->mar = cpu_to_le32(ns->max_active_zones - 1);
    id_ns_z->mor = cpu_to_le32(ns->max_open_zones - 1);
    id_ns_z->zoc = ns->zns->frl_sec ? cpu_to_le16(NVME_ID_NS_ZONED_ZOC_ZAE) : 0;
    /* FZRTL and RZRTL are always 00b, so FRL and RRL are the limits */
    id_ns_z->frl = cpu_to_le32(ns->zns->frl_sec);
    id_ns_z->rrl = cpu_to_le32(ns->zns->rrl_sec);
    id_ns_z->ozcs = ns->cross_zone_read ? NVME_ID_NS_ZONED_OZCS_RAZB : 0x00;

    /* advertise ZRWA and its parameters when the namespace is configured for it */
    if (ns->zrwa_size) {
        id_ns_z->ozcs |= NVME_ID_NS_ZONED_OZCS_ZRWASUP;
        id_ns_z->numzrwa = cpu_to_le32(ns->zrwa_num - 1);
        id_ns_z->zrwas = cpu_to_le16(ns->zrwa_size);
        id_ns_z->zrwafg = cpu_to_le16(ns->zrwafg_size);
        id_ns_z->zrwacap = NVME_ID_NS_ZONED_ZRWACAP_EXPFLUSHSUP;
    }

    id_ns_z->lbafe[lba_index].zsze = cpu_to_le64(ns->zone_size);
    id_ns_z->lbafe[lba_index].zdes = ns->zd_extension_size >> 6; /* Units of 64B */

    ns->csi = NVME_CSI_ZONED;
    /* the controller offers the zoned command set as soon as one namespace uses it */
    n->csi = NVME_CSI_ZONED;
    ns->id_ns.nsze = cpu_to_le64(ns->num_zones * ns->zone_size);
    ns->id_ns.ncap = ns->id_ns.nsze;
    ns->id_ns.nuse = ns->id_ns.ncap;

    ns->id_ns.noiob = 1;
    /* NvmeIdNs */
    /*
     * The device uses the BDRV_BLOCK_ZERO flag to determine the "deallocated"
     * status of logical blocks. Since the spec defines that logical blocks
     * SHALL be deallocated when then zone is in the Empty or Offline states,
     * we can only support DULBE if the zone size is a multiple of the
     * calculated NPDG.
     */
    if (ns->zone_size % (ns->id_ns.npdg + 1)) {
        femu_err("the zone size (%"PRIu64" blocks) is not a multiple of the"
                 "calculated deallocation granularity (%"PRIu16" blocks); DULBE"
                 "support disabled", ns->zone_size, ns->id_ns.npdg + 1);
        ns->id_ns.nsfeat &= ~0x4;
    }

    ns->id_ns_zoned = id_ns_z;
}

static void zns_clear_zone(NvmeNamespace *ns, NvmeZone *zone)
{
    uint8_t state;

    zone->w_ptr = zone->d.wp;
    state = zns_get_zone_state(zone);
    if (zone->d.wp != zone->d.zslba || (zone->d.za & NVME_ZA_ZD_EXT_VALID)) {
        if (state != NVME_ZONE_STATE_CLOSED) {
            zns_set_zone_state(ns, zone, NVME_ZONE_STATE_CLOSED);
        }
        zns_aor_inc_active(ns);
        QTAILQ_INSERT_HEAD(&ns->closed_zones, zone, entry);
    } else {
        zns_zrwa_release(ns, zone);
        zone->d.za = 0;
        zone->act_ns = 0;
        zone->fzr_ns = 0;
        zns_set_zone_state(ns, zone, NVME_ZONE_STATE_EMPTY);
    }
}

static void zns_zoned_ns_shutdown(NvmeNamespace *ns)
{
    NvmeZone *zone, *next;

    QTAILQ_FOREACH_SAFE(zone, &ns->closed_zones, entry, next) {
        QTAILQ_REMOVE(&ns->closed_zones, zone, entry);
        zns_aor_dec_active(ns);
        zns_clear_zone(ns, zone);
    }
    QTAILQ_FOREACH_SAFE(zone, &ns->imp_open_zones, entry, next) {
        QTAILQ_REMOVE(&ns->imp_open_zones, zone, entry);
        zns_aor_dec_open(ns);
        zns_aor_dec_active(ns);
        zns_clear_zone(ns, zone);
    }
    QTAILQ_FOREACH_SAFE(zone, &ns->exp_open_zones, entry, next) {
        QTAILQ_REMOVE(&ns->exp_open_zones, zone, entry);
        zns_aor_dec_open(ns);
        zns_aor_dec_active(ns);
        zns_clear_zone(ns, zone);
    }

    assert(ns->nr_open_zones == 0);
}

void zns_ns_shutdown(NvmeNamespace *ns)
{
    if (NS_ZNSSD(ns)) {
        zns_zoned_ns_shutdown(ns);
    }
}

/* mirrors zns_init_ch() */
static void zns_free_ch(struct zns_ch *ch, uint64_t num_lun, uint64_t num_plane)
{
    uint64_t lun, pl;

    if (!ch->fc) {
        return;
    }

    for (lun = 0; lun < num_lun; lun++) {
        struct zns_fc *fc = &ch->fc[lun];

        if (!fc->plane) {
            continue;
        }
        for (pl = 0; pl < num_plane; pl++) {
            g_free(fc->plane[pl].blk);
        }
        g_free(fc->plane);
    }
    g_free(ch->fc);
}

/* mirrors zns_init_params() */
static void zns_free_params(NvmeNamespace *ns)
{
    struct zns_ssd *zns = ns->zns;
    uint64_t i;

    if (!zns) {
        return;
    }

    if (zns->za_timer) {
        timer_free(zns->za_timer);
        zns->za_timer = NULL;
    }
    qemu_cond_destroy(&zns->zone_cond);
    qemu_mutex_destroy(&zns->zone_lock);

    if (zns->ch) {
        for (i = 0; i < zns->num_ch; i++) {
            zns_free_ch(&zns->ch[i], zns->num_lun, zns->num_plane);
        }
        g_free(zns->ch);
    }

    if (zns->cache.write_cache) {
        for (i = 0; i < zns->cache.num_wc; i++) {
            g_free(zns->cache.write_cache[i].lpns);
        }
        g_free(zns->cache.write_cache);
    }

    nand_media_destroy(&zns->media);
    if (zns->maptbl) {
        munmap(zns->maptbl, zns->l2p_sz * sizeof(*zns->maptbl));
    }
    g_free(zns->zone_wp_slot);
    g_free(zns->plane_base);
    g_free(zns->zone_wp_plane);
    g_free(zns->zone_density);
    g_free(zns->zgen);
    g_free(zns->ftl_gen);
    g_free(zns->ftl_fin);
    g_free(zns->ftl_fin_ns);
    g_free(zns->fin_done);
    g_free(zns->erase_ready_ns);
    g_free(zns->last_reset_end);
    g_free(zns->ftl_lbas);
    g_free(zns->ftl_lbas_gen);
    zns_free_wear_groups(zns);
    g_free(zns->bound_blk);
    if (zns->fin_ev) {
        g_array_free(zns->fin_ev, true);
        g_array_free(zns->fin_wait, true);
        g_array_free(zns->ftl_late, true);
        qemu_mutex_destroy(&zns->fin_lock);
    }
    g_free(zns);
    ns->zns = NULL;
}

/* Writes this zoned namespace failed and reported to the host. */
uint64_t zns_media_errors(NvmeNamespace *ns)
{
    if (!NS_ZNSSD(ns) || !ns->zns) {
        return 0;
    }

    return ns->zns->err_write_injected;
}

/*
 * SMART Percentage Used for a zoned namespace: block erases by Zone Reset as
 * a percentage of what all blocks are rated for, capped at 255 as the
 * specification allows. Zero without a rating.
 */
uint8_t zns_percentage_used(NvmeNamespace *ns)
{
    struct zns_ssd *zns;
    uint64_t denom;
    uint64_t pct;

    if (!NS_ZNSSD(ns) || !ns->zns) {
        return 0;
    }
    zns = ns->zns;
    denom = zns->num_ch * zns->num_lun * zns->num_plane * zns->num_blk *
            (uint64_t)zns->rated_pe_cycles;
    if (!denom) {
        return 0;
    }
    if (zns->slc_blocks) {
        /*
         * The mean used life of all blocks, each block against the rating of
         * its own mode: native erases / native rating + SLC erases / SLC
         * rating, over the block count.
         */
        uint64_t slc = qatomic_read(&zns->slc_erases);
        uint64_t native = qatomic_read(&zns->total_erases) - slc;
        uint64_t blocks = zns->num_ch * zns->num_lun * zns->num_plane *
                          zns->num_blk;
        /* in double: erases times a 32-bit rating can pass 2^64 */
        double used = ((double)native / zns->rated_pe_cycles +
                       (double)slc / zns->slc_rated_pe_cycles) * 100 /
                      blocks;

        return used >= 255 ? 255 : (uint8_t)used;
    }
    pct = qatomic_read(&zns->total_erases) * 100 / denom;
    return pct > 255 ? 255 : (uint8_t)pct;
}

void zns_ns_cleanup(NvmeNamespace *ns)
{
    static const uint64_t none[FEMU_MEM__MAX];

    if (!NS_ZNSSD(ns)) {
        return;
    }
    nvme_ns_mem_mode(ns, none);

    g_free(ns->id_ns_zoned);
    g_free(ns->zone_array);
    g_free(ns->zd_extensions);
    ns->id_ns_zoned = NULL;
    ns->zone_array = NULL;
    ns->zd_extensions = NULL;

    zns_free_params(ns);
}

/*
 * Record a zone whose descriptor changed for a reason the host did not cause,
 * and tell it to look. Deduplicated, because the list carries a zone once
 * however many times it changed; once the page is full the count is reported
 * as FFFFh so the host rescans instead of trusting a truncated list.
 *
 * Called only from the paths the specification does not exclude -- not from
 * zns_assign_zone_state(), which every host-driven transition goes through.
 */
static void zns_record_changed_zone(NvmeNamespace *ns, uint64_t zslba)
{
    struct zns_ssd *zns = ns->zns;
    uint32_t i;

    if (!zns) {
        return;
    }

    zns->change_seq++;
    for (i = 0; i < zns->nr_changed_zones; i++) {
        if (zns->changed_zones[i] == zslba) {
            zns->changed_seqs[i] = zns->change_seq;
            break;
        }
    }
    /* a zone is listed once, but a later change still earns its notice */
    if (i == zns->nr_changed_zones) {
        if (zns->nr_changed_zones >= ARRAY_SIZE(zns->changed_zones)) {
            zns->changed_zone_overflow = true;
        } else {
            zns->changed_seqs[zns->nr_changed_zones] = zns->change_seq;
            zns->changed_zones[zns->nr_changed_zones++] = zslba;
        }
    }

    /* the list is kept either way; the notice only when the host asked */
    if (ns->ctrl->features.async_config & NVME_AEC_ZDCN) {
        nvme_enqueue_ns_event(ns->ctrl, NVME_AER_TYPE_NOTICE,
                              NVME_AER_INFO_NOTICE_ZONE_DESCR_CHANGED,
                              NVME_LOG_CHANGED_ZONE_LIST, ns->id);
        zns->notice_seq = zns->change_seq;
    }
}

static void zns_assign_zone_state(NvmeNamespace *ns, NvmeZone *zone, NvmeZoneState state)
{

    if (QTAILQ_IN_USE(zone, entry)) {
        switch (zns_get_zone_state(zone)) {
        case NVME_ZONE_STATE_EXPLICITLY_OPEN:
            QTAILQ_REMOVE(&ns->exp_open_zones, zone, entry);
            break;
        case NVME_ZONE_STATE_IMPLICITLY_OPEN:
            QTAILQ_REMOVE(&ns->imp_open_zones, zone, entry);
            break;
        case NVME_ZONE_STATE_CLOSED:
            QTAILQ_REMOVE(&ns->closed_zones, zone, entry);
            break;
        case NVME_ZONE_STATE_FULL:
            QTAILQ_REMOVE(&ns->full_zones, zone, entry);
        default:
            ;
        }
    }

    zns_set_zone_state(ns, zone, state);

    switch (state) {
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
        QTAILQ_INSERT_TAIL(&ns->exp_open_zones, zone, entry);
        break;
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
        QTAILQ_INSERT_TAIL(&ns->imp_open_zones, zone, entry);
        break;
    case NVME_ZONE_STATE_CLOSED:
        QTAILQ_INSERT_TAIL(&ns->closed_zones, zone, entry);
        break;
    case NVME_ZONE_STATE_FULL:
        QTAILQ_INSERT_TAIL(&ns->full_zones, zone, entry);
    case NVME_ZONE_STATE_READ_ONLY:
        break;
    default:
        zone->d.za = 0;
    }

    /*
     * A zone that is no longer open or closed has nothing left to finish
     * (ZNS 1.4, 5.5). Read Only clears both recommendations and ZFC
     * (5.4 to 5.6).
     */
    if (state == NVME_ZONE_STATE_FULL ||
        state == NVME_ZONE_STATE_READ_ONLY ||
        state == NVME_ZONE_STATE_EMPTY ||
        state == NVME_ZONE_STATE_OFFLINE) {
        zone->d.za &= ~NVME_ZA_FINISH_RECOMMENDED;
        zone->act_ns = 0;
        zone->fzr_ns = 0;
    }
    if (state == NVME_ZONE_STATE_READ_ONLY) {
        zone->d.za &= ~(NVME_ZA_RESET_RECOMMENDED | NVME_ZA_FINISHED_BY_CTLR);
    }
    /* the Reset Zone Recommended clock runs while the zone is Full (5.4) */
    zone->full_ns = state == NVME_ZONE_STATE_FULL ?
                    MAX(qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), 1) : 0;
    zone->rzr_ns = 0;
}

/*
 * Check if we can open a zone without exceeding open/active limits.
 * AOR stands for "Active and Open Resources" (see TP 4053 section 2.5).
 */
static int zns_aor_check(NvmeNamespace *ns, uint32_t act, uint32_t opn)
{
    if (ns->max_active_zones != 0 &&
        ns->nr_active_zones + act > ns->max_active_zones) {
        return NVME_ZONE_TOO_MANY_ACTIVE | NVME_DNR;
    }
    if (ns->max_open_zones != 0 &&
        ns->nr_open_zones + opn > ns->max_open_zones) {
        return NVME_ZONE_TOO_MANY_OPEN | NVME_DNR;
    }

    return NVME_SUCCESS;
}

static uint16_t zns_check_zone_state_for_write(NvmeZone *zone)
{
    uint16_t status;

    switch (zns_get_zone_state(zone)) {
    case NVME_ZONE_STATE_EMPTY:
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
    case NVME_ZONE_STATE_CLOSED:
        status = NVME_SUCCESS;
        break;
    case NVME_ZONE_STATE_FULL:
        status = NVME_ZONE_FULL;
        break;
    case NVME_ZONE_STATE_OFFLINE:
        status = NVME_ZONE_OFFLINE;
        break;
    case NVME_ZONE_STATE_READ_ONLY:
        status = NVME_ZONE_READ_ONLY;
        break;
    default:
        assert(false);
    }

    return status;
}

static uint16_t zns_check_zone_write(FemuCtrl *n, NvmeNamespace *ns,
                                     NvmeZone *zone, uint64_t slba,
                                     uint32_t nlb, bool append)
{
    uint16_t status;

    if (unlikely((slba + nlb) > zns_zone_wr_boundary(zone))) {
        status = NVME_ZONE_BOUNDARY_ERROR;
    } else {
        status = zns_check_zone_state_for_write(zone);
    }

    if (status != NVME_SUCCESS) {
    } else if (zone->d.zt == NVME_ZONE_TYPE_CONVENTIONAL) {
        /*
         * A conventional zone takes writes anywhere inside it and keeps no write
         * pointer. Zone append targets the write pointer, so it has no meaning
         * here and is rejected.
         */
        if (append) {
            status = NVME_INVALID_FIELD;
        }
    } else if (zone->d.za & NVME_ZA_ZRWA_VALID) {
        /*
         * A zone with a ZRWA takes writes that start in the window or in the
         * implicit flush range behind it, [w_ptr, w_ptr + 2 * zrwas), and may
         * run to the zone's capacity (ZNS 1.4, 5.7), which the boundary check
         * above enforces. Zone append targets the write pointer, which the
         * window decouples from each write, so it is not allowed.
         */
        if (append) {
            status = NVME_INVALID_ZONE_OP;
        } else if (unlikely(slba < zone->w_ptr ||
                            slba >= zone->w_ptr + 2 * ns->zrwa_size)) {
            status = NVME_ZONE_INVALID_WRITE;
        }
    } else {
        assert(zns_wp_is_valid(zone));
        if (append) {
            if (unlikely(slba != zone->d.zslba)) {
                status = NVME_INVALID_FIELD;
            }
            /* ZASL 0 means the limit is MDTS, which 0 in turn lifts */
            if (n->zasl ? zns_l2b(ns, nlb) > (n->page_size << n->zasl) :
                nvme_check_mdts(n, zns_l2b(ns, nlb))) {
                status = NVME_INVALID_FIELD;
            }
            /* an append lands at the write pointer, so bound it there too */
            if (unlikely(zone->w_ptr + nlb > zns_zone_wr_boundary(zone))) {
                status = NVME_ZONE_BOUNDARY_ERROR;
            }
        } else if (unlikely(slba != zone->w_ptr)) {
            status = NVME_ZONE_INVALID_WRITE;
        }
    }

    return status;
}

static uint16_t zns_check_zone_state_for_read(NvmeZone *zone)
{
    uint16_t status;

    switch (zns_get_zone_state(zone)) {
    case NVME_ZONE_STATE_EMPTY:
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
    case NVME_ZONE_STATE_FULL:
    case NVME_ZONE_STATE_CLOSED:
    case NVME_ZONE_STATE_READ_ONLY:
        status = NVME_SUCCESS;
        break;
    case NVME_ZONE_STATE_OFFLINE:
        status = NVME_ZONE_OFFLINE;
        break;
    default:
        assert(false);
    }

    return status;
}

static uint16_t zns_check_zone_read(NvmeNamespace *ns, uint64_t slba, uint32_t nlb)
{
    NvmeZone *zone = zns_get_zone_by_slba(ns, slba);
    uint64_t bndry = zns_zone_rd_boundary(ns, zone);
    uint64_t end = slba + nlb;
    uint16_t status;

    status = zns_check_zone_state_for_read(zone);
    if (status != NVME_SUCCESS) {
        ;
    } else if (unlikely(end > bndry)) {
        if (!ns->cross_zone_read) {
            status = NVME_ZONE_BOUNDARY_ERROR;
        } else {
            /*
             * Read across zone boundary - check that all subsequent
             * zones that are being read have an appropriate state.
             */
            do {
                zone++;
                status = zns_check_zone_state_for_read(zone);
                if (status != NVME_SUCCESS) {
                    break;
                }
            } while (end > zns_zone_rd_boundary(ns, zone));
        }
    }

    return status;
}

/*
 * Compare reads the zone the way Read does, so it answers to the same checks:
 * an offline zone and a read across a zone boundary are refused (ZNS 1.4,
 * 2.1.1.2.1.2).
 */
uint16_t zns_check_compare(NvmeNamespace *ns, NvmeCmd *cmd)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb = le16_to_cpu(rw->nlb) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint16_t status;

    if (slba >= nsze || nlb > nsze - slba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    WITH_QEMU_LOCK_GUARD(&ns->zns->zone_lock) {
        status = zns_check_zone_read(ns, slba, nlb);
    }

    return status ? status | NVME_DNR : NVME_SUCCESS;
}

/*
 * The implicit list doubles as an LRU under zone_lock. Only an admitted
 * write or ZRWA flush refreshes position. Newly opened zones start last.
 */
static void zns_touch_open_zone(NvmeNamespace *ns, NvmeZone *zone)
{
    if (ns->max_open_zones && ns->ctrl->zns_params.zns_open_lru &&
        zns_get_zone_state(zone) == NVME_ZONE_STATE_IMPLICITLY_OPEN &&
        QTAILQ_LAST(&ns->imp_open_zones) != zone) {
        QTAILQ_REMOVE(&ns->imp_open_zones, zone, entry);
        QTAILQ_INSERT_TAIL(&ns->imp_open_zones, zone, entry);
    }
}

static void zns_auto_transition_zone(NvmeNamespace *ns)
{
    NvmeZone *zone;

    if (ns->max_open_zones &&
        ns->nr_open_zones == ns->max_open_zones) {
        zone = QTAILQ_FIRST(&ns->imp_open_zones);
        if (zone) {
            /* State assignment also unlinks the old list entry. */
            zns_aor_dec_open(ns);
            zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_CLOSED);
        }
    }
}

/* Move a zone to Full, giving back the open and active resources it holds. */
static void zns_zone_set_full(NvmeNamespace *ns, NvmeZone *zone)
{
    switch (zns_get_zone_state(zone)) {
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
        zns_aor_dec_open(ns);
        /* fall through */
    case NVME_ZONE_STATE_CLOSED:
        zns_aor_dec_active(ns);
        /* fall through */
    case NVME_ZONE_STATE_EMPTY:
        zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_FULL);
        break;
    default:
        break;
    }
}

static uint16_t zns_auto_open_zone(NvmeNamespace *ns, NvmeZone *zone)
{
    uint16_t status = NVME_SUCCESS;
    uint8_t zs = zns_get_zone_state(zone);

    if (zs == NVME_ZONE_STATE_EMPTY) {
        /*
         * An empty zone also needs an active resource, which closing another
         * zone does not free: check it first, so a write refused for it has
         * not closed a zone on the way.
         */
        status = zns_aor_check(ns, 1, 0);
        if (status) {
            return status;
        }
        zns_auto_transition_zone(ns);
        status = zns_aor_check(ns, 1, 1);
    } else if (zs == NVME_ZONE_STATE_CLOSED) {
        zns_auto_transition_zone(ns);
        status = zns_aor_check(ns, 0, 1);
    }

    return status;
}

static void zns_finish_note(NvmeNamespace *ns, NvmeZone *zone,
                            NvmeRequest *req, bool record);
static void zns_fill_note(NvmeNamespace *ns, NvmeZone *zone);

static void zns_finalize_zoned_write(NvmeNamespace *ns, NvmeRequest *req, bool failed)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)&req->cmd;
    NvmeZone *zone;
    NvmeZonedResult *res = (NvmeZonedResult *)&req->cqe;
    uint64_t slba;
    uint32_t nlb;

    slba = le64_to_cpu(rw->slba);
    nlb = le16_to_cpu(rw->nlb) + 1;
    zone = zns_get_zone_by_slba(ns, slba);
    zone->inflight--;
    ns->zns->inflight_total--;
    if (ns->zns->draining) {
        qemu_cond_broadcast(&ns->zns->zone_cond);
    }

    /* conventional zones have no write pointer and no sequential state machine */
    if (zone->d.zt == NVME_ZONE_TYPE_CONVENTIONAL) {
        return;
    }

    if (req->zrwa_write) {
        if (failed) {
            res->slba = 0;
        }
        /*
         * With a ZRWA the write pointer only moves when a write crosses the
         * window, and it moves in whole flush-granularity units. Writes that
         * land inside the window leave it where it is. Another concurrent ZRWA
         * write may have already filled the zone and released the ZRWA.
         */
        if (zone->d.za & NVME_ZA_ZRWA_VALID) {
            uint64_t ezrwa = zone->w_ptr + ns->zrwa_size;
            uint64_t elba = slba + nlb;

            if (elba > ezrwa) {
                uint64_t over = elba - ezrwa;
                uint64_t fg = ns->zrwafg_size;
                uint64_t boundary = zns_zone_wr_boundary(zone);

                zone->w_ptr += ((over + fg - 1) / fg) * fg;
                if (zone->w_ptr > boundary) {
                    zone->w_ptr = boundary; /* never past zone capacity */
                }
                zone->d.wp = zone->w_ptr;
            }
            if (zone->w_ptr >= zns_zone_wr_boundary(zone)) {
                zns_zrwa_release(ns, zone);
                zns_zone_set_full(ns, zone);
                /* the ZRWA writes sit in the cache: program them */
                zns_finish_note(ns, zone, NULL, true);
            }
        }
        return;
    }

    zone->d.wp += nlb;

    if (failed) {
        res->slba = 0;
    }

    if (zone->d.wp == zns_zone_wr_boundary(zone)) {
        zns_zone_set_full(ns, zone);
        zns_fill_note(ns, zone);
    }
}

static uint64_t zns_advance_zone_wp(NvmeNamespace *ns, NvmeZone *zone, uint32_t nlb)
{
    uint64_t result = zone->w_ptr;
    uint8_t zs;

    /*
     * A conventional zone takes random writes and runs no sequential
     * write-pointer or active/open state machine, so leave its state alone.
     */
    if (zone->d.zt == NVME_ZONE_TYPE_CONVENTIONAL) {
        return result;
    }

    /*
     * A ZRWA decouples the write pointer from each write: it only moves on a
     * flush, handled when the write completes. The zone is already explicitly
     * open with its ZRWA held, so there is no state transition to make either.
     */
    if (zone->d.za & NVME_ZA_ZRWA_VALID) {
        if (zns_get_zone_state(zone) == NVME_ZONE_STATE_CLOSED) {
            zns_aor_inc_open(ns);
            zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_IMPLICITLY_OPEN);
        }
        return result;
    }

    zone->w_ptr += nlb;

    /*
     * Open an empty or closed zone even when this single write reaches the
     * write boundary: finalization moves the zone to Full and releases the
     * active and open resources held while the write is in flight.
     */
    zs = zns_get_zone_state(zone);
    switch (zs) {
    case NVME_ZONE_STATE_EMPTY:
        zns_aor_inc_active(ns);
        /* fall through */
    case NVME_ZONE_STATE_CLOSED:
        zns_aor_inc_open(ns);
        zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_IMPLICITLY_OPEN);
        break;
    default:
        break;
    }

    return result;
}

struct zns_zone_reset_ctx {
    NvmeRequest *req;
    NvmeZone    *zone;
};

/*
 * A zone that has gone back to Empty or Offline holds no data: the spec has its
 * logical blocks deallocated, and this controller reports that a deallocated
 * block reads as zeros. The read path goes straight to the backing store by
 * logical block, so the store is what has to be cleared -- the same thing the
 * NVM path's deallocate does, and the write pointer alone does not do it.
 */
static void zns_deallocate_zone(NvmeNamespace *ns, NvmeZone *zone)
{
    uint64_t slba = zone->d.zslba;
    uint64_t left = ns->zone_size;

    while (left) {
        uint32_t nlb = left > UINT32_MAX ? UINT32_MAX : (uint32_t)left;

        nvme_deallocate_range(ns->ctrl, ns, slba, nlb);
        slba += nlb;
        left -= nlb;
    }
}

static void zns_record_change(NvmeZoneChanges *changes, uint32_t zone,
                              uint32_t gen)
{
    NvmeZoneChange change = { .zone = zone, .gen = gen };

    if (!changes->nr) {
        changes->one = change;
        changes->nr = 1;
        return;
    }
    if (changes->nr == 1) {
        NvmeZoneChange first = changes->one;

        changes->capacity = 4;
        changes->many = g_new(NvmeZoneChange, changes->capacity);
        changes->many[0] = first;
    } else if (changes->nr == changes->capacity) {
        changes->capacity = MIN(2ULL * changes->capacity, UINT32_MAX);
        changes->many = g_renew(NvmeZoneChange, changes->many,
                                changes->capacity);
    }
    changes->many[changes->nr++] = change;
}

/*
 * Move the zone descriptor to Empty and record the zone for the FTL thread.
 *
 * This runs on a poller thread. The zone descriptors are read and written only
 * from there, so they are safe to change here, but the mapping table, the
 * block write pointers and the plane timelines belong to the FTL thread, which
 * may be part way through a read or a write on this zone. Those are erased in
 * zns_ftl_process_req() instead, where the rest of the media work happens.
 */
static void zns_zone_reset_state(NvmeRequest *req, NvmeZone *zone)
{
    NvmeNamespace *ns = req->ns;
    uint32_t zone_idx = zns_zone_idx(ns, zone->d.zslba);

    switch (zns_get_zone_state(zone)) {
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
        /* fall through */
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
        zns_aor_dec_open(ns);
        /* fall through */
    case NVME_ZONE_STATE_CLOSED:
        zns_aor_dec_active(ns);
        /* fall through */
    case NVME_ZONE_STATE_FULL:
        zone->w_ptr = zone->d.zslba;
        zone->d.wp = zone->w_ptr;
        zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_EMPTY);
        zns_deallocate_zone(ns, zone);
        break;
    default:
        break;
    }

    /* the zone takes writes again, in a new generation */
    zns_record_change(&req->zone_resets, zone_idx,
                      qatomic_inc_fetch(&ns->zns->zgen[zone_idx]));
}

typedef uint16_t (*op_handler_t)(NvmeNamespace *, NvmeZone *, NvmeZoneState,
                                 NvmeRequest *);

enum NvmeZoneProcessingMask {
    NVME_PROC_CURRENT_ZONE    = 0,
    NVME_PROC_OPENED_ZONES    = 1 << 0,
    NVME_PROC_CLOSED_ZONES    = 1 << 1,
    NVME_PROC_READ_ONLY_ZONES = 1 << 2,
    NVME_PROC_FULL_ZONES      = 1 << 3,
};

static uint16_t zns_open_zone(NvmeNamespace *ns, NvmeZone *zone,
                              NvmeZoneState state, NvmeRequest *req)
{
    uint16_t status;

    /*
     * At the open limit an explicit open closes an implicitly opened zone to
     * make room, as a write does (ZNS 1.4, 2.1.1.4).
     */
    if (state == NVME_ZONE_STATE_EMPTY || state == NVME_ZONE_STATE_CLOSED) {
        /* as for a write: no zone is closed for an open that cannot happen */
        if (state == NVME_ZONE_STATE_EMPTY) {
            status = zns_aor_check(ns, 1, 0);
            if (status) {
                return status;
            }
        }
        zns_auto_transition_zone(ns);
    }

    switch (state) {
    case NVME_ZONE_STATE_EMPTY:
        status = zns_aor_check(ns, 1, 0);
        if (status != NVME_SUCCESS) {
            return status;
        }
        zns_aor_inc_active(ns);
        /* fall through */
    case NVME_ZONE_STATE_CLOSED:
        status = zns_aor_check(ns, 0, 1);
        if (status != NVME_SUCCESS) {
            if (state == NVME_ZONE_STATE_EMPTY) {
                zns_aor_dec_active(ns);
            }
            return status;
        }
        zns_aor_inc_open(ns);
        /* fall through */
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
        zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_EXPLICITLY_OPEN);
        /* fall through */
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
        return NVME_SUCCESS;
    default:
        return NVME_ZONE_INVAL_TRANSITION;
    }
}

static uint16_t zns_close_zone(NvmeNamespace *ns, NvmeZone *zone,
                               NvmeZoneState state, NvmeRequest *req)
{
    switch (state) {
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
        /* fall through */
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
        zns_aor_dec_open(ns);
        zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_CLOSED);
        /* fall through */
    case NVME_ZONE_STATE_CLOSED:
        return NVME_SUCCESS;
    default:
        return NVME_ZONE_INVAL_TRANSITION;
    }
}

/* whether a Zone Management Send asks for a ZRWA the zone does not hold */
static bool zns_zrwa_wanted(NvmeZone *zone, uint32_t dw13)
{
    return (dw13 & NVME_ZSFLAG_ZRWA_ALLOC) &&
           !(zone->d.za & NVME_ZA_ZRWA_VALID);
}

/*
 * A ZRWA goes to an empty zone of a namespace configured for ZRWA while a
 * resource is left (ZNS 1.4, 3.4.3.1.4.1). Flushes are counted from the zone
 * start, so its absolute LBA need not be a multiple of the flush granularity.
 */
static uint16_t zns_zrwa_check_alloc(NvmeNamespace *ns, NvmeZone *zone)
{
    if (!ns->zrwa_size || !ns->zrwafg_size || !ns->zrwa_num) {
        return NVME_INVALID_ZONE_OP;
    } else if (zns_get_zone_state(zone) != NVME_ZONE_STATE_EMPTY) {
        return NVME_INVALID_ZONE_OP;
    } else if (ns->zrwa_avail == 0) {
        return NVME_NOZRWA;
    }
    return NVME_SUCCESS;
}

static void zns_zrwa_alloc(NvmeNamespace *ns, NvmeZone *zone)
{
    zone->d.za |= NVME_ZA_ZRWA_VALID;
    ns->zrwa_avail--;
}

/* Give back a zone's ZRWA resource, on finish or reset of a ZRWA-active zone. */
static void zns_zrwa_release(NvmeNamespace *ns, NvmeZone *zone)
{
    if (zone->d.za & NVME_ZA_ZRWA_VALID) {
        zone->d.za &= ~NVME_ZA_ZRWA_VALID;
        if (ns->zrwa_avail < ns->zrwa_num) {
            ns->zrwa_avail++;
        }
    }
}

/*
 * Give back whatever the state a zone is leaving was holding. The transitions a
 * host drives walk this ladder themselves on the way through; the two that take
 * a zone out of service do not reach a state that holds anything, so they have
 * to do it here. Call before the state changes: the ladder is chosen by the
 * state the zone is in now.
 */
static void zns_release_zone_resources(NvmeNamespace *ns, NvmeZone *zone)
{
    switch (zns_get_zone_state(zone)) {
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
        zns_aor_dec_open(ns);
        /* fall through */
    case NVME_ZONE_STATE_CLOSED:
        zns_aor_dec_active(ns);
        break;
    default:
        break;
    }

    zns_zrwa_release(ns, zone);
}

/* Publish only the transition from an empty producer batch. */
static void zns_queue_finish(struct zns_ssd *zns, ZnsFinEvent ev)
{
    QEMU_LOCK_GUARD(&zns->fin_lock);

    g_array_append_val(zns->fin_ev, ev);
    if (zns->fin_ev->len == 1) {
        qatomic_set(&zns->fin_any, 1);
    }
}

/*
 * A finished zone takes no more writes, so a real device programs what its
 * write buffer holds for the zone. The FTL thread owns the write caches, so
 * each finish leaves it a record that outlives the request: a deleted
 * queue drops a Finish, not its programs. A host Finish also names its
 * zones in the request, to complete when their programs end; that holds
 * for a zone already Full too. Called with zone_lock held.
 */
static void zns_finish_note(NvmeNamespace *ns, NvmeZone *zone,
                            NvmeRequest *req, bool record)
{
    struct zns_ssd *zns = ns->zns;
    uint32_t idx = zns_zone_idx(ns, zone->d.zslba);
    ZnsFinEvent ev = {
        .ns = req ? req->stime : (uint64_t)femu_io_now(ns->ctrl),
        .zone = idx,
        .gen = qatomic_read(&zns->zgen[idx]),
    };

    if (record) {
        zns_queue_finish(zns, ev);
    }
    if (req) {
        zns_record_change(&req->zone_finishes, idx, ev.gen);
    }
}

/*
 * A write made the zone Full. The FTL thread marks the zone finished, so a
 * Finish waits for its programs and an earlier write that arrives later is
 * late. The cache is programmed by the write that ends at the boundary, or
 * else by the next command for another target. Called with zone_lock held.
 */
static void zns_fill_note(NvmeNamespace *ns, NvmeZone *zone)
{
    struct zns_ssd *zns = ns->zns;
    uint32_t idx = zns_zone_idx(ns, zone->d.zslba);
    ZnsFinEvent ev = {
        .ns = (uint64_t)femu_io_now(ns->ctrl),
        .zone = idx,
        .gen = qatomic_read(&zns->zgen[idx]),
        .fill = true,
    };

    zns_queue_finish(zns, ev);
}

static uint16_t zns_finish_zone(NvmeNamespace *ns, NvmeZone *zone,
                                NvmeZoneState state, NvmeRequest *req)
{
    zns_zrwa_release(ns, zone);
    switch (state) {
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
        /* fall through */
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
        zns_aor_dec_open(ns);
        /* fall through */
    case NVME_ZONE_STATE_CLOSED:
        zns_aor_dec_active(ns);
        zns_finish_note(ns, zone, req, true);
        /* fall through */
    case NVME_ZONE_STATE_EMPTY:
        zone->w_ptr = zns_zone_wr_boundary(zone);
        zone->d.wp = zone->w_ptr;
        zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_FULL);
        return NVME_SUCCESS;
    case NVME_ZONE_STATE_FULL:
        /* programs a finish started may still run: wait for them too */
        if (req) {
            zns_finish_note(ns, zone, req, false);
        }
        return NVME_SUCCESS;
    default:
        return NVME_ZONE_INVAL_TRANSITION;
    }
}

/*
 * A zone Full for rzr_sec gets Reset Zone Recommended, with RZRTL 00b, so RRL
 * is its limit (ZNS 1.4, 5.4): the controller wants to refresh the data, and
 * a reset makes that work needless. If the host has not reset the zone
 * rrl_sec later, the controller refreshes the data itself, clears RZR, and
 * the zone ages again. Both changes go to the Changed Zone List.
 */
static void zns_rzr_check(NvmeNamespace *ns, NvmeZone *zone, uint64_t now)
{
    struct zns_ssd *zns = ns->zns;
    uint64_t lim = (uint64_t)zns->rzr_sec * NANOSECONDS_PER_SECOND;
    uint64_t rrl = (uint64_t)zns->rrl_sec * NANOSECONDS_PER_SECOND;

    if (!lim || !zone->full_ns) {
        return;
    }
    if (!(zone->d.za & NVME_ZA_RESET_RECOMMENDED)) {
        if (now >= zone->full_ns && now - zone->full_ns >= lim) {
            zone->d.za |= NVME_ZA_RESET_RECOMMENDED;
            zone->d.rsvd3[0] &= ~0xc;       /* ZAI.RZRTL = 00b: RRL */
            zone->rzr_ns = now;
            zns_record_changed_zone(ns, zone->d.zslba);
        }
    } else if (rrl && now >= zone->rzr_ns && now - zone->rzr_ns >= rrl) {
        zone->d.za &= ~NVME_ZA_RESET_RECOMMENDED;
        zone->rzr_ns = 0;
        zone->full_ns = now;
        if (ns->ctrl->zns_params.zns_refresh_media) {
            uint32_t idx = zns_zone_idx(ns, zone->d.zslba);
            ZnsFinEvent ev = {
                .ns = femu_io_now(ns->ctrl),
                .zone = idx,
                .gen = qatomic_read(&zns->zgen[idx]),
                .refresh = true,
            };

            zns_queue_finish(zns, ev);
            qatomic_store_release(&ns->ctrl->zns_refresh_pending, 1);
            femu_wake_ftl(ns->ctrl, false);
        }
        zns_record_changed_zone(ns, zone->d.zslba);
    }
}

/*
 * Once a second: a zone written but not finished for fzr_sec gets Finish
 * Zone Recommended, with FZRTL 00b, so FRL is its limit (ZNS 1.4, 5.5). If
 * the host has not finished or filled it frl_sec later, the controller
 * finishes it itself, a Zone Active Excursion (5.6), and sets ZFC. Both
 * changes are the controller's own, so both enter the Changed Zone List.
 * Full zones go to zns_rzr_check().
 */
static void zns_za_tick(void *opaque)
{
    NvmeNamespace *ns = opaque;
    struct zns_ssd *zns = ns->zns;
    uint64_t lim = (uint64_t)zns->fzr_sec * NANOSECONDS_PER_SECOND;
    uint64_t frl = (uint64_t)zns->frl_sec * NANOSECONDS_PER_SECOND;
    uint64_t now;

    /*
     * The timer runs under the BQL, and a Report Zones transfer can need the
     * BQL while it holds zone_lock. So never wait for the lock: try again on
     * the next tick, as query-femu does.
     */
    if (qemu_mutex_trylock(&zns->zone_lock)) {
        goto rearm;
    }
    /* sampled under the lock, so no write can be newer than now */
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    for (uint32_t i = 0; i < ns->num_zones; i++) {
        NvmeZone *zone = &ns->zone_array[i];
        NvmeZoneState st = zns_get_zone_state(zone);

        if (zone->d.zt != NVME_ZONE_TYPE_SEQ_WRITE) {
            continue;
        }
        if (st == NVME_ZONE_STATE_FULL) {
            zns_rzr_check(ns, zone, now);
            continue;
        }
        if (!lim || (st != NVME_ZONE_STATE_IMPLICITLY_OPEN &&
             st != NVME_ZONE_STATE_EXPLICITLY_OPEN &&
             st != NVME_ZONE_STATE_CLOSED) || !zone->act_ns) {
            continue;
        }
        if (!(zone->d.za & NVME_ZA_FINISH_RECOMMENDED)) {
            if (now >= zone->act_ns && now - zone->act_ns >= lim) {
                zone->d.za |= NVME_ZA_FINISH_RECOMMENDED;
                zone->d.rsvd3[0] &= ~0x3;       /* ZAI.FZRTL = 00b: FRL */
                zone->fzr_ns = now;
                zns->fzr_set++;
                zns_record_changed_zone(ns, zone->d.zslba);
            }
        } else if (frl && now >= zone->fzr_ns &&
                   now - zone->fzr_ns >= frl && !zone->inflight) {
            /*
             * A write admitted but not finalized (also a ZRWA write, which
             * moves no pointer at admission) would race the finish: wait.
             */
            zns_finish_zone(ns, zone, st, NULL);
            zone->d.za |= NVME_ZA_FINISHED_BY_CTLR;
            zns->zae_done++;
            zns_record_changed_zone(ns, zone->d.zslba);
        }
    }
    qemu_mutex_unlock(&zns->zone_lock);
rearm:
    timer_mod(zns->za_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1000);
}

static uint16_t zns_reset_zone(NvmeNamespace *ns, NvmeZone *zone,
                               NvmeZoneState state, NvmeRequest *req)
{
    zns_zrwa_release(ns, zone);

    switch (state) {
    case NVME_ZONE_STATE_EMPTY:
        return NVME_SUCCESS;
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
    case NVME_ZONE_STATE_CLOSED:
    case NVME_ZONE_STATE_FULL:
        break;
    default:
        return NVME_ZONE_INVAL_TRANSITION;
    }

    /*
     * The erase latency counts from the command's start and already includes
     * waiting for the planes, which the zones of one command serialise on, so
     * the command ends with its last erase rather than the sum of all of them.
     * The FTL thread returns that maximum and the caller adds it to stime.
     */
    zns_zone_reset_state(req, zone);

    return NVME_SUCCESS;
}

static uint16_t zns_offline_zone(NvmeNamespace *ns, NvmeZone *zone,
                                 NvmeZoneState state, NvmeRequest *req)
{
    switch (state) {
    case NVME_ZONE_STATE_READ_ONLY:
        zns_release_zone_resources(ns, zone);
        zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_OFFLINE);
        zns_deallocate_zone(ns, zone);
        /* fall through */
    case NVME_ZONE_STATE_OFFLINE:
        return NVME_SUCCESS;
    default:
        return NVME_ZONE_INVAL_TRANSITION;
    }
}

static uint16_t zns_set_zd_ext(NvmeNamespace *ns, NvmeZone *zone)
{
    uint16_t status;
    uint8_t state = zns_get_zone_state(zone);

    if (state == NVME_ZONE_STATE_EMPTY) {
        status = zns_aor_check(ns, 1, 0);
        if (status != NVME_SUCCESS) {
            return status;
        }
        zns_aor_inc_active(ns);
        zone->d.za |= NVME_ZA_ZD_EXT_VALID;
        zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_CLOSED);
        return NVME_SUCCESS;
    }

    return NVME_ZONE_INVAL_TRANSITION;
}

static uint16_t zns_bulk_proc_zone(NvmeNamespace *ns, NvmeZone *zone,
                                   enum NvmeZoneProcessingMask proc_mask,
                                   op_handler_t op_hndlr, NvmeRequest *req)
{
    uint16_t status = NVME_SUCCESS;
    NvmeZoneState zs = zns_get_zone_state(zone);
    bool proc_zone;

    switch (zs) {
    case NVME_ZONE_STATE_IMPLICITLY_OPEN:
    case NVME_ZONE_STATE_EXPLICITLY_OPEN:
        proc_zone = proc_mask & NVME_PROC_OPENED_ZONES;
        break;
    case NVME_ZONE_STATE_CLOSED:
        proc_zone = proc_mask & NVME_PROC_CLOSED_ZONES;
        break;
    case NVME_ZONE_STATE_READ_ONLY:
        proc_zone = proc_mask & NVME_PROC_READ_ONLY_ZONES;
        break;
    case NVME_ZONE_STATE_FULL:
        proc_zone = proc_mask & NVME_PROC_FULL_ZONES;
        break;
    default:
        proc_zone = false;
    }

    if (proc_zone) {
        status = op_hndlr(ns, zone, zs, req);
    }

    return status;
}

static uint16_t zns_do_zone_op(NvmeNamespace *ns, NvmeZone *zone,
                               enum NvmeZoneProcessingMask proc_mask,
                               op_handler_t op_hndlr, NvmeRequest *req)
{
    NvmeZone *next;
    uint16_t status = NVME_SUCCESS;
    int i;

    if (!proc_mask) {
        /*
         * Conventional zones are random-write and have no open/close/finish/
         * reset state machine, so reject zone management aimed at one.
         */
        if (zone->d.zt == NVME_ZONE_TYPE_CONVENTIONAL) {
            return NVME_ZONE_INVAL_TRANSITION | NVME_DNR;
        }
        status = op_hndlr(ns, zone, zns_get_zone_state(zone), req);
    } else {
        if (proc_mask & NVME_PROC_CLOSED_ZONES) {
            QTAILQ_FOREACH_SAFE(zone, &ns->closed_zones, entry, next) {
                status = zns_bulk_proc_zone(ns, zone, proc_mask, op_hndlr, req);
                if (status && status != NVME_NO_COMPLETE) {
                    goto out;
                }
            }
        }
        if (proc_mask & NVME_PROC_OPENED_ZONES) {
            QTAILQ_FOREACH_SAFE(zone, &ns->imp_open_zones, entry, next) {
                status = zns_bulk_proc_zone(ns, zone, proc_mask, op_hndlr,
                                             req);
                if (status && status != NVME_NO_COMPLETE) {
                    goto out;
                }
            }

            QTAILQ_FOREACH_SAFE(zone, &ns->exp_open_zones, entry, next) {
                status = zns_bulk_proc_zone(ns, zone, proc_mask, op_hndlr,
                                             req);
                if (status && status != NVME_NO_COMPLETE) {
                    goto out;
                }
            }
        }
        if (proc_mask & NVME_PROC_FULL_ZONES) {
            QTAILQ_FOREACH_SAFE(zone, &ns->full_zones, entry, next) {
                status = zns_bulk_proc_zone(ns, zone, proc_mask, op_hndlr, req);
                if (status && status != NVME_NO_COMPLETE) {
                    goto out;
                }
            }
        }

        if (proc_mask & NVME_PROC_READ_ONLY_ZONES) {
            for (i = 0; i < ns->num_zones; i++, zone++) {
                status = zns_bulk_proc_zone(ns, zone, proc_mask, op_hndlr,
                                             req);
                if (status && status != NVME_NO_COMPLETE) {
                    goto out;
                }
            }
        }
    }

out:
    return status;
}

static uint16_t zns_get_mgmt_zone_slba_idx(FemuCtrl *n, NvmeNamespace *ns,
                                           NvmeCmd *c, uint64_t *slba,
                                           uint32_t *zone_idx)
{
    uint32_t dw10 = le32_to_cpu(c->cdw10);
    uint32_t dw11 = le32_to_cpu(c->cdw11);

    if (!n->zoned) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }

    *slba = ((uint64_t)dw11) << 32 | dw10;
    /* the stored size is little-endian, as zns_check_bounds() reads it */
    if (unlikely(*slba >= le64_to_cpu(ns->id_ns.nsze))) {
        *slba = 0;
        return NVME_LBA_RANGE | NVME_DNR;
    }

    *zone_idx = zns_zone_idx(ns, *slba);
    assert(*zone_idx < ns->num_zones);

    return NVME_SUCCESS;
}

static inline uint16_t zns_check_bounds(NvmeNamespace *ns, uint64_t slba,
                                        uint32_t nlb)
{
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);

    if (unlikely(UINT64_MAX - slba < nlb || slba + nlb > nsze)) {
        return NVME_LBA_RANGE | NVME_DNR;
    }

    return NVME_SUCCESS;
}

/*
 * qtest: wait up to *@ms milliseconds, or until a test sets it to 0, with
 * test_zone_held counting the waiters so a test can see the hold begin.
 */
static void zns_test_hold(FemuCtrl *n, uint32_t *ms)
{
    uint32_t i;

    if (likely(!qatomic_read(ms))) {
        return;
    }
    qatomic_inc(&n->test_zone_held);
    for (i = 0; i < qatomic_read(ms); i++) {
        g_usleep(1000);
    }
    qatomic_dec(&n->test_zone_held);
}

/* Backend read/write without latency emulation. */
static uint16_t zns_nvme_rw(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           NvmeRequest *req,bool append)
{
    FemuBlockMap map;
    int ret;
    NvmeRwCmd *rw = (NvmeRwCmd *)&req->cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb = (uint32_t)le16_to_cpu(rw->nlb) + 1;
    uint64_t data_size = zns_l2b(ns, nlb);
    uint64_t data_offset;
    uint64_t wp = 0;
    uint16_t status;

    NvmeZone *zone;
    NvmeZonedResult *res = (NvmeZonedResult *)&req->cqe;
    bool fault = false;

    assert(n->zoned);
    req->is_write = ((rw->opcode == NVME_CMD_WRITE) || (rw->opcode == NVME_CMD_ZONE_APPEND)) ? 1 : 0;

    status = nvme_check_mdts(n, data_size);
    /* the data pointer is walked with a 32-bit length */
    if (!status && data_size > UINT32_MAX) {
        status = NVME_INVALID_FIELD | NVME_DNR;
    }
    if (status) {
        goto err;
    }

    status = zns_check_bounds(ns, slba, nlb);
    if (status) {
        goto err;
    }

    /*
     * Map the data pointer before placing a write: placing moves the write
     * pointer, and a write refused afterwards for its pointer would leave
     * the zone expecting blocks that never arrive.
     */
    status = femu_map_blocks(n, &req->cmd, &map, data_size);
    if (status) {
        goto err;
    }

    if(req->is_write)
    {
        /*
         * Placing the write is one step: an append reads the write pointer to
         * decide where it lands and then moves it. Two appends on queues that
         * different pollers serve otherwise read the same pointer and are
         * placed on top of each other.
         */
        WITH_QEMU_LOCK_GUARD(&ns->zns->zone_lock) {
            /* a management command waiting for admitted writes goes first */
            while (ns->zns->draining) {
                qemu_cond_wait(&ns->zns->zone_cond, &ns->zns->zone_lock);
            }
            zone = zns_get_zone_by_slba(ns, slba);
            status = zns_check_zone_write(n, ns, zone, slba, nlb, append);
            /*
             * A write to an empty or closed zone opens it, which takes an open
             * (and for an empty zone an active) resource; make room or refuse
             * before anything moves. A conventional zone has no such state.
             */
            if (!status && zone->d.zt != NVME_ZONE_TYPE_CONVENTIONAL) {
                status = zns_auto_open_zone(ns, zone);
            }
            if (!status) {
                if (append) {
                    slba = zone->w_ptr;
                }
                req->zone_gen = qatomic_read(
                    &ns->zns->zgen[zns_zone_idx(ns, zone->d.zslba)]);
                /*
                 * Before the advance, which may fill and finish the zone.
                 * The guest clock starts at 0, and 0 means "not written".
                 */
                if (!zone->act_ns &&
                    zone->d.zt != NVME_ZONE_TYPE_CONVENTIONAL) {
                    zone->act_ns =
                        MAX(qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), 1);
                }
                /* finalize, on success or failure, takes it back */
                zone->inflight++;
                ns->zns->inflight_total++;
                req->zrwa_write = (zone->d.za & NVME_ZA_ZRWA_VALID) != 0;
                wp = zns_advance_zone_wp(ns, zone, nlb);
                zns_touch_open_zone(ns, zone);
            }
        }
        if (status) {
            femu_err("ZNS check zone write failed with status (%u)\n",
                     status);
            goto unmap;
        }
        /* only an append reports where it landed; DW0/1 are reserved otherwise */
        if (append) {
            res->slba = cpu_to_le64(wp);
        }
        /* qtest: hold an admitted write before its data copy */
        zns_test_hold(n, &n->test_zone_write_hold_ms);
    }
    else
    {
        WITH_QEMU_LOCK_GUARD(&ns->zns->zone_lock) {
            status = zns_check_zone_read(ns, slba, nlb);
        }
        if (status) {
            goto unmap;
        }

        /*
         * Deallocated or Unwritten Logical Block Error (DULBE) is an option on
         * NVMe drives that allows a storage array to deallocate blocks that are
         * part of a volume. Deallocating blocks on a drive can greatly reduce
         * the time it takes to initialize volumes. In addition, hosts can
         * deallocate logical blocks in the volume using the NVMe Dataset
         * Management command.
         */
        if (NVME_ERR_REC_DULBE(ns->err_rec)) {
            status = nvme_check_dulbe(n, ns, slba, slba + nlb);
            if (status) {
                goto unmap;
            }
        }
    }

    /*
     * Address the backend within this namespace's slice, as the NVM path does.
     * backend_offset is 0 for the first namespace, so a single zoned namespace
     * is addressed exactly as before; without it a zoned namespace in any later
     * slot would start at backend offset 0 and overwrite the namespace there.
     */
    data_offset = ns->backend_offset + zns_l2b(ns, slba);
    req->slba = slba;
    req->status = NVME_SUCCESS;
    req->nlb = nlb;

    ret = backend_rw(n, req, &map, data_offset);

    /*
     * The write pointer moved when the write was accepted, so a write whose
     * transfer failed still has to be finalized, or the zone would never catch
     * up with it. Only a complete transfer marks the range written.
     */
    if (ret && req->is_write) {
        WITH_QEMU_LOCK_GUARD(&ns->zns->zone_lock) {
            zns_finalize_zoned_write(ns, req, true);
        }
    }
    if (ret) {
        return nvme_backend_status(ret);
    }

    if(req->is_write)
    {
        struct zns_ssd *zns = ns->zns;

        nvme_track_dirty(n, ns, slba, nlb);
        WITH_QEMU_LOCK_GUARD(&zns->zone_lock) {
            zns_finalize_zoned_write(ns, req, false);

            /*
             * Take the zone read only on every Nth write. A real controller
             * does this when it can no longer program the zone; here it is
             * the only change a host does not cause, so it is what gives the
             * Changed Zone List and its notice something to carry. The
             * failing write itself is reported as a write fault, and later
             * writes to the zone are refused as read only by the state
             * machine.
             */
            if (zns->err_write_fail_period &&
                (++zns->err_write_counter % zns->err_write_fail_period) == 0) {
                NvmeZone *failed = zns_get_zone_by_slba(ns, slba);

                if (failed && zns_get_zone_state(failed) !=
                              NVME_ZONE_STATE_READ_ONLY) {
                    /*
                     * Read only is the end of the line for the zone, so the
                     * open and active resources it held have to go back. Left
                     * counted, they exhaust the namespace's budget for zones
                     * that can never be opened again, and the shutdown walk
                     * -- which finds the zone on no list -- ends on an
                     * assertion that the open count reached zero.
                     */
                    zns_release_zone_resources(ns, failed);
                    zns_assign_zone_state(ns, failed,
                                          NVME_ZONE_STATE_READ_ONLY);
                    zns_record_changed_zone(ns, failed->d.zslba);
                    zns->err_write_injected++;
                }
                fault = true;
            }
        }

        if (fault) {
            return NVME_WRITE_FAULT | NVME_DNR;
        }
    }

    ns->zns->active_zone = zns_zone_idx(ns,slba);
    return NVME_SUCCESS;
unmap:
    femu_unmap_blocks(&map);
err:
    return status | NVME_DNR;
}

/*
 * Wait, with zone_lock held, until the writes admitted to @zone, or to every
 * zone when @zone is NULL, are finalized. Admission moves the write pointer
 * and finalization moves the descriptor's, with the lock released between
 * them for the data copy; a Reset or Finish in that gap left the two apart
 * and let a reset zone take the old data back. Waiting puts the command after
 * those writes, one order the host could have seen. The writer copies on its
 * own poller and needs nothing this one holds, so the wait ends.
 */
static void zns_drain_writes(NvmeNamespace *ns, NvmeZone *zone)
{
    struct zns_ssd *zns = ns->zns;
    bool waited = false;

    zns->draining++;
    while (zone ? zone->inflight : zns->inflight_total) {
        if (!waited) {
            /* qtest: a test waits on this to see the drain begin */
            qatomic_inc(&ns->ctrl->test_zone_draining);
            waited = true;
        }
        qemu_cond_wait(&zns->zone_cond, &zns->zone_lock);
    }
    if (waited) {
        qatomic_dec(&ns->ctrl->test_zone_draining);
    }
    if (!--zns->draining) {
        qemu_cond_broadcast(&zns->zone_cond);
    }
}

static uint16_t zns_zone_mgmt_send(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = (NvmeCmd *)&req->cmd;
    NvmeNamespace *ns = req->ns;
    NvmeZone *zone;
    uintptr_t *resets;
    uint8_t *zd_ext;
    g_autofree uint8_t *staged = NULL;
    uint32_t dw13 = le32_to_cpu(cmd->cdw13);
    uint64_t slba = 0;
    uint32_t zone_idx = 0;
    uint16_t status;
    uint8_t action;
    bool all;
    bool zrwa;
    enum NvmeZoneProcessingMask proc_mask = NVME_PROC_CURRENT_ZONE;

    action = dw13 & 0xff;
    all = dw13 & 0x100;

    req->status = NVME_SUCCESS;

    /*
     * Stage Set Zone Descriptor Extension data from guest memory before taking
     * zone_lock so DMA never runs under the zone lock (avoiding BQL inversion
     * and leaving zd_ext untouched if the state check rejects the command).
     */
    if (action == NVME_ZONE_ACTION_SET_ZD_EXT) {
        if (all || !ns->zd_extension_size) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        status = zns_get_mgmt_zone_slba_idx(n, ns, cmd, &slba, &zone_idx);
        if (status) {
            return status;
        }
        zone = &ns->zone_array[zone_idx];
        if (slba != zone->d.zslba) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (zone->d.zt == NVME_ZONE_TYPE_CONVENTIONAL) {
            return NVME_ZONE_INVAL_TRANSITION | NVME_DNR;
        }
        staged = g_try_malloc0(ns->zd_extension_size);
        if (!staged) {
            return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
        }
        status = dma_write_cmd(n, cmd, staged, ns->zd_extension_size);
        if (status) {
            return status;
        }
    }

    /* every action here moves zones between the state lists */
    QEMU_LOCK_GUARD(&ns->zns->zone_lock);

    if (!all) {
        status = zns_get_mgmt_zone_slba_idx(n, ns, cmd, &slba, &zone_idx);
        if (status) {
            return status;
        }
    }

    zone = &ns->zone_array[zone_idx];
    zns_drain_writes(ns, all ? NULL : zone);
    /*
     * An explicit ZRWA flush names a boundary inside the zone; every other
     * action addresses its zone by the zone's start LBA.
     */
    if (action != NVME_ZONE_ACTION_FLUSH_ZRWA && slba != zone->d.zslba) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    switch (action) {
    case NVME_ZONE_ACTION_OPEN:
        /* check before opening so a rejection leaves the zone as it was */
        zrwa = !all && zns_zrwa_wanted(zone, dw13);
        if (zrwa) {
            status = zns_zrwa_check_alloc(ns, zone);
            if (status) {
                return status | NVME_DNR;
            }
        }
        if (all) {
            NvmeZone *closed;
            uint32_t nr_closed = 0;

            /*
             * Open with Select All opens every closed zone or none: stopping
             * at the first that does not fit left the earlier ones open
             * (ZNS 1.4, 3.4.3.1.4).
             */
            QTAILQ_FOREACH(closed, &ns->closed_zones, entry) {
                nr_closed++;
            }
            if (ns->max_open_zones &&
                ns->nr_open_zones + nr_closed > ns->max_open_zones) {
                return NVME_ZONE_TOO_MANY_OPEN | NVME_DNR;
            }
            proc_mask = NVME_PROC_CLOSED_ZONES;
        }
        status = zns_do_zone_op(ns, zone, proc_mask, zns_open_zone, req);
        if (status == NVME_SUCCESS && zrwa) {
            zns_zrwa_alloc(ns, zone);
        }
        break;
    case NVME_ZONE_ACTION_FLUSH_ZRWA:
        /*
         * Explicit flush: move the write pointer up to and including the named
         * boundary, which must sit inside the active window and end on a flush
         * granularity. Only meaningful on a zone that holds a ZRWA.
         */
        /* Select All is not defined for this action (ZNS 1.4, 3.4.3.1.3) */
        if (all) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (!(zone->d.za & NVME_ZA_ZRWA_VALID)) {
            return NVME_INVALID_ZONE_OP | NVME_DNR;
        }
        if (slba < zone->w_ptr || slba >= zone->w_ptr + ns->zrwa_size ||
            slba >= zns_zone_wr_boundary(zone)) {
            return NVME_INVALID_ZONE_OP | NVME_DNR;
        }
        if (((slba - zone->w_ptr + 1) % ns->zrwafg_size) != 0) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        /* flushing a closed zone brings it back to implicitly open */
        if (zns_get_zone_state(zone) == NVME_ZONE_STATE_CLOSED) {
            status = zns_auto_open_zone(ns, zone);
            if (status) {
                return status;
            }
            zns_aor_inc_open(ns);
            zns_assign_zone_state(ns, zone, NVME_ZONE_STATE_IMPLICITLY_OPEN);
        }
        zns_touch_open_zone(ns, zone);
        zone->w_ptr = slba + 1;
        zone->d.wp = zone->w_ptr;
        if (zone->w_ptr >= zns_zone_wr_boundary(zone)) {
            zns_zrwa_release(ns, zone);
            zns_zone_set_full(ns, zone);
            zns_finish_note(ns, zone, NULL, true);
        }
        status = NVME_SUCCESS;
        break;
    case NVME_ZONE_ACTION_CLOSE:
        if (all) {
            proc_mask = NVME_PROC_OPENED_ZONES;
        }
        status = zns_do_zone_op(ns, zone, proc_mask, zns_close_zone, req);
        break;
    case NVME_ZONE_ACTION_FINISH:
        if (all) {
            proc_mask = NVME_PROC_OPENED_ZONES | NVME_PROC_CLOSED_ZONES;
        }
        status = zns_do_zone_op(ns, zone, proc_mask, zns_finish_zone, req);
        break;
    case NVME_ZONE_ACTION_RESET:
        if (unlikely(n->io_trace_extended) && !all) {
            req->trace_slba = slba;
        }
        resets = (uintptr_t *)&req->opaque;

        if (all) {
            proc_mask = NVME_PROC_OPENED_ZONES | NVME_PROC_CLOSED_ZONES |
                NVME_PROC_FULL_ZONES;
        }
        *resets = 1;
        status = zns_do_zone_op(ns, zone, proc_mask, zns_reset_zone, req);
        (*resets)--;
        break;
    case NVME_ZONE_ACTION_OFFLINE:
        if (all) {
            proc_mask = NVME_PROC_READ_ONLY_ZONES;
        }
        status = zns_do_zone_op(ns, zone, proc_mask, zns_offline_zone, req);
        break;
    case NVME_ZONE_ACTION_SET_ZD_EXT: {
        if (all || !ns->zd_extension_size) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        /*
         * This is the one action that does not go through zns_do_zone_op(),
         * which is where a conventional zone is refused. Accepted, it took the
         * zone to Closed holding an active resource nothing gives back: a
         * conventional zone's writes never touch the state machine that would,
         * so it stays Closed, and a later Finish of all zones walks that list
         * and leaves it Full, after which it takes no writes at all.
         */
        if (zone->d.zt == NVME_ZONE_TYPE_CONVENTIONAL) {
            return NVME_ZONE_INVAL_TRANSITION | NVME_DNR;
        }
        /* this action allocates a ZRWA just as Open Zone does */
        zrwa = zns_zrwa_wanted(zone, dw13);
        if (zrwa) {
            status = zns_zrwa_check_alloc(ns, zone);
            if (status) {
                return status | NVME_DNR;
            }
        }
        status = zns_set_zd_ext(ns, zone);
        if (status == NVME_SUCCESS) {
            if (zrwa) {
                zns_zrwa_alloc(ns, zone);
            }
            zd_ext = zns_get_zd_extension(ns, zone_idx);
            memcpy(zd_ext, staged, ns->zd_extension_size);
            return status;
        }
        break;
    }
    default:
        status = NVME_INVALID_FIELD;
    }

    if (status) {
        status |= NVME_DNR;
    }

    return status;
}

/* Zone Receive Action Specific 9h: zones with one of the attributes below */
#define ZNS_ZONE_REPORT_ATTRS   0x9

static bool zns_zone_matches_filter(uint32_t zafs, NvmeZone *zl)
{
    NvmeZoneState zs = zns_get_zone_state(zl);

    switch (zafs) {
    case NVME_ZONE_REPORT_ALL:
        return true;
    case NVME_ZONE_REPORT_EMPTY:
        return zs == NVME_ZONE_STATE_EMPTY;
    case NVME_ZONE_REPORT_IMPLICITLY_OPEN:
        return zs == NVME_ZONE_STATE_IMPLICITLY_OPEN;
    case NVME_ZONE_REPORT_EXPLICITLY_OPEN:
        return zs == NVME_ZONE_STATE_EXPLICITLY_OPEN;
    case NVME_ZONE_REPORT_CLOSED:
        return zs == NVME_ZONE_STATE_CLOSED;
    case NVME_ZONE_REPORT_FULL:
        return zs == NVME_ZONE_STATE_FULL;
    case NVME_ZONE_REPORT_READ_ONLY:
        return zs == NVME_ZONE_STATE_READ_ONLY;
    case NVME_ZONE_REPORT_OFFLINE:
        return zs == NVME_ZONE_STATE_OFFLINE;
    case ZNS_ZONE_REPORT_ATTRS:
        /* Zone Finished by Controller, Finish or Reset Zone Recommended */
        return zl->d.za & 0x7;
    default:
        return false;
    }
}

/*
 * Build a zone report under the zone lock. The caller sends it once the lock
 * is released: a transfer can wait on host memory, and the admin thread takes
 * this lock while it holds the BQL.
 */
static uint16_t zns_zone_report_build(FemuCtrl *n, NvmeRequest *req,
                                      uint64_t data_size, void **report,
                                      uint64_t *report_len)
{
    NvmeCmd *cmd = (NvmeCmd *)&req->cmd;
    NvmeNamespace *ns = req->ns;
    uint32_t dw13 = le32_to_cpu(cmd->cdw13);
    uint32_t zone_idx, zra, zrasf, partial;
    uint64_t max_zones, built, nr_zones = 0;
    uint16_t status;
    uint64_t slba;
    uint32_t i;
    NvmeZoneDescr *z;
    NvmeZone *zone;
    NvmeZoneReportHeader *header;
    void *buf, *buf_p;
    size_t zone_entry_sz;

    /* the report is a snapshot, so no write may land in the middle of it */
    QEMU_LOCK_GUARD(&ns->zns->zone_lock);
    /* qtest: keep the lock busy, as a long report build does */
    zns_test_hold(n, &n->test_zone_lock_hold_ms);

    status = zns_get_mgmt_zone_slba_idx(n, ns, cmd, &slba, &zone_idx);
    if (status) {
        return status;
    }

    zra = dw13 & 0xff;
    if (zra != NVME_ZONE_REPORT && zra != NVME_ZONE_REPORT_EXTENDED) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (zra == NVME_ZONE_REPORT_EXTENDED && !ns->zd_extension_size) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    zrasf = (dw13 >> 8) & 0xff;
    if (zrasf > NVME_ZONE_REPORT_OFFLINE && zrasf != ZNS_ZONE_REPORT_ATTRS) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (data_size > UINT32_MAX || data_size < sizeof(NvmeZoneReportHeader)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    status = nvme_check_mdts(n, data_size);
    if (status) {
        return status;
    }

    partial = (dw13 >> 16) & 0x01;

    zone_entry_sz = sizeof(NvmeZoneDescr);
    if (zra == NVME_ZONE_REPORT_EXTENDED) {
        zone_entry_sz += ns->zd_extension_size;
    }

    /*
     * Without MDTS the host may ask for gigabytes, far more than there are
     * zones to describe. Build only the descriptors that can exist and send
     * zeroes for the rest; its whole buffer is still transferred, since an
     * SGL has to describe exactly that much.
     */
    max_zones = (data_size - sizeof(NvmeZoneReportHeader)) / zone_entry_sz;
    max_zones = MIN(max_zones, ns->num_zones - zone_idx);
    built = MIN(data_size,
                sizeof(NvmeZoneReportHeader) + max_zones * zone_entry_sz);
    buf = g_malloc0(built);

    /*
     * Count over the zones that exist. The namespace may hold a partial zone's
     * worth of blocks past the last whole zone, which is not in zone_array.
     */
    for (i = zone_idx; i < ns->num_zones; i++) {
        if (partial && nr_zones >= max_zones) {
            break;
        }
        if (zns_zone_matches_filter(zrasf, &ns->zone_array[i])) {
            nr_zones++;
        }
    }
    header = (NvmeZoneReportHeader *)buf;
    header->nr_zones = cpu_to_le64(nr_zones);

    buf_p = buf + sizeof(NvmeZoneReportHeader);
    for (; zone_idx < ns->num_zones && max_zones > 0; zone_idx++) {
        zone = &ns->zone_array[zone_idx];
        if (zns_zone_matches_filter(zrasf, zone)) {
            z = (NvmeZoneDescr *)buf_p;
            buf_p += sizeof(NvmeZoneDescr);

            z->zt = zone->d.zt;
            z->zs = zone->d.zs;
            z->zcap = cpu_to_le64(zone->d.zcap);
            z->zslba = cpu_to_le64(zone->d.zslba);
            z->za = zone->d.za;

            if (zns_wp_is_valid(zone)) {
                z->wp = cpu_to_le64(zone->d.wp);
            } else {
                z->wp = cpu_to_le64(~0ULL);
            }

            if (zra == NVME_ZONE_REPORT_EXTENDED) {
                if (zone->d.za & NVME_ZA_ZD_EXT_VALID) {
                    memcpy(buf_p, zns_get_zd_extension(ns, zone_idx),
                           ns->zd_extension_size);
                }
                buf_p += ns->zd_extension_size;
            }

            max_zones--;
        }
    }

    *report = buf;
    *report_len = built;
    return NVME_SUCCESS;
}

static uint16_t zns_zone_mgmt_recv(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = (NvmeCmd *)&req->cmd;
    /* cdw12 is zero-based number of dwords to return. Convert to bytes */
    uint64_t data_size = ((uint64_t)le32_to_cpu(cmd->cdw12) + 1) << 2;
    uint64_t built;
    uint16_t status;
    void *buf;

    req->status = NVME_SUCCESS;
    status = zns_zone_report_build(n, req, data_size, &buf, &built);
    if (status) {
        return status;
    }
    /* qtest: hold the transfer, with the zone lock free */
    zns_test_hold(n, &n->test_zone_report_hold_ms);
    status = dma_read_cmd_fill(n, cmd, buf, built, data_size);

    g_free(buf);

    return status;
}

static uint16_t zns_admin_cmd(FemuCtrl *n, NvmeCmd *cmd)
{
    switch (cmd->opcode) {
    default:
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
}

static uint16_t zns_io_cmd(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           NvmeRequest *req)
{
    switch (cmd->opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_WRITE:
        return zns_nvme_rw(n, ns, cmd, req,false);
    case NVME_CMD_ZONE_APPEND:
        return zns_nvme_rw(n, ns, cmd, req,true);
    case NVME_CMD_ZONE_MGMT_SEND:
        return zns_zone_mgmt_send(n, req);
    case NVME_CMD_ZONE_MGMT_RECV:
        return zns_zone_mgmt_recv(n, req);
    }

    return NVME_INVALID_OPCODE | NVME_DNR;
}

static void zns_set_ctrl_str(FemuCtrl *n, NvmeNamespace *ns)
{
    static int fsid_zns = 0;
    const char *zns_mn = "FEMU ZMS-SSD Controller [by Misao]";
    const char *zns_sn = "vZNSSD";

    nvme_set_ctrl_name(n, ns, zns_mn, zns_sn, &fsid_zns);
}

static void zns_set_ctrl(FemuCtrl *n)
{
    uint8_t *pci_conf = n->parent_obj.config;

    pci_config_set_vendor_id(pci_conf, PCI_VENDOR_ID_INTEL);
    pci_config_set_device_id(pci_conf, 0x5845);
}

static void zns_init_blk(struct zns_blk *blk,int num_blk,int blkidx,int flash_type)
{
    blk->nand_type = flash_type;
    blk->reads = 0;
    blk->programmed_ns = 0;
    blk->page_wp = 0;
}

static void zns_init_plane(struct zns_plane *plane,int num_blk,int flash_type)
{
    plane->blk = g_malloc0(sizeof(struct zns_blk) * num_blk);
    for (int i = 0; i < num_blk; i++) {
        zns_init_blk(&plane->blk[i],num_blk,i,flash_type);
    }
    plane->next_plane_avail_time = 0;
}

static void zns_init_fc(struct zns_fc *fc,uint8_t num_plane,uint8_t num_blk,int flash_type)
{
    fc->plane = g_malloc0(sizeof(struct zns_plane) * num_plane);
    for(int i = 0;i < num_plane;i++)
    {
        zns_init_plane(&fc->plane[i],num_blk,flash_type);
    }
    fc->next_fc_avail_time = 0;
}

static void zns_init_ch(struct zns_ch *ch, uint8_t num_lun,uint8_t num_plane, uint8_t num_blk,int flash_type)
{
    ch->fc = g_malloc0(sizeof(struct zns_fc) * num_lun);
    for (int i = 0; i < num_lun; i++) {
        zns_init_fc(&ch->fc[i],num_plane,num_blk,flash_type);
    }
    ch->next_ch_avail_time = 0;
}

static bool zns_init_params(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    struct zns_ssd *id_zns;
    int i;

    id_zns = g_malloc0(sizeof(struct zns_ssd));
    id_zns->ctrl = n;
    /* Inverted entries make untouched anonymous pages empty mappings. */
    id_zns->l2p_sz = ns->size / LOGICAL_PAGE_SIZE;
    if (id_zns->l2p_sz > SIZE_MAX / sizeof(*id_zns->maptbl)) {
        error_setg(errp, "FEMU ZNS: L2P table exceeds address space");
        g_free(id_zns);
        return false;
    }
    id_zns->maptbl = mmap(NULL, id_zns->l2p_sz * sizeof(*id_zns->maptbl),
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (id_zns->maptbl != MAP_FAILED && n->numa_local_memory) {
        size_t bytes = id_zns->l2p_sz * sizeof(*id_zns->maptbl);

        if (!backend_bind_node(id_zns->maptbl, bytes, n->io_numa_node)) {
            error_setg_errno(errp, errno, "cannot bind ZNS mapping table");
            munmap(id_zns->maptbl, bytes);
            g_free(id_zns);
            return false;
        }
    }
    if (id_zns->maptbl == MAP_FAILED) {
        error_setg_errno(errp, errno, "FEMU ZNS: cannot map L2P table");
        g_free(id_zns);
        return false;
    }
    id_zns->num_ch = n->zns_params.zns_num_ch;
    id_zns->num_lun = n->zns_params.zns_num_lun;
    id_zns->num_plane = n->zns_params.zns_num_plane;
    id_zns->num_blk = n->zns_params.zns_num_blk;
    id_zns->num_page = ns->size/ZNS_PAGE_SIZE/(id_zns->num_ch*id_zns->num_lun*id_zns->num_blk);
    id_zns->lbasz = 1 << zns_ns_lbads(ns);
    id_zns->flash_type = n->zns_params.zns_flash_type;
    /* as bbssd: an explicit rating wins, else the one the cell type implies */
    id_zns->rated_pe_cycles = n->pe_cycles_rated ? n->pe_cycles_rated :
                              get_rated_pe_cycles(id_zns->flash_type);

    /*
     * A zone spans chnls_per_zone channels; unset (or the full count) keeps the
     * original full-width zone. It has to divide the channel count so the zones
     * sharing a block index split evenly into channel groups.
     */
    id_zns->chnls_per_zone = ns->zns_chnls_per_zone ? ns->zns_chnls_per_zone :
                                                      id_zns->num_ch;
    /* the same rule for the LUNs a zone spans on each of its channels */
    id_zns->luns_per_zone = ns->zns_luns_per_zone ? ns->zns_luns_per_zone :
                                                    id_zns->num_lun;
    id_zns->zone_order_lun = ns->zns_zone_order_lun;

    id_zns->ch = g_malloc0(sizeof(struct zns_ch) * id_zns->num_ch);
    for (i =0; i < id_zns->num_ch; i++) {
        zns_init_ch(&id_zns->ch[i], id_zns->num_lun,id_zns->num_plane,id_zns->num_blk,id_zns->flash_type);
    }

    id_zns->wp.ch = 0;
    id_zns->wp.lun = 0;

    /* init the SRAM */
    /* one program covers every plane of a die; the flush walks the same set */
    id_zns->program_unit = ZNS_PAGE_SIZE * id_zns->flash_type * id_zns->num_plane;
    /*
     * A stripe is one program unit on each die of a zone, so a full cache
     * programs each die once. Sized from the whole device, a narrow zone's
     * cache held several programs per die, and a flush ran them in series.
     */
    id_zns->stripe_unit = id_zns->program_unit * id_zns->chnls_per_zone *
                          id_zns->luns_per_zone;
    /*
     * One write cache stages the partial stripe of one zone, so a device
     * needs as many as it lets the host keep open: an open-zone limit
     * exists to bound exactly these per-zone buffers (Bjorling et al.,
     * ATC'21). Fewer caches than concurrent writers makes every write
     * evict another zone's cache and pay a synchronous flush.
     */
    if (n->zns_params.zns_num_wc) {
        id_zns->cache.num_wc = n->zns_params.zns_num_wc;
    } else if (n->zns_params.zns_max_open) {
        id_zns->cache.num_wc = n->zns_params.zns_max_open;
    } else {
        id_zns->cache.num_wc = ZNS_DEFAULT_NUM_WRITE_CACHE;
    }
    id_zns->cache.write_cache = g_malloc0(sizeof(struct zns_write_cache) * id_zns->cache.num_wc);
    for(i =0; i < id_zns->cache.num_wc; i++)
    {
        id_zns->cache.write_cache[i].sblk = INVALID_SBLK;
        id_zns->cache.write_cache[i].used = 0;
        id_zns->cache.write_cache[i].cap = (id_zns->stripe_unit/LOGICAL_PAGE_SIZE);
        id_zns->cache.write_cache[i].lpns = g_malloc0(sizeof(uint64_t) * id_zns->cache.write_cache[i].cap);
    }

    femu_log("===========================================\n");
    femu_log("|        ZMS HW Configuration()           |\n");
    femu_log("===========================================\n");
    femu_log("|\tnchnl\t: %lu\t|\tchips per chnl\t: %lu\t|\tplanes per chip\t: %lu\t|\tblks per plane\t: %lu\t|\tpages per blk\t: %lu\t|\n",id_zns->num_ch,id_zns->num_lun,id_zns->num_plane,id_zns->num_blk,id_zns->num_page);
    femu_log("|\tprogram unit\t: %lu KiB\t|\tstripe unit\t: %lu KiB\t|\t# of write caches\t: %u\t|\t size of write caches (4KiB)\t: %lu\t|\n",id_zns->program_unit/(KiB),id_zns->stripe_unit/(KiB),id_zns->cache.num_wc,(id_zns->stripe_unit/LOGICAL_PAGE_SIZE));
    femu_log("===========================================\n");

    /* use the average read latency */
    id_zns->timing.pg_rd_lat[SLC] = SLC_READ_LATENCY_NS;
    id_zns->timing.pg_rd_lat[TLC] = TLC_READ_LATENCY_NS;
    id_zns->timing.pg_rd_lat[QLC] = QLC_READ_LATENCY_NS;

    /* no partial page programs */
    id_zns->timing.pg_wr_lat[SLC] = SLC_PROGRAM_LATENCY_NS;
    id_zns->timing.pg_wr_lat[TLC] = TLC_PROGRAM_LATENCY_NS;
    id_zns->timing.pg_wr_lat[QLC] = QLC_PROGRAM_LATENCY_NS;

    /* copied from nand.h */
    id_zns->timing.blk_er_lat[SLC] = SLC_BLOCK_ERASE_LATENCY_NS;
    id_zns->timing.blk_er_lat[TLC] = TLC_BLOCK_ERASE_LATENCY_NS;
    id_zns->timing.blk_er_lat[QLC] = QLC_BLOCK_ERASE_LATENCY_NS;

    /*
     * The values above are the built-in figures for each cell type. bbssd takes
     * its timing from properties and ZNS did not, which left no way to model a
     * different part -- or an erase at all -- without editing the source. A
     * non-zero knob overrides the entry for the configured cell type; 0 keeps
     * the built-in one, so an unset device behaves exactly as before.
     */
    if (n->zns_params.zns_pg_rd_lat) {
        id_zns->timing.pg_rd_lat[id_zns->flash_type] =
            n->zns_params.zns_pg_rd_lat;
    }
    if (n->zns_params.zns_pg_wr_lat) {
        id_zns->timing.pg_wr_lat[id_zns->flash_type] =
            n->zns_params.zns_pg_wr_lat;
    }
    if (n->zns_params.zns_blk_er_lat) {
        id_zns->timing.blk_er_lat[id_zns->flash_type] =
            n->zns_params.zns_blk_er_lat;
    }

    /*
     * Channel bus phases. The array timing above is per die; the bus is
     * shared by every die on a channel, so a non-zero phase makes reads and
     * programs on one channel queue for the transfer even when they land on
     * different planes. All three default to 0, which leaves the bus out of
     * the model as before.
     */
    id_zns->timing.cmd_addr_lat = n->zns_params.zns_cmd_addr_lat;
    id_zns->timing.pg_xfer_lat = n->zns_params.zns_pg_xfer_lat;
    id_zns->timing.status_lat = n->zns_params.zns_status_lat;
    /* P/E suspend: default off, so the plane rule is bit-identical to before */
    id_zns->timing.pe_suspend = (n->zns_params.zns_pe_suspend != 0);
    id_zns->timing.tsusp_ns = n->zns_params.zns_tsusp_ns;
    /* LUN contention: default off, so the plane-only timing stays as before */
    id_zns->timing.lun_contention = (n->zns_params.zns_lun_contention != 0);
    /* reset by fill: default off, so a reset erases every block as before */
    id_zns->timing.reset_by_fill = (n->zns_params.zns_reset_by_fill != 0);
    /* page types and ECC wear: default off, so a read keeps one latency */
    id_zns->timing.page_types = (n->zns_params.zns_page_types != 0);
    id_zns->timing.ecc_retention_sec = n->zns_params.zns_ecc_retention_sec;
    id_zns->timing.ecc_disturb_reads = n->zns_params.zns_ecc_disturb_reads;
    id_zns->timing.ecc_step_ns = n->zns_params.zns_ecc_step_ns;
    if (id_zns->timing.page_types) {
        init_nand_flash(n);     /* the shared per-page-type tables */
    }

    /*
     * Optional write-fault injection. One write in N fails and takes its zone
     * read only, which is a change the host did not ask for and so is the one
     * thing that belongs in the Changed Zone List. Counted rather than drawn at
     * random, so a run repeats. 0 leaves it off.
     */
    id_zns->err_write_fail_period = 0;
    id_zns->err_write_counter = 0;
    id_zns->err_write_injected = 0;
    if (n->err_write_fail_ppm) {
        id_zns->err_write_fail_period = 1000000u / n->err_write_fail_ppm;
        if (id_zns->err_write_fail_period < 1) {
            id_zns->err_write_fail_period = 1;
        }
    }

    id_zns->dataplane_started_ptr = &n->dataplane_started;

    ns->zns = id_zns;
    qemu_mutex_init(&id_zns->zone_lock);
    qemu_cond_init(&id_zns->zone_cond);
    return true;
}

static int zns_init_zone_cap(FemuCtrl *n, NvmeNamespace *ns)
{

    assert(ns->zns);
    struct zns_ssd* zns  = ns->zns;
    n->zoned = true;
    n->zasl_bs = n->zns_params.zns_zasl_bs;
    ns->zone_size_bs = zns->chnls_per_zone * zns->luns_per_zone *
                       zns->num_plane * zns->num_page * ZNS_PAGE_SIZE;
    /* keep a user-set capacity; 0 means the zone is fully usable */
    /* cross_zone_read comes from the device property; do not clear it here */
    /*
     * Optional resource limits (all default 0 = unlimited / no extension, so an
     * unconfigured device is unchanged). zns_init_zone_geometry() validates these
     * against the zone count, and zns_init_zoned_state() allocates the descriptor
     * extension area, both after this point.
     */
    ns->max_active_zones = n->zns_params.zns_max_active;
    ns->max_open_zones = n->zns_params.zns_max_open;
    ns->zd_extension_size = n->zns_params.zns_zd_ext_size;

    return 0;
}

static int zns_start_ctrl(FemuCtrl *n)
{
    /*
     * This mode is written around a 4 KiB page. The size comes from CC.MPS,
     * which the host chooses up to the mpsmax the controller advertises, so
     * asserting on it let a guest kill the process; refuse to become ready
     * instead, which is what the host is told a rejected CC means.
     */
    if (n->page_size != 4096) {
        femu_err("zoned mode needs a 4 KiB memory page; the host asked for "
                 "%u via CC.MPS\n", n->page_size);
        return -1;
    }

    if (!n->zasl_bs) {
        /* Keep inheritance on the checked MDTS path, even for MDTS >= 20. */
        n->zasl = 0;
    } else {
        if (n->zasl_bs < n->page_size) {
            femu_err("ZASL too small (%dB), must >= 1 page (4K)\n", n->zasl_bs);
            return -1;
        }
        /* ZNS 1.4 Figure 51. A uint32_t cap gives at most 2^19 pages. */
        n->zasl = 31 - clz32(n->zasl_bs / n->page_size);
        if (n->mdts && n->zasl > n->mdts) {
            n->zasl = n->mdts;
        }
    }

    return 0;
}

/*
 * Refuse a geometry the PPA fields cannot hold or the timing tables cannot
 * serve. Checked before anything is derived from it: an oversized axis
 * would wrap in the PPA and silently alias onto lower indices, and a cell
 * type outside the tables would index past them.
 */
static bool zns_check_params(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    ZNSCtrlParams *p = &n->zns_params;
    uint64_t dies;

    /* the LUN and block counts are 8-bit properties and always fit their fields */
    if (p->zns_num_ch < 1 || p->zns_num_ch > (1 << CH_BITS) ||
        p->zns_num_lun < 1 ||
        p->zns_num_plane < 1 || p->zns_num_plane > (1 << PL_BITS) ||
        p->zns_num_blk < 1) {
        error_setg(errp, "zns geometry out of range: zns_num_ch in [1, %d], "
                   "zns_num_lun >= 1, zns_num_plane in [1, %d], "
                   "zns_num_blk >= 1", 1 << CH_BITS, 1 << PL_BITS);
        return false;
    }
    dies = (uint64_t)p->zns_num_ch * p->zns_num_lun * p->zns_num_blk;
    if (ns->size / ZNS_PAGE_SIZE / dies < 1 ||
        ns->size / ZNS_PAGE_SIZE / dies > (1 << PG_BITS)) {
        error_setg(errp, "zns geometry gives %" PRIu64 " pages per block; "
                   "must be in [1, %d]", ns->size / ZNS_PAGE_SIZE / dies,
                   1 << PG_BITS);
        return false;
    }
    if (ns->zns_chnls_per_zone && p->zns_num_ch % ns->zns_chnls_per_zone) {
        error_setg(errp, "zns_chnls_per_zone %u must divide zns_num_ch %u",
                   ns->zns_chnls_per_zone, p->zns_num_ch);
        return false;
    }
    if (ns->zns_luns_per_zone && p->zns_num_lun % ns->zns_luns_per_zone) {
        error_setg(errp, "zns_luns_per_zone %u must divide zns_num_lun %u",
                   ns->zns_luns_per_zone, p->zns_num_lun);
        return false;
    }
    if (p->zns_rotate_planes && p->zns_num_plane < 2) {
        error_setg(errp, "zns_rotate_planes needs at least two planes");
        return false;
    }
    if (p->zns_zone_order && strcmp(p->zns_zone_order, "ch") &&
        strcmp(p->zns_zone_order, "lun")) {
        error_setg(errp, "zns_zone_order must be ch or lun, not '%s'",
                   p->zns_zone_order);
        return false;
    }
    if (p->zns_flash_type < SLC || p->zns_flash_type >= MAX_FLASH_TYPE) {
        error_setg(errp, "zns_flash_type must be in [%d, %d]", SLC, PLC);
        return false;
    }
    /* the shared page type tables stop at QLC */
    if (p->zns_page_types && p->zns_flash_type > QLC) {
        error_setg(errp, "zns_page_types needs zns_flash_type %d to %d; "
                   "type %d has no page type table", SLC, QLC,
                   p->zns_flash_type);
        return false;
    }
    /*
     * The caches are allocated before the zone count is known, so bound the
     * count here by the most zones this geometry could have; the exact bound
     * is applied once the zones exist. Unbounded, a large value failed the
     * allocation and aborted. Each LUN group of a channel holds its own
     * zones, so a narrower zns_luns_per_zone allows more.
     */
    {
        uint64_t lun_groups = ns->zns_luns_per_zone ?
                              p->zns_num_lun / ns->zns_luns_per_zone : 1;
        uint64_t most = (uint64_t)p->zns_num_ch * p->zns_num_blk * lun_groups;

        if (p->zns_num_wc > most) {
            error_setg(errp, "zns_num_wc (%u) exceeds the %" PRIu64 " zones "
                       "this geometry can have at most", p->zns_num_wc, most);
            return false;
        }
    }
    if (p->zns_pg_rd_lat < 0 || p->zns_pg_wr_lat < 0 || p->zns_blk_er_lat < 0 ||
        p->zns_cmd_addr_lat < 0 || p->zns_pg_xfer_lat < 0 ||
        p->zns_status_lat < 0 || p->zns_tsusp_ns < 0 ||
        p->zns_ecc_step_ns < 0) {
        error_setg(errp, "zns NAND timing knobs must not be negative");
        return false;
    }
    if (p->zns_ecc_retention_sec < 0 ||
        ((p->zns_ecc_retention_sec || p->zns_ecc_disturb_reads) &&
         !p->zns_ecc_step_ns)) {
        error_setg(errp, "zns_ecc_retention_sec must be nonnegative and "
                   "retention or zns_ecc_disturb_reads needs zns_ecc_step_ns");
        return false;
    }
    /*
     * The page type spread multiplies the read time by up to the number of
     * page types, and four ECC steps add four times the step; keep both
     * well inside 64-bit nanoseconds.
     */
    if (p->zns_ecc_step_ns > ZNS_TIMING_MAX_NS ||
        (p->zns_page_types && p->zns_pg_rd_lat > ZNS_TIMING_MAX_NS)) {
        error_setg(errp, "zns_ecc_step_ns, and zns_pg_rd_lat with "
                   "zns_page_types, must be at most %" PRId64 " ns (1 hour)",
                   (int64_t)ZNS_TIMING_MAX_NS);
        return false;
    }
    /*
     * The media model divides a 4 KiB logical page by the block size, so a
     * block larger than that gives no sectors per page and divides by zero on
     * the first read or write.
     */
    if (zns_ns_lbads(ns) > 12) {
        error_setg(errp, "zoned namespaces need a logical block of 4 KiB or "
                   "less; lba_index selects %u bytes", 1u << zns_ns_lbads(ns));
        return false;
    }
    return true;
}

/* charge @ns for the zoned state zns_init() built; see query-femu-memory */
static void zns_mem_charge(NvmeNamespace *ns)
{
    struct zns_ssd *zns = ns->zns;
    uint64_t now[FEMU_MEM__MAX] = { 0 };
    uint64_t dies = zns->num_ch * zns->num_lun;
    uint64_t planes = dies * zns->num_plane;

    now[FEMU_MEM_MAPPING] = sizeof(*zns->maptbl) * zns->l2p_sz;
    now[FEMU_MEM_MEDIA] = sizeof(*zns) + zns->num_ch * sizeof(struct zns_ch) +
                          dies * sizeof(struct zns_fc) +
                          planes * sizeof(struct zns_plane) +
                          planes * zns->num_blk * sizeof(struct zns_blk);
    now[FEMU_MEM_MEDIA] += nand_media_bytes(&zns->media);
    /* the zone descriptors and the arrays zns_init_zoned_state() sizes */
    now[FEMU_MEM_MEDIA] += ns->num_zones *
        (sizeof(NvmeZone) + sizeof(*zns->zone_wp_slot) +
         (zns->plane_base ? sizeof(*zns->plane_base) : 0) +
         sizeof(*zns->zone_wp_plane) + sizeof(*zns->zone_density) +
         sizeof(*zns->zgen) + sizeof(*zns->ftl_gen) +
         sizeof(*zns->ftl_fin_ns) + sizeof(*zns->fin_done) +
         (zns->erase_ready_ns ? sizeof(*zns->erase_ready_ns) : 0) +
         sizeof(*zns->last_reset_end) +
         (zns->bound_blk ? sizeof(*zns->bound_blk) : 0) +
         sizeof(*zns->ftl_lbas) +
         sizeof(*zns->ftl_lbas_gen)) +
        BITS_TO_LONGS(ns->num_zones) * sizeof(unsigned long);
    if (zns->wear_groups) {
        now[FEMU_MEM_MEDIA] += (uint64_t)zns->num_wear_groups *
            (sizeof(ZnsWearGroup) + 2ULL * zns->num_blk * sizeof(ZnsPhysUnit));
    }
    if (ns->zd_extensions) {
        now[FEMU_MEM_MEDIA] += (size_t)ns->zd_extension_size * ns->num_zones;
    }
    now[FEMU_MEM_OTHER] = zns->cache.num_wc * sizeof(struct zns_write_cache);
    for (int i = 0; i < zns->cache.num_wc; i++) {
        /* the LPN array has the native stripe size; cap follows the zone */
        now[FEMU_MEM_OTHER] += zns->stripe_unit / LOGICAL_PAGE_SIZE *
                               sizeof(uint64_t);
    }
    nvme_ns_mem_mode(ns, now);
}

/*
 * zns_slc_zones: the first N sequential zones run their blocks in SLC mode.
 * Each keeps the zone size; its Zone Capacity is what its blocks hold in that
 * mode (ZNS 1.1, Figure 37: ZCAP is per zone). Their erases count against
 * the SLC rating.
 */
static bool zns_init_slc_zones(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    struct zns_ssd *zns = ns->zns;
    uint32_t nslc = n->zns_params.zns_slc_zones;
    uint32_t conv = ns->num_conv_zones;
    uint64_t lbasz = 1ULL << zns_ns_lbads(ns);

    if (!nslc) {
        return true;
    }
    if (zns->flash_type == SLC) {
        error_setg(errp, "zns_slc_zones needs zns_flash_type above 1: the "
                   "blocks are SLC already");
        return false;
    }
    if (nslc > ns->num_zones - conv) {
        error_setg(errp, "zns_slc_zones %u exceeds the %u sequential zones",
                   nslc, ns->num_zones - conv);
        return false;
    }
    for (uint32_t i = conv; i < conv + nslc; i++) {
        NvmeZone *zone = &ns->zone_array[i];
        uint64_t cap = MIN(zns_ftl_set_slc(zns, i) / lbasz, zone->d.zcap);

        if (!cap) {
            error_setg(errp, "zns_slc_zones: zone %u holds no logical block "
                       "in SLC mode", i);
            return false;
        }
        if (ns->zrwa_size && cap % ns->zrwafg_size) {
            error_setg(errp, "zns_slc_zones: the SLC zone capacity of %" PRIu64
                       " blocks must be a multiple of zns_zrwafg_size %"
                       PRIu64, cap, ns->zrwafg_size);
            return false;
        }
        zone->d.zcap = cap;
    }
    zns->slc_blocks = (uint64_t)nslc * zns->chnls_per_zone *
                      zns->luns_per_zone * zns->num_plane;
    zns->slc_rated_pe_cycles = get_rated_pe_cycles(SLC);
    return true;
}

static void zns_init(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{
    if (!zns_check_params(n, ns, errp)) {
        return;
    }

    if (!n->ns_mgmt) {
        zns_set_ctrl_str(n, ns);
    }
    zns_set_ctrl(n);
    if (!zns_init_params(n, ns, errp)) {
        return;
    }
    if (!zns_nand_media_init(ns->zns, n->nand_bus)) {
        error_setg(errp, "FEMU ZNS: cannot allocate NAND timing state");
        return;
    }

    femu_nand_environment(n, &ns->zns->media);
    if (n->zns_params.zns_frl_sec && !n->zns_params.zns_fzr_sec) {
        error_setg(errp, "zns_frl_sec needs zns_fzr_sec: an excursion "
                   "follows Finish Zone Recommended");
        return;
    }
    ns->zns->fzr_sec = n->zns_params.zns_fzr_sec;
    ns->zns->frl_sec = n->zns_params.zns_frl_sec;
    if (n->zns_params.zns_rrl_sec && !n->zns_params.zns_rzr_sec) {
        error_setg(errp, "zns_rrl_sec needs zns_rzr_sec: the limit follows "
                   "Reset Zone Recommended");
        return;
    }
    if (n->zns_params.zns_refresh_media && !n->zns_params.zns_rrl_sec) {
        error_setg(errp, "zns_refresh_media needs zns_rrl_sec");
        return;
    }
    ns->zns->rzr_sec = n->zns_params.zns_rzr_sec;
    ns->zns->rrl_sec = n->zns_params.zns_rrl_sec;

    /* only SLC, TLC and QLC have built-in figures; the rest need all three knobs */
    if (!ns->zns->timing.pg_rd_lat[ns->zns->flash_type] ||
        !ns->zns->timing.pg_wr_lat[ns->zns->flash_type] ||
        !ns->zns->timing.blk_er_lat[ns->zns->flash_type]) {
        error_setg(errp, "zns_flash_type %d has no built-in timing; set "
                   "zns_pg_rd_lat, zns_pg_wr_lat and zns_blk_er_lat",
                   ns->zns->flash_type);
        return;
    }

    zns_init_zone_cap(n, ns);

    if (zns_init_zone_geometry(ns, errp) != 0) {
        return;
    }

    /*
     * The format index the namespace is actually formatted to, not the first
     * one: the host reads the zone size out of the entry for its own index, so
     * with any other lba_index it read a zone size of zero and refused the
     * namespace outright.
     */
    zns_init_zone_identify(n, ns, NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas));
    if (!zns_init_slc_zones(n, ns, errp)) {
        return;
    }
    zns_mem_charge(ns);

    if (ns->zns->fzr_sec || ns->zns->rzr_sec) {
        /* guest time, as the thermal model: a paused VM does not age zones */
        ns->zns->za_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, zns_za_tick, ns);
        timer_mod(ns->zns->za_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1000);
    }
}

/*
 * Release what ZNS mode allocated. Reached from device_del; the namespaces are
 * walked individually because a controller may serve zoned and unzoned ones
 * side by side.
 */
static void zns_exit(FemuCtrl *n)
{
    int i;

    for (i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        zns_ns_shutdown(ns);
        zns_ns_cleanup(ns);
    }
}

#define ZNS_CHANGED_ZONE_LOG_SIZE 4096   /* 8 byte header + 511 x 8 byte ZSLBA */

/*
 * Send the Changed Zone List page (BFh) of one namespace: a count, or FFFFh
 * when more zones changed than the page holds, then the ZSLBAs. It carries
 * only changes the host did not cause (ZNS 1.4, 4.1.4.1).
 *
 * A read without Retain Asynchronous Event acknowledges the list and its
 * event, but only once the page reached the host: a failed transfer
 * acknowledges nothing, as for SMART. The page is a snapshot. A zone that
 * changes again during the transfer keeps its entry, and a notice raised
 * meanwhile stays queued.
 */
static uint16_t zns_changed_zone_list(FemuCtrl *n, NvmeNamespace *ns,
                                      NvmeCmd *cmd, uint32_t len, uint64_t off,
                                      bool rae)
{
    struct zns_ssd *zns = ns->zns;
    uint64_t snap_seq;
    uint32_t trans_len;
    uint16_t status;
    uint8_t *log;
    uint32_t i, nr;

    if (off >= ZNS_CHANGED_ZONE_LOG_SIZE) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    log = g_malloc0(ZNS_CHANGED_ZONE_LOG_SIZE);
    WITH_QEMU_LOCK_GUARD(&zns->zone_lock) {
        nr = MIN(zns->nr_changed_zones, ARRAY_SIZE(zns->changed_zones));
        /* when full, the list says so and lists nothing (ZNS 1.4, 4.1.4.1) */
        if (zns->changed_zone_overflow) {
            stq_le_p(log, 0xffff);
        } else {
            stq_le_p(log, nr);
            for (i = 0; i < nr; i++) {
                stq_le_p(log + 8 + i * 8, zns->changed_zones[i]);
            }
        }
        snap_seq = zns->change_seq;
    }

    /*
     * qtest: let a held write go, then wait up to this long for a change
     * after the snapshot, so the change lands between snapshot and ack.
     */
    if (unlikely(qatomic_read(&n->test_zone_log_hold_ms))) {
        uint32_t ms = qatomic_read(&n->test_zone_log_hold_ms);
        bool changed = false;

        qatomic_set(&n->test_zone_write_hold_ms, 0);
        for (i = 0; i < ms && !changed; i++) {
            g_usleep(1000);
            WITH_QEMU_LOCK_GUARD(&zns->zone_lock) {
                changed = zns->change_seq != snap_seq;
            }
        }
        /* a test checks this, so a missed change fails it */
        if (changed) {
            qatomic_inc(&n->test_zone_log_changes);
        }
    }

    trans_len = MIN(len, ZNS_CHANGED_ZONE_LOG_SIZE - off);
    status = nvme_log_transfer(n, cmd, log + off, trans_len);
    g_free(log);
    if (status || rae) {
        return status;
    }

    WITH_QEMU_LOCK_GUARD(&zns->zone_lock) {
        uint32_t kept = 0;

        for (i = 0; i < zns->nr_changed_zones; i++) {
            if (zns->changed_seqs[i] > snap_seq) {
                zns->changed_zones[kept] = zns->changed_zones[i];
                zns->changed_seqs[kept++] = zns->changed_seqs[i];
            }
        }
        zns->nr_changed_zones = kept;
        /* an overflow since the snapshot still needs a rescan */
        if (zns->change_seq == snap_seq) {
            zns->changed_zone_overflow = false;
        }
        nvme_clear_ns_events(n, NVME_AER_TYPE_NOTICE,
                             NVME_LOG_CHANGED_ZONE_LIST, ns->id,
                             zns->notice_seq <= snap_seq);
    }
    nvme_process_aers(n);

    return NVME_SUCCESS;
}

/*
 * Get Log Page for a zoned namespace. Only the Changed Zone List is namespace
 * specific here; every other identifier is answered by the generic handler that
 * called us.
 */
static uint16_t zns_get_log(FemuCtrl *n, NvmeCmd *cmd)
{
    uint32_t dw10 = le32_to_cpu(cmd->cdw10);
    uint32_t dw12 = le32_to_cpu(cmd->cdw12);
    uint32_t dw13 = le32_to_cpu(cmd->cdw13);
    uint32_t nsid = le32_to_cpu(cmd->nsid);
    uint8_t lid = dw10 & 0xff;
    bool rae = (dw10 >> 15) & 0x1;
    uint64_t off = ((uint64_t)dw13 << 32) | dw12;
    uint64_t len = nvme_log_length(cmd);
    NvmeNamespace *ns;

    if (lid != NVME_LOG_CHANGED_ZONE_LIST) {
        return NVME_INVALID_LOG_ID | NVME_DNR;
    }
    /* the log is a list of 8 byte ZSLBAs, so the offset must be 8 byte aligned */
    if (len > UINT32_MAX || (off & 0x7)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* the list is per namespace, so the broadcast identifier has no meaning */
    ns = nvme_ns(n, nsid);
    if (!ns) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* the page exists only for a zoned namespace; ns->zns marks one */
    if (ns->csi != NVME_CSI_ZONED || !ns->zns) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    return zns_changed_zone_list(n, ns, cmd, len, off, rae);
}

#define ZNS_PERSIST_MAGIC  "FEMUZNS1"
#define ZNS_PERSIST_MAGIC2 "FEMUZNS2"

/* Bound the wire format by the destination geometry. A v2 section has
 * at most one mapping record per logical page, even for a full drive. */
uint64_t zns_persist_max_len(FemuCtrl *n)
{
    __uint128_t bytes = 12;

    for (uint32_t i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        struct zns_ssd *zns = ns->zns;
        uint64_t nz = ns->zone_array ? ns->num_zones : 0;
        uint64_t ext = ns->zd_extensions ? ns->zd_extension_size : 0;

        bytes += 24 + (__uint128_t)nz * (24 + ext);
        if (n->zns_params.zns_wear_level && nz && zns) {
            __uint128_t blocks = (__uint128_t)zns->num_ch * zns->num_lun *
                                 zns->num_plane * zns->num_blk;

            bytes += 24 + (blocks + nz + zns->l2p_sz) * 16;
        }
    }
    return MIN(bytes, INT64_MAX);
}

bool zns_persist_save(FemuCtrl *n,
                      bool (*emit)(void *, const uint8_t *, size_t),
                      void *opaque)
{
    bool v2 = n->zns_params.zns_wear_level;
    uint8_t hdr[12];

    memcpy(hdr, v2 ? ZNS_PERSIST_MAGIC2 : ZNS_PERSIST_MAGIC, 8);
    stl_le_p(hdr + 8, n->num_namespaces);
    if (!emit(opaque, hdr, sizeof(hdr))) {
        return false;
    }

    for (uint32_t i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        uint8_t nshdr[24];
        uint32_t nz = ns->zone_array ? ns->num_zones : 0;
        uint32_t ext = ns->zd_extensions ? ns->zd_extension_size : 0;

        if (v2 && ns->zns) {
            zns_ftl_flush_all_caches(ns->zns, (uint64_t)femu_dev_now(n));
        }

        stl_le_p(nshdr, nz);
        stq_le_p(nshdr + 4, ns->zone_size);
        stq_le_p(nshdr + 12, ns->zone_capacity);
        stl_le_p(nshdr + 20, ext);
        if (!emit(opaque, nshdr, sizeof(nshdr))) {
            return false;
        }

        for (uint32_t z = 0; z < nz; z++) {
            NvmeZone *zone = &ns->zone_array[z];
            uint8_t rec[24] = { 0 };

            rec[0] = zone->d.zs;
            rec[1] = zone->d.za;
            stq_le_p(rec + 8, zone->d.wp);
            stq_le_p(rec + 16, zone->w_ptr);
            if (!emit(opaque, rec, sizeof(rec))) {
                return false;
            }
        }
        if (nz && ext) {
            if (!emit(opaque, ns->zd_extensions, (size_t)nz * ext)) {
                return false;
            }
        }
        if (v2 && nz && ns->zns) {
            struct zns_ssd *zns = ns->zns;
            uint8_t wear_hdr[24];
            uint64_t mapped_cnt = 0;

            stq_le_p(wear_hdr, qatomic_read(&zns->total_erases));
            stq_le_p(wear_hdr + 8, qatomic_read(&zns->slc_erases));
            for (uint64_t lpn = 0; lpn < zns->l2p_sz; lpn++) {
                if (zns->maptbl[lpn] != 0) {
                    mapped_cnt++;
                }
            }
            stq_le_p(wear_hdr + 16, mapped_cnt);
            if (!emit(opaque, wear_hdr, sizeof(wear_hdr))) {
                return false;
            }

            for (uint32_t z = 0; z < nz; z++) {
                uint8_t zmeta[16];

                stq_le_p(zmeta, zns->zone_wp_slot[z]);
                stl_le_p(zmeta + 8, (uint32_t)zns->bound_blk[z]);
                zmeta[12] = zns->zone_wp_plane[z];
                zmeta[13] = zns->plane_base ? zns->plane_base[z] : 0;
                zmeta[14] = zns->zone_density ? zns->zone_density[z] :
                            (uint8_t)zns->flash_type;
                zmeta[15] = 0;
                if (!emit(opaque, zmeta, sizeof(zmeta))) {
                    return false;
                }
            }
            for (uint64_t ch = 0; ch < zns->num_ch; ch++) {
                for (uint64_t lun = 0; lun < zns->num_lun; lun++) {
                    for (uint64_t pl = 0; pl < zns->num_plane; pl++) {
                        for (uint64_t b = 0; b < zns->num_blk; b++) {
                            const struct zns_blk *blk =
                                &zns->ch[ch].fc[lun].plane[pl].blk[b];
                            uint8_t brec[16];

                            stq_le_p(brec, blk->page_wp);
                            stl_le_p(brec + 8, blk->erase_cnt);
                            stl_le_p(brec + 12, (uint32_t)blk->nand_type);
                            if (!emit(opaque, brec, sizeof(brec))) {
                                return false;
                            }
                        }
                    }
                }
            }
            for (uint64_t lpn = 0; lpn < zns->l2p_sz; lpn++) {
                if (zns->maptbl[lpn] != 0) {
                    uint8_t mrec[16];

                    stq_le_p(mrec, lpn);
                    stq_le_p(mrec + 8, zns->maptbl[lpn]);
                    if (!emit(opaque, mrec, sizeof(mrec))) {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

bool zns_persist_load(FemuCtrl *n, const uint8_t *buf, size_t len,
                      Error **errp)
{
    size_t pos = 0;
    bool v2 = false;

    if (len < 12) {
        error_setg(errp, "persist_file: invalid ZNS section header");
        return false;
    }
    if (memcmp(buf, ZNS_PERSIST_MAGIC2, 8) == 0) {
        v2 = true;
    } else if (memcmp(buf, ZNS_PERSIST_MAGIC, 8) != 0) {
        error_setg(errp, "persist_file: invalid ZNS section header");
        return false;
    }
    if (v2 != n->zns_params.zns_wear_level) {
        error_setg(errp, "persist_file: ZNS wear-leveling schema mismatch");
        return false;
    }
    if (ldl_le_p(buf + 8) != n->num_namespaces) {
        error_setg(errp, "persist_file: ZNS namespace count mismatch");
        return false;
    }
    pos = 12;

    for (uint32_t i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];
        uint32_t nz, ext;
        uint64_t zsz, zcap;
        size_t need;

        if (pos + 24 > len) {
            error_setg(errp, "persist_file: truncated ZNS namespace header");
            return false;
        }
        nz = ldl_le_p(buf + pos);
        zsz = ldq_le_p(buf + pos + 4);
        zcap = ldq_le_p(buf + pos + 12);
        ext = ldl_le_p(buf + pos + 20);
        pos += 24;

        if (nz != (ns->zone_array ? ns->num_zones : 0) ||
            zsz != ns->zone_size || zcap != ns->zone_capacity ||
            ext != (ns->zd_extensions ? ns->zd_extension_size : 0)) {
            error_setg(errp, "persist_file: ZNS geometry mismatch on ns %u",
                       i + 1);
            return false;
        }
        need = (size_t)nz * 24 + (size_t)nz * ext;
        if (pos + need > len) {
            error_setg(errp, "persist_file: truncated ZNS zone table");
            return false;
        }

        if (!nz) {
            continue;
        }
        QTAILQ_INIT(&ns->exp_open_zones);
        QTAILQ_INIT(&ns->imp_open_zones);
        QTAILQ_INIT(&ns->closed_zones);
        QTAILQ_INIT(&ns->full_zones);
        ns->nr_open_zones = 0;
        ns->nr_active_zones = 0;
        if (ns->zns) {
            memset(ns->zns->zone_states, 0, sizeof(ns->zns->zone_states));
        }

        uint32_t zrwa_used = 0;

        for (uint32_t z = 0; z < nz; z++) {
            NvmeZone *zone = &ns->zone_array[z];
            uint8_t zs = buf[pos];
            uint8_t za = buf[pos + 1];
            uint64_t wp = ldq_le_p(buf + pos + 8);
            uint64_t w_ptr = ldq_le_p(buf + pos + 16);
            NvmeZoneState state = zs >> 4;
            uint64_t wr_end = zns_zone_wr_boundary(zone);

            pos += 24;
            if ((zs & 0x0f) != 0) {
                error_setg(errp, "persist_file: invalid ZNS zone state flags");
                return false;
            }
            switch (state) {
            case NVME_ZONE_STATE_EMPTY:
            case NVME_ZONE_STATE_IMPLICITLY_OPEN:
            case NVME_ZONE_STATE_EXPLICITLY_OPEN:
            case NVME_ZONE_STATE_CLOSED:
            case NVME_ZONE_STATE_READ_ONLY:
            case NVME_ZONE_STATE_FULL:
            case NVME_ZONE_STATE_OFFLINE:
                break;
            default:
                error_setg(errp, "persist_file: unknown ZNS zone state 0x%x",
                           state);
                return false;
            }
            if (wp < zone->d.zslba || wp > wr_end ||
                w_ptr < zone->d.zslba || w_ptr > wr_end) {
                error_setg(errp, "persist_file: ZNS write pointer out of "
                           "bounds on zone %u", z);
                return false;
            }
            if (za & NVME_ZA_ZRWA_VALID) {
                if (!ns->zrwa_size || zrwa_used >= ns->zrwa_num) {
                    error_setg(errp, "persist_file: ZNS ZRWA count exceeds "
                               "configured zns_zrwa_num");
                    return false;
                }
                zrwa_used++;
            }
            memset(&zone->entry, 0, sizeof(zone->entry));
            zone->d.zs = zs;
            zone->d.za = za;
            zone->d.wp = wp;
            zone->w_ptr = w_ptr;
            if (ns->zns) {
                ns->zns->zone_states[state]++;
            }

            switch (state) {
            case NVME_ZONE_STATE_EXPLICITLY_OPEN:
                QTAILQ_INSERT_TAIL(&ns->exp_open_zones, zone, entry);
                ns->nr_open_zones++;
                ns->nr_active_zones++;
                break;
            case NVME_ZONE_STATE_IMPLICITLY_OPEN:
                QTAILQ_INSERT_TAIL(&ns->imp_open_zones, zone, entry);
                ns->nr_open_zones++;
                ns->nr_active_zones++;
                break;
            case NVME_ZONE_STATE_CLOSED:
                QTAILQ_INSERT_TAIL(&ns->closed_zones, zone, entry);
                ns->nr_active_zones++;
                break;
            case NVME_ZONE_STATE_FULL:
                QTAILQ_INSERT_TAIL(&ns->full_zones, zone, entry);
                break;
            default:
                break;
            }
        }
        if (ns->max_open_zones && ns->nr_open_zones > ns->max_open_zones) {
            error_setg(errp, "persist_file: ZNS open zone count exceeds limit");
            return false;
        }
        if (ns->max_active_zones &&
            ns->nr_active_zones > ns->max_active_zones) {
            error_setg(errp,
                       "persist_file: ZNS active zone count exceeds limit");
            return false;
        }
        if (ns->zrwa_size) {
            ns->zrwa_avail = ns->zrwa_num - zrwa_used;
        }
        if (ext) {
            memcpy(ns->zd_extensions, buf + pos, (size_t)nz * ext);
            pos += (size_t)nz * ext;
        }
        if (v2 && ns->zns) {
            struct zns_ssd *zns = ns->zns;
            uint64_t nblks = zns->num_ch * zns->num_lun * zns->num_plane *
                             zns->num_blk;
            uint64_t mapped_cnt;
            uint64_t phys_bytes;

            if (pos + 24 > len) {
                error_setg(errp, "persist_file: truncated ZNS wear header");
                return false;
            }
            zns->total_erases = ldq_le_p(buf + pos);
            zns->slc_erases = ldq_le_p(buf + pos + 8);
            mapped_cnt = ldq_le_p(buf + pos + 16);
            pos += 24;
            if (mapped_cnt > zns->l2p_sz ||
                mapped_cnt > (UINT64_MAX / 16) - nz - nblks) {
                error_setg(errp, "persist_file: invalid ZNS mapped L2P count");
                return false;
            }
            phys_bytes = ((uint64_t)nz + nblks + mapped_cnt) * 16ULL;
            if (phys_bytes > len - pos) {
                error_setg(errp, "persist_file: truncated ZNS physical state");
                return false;
            }
            for (uint32_t z = 0; z < nz; z++) {
                int32_t bound = (int32_t)ldl_le_p(buf + pos + 8);
                uint8_t wp_plane = buf[pos + 12];
                uint8_t density = buf[pos + 14];

                if (bound < -1 ||
                    (bound >= 0 && (uint64_t)bound >= zns->num_blk)) {
                    error_setg(errp, "persist_file: ZNS bound_blk out of "
                               "range on zone %u", z);
                    return false;
                }
                if (wp_plane >= zns->num_plane) {
                    error_setg(errp, "persist_file: ZNS zone_wp_plane out of "
                               "range on zone %u", z);
                    return false;
                }
                if (zns->zone_density &&
                    (density < SLC || density > QLC)) {
                    error_setg(errp, "persist_file: invalid ZNS zone_density "
                               "on zone %u", z);
                    return false;
                }
                zns->zone_wp_slot[z] = ldq_le_p(buf + pos);
                zns->bound_blk[z] = bound;
                zns->zone_wp_plane[z] = wp_plane;
                if (zns->plane_base) {
                    zns->plane_base[z] = buf[pos + 13] % zns->num_plane;
                }
                if (zns->zone_density) {
                    zns->zone_density[z] = density;
                }
                pos += 16;
            }
            for (uint64_t ch = 0; ch < zns->num_ch; ch++) {
                for (uint64_t lun = 0; lun < zns->num_lun; lun++) {
                    for (uint64_t pl = 0; pl < zns->num_plane; pl++) {
                        for (uint64_t b = 0; b < zns->num_blk; b++) {
                            struct zns_blk *blk =
                                &zns->ch[ch].fc[lun].plane[pl].blk[b];
                            uint64_t page_wp = ldq_le_p(buf + pos);
                            uint32_t erase_cnt = ldl_le_p(buf + pos + 8);
                            int nand_type = (int)ldl_le_p(buf + pos + 12);
                            uint64_t max_pgs;

                            if (nand_type < SLC || nand_type > QLC) {
                                error_setg(errp, "persist_file: invalid ZNS "
                                           "block nand_type %d", nand_type);
                                return false;
                            }
                            max_pgs = zns_math_blk_pages(zns->num_page,
                                                         zns->flash_type,
                                                         nand_type);
                            if (page_wp > max_pgs) {
                                error_setg(errp, "persist_file: ZNS block "
                                           "page_wp exceeds block capacity");
                                return false;
                            }
                            blk->page_wp = page_wp;
                            blk->erase_cnt = erase_cnt;
                            blk->nand_type = nand_type;
                            pos += 16;
                        }
                    }
                }
            }
            memset(zns->maptbl, 0, zns->l2p_sz * sizeof(*zns->maptbl));
            for (uint64_t m = 0; m < mapped_cnt; m++) {
                uint64_t lpn = ldq_le_p(buf + pos);
                uint64_t val = ldq_le_p(buf + pos + 8);
                struct ppa p = { .ppa = ~val };

                pos += 16;
                if (lpn >= zns->l2p_sz) {
                    error_setg(errp, "persist_file: ZNS LPN out of range");
                    return false;
                }
                if (p.ppa != UNMAPPED_PPA &&
                    (p.g.ch >= zns->num_ch || p.g.fc >= zns->num_lun ||
                     p.g.pl >= zns->num_plane || p.g.blk >= zns->num_blk ||
                     p.g.pg >= zns->num_page ||
                     p.g.spg >= ZNS_PAGE_SIZE / LOGICAL_PAGE_SIZE)) {
                    error_setg(errp, "persist_file: ZNS mapped PPA out of "
                               "range");
                    return false;
                }
                zns->maptbl[lpn] = val;
            }
            zns_ftl_rebuild_wear_pools(zns, nz);
            if (!zns_ftl_check_wear_pools(zns, nz)) {
                error_setg(errp, "persist_file: inconsistent ZNS wear pools");
                return false;
            }
        }
    }
    if (pos != len) {
        error_setg(errp, "persist_file: trailing bytes in ZNS section");
        return false;
    }
    return true;
}

const FemuExtCtrlOps femu_zns_ext_ops = {
    .name           = "znssd",
    .init_ctrl_name = zns_set_ctrl_str,
    .init           = zns_init,
    .exit           = zns_exit,
    .start_ctrl     = zns_start_ctrl,
    .admin_cmd      = zns_admin_cmd,
    .io_cmd         = zns_io_cmd,
    .get_log        = zns_get_log,
};
