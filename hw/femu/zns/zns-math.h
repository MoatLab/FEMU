/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Pure zone geometry, striping, and block-capacity arithmetic for ZNS.
 * No FTL state, so tests/unit/test-zns-ftl-math.c builds and exercises
 * these helpers alone.
 */
#ifndef __FEMU_ZNS_MATH_H
#define __FEMU_ZNS_MATH_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Dies owned by @zone_idx: @chnls_per_zone channels starting at *@ch_lo and
 * @luns_per_zone LUNs starting at *@lun_lo, all at block index *@blk. Zones
 * sharing a block index partition the device's channels and LUNs evenly.
 */
static inline void zns_math_zone_span(uint32_t zone_idx, uint64_t num_ch,
                                      uint64_t num_lun,
                                      uint64_t chnls_per_zone,
                                      uint64_t luns_per_zone,
                                      uint32_t *ch_lo, uint32_t *lun_lo,
                                      uint32_t *blk)
{
    uint64_t ch_groups;
    uint64_t groups;
    uint64_t g;

    if (!chnls_per_zone || !luns_per_zone ||
        num_ch < chnls_per_zone || num_lun < luns_per_zone) {
        *ch_lo = 0;
        *lun_lo = 0;
        *blk = 0;
        return;
    }
    ch_groups = num_ch / chnls_per_zone;
    groups = ch_groups * (num_lun / luns_per_zone);
    g = zone_idx % groups;

    *ch_lo = (uint32_t)((g % ch_groups) * chnls_per_zone);
    *lun_lo = (uint32_t)((g / ch_groups) * luns_per_zone);
    *blk = (uint32_t)(zone_idx / groups);
}

/*
 * Die for write-pointer @slot of @zone_idx. Channel order steps the zone's
 * channels first, then its LUNs; LUN order (@zone_order_lun) steps the LUNs
 * first so consecutive slots share a channel.
 */
static inline void zns_math_zone_die(uint32_t zone_idx, uint64_t slot,
                                     uint64_t num_ch, uint64_t num_lun,
                                     uint64_t chnls_per_zone,
                                     uint64_t luns_per_zone,
                                     bool zone_order_lun,
                                     uint32_t *ch, uint32_t *lun,
                                     uint32_t *blk)
{
    uint32_t ch_lo, lun_lo;

    zns_math_zone_span(zone_idx, num_ch, num_lun, chnls_per_zone,
                       luns_per_zone, &ch_lo, &lun_lo, blk);
    if (!chnls_per_zone || !luns_per_zone) {
        *ch = 0;
        *lun = 0;
        return;
    }
    if (zone_order_lun) {
        *lun = lun_lo + (uint32_t)(slot % luns_per_zone);
        *ch = ch_lo + (uint32_t)((slot / luns_per_zone) % chnls_per_zone);
    } else {
        *ch = ch_lo + (uint32_t)(slot % chnls_per_zone);
        *lun = lun_lo + (uint32_t)((slot / chnls_per_zone) % luns_per_zone);
    }
}

/*
 * Usable pages of one physical block: @num_page in the native NAND mode, or
 * wordline count (@num_page / @native_flash_type) times @blk_nand_type when
 * configured in a lower-density mode such as SLC.
 */
static inline uint64_t zns_math_blk_pages(uint64_t num_page,
                                          int native_flash_type,
                                          int blk_nand_type)
{
    if (native_flash_type <= 0 || blk_nand_type <= 0) {
        return 0;
    }
    if (blk_nand_type == native_flash_type) {
        return num_page;
    }
    return num_page / (uint64_t)native_flash_type * (uint64_t)blk_nand_type;
}

/*
 * Logical-page entries in the zone write cache that fill one full stripe
 * across all dies, planes, and wordline pages (@zone_width) of a zone.
 */
static inline uint64_t zns_math_zone_wc_cap(uint64_t zns_page_size,
                                            uint64_t logical_page_size,
                                            int zone_width,
                                            uint64_t num_plane,
                                            uint64_t chnls_per_zone,
                                            uint64_t luns_per_zone)
{
    if (!logical_page_size || zone_width <= 0) {
        return 0;
    }
    return zns_page_size * (uint64_t)zone_width * num_plane *
           chnls_per_zone * luns_per_zone / logical_page_size;
}

/*
 * Total byte capacity of a zone whose blocks operate in @mode_nand_type
 * (for example SLC on a TLC/QLC device).
 */
static inline uint64_t zns_math_zone_bytes(uint64_t num_page,
                                           int native_flash_type,
                                           int mode_nand_type,
                                           uint64_t num_plane,
                                           uint64_t chnls_per_zone,
                                           uint64_t luns_per_zone,
                                           uint64_t zns_page_size)
{
    uint64_t blk_pgs = zns_math_blk_pages(num_page, native_flash_type,
                                          mode_nand_type);

    return blk_pgs * num_plane * chnls_per_zone * luns_per_zone *
           zns_page_size;
}

/*
 * Physical plane index for relative plane @rel_plane with per-zone plane
 * rotation offset @plane_base.
 */
static inline uint32_t zns_math_plane_phys(uint32_t rel_plane,
                                           uint32_t plane_base,
                                           uint64_t num_plane)
{
    if (!num_plane) {
        return 0;
    }
    return (uint32_t)(((uint64_t)rel_plane + plane_base) % num_plane);
}

/*
 * Padding bytes incurred when a partial write-cache eviction programs only
 * @subpage logical pages of an @spp-subpage physical NAND page.
 */
static inline uint64_t zns_math_subpage_pad_bytes(uint32_t subpage,
                                                  uint32_t spp,
                                                  uint64_t logical_page_size)
{
    if (subpage >= spp) {
        return 0;
    }
    return (uint64_t)(spp - subpage) * logical_page_size;
}

#endif /* __FEMU_ZNS_MATH_H */
