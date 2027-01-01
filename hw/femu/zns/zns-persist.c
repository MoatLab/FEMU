/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "zns.h"
#include "zns-math.h"

#define ZNS_PERSIST_MAGIC  "FEMUZNS1"
#define ZNS_PERSIST_MAGIC2 "FEMUZNS2"

/*
 * Bound the wire format by the destination geometry. A v2 section has
 * at most one mapping record per logical page, even for a full drive.
 */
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

/*
 * A reset releases the entire zone binding. Skip unbound zones in both
 * the count and emit passes so sparse drives need no full L2P scan.
 */
static bool zns_persist_mappings(NvmeNamespace *ns, uint64_t *count,
                                 bool (*emit)(void *, const uint8_t *, size_t),
                                 void *opaque)
{
    struct zns_ssd *zns = ns->zns;
    uint64_t pages = ns->zone_size / (LOGICAL_PAGE_SIZE / zns->lbasz);

    *count = 0;
    for (uint32_t z = 0; z < ns->num_zones; z++) {
        uint64_t first = z * pages;
        uint64_t end = MIN(first + pages, zns->l2p_sz);

        if (zns->bound_blk[z] < 0) {
            continue;
        }
        for (uint64_t lpn = first; lpn < end; lpn++) {
            uint64_t val = zns->maptbl[lpn];

            if (!val) {
                continue;
            }
            (*count)++;
            if (emit) {
                uint8_t rec[16];

                stq_le_p(rec, lpn);
                stq_le_p(rec + 8, val);
                if (!emit(opaque, rec, sizeof(rec))) {
                    return false;
                }
            }
        }
    }
    return true;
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
            zns_persist_mappings(ns, &mapped_cnt, NULL, NULL);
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
            if (!zns_persist_mappings(ns, &mapped_cnt, emit, opaque)) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Validate relative plane numbers against the physical block selected by
 * the saved rotation. Use the wire records, never the current live binding.
 */
static bool zns_mapping_valid(NvmeNamespace *ns, const uint8_t *zones,
                              const uint8_t *blocks, uint64_t lpn, uint64_t val)
{
    struct zns_ssd *zns = ns->zns;
    struct ppa p = { .ppa = ~val };
    uint64_t zone = lpn * (LOGICAL_PAGE_SIZE / zns->lbasz) / ns->zone_size;
    uint32_t ch, lun, ignored, plane;
    const uint8_t *meta, *block;
    uint64_t idx;

    if (zone >= ns->num_zones || !val || !p.g.V || p.g.rsv ||
        p.g.pl >= zns->num_plane || p.g.blk >= zns->num_blk) {
        return false;
    }
    meta = zones + zone * 16;
    zns_math_zone_span(zone, zns->num_ch, zns->num_lun,
                       zns->chnls_per_zone, zns->luns_per_zone,
                       &ch, &lun, &ignored);
    if (ldl_le_p(meta + 8) != p.g.blk ||
        p.g.ch < ch || p.g.ch >= ch + zns->chnls_per_zone ||
        p.g.fc < lun || p.g.fc >= lun + zns->luns_per_zone) {
        return false;
    }
    plane = zns_math_plane_phys(p.g.pl, meta[13], zns->num_plane);
    idx = (((uint64_t)p.g.ch * zns->num_lun + p.g.fc) * zns->num_plane +
           plane) * zns->num_blk + p.g.blk;
    block = blocks + idx * 16;
    return p.g.pg < ldq_le_p(block) && ldl_le_p(block + 12) == meta[14];
}

/* The section is private and immutable across the two passes. */
static bool zns_decode(FemuCtrl *n, const uint8_t *buf, size_t len,
                       bool install, Error **errp)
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
        uint32_t opened = 0, active = 0;

        if (len - pos < 24) {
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
        if (nz && (len - pos) / nz < 24ULL + ext) {
            error_setg(errp, "persist_file: truncated ZNS zone table");
            return false;
        }

        if (!nz) {
            continue;
        }
        if (install) {
            QTAILQ_INIT(&ns->exp_open_zones);
            QTAILQ_INIT(&ns->imp_open_zones);
            QTAILQ_INIT(&ns->closed_zones);
            QTAILQ_INIT(&ns->full_zones);
            ns->nr_open_zones = 0;
            ns->nr_active_zones = 0;
            if (ns->zns) {
                memset(ns->zns->zone_states, 0, sizeof(ns->zns->zone_states));
            }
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
            if (state == NVME_ZONE_STATE_EXPLICITLY_OPEN ||
                state == NVME_ZONE_STATE_IMPLICITLY_OPEN) {
                opened++;
                active++;
            } else if (state == NVME_ZONE_STATE_CLOSED) {
                active++;
            }
            if (!install) {
                continue;
            }
            memset(&zone->entry, 0, sizeof(zone->entry));
            zone->d.zs = zs;
            zone->d.za = za;
            zone->d.wp = wp;
            zone->w_ptr = w_ptr;
            if (ns->zns) {
                /*
                 * Restore progress so the final write after restart can
                 * still trigger the full-zone cache flush.
                 */
                ns->zns->ftl_lbas[z] = wp - zone->d.zslba;
                ns->zns->zone_states[state]++;
            }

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
                break;
            default:
                break;
            }
        }
        if (ns->max_open_zones && opened > ns->max_open_zones) {
            error_setg(errp, "persist_file: ZNS open zone count exceeds limit");
            return false;
        }
        if (ns->max_active_zones &&
            active > ns->max_active_zones) {
            error_setg(errp,
                       "persist_file: ZNS active zone count exceeds limit");
            return false;
        }
        if (install) {
            ns->nr_open_zones = opened;
            ns->nr_active_zones = active;
            if (ns->zrwa_size) {
                ns->zrwa_avail = ns->zrwa_num - zrwa_used;
            }
            if (ext) {
                memcpy(ns->zd_extensions, buf + pos, (size_t)nz * ext);
            }
        }
        pos += (size_t)nz * ext;
        if (v2 && ns->zns) {
            struct zns_ssd *zns = ns->zns;
            uint64_t nblks = zns->num_ch * zns->num_lun * zns->num_plane *
                             zns->num_blk;
            uint64_t mapped_cnt;
            uint64_t phys_bytes, previous = 0;
            const uint8_t *zones, *blocks;
            g_autofree uint8_t *owners = NULL;

            if (len - pos < 24) {
                error_setg(errp, "persist_file: truncated ZNS wear header");
                return false;
            }
            if (install) {
                zns->total_erases = ldq_le_p(buf + pos);
                zns->slc_erases = ldq_le_p(buf + pos + 8);
            }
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
            zones = buf + pos;
            blocks = zones + (size_t)nz * 16;
            if (!install) {
                owners = g_new0(uint8_t, zns->num_wear_groups * zns->num_blk);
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
                if (!install && bound >= 0) {
                    size_t unit = (z % zns->num_wear_groups) * zns->num_blk +
                                  bound;

                    if (owners[unit]) {
                        error_setg(errp, "persist_file: duplicate ZNS block "
                                   "binding on zone %u", z);
                        return false;
                    }
                    owners[unit] = density;
                }
                if (buf[pos + 13] >= zns->num_plane ||
                    (!zns->plane_base && buf[pos + 13])) {
                    error_setg(errp,
                               "persist_file: invalid ZNS plane rotation");
                    return false;
                }
                if (wp_plane >= zns->num_plane) {
                    error_setg(errp, "persist_file: ZNS zone_wp_plane out of "
                               "range on zone %u", z);
                    return false;
                }
                if (density != (zns->zone_density ? zns->zone_density[z] :
                                zns->flash_type)) {
                    error_setg(errp, "persist_file: invalid ZNS zone_density "
                               "on zone %u", z);
                    return false;
                }
                if (!install) {
                    pos += 16;
                    continue;
                }
                zns->zone_wp_slot[z] = ldq_le_p(buf + pos);
                zns->bound_blk[z] = bound;
                zns->zone_wp_plane[z] = wp_plane;
                if (zns->plane_base) {
                    zns->plane_base[z] = buf[pos + 13];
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

                            if (!install) {
                                uint64_t group = (lun / zns->luns_per_zone) *
                                    (zns->num_ch / zns->chnls_per_zone) +
                                    ch / zns->chnls_per_zone;
                                int type = owners[group * zns->num_blk + b];

                                /* Free units return to native density. */
                                if ((!type && page_wp) ||
                                    nand_type !=
                                        (type ? type : zns->flash_type)) {
                                    error_setg(errp, "persist_file: ZNS block "
                                               "does not match its owner");
                                    return false;
                                }
                            }
                            max_pgs = zns_math_blk_pages(zns->num_page,
                                                         zns->flash_type,
                                                         nand_type);
                            if (page_wp > max_pgs) {
                                error_setg(errp, "persist_file: ZNS block "
                                           "page_wp exceeds block capacity");
                                return false;
                            }
                            if (install) {
                                blk->page_wp = page_wp;
                                blk->erase_cnt = erase_cnt;
                                blk->nand_type = nand_type;
                            }
                            pos += 16;
                        }
                    }
                }
            }
            if (install) {
                zns_ftl_clear_mappings(zns, 0, zns->l2p_sz);
            }
            for (uint64_t m = 0; m < mapped_cnt; m++) {
                uint64_t lpn = ldq_le_p(buf + pos);
                uint64_t val = ldq_le_p(buf + pos + 8);

                pos += 16;
                if (install) {
                    zns->maptbl[lpn] = val;
                } else if (lpn >= zns->l2p_sz || (m && lpn <= previous) ||
                           !zns_mapping_valid(ns, zones, blocks, lpn, val)) {
                    error_setg(errp, "persist_file: invalid ZNS mapping "
                               "at LPN %" PRIu64, lpn);
                    return false;
                }
                previous = lpn;
            }
            if (install) {
                zns_ftl_rebuild_wear_pools(zns, nz);
            }
        }
    }
    if (pos != len) {
        error_setg(errp, "persist_file: trailing bytes in ZNS section");
        return false;
    }
    return true;
}

bool zns_persist_load(FemuCtrl *n, const uint8_t *buf, size_t len,
                      Error **errp)
{
    return zns_decode(n, buf, len, false, errp) &&
           zns_decode(n, buf, len, true, errp);
}
