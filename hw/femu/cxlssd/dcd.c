/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Coherent CXL 3.1 Dynamic Capacity Device (DCD) mailbox & extent lifecycle
 * for femu-cxl-ssd (CXL r3.1 Section 8.2.9.9.9, opcodes 4800h-4803h).
 */
#include "qemu/osdep.h"
#include "hw/cxl/cxl.h"
#include "hw/cxl/cxl_device.h"
#include "qemu/bswap.h"
#include "qemu-adapter.h"
#include "dcd.h"

#define FEMU_DCD_DECODE_UNIT    (256ULL * 1024 * 1024)
#define FEMU_DCD_TRIM_CHUNK_LPN (UINT32_MAX / 8u)

/* Packed mailbox wire payloads matching CXL r3.1 Section 8.2.9.9.9. */
typedef struct QEMU_PACKED FemuDcdRegionCfg {
    uint64_t region_base;
    uint64_t region_decode_len;
    uint64_t region_len;
    uint64_t region_block_size;
    uint32_t dsmad_handle;
    uint8_t flags;
    uint8_t reserved[3];
} FemuDcdRegionCfg;

typedef struct QEMU_PACKED FemuDcdGetCfgIn {
    uint8_t region_count;
    uint8_t start_region_id;
} FemuDcdGetCfgIn;

typedef struct QEMU_PACKED FemuDcdGetCfgHdr {
    uint8_t avail_regions;
    uint8_t returned_regions;
    uint8_t reserved[6];
} FemuDcdGetCfgHdr;

typedef struct QEMU_PACKED FemuDcdGetCfgTail {
    uint32_t total_extents;
    uint32_t avail_extents;
    uint32_t total_tags;
    uint32_t avail_tags;
} FemuDcdGetCfgTail;

typedef struct QEMU_PACKED FemuDcdGetExtListIn {
    uint32_t extent_cnt;
    uint32_t start_idx;
} FemuDcdGetExtListIn;

typedef struct QEMU_PACKED FemuDcdExtRecord {
    uint64_t start_dpa;
    uint64_t len;
    uint8_t tag[16];
    uint16_t shared_ext_seq;
    uint8_t reserved[6];
} FemuDcdExtRecord;

typedef struct QEMU_PACKED FemuDcdGetExtListOut {
    uint32_t returned_cnt;
    uint32_t total_cnt;
    uint32_t extent_list_gen;
    uint32_t reserved;
} FemuDcdGetExtListOut;

typedef struct QEMU_PACKED FemuDcdUpdExt {
    uint64_t start_dpa;
    uint64_t len;
    uint8_t reserved[8];
} FemuDcdUpdExt;

typedef struct QEMU_PACKED FemuDcdUpdHdr {
    uint32_t updated_extent_cnt;
    uint8_t flags;
    uint8_t reserved[3];
} FemuDcdUpdHdr;

static FemuCxlMedia *dcd_media_from_cci(CXLCCI *cci)
{
    return femu_cxl_media_from_dev(cci->d);
}

static bool dcd_range_valid(const FemuCxlMedia *s, uint64_t start, uint64_t len)
{
    uint64_t bs = s->dcd.block_size;
    uint64_t rs = s->dcd.region_size;

    if (!len || !bs || !rs || (start % bs) || (len % bs)) {
        return false;
    }
    if (start >= s->backend.size || len > s->backend.size - start) {
        return false;
    }
    /* Reject extents that cross a DCD region boundary (CXL r3.1). */
    if ((start / rs) != ((start + len - 1) / rs)) {
        return false;
    }
    return true;
}

static bool dcd_ranges_overlap(uint64_t a0, uint64_t alen,
                               uint64_t b0, uint64_t blen)
{
    return a0 < b0 + blen && b0 < a0 + alen;
}

static FemuCxlDcdExtent *dcd_alloc_slot(FemuCxlDcd *dcd)
{
    for (uint32_t i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
        FemuCxlDcdExtent *e = &dcd->extents[i];

        if (e->state == FEMU_CXL_DCD_FREE ||
            e->state == FEMU_CXL_DCD_RELEASED) {
            return e;
        }
    }
    return NULL;
}

static uint32_t dcd_free_slots(const FemuCxlDcd *dcd)
{
    uint32_t n = 0;

    for (uint32_t i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
        if (dcd->extents[i].state == FEMU_CXL_DCD_FREE ||
            dcd->extents[i].state == FEMU_CXL_DCD_RELEASED) {
            n++;
        }
    }
    return n;
}

bool femu_cxl_dcd_dpa_active(const FemuCxlDcd *dcd, uint64_t dpa,
                             unsigned size)
{
    uint32_t i;

    if (!dcd->num_regions) {
        return true;
    }
    for (i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
        const FemuCxlDcdExtent *e = &dcd->extents[i];

        if (e->state == FEMU_CXL_DCD_ACTIVE &&
            dpa >= e->start_dpa &&
            dpa - e->start_dpa <= e->len &&
            size <= e->len - (dpa - e->start_dpa)) {
            return true;
        }
    }
    return false;
}

bool femu_cxl_dcd_offer(FemuCxlMedia *s, uint64_t start_dpa, uint64_t len)
{
    FemuCxlDcd *dcd = &s->dcd;
    FemuCxlDcdExtent *slot = NULL;
    uint32_t i;

    if (!dcd->num_regions || !dcd_range_valid(s, start_dpa, len)) {
        return false;
    }
    for (i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
        FemuCxlDcdExtent *e = &dcd->extents[i];

        if (e->state == FEMU_CXL_DCD_ACTIVE ||
            e->state == FEMU_CXL_DCD_OFFERED ||
            e->state == FEMU_CXL_DCD_REVOKING ||
            e->state == FEMU_CXL_DCD_DRAINING) {
            if (dcd_ranges_overlap(e->start_dpa, e->len, start_dpa, len)) {
                return false;
            }
        } else if (!slot) {
            slot = e;
        }
    }
    if (!slot) {
        return false;
    }
    slot->start_dpa = start_dpa;
    slot->len = len;
    slot->region_id = (uint8_t)(start_dpa / dcd->region_size);
    slot->state = FEMU_CXL_DCD_OFFERED;
    return true;
}

/*
 * Coherently purge DRAM cache lines, revoke direct mappings, chunk-TRIM
 * the underlying FTL, and zero DPA memory for [start_dpa, start_dpa + len).
 * Caller holds cxl_lock and the exclusive media guard (femu_cxl_enter()).
 */
static void dcd_purge_range_coherent(FemuCxlMedia *s, uint64_t start_dpa,
                                     uint64_t len)
{
    uint64_t first_lpn = start_dpa / 4096;
    uint64_t n_lpns = len / 4096;
    uint64_t lpn;

    /* Drop every cached page and direct mapping in the released DPA extent. */
    if (s->cache.entries) {
        for (lpn = first_lpn; lpn < first_lpn + n_lpns; lpn++) {
            FemuCxlEntry *ce = g_hash_table_lookup(s->cache.entries, &lpn);

            femu_cxl_der_remove(&s->direct, lpn);
            if (ce && !ce->writeback) {
                femu_cxl_cache_remove(&s->cache, ce, NULL, NULL);
                s->dcd.cache_invalidations++;
            }
        }
        s->cache_entries = g_hash_table_size(s->cache.entries);
    }

    qemu_mutex_lock(&s->lock);

    /* Chunk FTL TRIM so nlb never wraps uint32_t even at >= 2 TiB. */
    if (s->ftl && s->ns.ssd) {
        uint64_t cur = first_lpn;
        uint64_t rem = n_lpns;

        while (rem > 0) {
            uint64_t step = MIN(rem, (uint64_t)FEMU_DCD_TRIM_CHUNK_LPN);
            NvmeDsmRange *range = g_new0(NvmeDsmRange, 1);
            NvmeRequest req = {
                .ns = &s->ns,
                .dsm_ranges = range,
                .dsm_nr_ranges = 1,
            };

            range->slba = cpu_to_le64(cur * 8);
            range->nlb = cpu_to_le32((uint32_t)(step * 8));
            /* ssd_trim() takes ownership of req.dsm_ranges and frees it. */
            ssd_trim(s->ns.ssd, &req);
            cur += step;
            rem -= step;
        }
        s->dcd.ftl_trims += n_lpns;
    }

    /* Zero released DPA space per CXL r3.1 security semantics (sparse-safe). */
    if (s->backend.logical_space && start_dpa + len <= s->backend.size) {
        backend_zero_range(&s->backend, start_dpa, len, true);
        if (s->migration_ram) {
            memory_region_set_dirty(s->migration_ram, start_dpa, len);
        }
    }

    qemu_mutex_unlock(&s->lock);
}

/* CXL r3.1 Section 8.2.9.9.9.1: Get Dynamic Capacity Configuration (4800h) */
static CXLRetCode femu_dcd_get_cfg(const struct cxl_cmd *cmd,
                                   uint8_t *payload_in, size_t len_in,
                                   uint8_t *payload_out, size_t *len_out,
                                   CXLCCI *cci)
{
    FemuCxlMedia *s = dcd_media_from_cci(cci);
    FemuCxlDcd *dcd = &s->dcd;
    const FemuDcdGetCfgIn *in = (const FemuDcdGetCfgIn *)payload_in;
    FemuDcdGetCfgHdr *hdr = (FemuDcdGetCfgHdr *)payload_out;
    FemuDcdRegionCfg *regs;
    FemuDcdGetCfgTail *tail;
    uint32_t start;
    uint32_t cnt, active = 0, i;
    size_t total_len;

    if (len_in < sizeof(*in)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
    start = in->start_region_id;
    if (start >= dcd->num_regions) {
        return CXL_MBOX_INVALID_INPUT;
    }
    cnt = MIN((uint32_t)in->region_count, dcd->num_regions - start);
    total_len = sizeof(*hdr) + cnt * sizeof(*regs) + sizeof(*tail);
    if (total_len > cci->payload_max) {
        return CXL_MBOX_INVALID_INPUT;
    }

    memset(payload_out, 0, total_len);
    hdr->avail_regions = (uint8_t)dcd->num_regions;
    hdr->returned_regions = (uint8_t)cnt;

    regs = (FemuDcdRegionCfg *)(payload_out + sizeof(*hdr));
    for (i = 0; i < cnt; i++) {
        FemuDcdRegionCfg *r = &regs[i];
        uint32_t rid = start + i;
        uint64_t decode_units = DIV_ROUND_UP(dcd->region_size,
                                             FEMU_DCD_DECODE_UNIT);

        r->region_base = cpu_to_le64((uint64_t)rid * dcd->region_size);
        r->region_decode_len = cpu_to_le64(decode_units);
        r->region_len = cpu_to_le64(dcd->region_size);
        r->region_block_size = cpu_to_le64(dcd->block_size);
        r->dsmad_handle = cpu_to_le32(rid);
        r->flags = 0x1; /* Sanitize on Release */
    }

    for (i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
        if (dcd->extents[i].state == FEMU_CXL_DCD_ACTIVE) {
            active++;
        }
    }
    tail = (FemuDcdGetCfgTail *)(payload_out + sizeof(*hdr) +
                                 cnt * sizeof(*regs));
    tail->total_extents = cpu_to_le32(FEMU_CXL_DCD_MAX_EXTENTS);
    tail->avail_extents = cpu_to_le32(FEMU_CXL_DCD_MAX_EXTENTS - active);
    *len_out = total_len;
    return CXL_MBOX_SUCCESS;
}

/* CXL r3.1 Section 8.2.9.9.9.2: Get Dynamic Capacity Extent List (4801h) */
static CXLRetCode femu_dcd_get_ext_list(const struct cxl_cmd *cmd,
                                        uint8_t *payload_in, size_t len_in,
                                        uint8_t *payload_out, size_t *len_out,
                                        CXLCCI *cci)
{
    FemuCxlMedia *s = dcd_media_from_cci(cci);
    FemuCxlDcd *dcd = &s->dcd;
    const FemuDcdGetExtListIn *in = (const FemuDcdGetExtListIn *)payload_in;
    FemuDcdGetExtListOut *out = (FemuDcdGetExtListOut *)payload_out;
    FemuDcdExtRecord *recs = (FemuDcdExtRecord *)(out + 1);
    uint32_t req_cnt, start_idx, total = 0, returned = 0, i;

    if (len_in < sizeof(*in)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
    req_cnt = le32_to_cpu(in->extent_cnt);
    start_idx = le32_to_cpu(in->start_idx);

    for (i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
        const FemuCxlDcdExtent *e = &dcd->extents[i];

        if (e->state != FEMU_CXL_DCD_ACTIVE) {
            continue;
        }
        if (total >= start_idx && returned < req_cnt &&
            sizeof(*out) + (returned + 1) * sizeof(*recs) <=
            cci->payload_max) {
            memset(&recs[returned], 0, sizeof(*recs));
            recs[returned].start_dpa = cpu_to_le64(e->start_dpa);
            recs[returned].len = cpu_to_le64(e->len);
            returned++;
        }
        total++;
    }
    memset(out, 0, sizeof(*out));
    out->returned_cnt = cpu_to_le32(returned);
    out->total_cnt = cpu_to_le32(total);
    out->extent_list_gen = cpu_to_le32(dcd->extent_list_gen);
    *len_out = sizeof(*out) + returned * sizeof(*recs);
    return CXL_MBOX_SUCCESS;
}

/* CXL r3.1 Section 8.2.9.9.9.3: Add Dynamic Capacity Response (4802h) */
static CXLRetCode femu_dcd_add_rsp(const struct cxl_cmd *cmd,
                                   uint8_t *payload_in, size_t len_in,
                                   uint8_t *payload_out, size_t *len_out,
                                   CXLCCI *cci)
{
    FemuCxlMedia *s = dcd_media_from_cci(cci);
    FemuCxlDcd *dcd = &s->dcd;
    const FemuDcdUpdHdr *hdr = (const FemuDcdUpdHdr *)payload_in;
    const FemuDcdUpdExt *exts = (const FemuDcdUpdExt *)(hdr + 1);
    FemuCxlDcdExtent *matched[FEMU_CXL_DCD_MAX_EXTENTS];
    uint32_t cnt, i, j;

    if (len_in < sizeof(*hdr)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
    cnt = le32_to_cpu(hdr->updated_extent_cnt);
    if (cnt > FEMU_CXL_DCD_MAX_EXTENTS ||
        len_in < sizeof(*hdr) + cnt * sizeof(*exts)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }

    /* Validate all entries before mutating any state (transactional). */
    for (i = 0; i < cnt; i++) {
        uint64_t start = le64_to_cpu(exts[i].start_dpa);
        uint64_t len = le64_to_cpu(exts[i].len);
        FemuCxlDcdExtent *found = NULL;

        if (!dcd_range_valid(s, start, len)) {
            return CXL_MBOX_INVALID_EXTENT_LIST;
        }
        for (j = 0; j < FEMU_CXL_DCD_MAX_EXTENTS; j++) {
            FemuCxlDcdExtent *e = &dcd->extents[j];

            if (e->state == FEMU_CXL_DCD_OFFERED &&
                e->start_dpa == start && e->len == len) {
                found = e;
                break;
            }
        }
        if (!found) {
            return CXL_MBOX_INVALID_EXTENT_LIST;
        }
        for (j = 0; j < i; j++) {
            if (matched[j] == found) {
                return CXL_MBOX_INVALID_EXTENT_LIST;
            }
        }
        matched[i] = found;
    }

    /* Commit accepted extents; drop unaccepted offers only when More == 0. */
    for (i = 0; i < cnt; i++) {
        matched[i]->state = FEMU_CXL_DCD_ACTIVE;
        matched[i]->generation++;
        dcd->adds++;
        dcd->extent_list_gen++;
    }
    if (!(hdr->flags & 0x1)) {
        for (i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
            if (dcd->extents[i].state == FEMU_CXL_DCD_OFFERED) {
                dcd->extents[i].state = FEMU_CXL_DCD_FREE;
                dcd->extents[i].start_dpa = 0;
                dcd->extents[i].len = 0;
            }
        }
    }
    *len_out = 0;
    return CXL_MBOX_SUCCESS;
}

/* CXL r3.1 Section 8.2.9.9.9.4: Release Dynamic Capacity (4803h) */
static CXLRetCode femu_dcd_release(const struct cxl_cmd *cmd,
                                   uint8_t *payload_in, size_t len_in,
                                   uint8_t *payload_out, size_t *len_out,
                                   CXLCCI *cci)
{
    FemuCxlMedia *s = dcd_media_from_cci(cci);
    FemuCxlDcd *dcd = &s->dcd;
    const FemuDcdUpdHdr *hdr = (const FemuDcdUpdHdr *)payload_in;
    const FemuDcdUpdExt *exts = (const FemuDcdUpdExt *)(hdr + 1);
    uint32_t cnt, i, j, needed_splits = 0;

    if (len_in < sizeof(*hdr)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
    cnt = le32_to_cpu(hdr->updated_extent_cnt);
    if (cnt > FEMU_CXL_DCD_MAX_EXTENTS ||
        len_in < sizeof(*hdr) + cnt * sizeof(*exts)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }

    /* Transactional validation: check all release ranges before mutating. */
    for (i = 0; i < cnt; i++) {
        uint64_t r0 = le64_to_cpu(exts[i].start_dpa);
        uint64_t rlen = le64_to_cpu(exts[i].len);
        FemuCxlDcdExtent *owner = NULL;

        if (!dcd_range_valid(s, r0, rlen)) {
            return CXL_MBOX_INVALID_EXTENT_LIST;
        }
        for (j = 0; j < i; j++) {
            uint64_t p0 = le64_to_cpu(exts[j].start_dpa);
            uint64_t plen = le64_to_cpu(exts[j].len);

            if (dcd_ranges_overlap(r0, rlen, p0, plen)) {
                return CXL_MBOX_INVALID_EXTENT_LIST;
            }
        }
        for (j = 0; j < FEMU_CXL_DCD_MAX_EXTENTS; j++) {
            FemuCxlDcdExtent *e = &dcd->extents[j];

            if (e->state == FEMU_CXL_DCD_ACTIVE &&
                r0 >= e->start_dpa &&
                r0 - e->start_dpa <= e->len &&
                rlen <= e->len - (r0 - e->start_dpa)) {
                owner = e;
                break;
            }
        }
        if (!owner) {
            return CXL_MBOX_INVALID_EXTENT_LIST;
        }
        if (r0 > owner->start_dpa &&
            r0 + rlen < owner->start_dpa + owner->len) {
            needed_splits++;
        }
    }
    if (needed_splits > dcd_free_slots(dcd)) {
        return CXL_MBOX_INVALID_EXTENT_LIST;
    }

    {
        FEMU_CXL_LOCK_GUARD();

        femu_cxl_enter(s);
        /* Commit releases (supporting exact, prefix, suffix, middle splits). */
        for (i = 0; i < cnt; i++) {
            uint64_t r0 = le64_to_cpu(exts[i].start_dpa);
            uint64_t rlen = le64_to_cpu(exts[i].len);
            uint64_t r1 = r0 + rlen;
            FemuCxlDcdExtent *e = NULL;

            for (j = 0; j < FEMU_CXL_DCD_MAX_EXTENTS; j++) {
                FemuCxlDcdExtent *cand = &dcd->extents[j];

                if (cand->state == FEMU_CXL_DCD_ACTIVE &&
                    r0 >= cand->start_dpa &&
                    r0 - cand->start_dpa <= cand->len &&
                    rlen <= cand->len - (r0 - cand->start_dpa)) {
                    e = cand;
                    break;
                }
            }
            g_assert(e != NULL);

            if (r0 == e->start_dpa && rlen == e->len) {
                e->state = FEMU_CXL_DCD_REVOKING;
                e->state = FEMU_CXL_DCD_DRAINING;
                dcd_purge_range_coherent(s, r0, rlen);
                e->generation++;
                e->state = FEMU_CXL_DCD_RELEASED;
            } else if (r0 == e->start_dpa) {
                /* Prefix release: shrink active extent from the front. */
                e->start_dpa = r1;
                e->len -= rlen;
                e->generation++;
                dcd_purge_range_coherent(s, r0, rlen);
            } else if (r1 == e->start_dpa + e->len) {
                /* Suffix release: shrink active extent from the tail. */
                e->len -= rlen;
                e->generation++;
                dcd_purge_range_coherent(s, r0, rlen);
            } else {
                /* Middle split: keep [e->start_dpa, r0) and add [r1, e_end). */
                uint64_t e_end = e->start_dpa + e->len;
                FemuCxlDcdExtent *right = dcd_alloc_slot(dcd);

                g_assert(right != NULL);
                e->len = r0 - e->start_dpa;
                e->generation++;
                right->start_dpa = r1;
                right->len = e_end - r1;
                right->region_id = e->region_id;
                right->generation = e->generation;
                right->state = FEMU_CXL_DCD_ACTIVE;
                dcd_purge_range_coherent(s, r0, rlen);
            }
            dcd->releases++;
            dcd->extent_list_gen++;
        }
        femu_cxl_leave(s);
    }
    *len_out = 0;
    return CXL_MBOX_SUCCESS;
}

static const struct cxl_cmd femu_cxl_dcd_cmds[256][256] = {
    [0x48][0x00] = { "DCD_GET_DC_CONFIG", femu_dcd_get_cfg,
                     sizeof(FemuDcdGetCfgIn), 0 },
    [0x48][0x01] = { "DCD_GET_DYN_CAP_EXT_LIST", femu_dcd_get_ext_list,
                     sizeof(FemuDcdGetExtListIn), 0 },
    [0x48][0x02] = { "DCD_ADD_DYN_CAP_RSP", femu_dcd_add_rsp, ~0, 0x4 },
    [0x48][0x03] = { "DCD_RELEASE_DYN_CAP", femu_dcd_release, ~0, 0x4 },
};

void femu_cxl_dcd_init(FemuCxlMedia *s, CXLType3Dev *ct3d)
{
    if (!s->dcd_regions) {
        return;
    }
    memset(&s->dcd, 0, sizeof(s->dcd));
    s->dcd.num_regions = s->dcd_regions;
    s->dcd.block_size = FEMU_CXL_DCD_BLOCK_SIZE;
    s->dcd.region_size = s->backend.size / s->dcd_regions;
    cxl_add_cci_commands(&ct3d->cci, femu_cxl_dcd_cmds, ct3d->cci.payload_max);
}

void femu_cxl_dcd_reset(FemuCxlMedia *s)
{
    uint32_t regions = s->dcd.num_regions;
    uint64_t rsize = s->dcd.region_size;
    uint64_t bsize = s->dcd.block_size;

    if (s->started) {
        femu_cxl_enter(s);
        for (uint32_t i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
            FemuCxlDcdExtent *e = &s->dcd.extents[i];

            if (e->state == FEMU_CXL_DCD_ACTIVE) {
                dcd_purge_range_coherent(s, e->start_dpa, e->len);
            }
        }
        femu_cxl_leave(s);
    }
    memset(&s->dcd, 0, sizeof(s->dcd));
    s->dcd.num_regions = regions;
    s->dcd.region_size = rsize;
    s->dcd.block_size = bsize;
}
