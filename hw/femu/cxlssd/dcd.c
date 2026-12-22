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

typedef struct QEMU_PACKED FemuDcdGetCfgOut {
    uint8_t num_regions;
    uint8_t flags;
    uint8_t reserved[6];
    FemuDcdRegionCfg regions[FEMU_CXL_DCD_MAX_REGIONS];
    uint32_t total_extents;
    uint32_t avail_extents;
    uint32_t total_tags;
    uint32_t avail_tags;
} FemuDcdGetCfgOut;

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

    if (!len || (start % bs) || (len % bs)) {
        return false;
    }
    if (start >= s->backend.size || len > s->backend.size - start) {
        return false;
    }
    return true;
}

static bool dcd_ranges_overlap(uint64_t a0, uint64_t alen,
                               uint64_t b0, uint64_t blen)
{
    return a0 < b0 + blen && b0 < a0 + alen;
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

static void dcd_release_extent_coherent(FemuCxlMedia *s, FemuCxlDcdExtent *e)
{
    uint64_t first_lpn = e->start_dpa / 4096;
    uint64_t n_lpns = e->len / 4096;
    uint64_t lpn;

    /*
     * Explicit lifecycle: ACTIVE -> REVOKING -> DRAINING -> RELEASED.
     * The CXL lock is held by adapter_pre_command(), and cxl_invalidate() has
     * already revoked any DER direct mappings before this handler runs.
     */
    e->state = FEMU_CXL_DCD_REVOKING;
    e->state = FEMU_CXL_DCD_DRAINING;

    /* Drop every cached page belonging to the released DPA extent. */
    if (s->cache.entries) {
        for (lpn = first_lpn; lpn < first_lpn + n_lpns; lpn++) {
            FemuCxlEntry *ce = g_hash_table_lookup(s->cache.entries, &lpn);

            if (ce) {
                femu_cxl_cache_remove(&s->cache, ce, NULL, NULL);
                s->dcd.cache_invalidations++;
            }
        }
        s->cache_entries = g_hash_table_size(s->cache.entries);
    }

    /* Issue FTL TRIM on the underlying CXL-SSD FTL if enabled. */
    if (s->ftl && s->ns.ssd) {
        NvmeDsmRange *range = g_new0(NvmeDsmRange, 1);
        NvmeRequest req = {
            .ns = &s->ns,
            .dsm_ranges = range,
            .dsm_nr_ranges = 1,
        };

        range->slba = cpu_to_le64(first_lpn * 8);
        range->nlb = cpu_to_le32((uint32_t)(n_lpns * 8));
        /* ssd_trim() takes ownership of req.dsm_ranges and frees it. */
        qemu_mutex_lock(&s->lock);
        ssd_trim(s->ns.ssd, &req);
        qemu_mutex_unlock(&s->lock);
        s->dcd.ftl_trims += n_lpns;
    }

    /* Zero released DPA space per CXL r3.1 security semantics. */
    if (s->backend.logical_space &&
        e->start_dpa + e->len <= s->backend.size) {
        memset((uint8_t *)s->backend.logical_space + e->start_dpa, 0, e->len);
    }

    e->generation++;
    e->state = FEMU_CXL_DCD_RELEASED;
    s->dcd.releases++;
    s->dcd.extent_list_gen++;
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
    FemuDcdGetCfgOut *out = (FemuDcdGetCfgOut *)payload_out;
    uint32_t start = in->start_region_id;
    uint32_t cnt, active = 0, i;

    if (len_in < sizeof(*in)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
    if (start >= dcd->num_regions) {
        return CXL_MBOX_INVALID_INPUT;
    }
    cnt = MIN((uint32_t)in->region_count, dcd->num_regions - start);
    memset(out, 0, sizeof(*out));
    out->num_regions = (uint8_t)cnt;
    for (i = 0; i < cnt; i++) {
        FemuDcdRegionCfg *r = &out->regions[i];
        uint32_t rid = start + i;

        r->region_base = cpu_to_le64((uint64_t)rid * dcd->region_size);
        r->region_decode_len = cpu_to_le64(dcd->region_size);
        r->region_len = cpu_to_le64(dcd->region_size);
        r->region_block_size = cpu_to_le64(dcd->block_size);
        r->dsmad_handle = cpu_to_le32(rid);
    }
    for (i = 0; i < FEMU_CXL_DCD_MAX_EXTENTS; i++) {
        if (dcd->extents[i].state == FEMU_CXL_DCD_ACTIVE) {
            active++;
        }
    }
    out->total_extents = cpu_to_le32(FEMU_CXL_DCD_MAX_EXTENTS);
    out->avail_extents = cpu_to_le32(FEMU_CXL_DCD_MAX_EXTENTS - active);
    *len_out = sizeof(*out);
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
    uint32_t cnt, i, j;

    if (len_in < sizeof(*hdr)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
    cnt = le32_to_cpu(hdr->updated_extent_cnt);
    if (cnt > FEMU_CXL_DCD_MAX_EXTENTS ||
        len_in < sizeof(*hdr) + cnt * sizeof(*exts)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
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
        found->state = FEMU_CXL_DCD_ACTIVE;
        found->generation++;
        dcd->adds++;
        dcd->extent_list_gen++;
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
    uint32_t cnt, i, j;

    if (len_in < sizeof(*hdr)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
    cnt = le32_to_cpu(hdr->updated_extent_cnt);
    if (cnt > FEMU_CXL_DCD_MAX_EXTENTS ||
        len_in < sizeof(*hdr) + cnt * sizeof(*exts)) {
        return CXL_MBOX_INVALID_PAYLOAD_LENGTH;
    }
    for (i = 0; i < cnt; i++) {
        uint64_t start = le64_to_cpu(exts[i].start_dpa);
        uint64_t len = le64_to_cpu(exts[i].len);
        FemuCxlDcdExtent *found = NULL;

        for (j = 0; j < FEMU_CXL_DCD_MAX_EXTENTS; j++) {
            FemuCxlDcdExtent *e = &dcd->extents[j];

            if (e->state == FEMU_CXL_DCD_ACTIVE &&
                e->start_dpa == start && e->len == len) {
                found = e;
                break;
            }
        }
        if (!found) {
            return CXL_MBOX_INVALID_EXTENT_LIST;
        }
        dcd_release_extent_coherent(s, found);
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

    memset(&s->dcd, 0, sizeof(s->dcd));
    s->dcd.num_regions = regions;
    s->dcd.region_size = rsize;
    s->dcd.block_size = bsize;
}
