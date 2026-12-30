/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The bbssd FTL state in a persist_file (persist_ftl): one section per
 * namespace, little-endian, with a CRC-32C. Scope: mapping=page, without
 * the features femu-persist.c refuses, so the state below is all of it.
 *
 *   header   magic, schema, aging count, digest, page / block / line counts
 *   maptbl   per LPN: page index, or all ones
 *   rmap     per page: LPN, or all ones
 *   status   per page: free, invalid, valid
 *   blocks   erase_cnt ipc vpc wp read_cnt [pe_limit overworn]
 *   planes   [spares_used]
 *   lines    ipc vpc close_seq close_age open_age flags state
 *   lists    free ids, full ids, victim heap ids (array order)
 *   pointer  line id ch lun pl pg
 *   scalars  the counters of ftlp_scalars()
 *   [aging]  the wear, refresh, levelling and RBER state of ftlp_aging()
 *   crc32c
 *
 * [] marks what schema 2 adds. Schema 1 has no aging state, so it loads
 * only into a device without an aging model. Ages are unscaled ns before
 * the save: the downtime does not age the media.
 *
 * Prepare every section before making any of the restored FTLs visible.
 * Commit uses the prepared views without reparsing or checking input.
 */
#include "qemu/osdep.h"
#include "qemu/crc32c.h"
#include "qemu/madvise.h"
#include "qapi/error.h"
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-qemu.h"

#define FTLP_MAGIC          "FEMUFTL1"
#define FTLP_SCHEMA         2
#define FTLP_SCHEMA_SPARSE  3
#define FTLP_NONE       UINT64_MAX
#define FTLP_HDR        56
#define FTLP_BLK1       24
#define FTLP_BLK        32
#define FTLP_LINE       40

enum {
    FTLP_FREE = 0,
    FTLP_FULL = 1,
    FTLP_VICTIM = 2,
    FTLP_ACTIVE = 3,
    FTLP_SPARE = 4,     /* schema 1: a spare or reserve line; 2: a spare line */
    FTLP_RESERVE = 5,   /* a reserve line held for the end of life */
    FTLP_RETIRED = 6,
};

#define FTLP_CLOSE_SET  0x1
#define FTLP_OPEN_SET   0x2

#define FTLP_NSCALARS   22

/* the counters a section carries, in this order */
static void ftlp_scalars(struct ssd *ssd, uint64_t *v[FTLP_NSCALARS])
{
    uint64_t *list[FTLP_NSCALARS] = {
        &ssd->lm.next_close_seq, &ssd->gc_rng, &ssd->victim_digest,
        &ssd->host_write_pages, &ssd->nand_write_pages,
        &ssd->gc_write_pages, &ssd->total_erases,
        &ssd->media_ops[0], &ssd->media_ops[1], &ssd->media_ops[2],
        &ssd->media_plane_ops[0], &ssd->media_plane_ops[1],
        &ssd->media_plane_ops[2],
        &ssd->sp.read_cnt, &ssd->sp.write_cnt, &ssd->sp.read_hit_cnt,
        &ssd->sp.write_hit_cnt, &ssd->partial_page_writes,
        &ssd->unaligned_writes, &ssd->gc_stalled_writes,
        &ssd->gc_stall_passes, &ssd->forced_gc_timed,
    };

    memcpy(v, list, sizeof(list));
}

/* the aging state of schema 2: these counters, then ftlp_aging_rest() */
#define FTLP_NAGING_U64 18
#define FTLP_NAGING     (FTLP_NAGING_U64 + 5)

static void ftlp_aging(struct ssd *ssd, uint64_t *v[FTLP_NAGING_U64])
{
    uint64_t *list[FTLP_NAGING_U64] = {
        &ssd->grown_bad_blocks, &ssd->sacrificed_blocks,
        &ssd->overworn_blocks, &ssd->wear_pe_total, &ssd->eol_word,
        &ssd->wl_credit, &ssd->wl_relocations, &ssd->wl_pages,
        &ssd->read_reclaims, &ssd->retention_refreshes, &ssd->rber_rng,
        &ssd->rber_ctr[0], &ssd->rber_ctr[1], &ssd->rber_ctr[2],
        &ssd->rber_ctr[3], &ssd->rber_recovered, &ssd->rber_last_extra_ns,
        &ssd->err_read_injected,
    };

    memcpy(v, list, sizeof(list));
}

/* the aging values after the counters, in this order */
enum {
    FTLP_A_RETIRED = FTLP_NAGING_U64,   /* retired_line_cnt */
    FTLP_A_MEDIA_RO,
    FTLP_A_WL_ON,
    FTLP_A_RECLAIM_LINE,                /* line id, or FTLP_NONE */
    FTLP_A_RECLAIM_WHY,
};

/* the index of each aging counter that the checks read */
enum {
    FTLP_A_GROWN = 0,
    FTLP_A_SACRIFICED = 1,
    FTLP_A_OVERWORN = 2,
    FTLP_A_PE_TOTAL = 3,
    FTLP_A_EOL_WORD = 4,
    FTLP_A_WL_CREDIT = 5,
};

#define FTLP_EOL_RO     (1ULL << 63)
/* the oldest data age a load takes (about 146 years), so no sum wraps */
#define FTLP_AGE_MAX    (1ULL << 62)

typedef struct FtlpCursor {
    const uint8_t *b;
    size_t len;
    size_t off;
    bool bad;
} FtlpCursor;

static const uint8_t *ftlp_take(FtlpCursor *c, size_t n)
{
    const uint8_t *p;

    if (c->bad || n > c->len - c->off) {
        c->bad = true;
        return NULL;
    }
    p = c->b + c->off;
    c->off += n;
    return p;
}

static uint64_t ftlp_u64(FtlpCursor *c)
{
    const uint8_t *p = ftlp_take(c, 8);

    return p ? ldq_le_p(p) : 0;
}

static uint32_t ftlp_u32(FtlpCursor *c)
{
    const uint8_t *p = ftlp_take(c, 4);

    return p ? ldl_le_p(p) : 0;
}

static uint8_t ftlp_u8(FtlpCursor *c)
{
    const uint8_t *p = ftlp_take(c, 1);

    return p ? *p : 0;
}

/*
 * Normal checkpoints append to the caller's array. Migration counts sparse
 * records first, then drains a bounded array while updating the section CRC.
 */
#define FTLP_BATCH 65536U

typedef struct FtlpWriter {
    GByteArray *buf;
    SsdPersistEmit emit;
    void *opaque;
    uint64_t bytes;
    uint32_t crc;
    bool failed;
} FtlpWriter;

static void ftlp_flush(FtlpWriter *g)
{
    GByteArray *buf = g->buf;

    if (!g->failed && buf->len) {
        g->crc = crc32c(g->crc, buf->data, buf->len) ^ UINT32_MAX;
        g->failed = !g->emit(g->opaque, buf->data, buf->len);
        g_byte_array_set_size(buf, 0);
    }
}

static inline void ftlp_append(FtlpWriter *g, const uint8_t *p, size_t n)
{
    g->bytes += n;
    if (!g->buf || g->failed) {
        return;
    }
    if (g->emit && n > FTLP_BATCH - g->buf->len) {
        ftlp_flush(g);
        if (g->failed) {
            return;
        }
        if (n > FTLP_BATCH) {
            g->failed = true;
            return;
        }
    }
    g_byte_array_append(g->buf, p, n);
}

static void ftlp_put64(FtlpWriter *g, uint64_t v)
{
    uint8_t b[8];

    stq_le_p(b, v);
    ftlp_append(g, b, 8);
}

static void ftlp_put32(FtlpWriter *g, uint32_t v)
{
    uint8_t b[4];

    stl_le_p(b, v);
    ftlp_append(g, b, 4);
}

static void ftlp_put8(FtlpWriter *g, uint8_t v)
{
    ftlp_append(g, &v, 1);
}

static struct nand_block *ftlp_blk(struct ssd *ssd, uint64_t b)
{
    struct ssdparams *spp = &ssd->sp;
    int blk = b % spp->blks_per_pl;
    int pl = (b / spp->blks_per_pl) % spp->pls_per_lun;
    int lun = (b / spp->blks_per_lun) % spp->luns_per_ch;
    int ch = b / spp->blks_per_ch;

    return &ssd->ch[ch].lun[lun].pl[pl].blk[blk];
}

/* the block index of the block of line @line on die position @c, @l, @p */
static uint64_t ftlp_line_blk(struct ssdparams *spp, int c, int l, int p,
                              int line)
{
    return (uint64_t)c * spp->blks_per_ch + (uint64_t)l * spp->blks_per_lun +
           (uint64_t)p * spp->blks_per_pl + line;
}

static struct ppa ftlp_idx_ppa(struct ssd *ssd, uint64_t idx)
{
    struct ssdparams *spp = &ssd->sp;
    struct ppa ppa = { .ppa = 0 };

    ppa.g.pg = idx % spp->pgs_per_blk;
    ppa.g.blk = (idx / spp->pgs_per_blk) % spp->blks_per_pl;
    ppa.g.pl = (idx / spp->pgs_per_pl) % spp->pls_per_lun;
    ppa.g.lun = (idx / spp->pgs_per_lun) % spp->luns_per_ch;
    ppa.g.ch = idx / spp->pgs_per_ch;
    return ppa;
}

/* CRC-32C of a section, which can be longer than crc32c() takes at once */
static uint32_t ftlp_section_crc(const uint8_t *b, size_t len,
                                  const SsdPersistKey *key)
{
    uint32_t crc = 0xffffffff;

    /* crc32c() returns its state complemented, as iov_crc32c() undoes */
    while (len) {
        unsigned int n = MIN(len, (size_t)1 << 30);

        if (key && key->release) {
            n = MIN(n, 1024 * 1024);
        }
        crc = crc32c(crc, b, n) ^ 0xffffffff;
        if (key && key->release) {
            uintptr_t lo = QEMU_ALIGN_UP((uintptr_t)b,
                                         qemu_real_host_page_size());
            uintptr_t hi = (uintptr_t)(b + n) & qemu_real_host_page_mask();

            if (hi > lo) {
                qemu_madvise((void *)lo, hi - lo, QEMU_MADV_DONTNEED);
            }
        }
        b += n;
        len -= n;
    }
    return crc ^ 0xffffffff;
}

static uint32_t ftlp_crc(const uint8_t *b, size_t len)
{
    return ftlp_section_crc(b, len, NULL);
}

static uint32_t ftlp_gf2_times(const uint32_t *mat, uint32_t vec)
{
    uint32_t sum = 0;

    while (vec) {
        if (vec & 1U) {
            sum ^= *mat;
        }
        vec >>= 1;
        mat++;
    }
    return sum;
}

static void ftlp_gf2_square(uint32_t *square, const uint32_t *mat)
{
    for (int n = 0; n < 32; n++) {
        square[n] = ftlp_gf2_times(mat, mat[n]);
    }
}

/* Combine CRC-32C(A) and CRC-32C(B) into CRC-32C(A || B) in O(log len2). */
static uint32_t ftlp_crc_combine(uint32_t crc1, uint32_t crc2, size_t len2)
{
    uint32_t even[32];
    uint32_t odd[32];
    uint32_t row = 1U;

    if (!len2) {
        return crc1;
    }
    odd[0] = 0x82f63b78U; /* reflected Castagnoli polynomial */
    for (int n = 1; n < 32; n++) {
        odd[n] = row;
        row <<= 1;
    }
    ftlp_gf2_square(even, odd);
    ftlp_gf2_square(odd, even);
    do {
        ftlp_gf2_square(even, odd);
        if (len2 & 1) {
            crc1 = ftlp_gf2_times(even, crc1);
        }
        len2 >>= 1;
        if (!len2) {
            break;
        }
        ftlp_gf2_square(odd, even);
        if (len2 & 1) {
            crc1 = ftlp_gf2_times(odd, crc1);
        }
        len2 >>= 1;
    } while (len2);
    return crc1 ^ crc2;
}

static uint64_t ftlp_age(uint64_t now, uint64_t t)
{
    return now > t ? now - t : 0;
}

/* the line state of @line as the lists hold it now, in @schema */
static uint8_t ftlp_line_state(struct ssd *ssd, struct line *line, int schema)
{
    struct line_mgmt *lm = &ssd->lm;
    struct line *l;

    if (schema == 1 && (line->spare || line->reserve)) {
        return FTLP_SPARE;
    }
    if (line->retired) {
        return FTLP_RETIRED;
    }
    if (line->spare) {
        return FTLP_SPARE;
    }
    if (line->reserve) {
        return FTLP_RESERVE;
    }
    if (ssd->wp.curline == line) {
        return FTLP_ACTIVE;
    }
    QTAILQ_FOREACH(l, &lm->free_line_list, entry) {
        if (l == line) {
            return FTLP_FREE;
        }
    }
    QTAILQ_FOREACH(l, &lm->full_line_list, entry) {
        if (l == line) {
            return FTLP_FULL;
        }
    }
    return FTLP_VICTIM;
}

/* the longest section @ssd can have: what a loader may allocate */
uint64_t ssd_persist_max_len(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t lines = ssd->lm.tt_lines;

    return FTLP_HDR + (uint64_t)spp->tt_pgs * 17 +
           (uint64_t)spp->tt_blks * FTLP_BLK + (uint64_t)spp->tt_pls * 4 +
           lines * (FTLP_LINE + 4) + 3 * 8 + 5 * 4 +
           (FTLP_NSCALARS + FTLP_NAGING) * 8 + 4;
}

uint64_t ssd_persist_sparse_max_len(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t lines = ssd->lm.tt_lines;
    uint64_t map_max = ssd_is_coarse_iu(ssd) ?
                       ssd_coarse_tt_ius(ssd) * 24 :
                       (uint64_t)spp->tt_pgs * 16;

    return FTLP_HDR + 64 + map_max +
           (uint64_t)spp->tt_blks * (FTLP_BLK + 16) +
           DIV_ROUND_UP((uint64_t)spp->tt_pgs, 8) +
           (uint64_t)spp->tt_pls * 4 + lines * (FTLP_LINE + 4) +
           3 * 8 + 5 * 4 + (FTLP_NSCALARS + FTLP_NAGING) * 8 + 4;
}

/* the plane of index @i, in channel, LUN, plane order */
static struct nand_plane *ftlp_pl(struct ssd *ssd, uint64_t i)
{
    struct ssdparams *spp = &ssd->sp;

    return &ssd->ch[i / spp->pls_per_ch]
                .lun[i / spp->pls_per_lun % spp->luns_per_ch]
                .pl[i % spp->pls_per_lun];
}

/* A batch may cross both a leaf boundary and the forward/reverse split. */
static void ftlp_encode_maps(struct ssd *ssd, uint8_t *dst,
                             uint64_t first, uint64_t end)
{
    uint64_t pages = ssd->sp.tt_pgs;

    while (first < end) {
        bool reverse = first >= pages;
        uint64_t idx = reverse ? first - pages : first;
        uint64_t count = MIN(end - first, pages - idx);
        bool implicit = false;

        if (ssd->map_live) {
            uint64_t leaf = idx / SSD_LEAF_ENTRIES;
            uint16_t state = ssd->map_live[leaf +
                                           (reverse ? ssd->map_leaves : 0)];

            count = MIN(count, SSD_LEAF_ENTRIES - idx % SSD_LEAF_ENTRIES);
            if (!state) {
                /* Both unmapped indices and invalid LPNs are all ones. */
                memset(dst, 0xff, count * sizeof(uint64_t));
                dst += count * sizeof(uint64_t);
                first += count;
                continue;
            }
            implicit = state == SSD_LEAF_IMPLICIT_SEQ;
        }
        if (reverse && !implicit) {
            /* Materialized reverse maps already use physical page indices. */
            for (uint64_t j = 0; j < count; j++) {
                stq_le_p(dst, ~ssd->rmap[idx + j]);
                dst += sizeof(uint64_t);
            }
        } else {
            for (uint64_t j = 0; j < count; j++) {
                uint64_t value;

                if (reverse) {
                    struct ppa ppa = ftlp_idx_ppa(ssd, idx + j);

                    value = ssd_implicit_seq_lpn(ssd, &ppa);
                } else {
                    struct ppa ppa = get_maptbl_ent(ssd, idx + j);

                    value = mapped_ppa(&ppa) ? ppa2pgidx(ssd, &ppa) : FTLP_NONE;
                }
                stq_le_p(dst, value);
                dst += sizeof(uint64_t);
            }
        }
        first += count;
    }
}

/*
 * Sync dirty 4 KiB chunks into ssd->saved_maps and ssd->map_crc.
 * Returns true if the cache is ready, and writes the combined CRC-32C
 * across all map chunks into *crc_out. Does not clear ssd->map_dirty
 * when @clear_dirty is false so the caller can pass map_dirty to the
 * incremental checkpoint writer and clear it only after commit.
 */
static bool ftlp_sync_maps(struct ssd *ssd, bool clear_dirty,
                           uint32_t *crc_out)
{
    uint64_t pages = ssd->sp.tt_pgs;
    uint64_t entries = pages * 2;
    size_t chunks = DIV_ROUND_UP(entries, SSD_MAP_CHUNK_ENTRIES);
    uint32_t combined = 0;

    if (!ssd->map_dirty || !ssd->saved_maps || !ssd->map_crc) {
        ssd_checkpoint_maps_drop(ssd);
        ssd->saved_maps = g_try_malloc_n(entries, sizeof(uint64_t));
        if (!ssd->saved_maps) {
            return false;
        }
        ssd->map_dirty = g_try_malloc(chunks);
        ssd->map_crc = g_try_malloc_n(chunks, sizeof(uint32_t));
        if (!ssd->map_dirty || !ssd->map_crc) {
            ssd_checkpoint_maps_drop(ssd);
            return false;
        }
        memset(ssd->map_dirty, 1, chunks);
    }
    for (size_t chunk = 0; chunk < chunks; chunk++) {
        uint64_t first = chunk * SSD_MAP_CHUNK_ENTRIES;
        uint64_t end = MIN(first + SSD_MAP_CHUNK_ENTRIES, entries);
        size_t offset = first * sizeof(uint64_t);
        size_t bytes = (end - first) * sizeof(uint64_t);
        uint8_t *dst = ssd->saved_maps + offset;

        if (ssd->map_dirty[chunk]) {
            ftlp_encode_maps(ssd, dst, first, end);
            ssd->map_crc[chunk] = ftlp_crc(dst, bytes);
            if (clear_dirty) {
                ssd->map_dirty[chunk] = 0;
            }
        }
        combined = chunk ? ftlp_crc_combine(combined, ssd->map_crc[chunk],
                                            bytes)
                         : ssd->map_crc[chunk];
    }
    if (crc_out) {
        *crc_out = combined;
    }
    return true;
}

static void ftlp_save_hdr(struct ssd *ssd, FtlpWriter *g, uint64_t digest,
                          int schema)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;

    ftlp_append(g, (const uint8_t *)FTLP_MAGIC, 8);
    ftlp_put32(g, schema);
    ftlp_put32(g, schema == 1 ? 0 : FTLP_NAGING);
    ftlp_put64(g, digest);
    ftlp_put64(g, spp->tt_pgs);
    ftlp_put64(g, spp->tt_blks);
    ftlp_put64(g, lm->tt_lines);
    ftlp_put64(g, FTLP_NSCALARS);
}

static void ftlp_save_tail(struct ssd *ssd, FtlpWriter *g, int schema)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    uint64_t now = ssd_age_now(ssd);
    uint64_t *sv[FTLP_NSCALARS];
    uint64_t *av[FTLP_NAGING_U64];
    struct line *line;
    uint64_t n;

    for (uint64_t b = 0; !g->failed && b < (uint64_t)spp->tt_blks; b++) {
        struct nand_block *blk = ftlp_blk(ssd, b);

        for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
            ftlp_put8(g, blk->pg[pg].status);
        }
    }
    for (uint64_t b = 0; !g->failed && b < (uint64_t)spp->tt_blks; b++) {
        struct nand_block *blk = ftlp_blk(ssd, b);

        ftlp_put32(g, blk->erase_cnt);
        ftlp_put32(g, blk->ipc);
        ftlp_put32(g, blk->vpc);
        ftlp_put32(g, blk->wp);
        ftlp_put64(g, blk->read_cnt);
        if (schema > 1) {
            ftlp_put32(g, blk->pe_limit);
            ftlp_put8(g, blk->overworn);
            ftlp_put8(g, 0);
            ftlp_put8(g, 0);
            ftlp_put8(g, 0);
        }
    }
    for (uint64_t i = 0; schema > 1 && !g->failed &&
                         i < (uint64_t)spp->tt_pls; i++) {
        ftlp_put32(g, ftlp_pl(ssd, i)->spares_used);
    }
    for (int i = 0; !g->failed && i < lm->tt_lines; i++) {
        line = &lm->lines[i];
        ftlp_put32(g, line->ipc);
        ftlp_put32(g, line->vpc);
        ftlp_put64(g, line->close_seq);
        ftlp_put64(g, ftlp_age(now, line->close_time));
        ftlp_put64(g, ftlp_age(now, line->open_time));
        ftlp_put8(g, (line->close_time ? FTLP_CLOSE_SET : 0) |
                     (line->open_time ? FTLP_OPEN_SET : 0));
        ftlp_put8(g, ftlp_line_state(ssd, line, schema));
        for (int k = 0; k < 6; k++) {
            ftlp_put8(g, 0);
        }
    }
    ftlp_put64(g, lm->free_line_cnt);
    QTAILQ_FOREACH(line, &lm->free_line_list, entry) {
        if (g->failed) {
            return;
        }
        ftlp_put32(g, line->id);
    }
    ftlp_put64(g, lm->full_line_cnt);
    QTAILQ_FOREACH(line, &lm->full_line_list, entry) {
        if (g->failed) {
            return;
        }
        ftlp_put32(g, line->id);
    }
    n = pqueue_size(lm->victim_line_pq);
    ftlp_put64(g, n);
    for (uint64_t i = 1; !g->failed && i <= n; i++) {
        ftlp_put32(g, ((struct line *)lm->victim_line_pq->d[i])->id);
    }
    ftlp_put32(g, ssd->wp.curline ? (uint32_t)ssd->wp.curline->id :
                                    UINT32_MAX);
    ftlp_put32(g, ssd->wp.ch);
    ftlp_put32(g, ssd->wp.lun);
    ftlp_put32(g, ssd->wp.pl);
    ftlp_put32(g, ssd->wp.pg);
    ftlp_scalars(ssd, sv);
    for (int i = 0; i < FTLP_NSCALARS; i++) {
        ftlp_put64(g, *sv[i]);
    }
    if (schema > 1) {
        ftlp_aging(ssd, av);
        for (int i = 0; i < FTLP_NAGING_U64; i++) {
            ftlp_put64(g, *av[i]);
        }
        ftlp_put64(g, lm->retired_line_cnt);
        ftlp_put64(g, ssd->media_ro);
        ftlp_put64(g, ssd->wl_on);
        ftlp_put64(g, ssd->read_reclaim_line ?
                      (uint64_t)ssd->read_reclaim_line->id : FTLP_NONE);
        ftlp_put64(g, ssd->reclaim_why);
    }
}

/*
 * Both maps have a fixed wire representation across schemas. The FTL is
 * quiescent here. Keep a private copy independent of the destination file
 * and of any background writer holding an older image.
 */
static void ftlp_save_maps(struct ssd *ssd, FtlpWriter *g, bool incremental)
{
    uint64_t pages = ssd->sp.tt_pgs;
    uint64_t entries = pages * 2;

    if (incremental && ftlp_sync_maps(ssd, true, NULL)) {
        ftlp_append(g, ssd->saved_maps, entries * sizeof(uint64_t));
        return;
    }
    for (uint64_t i = 0; i < entries && !g->failed; ) {
        uint64_t count = MIN(entries - i, FTLP_BATCH / sizeof(uint64_t));
        size_t bytes = count * sizeof(uint64_t);
        size_t start;
        uint8_t *dst;

        if (g->emit && g->buf->len) {
            ftlp_flush(g);
            if (g->failed) {
                return;
            }
        }
        start = g->buf->len;
        g_byte_array_set_size(g->buf, start + bytes);
        g->bytes += bytes;
        dst = g->buf->data + start;
        ftlp_encode_maps(ssd, dst, i, i + count);
        i += count;
    }
}

static void ftlp_seal_oneshot_for_save(struct ssd *ssd);

/*
 * Zero-copy segmented save for in-place incremental checkpoints.
 * Streams ssd->saved_maps directly and computes the section CRC-32C by
 * combining per-chunk CRCs without copying or re-hashing clean map chunks.
 */
bool ssd_persist_save_parts(struct ssd *ssd, uint64_t digest, int schema,
                            GByteArray **hdr_out, const uint8_t **maps_out,
                            size_t *maps_len_out, const uint8_t **dirty_out,
                            size_t *dirty_unit_out, GByteArray **tail_out)
{
    uint64_t entries = (uint64_t)ssd->sp.tt_pgs * 2;
    size_t maps_len = entries * sizeof(uint64_t);
    uint32_t maps_crc = 0;
    uint32_t crc;
    GByteArray *hdr;
    GByteArray *tail;
    FtlpWriter out = { 0 };

    if (schema == FTLP_SCHEMA_SPARSE) {
        return false;
    }

    ftlp_seal_oneshot_for_save(ssd);
    if (!ftlp_sync_maps(ssd, false, &maps_crc)) {
        return false;
    }
    hdr = g_byte_array_new();
    out.buf = hdr;
    ftlp_save_hdr(ssd, &out, digest, schema);
    tail = g_byte_array_new();
    out.buf = tail;
    ftlp_save_tail(ssd, &out, schema);
    crc = ftlp_crc(hdr->data, hdr->len);
    crc = ftlp_crc_combine(crc, maps_crc, maps_len);
    crc = ftlp_crc_combine(crc, ftlp_crc(tail->data, tail->len), tail->len);
    ftlp_put32(&out, crc);
    assert(hdr->len + maps_len + tail->len <= ssd_persist_max_len(ssd));
    *hdr_out = hdr;
    *maps_out = ssd->saved_maps;
    *maps_len_out = maps_len;
    *dirty_out = ssd->map_dirty;
    *dirty_unit_out = SSD_MAP_CHUNK_ENTRIES * sizeof(uint64_t);
    *tail_out = tail;
    return true;
}

void ssd_persist_finish_dirty(struct ssd *ssd, bool ok)
{
    uint64_t entries = (uint64_t)ssd->sp.tt_pgs * 2;
    size_t chunks = DIV_ROUND_UP(entries, SSD_MAP_CHUNK_ENTRIES);

    if (!ssd->map_dirty) {
        return;
    }
    memset(ssd->map_dirty, ok ? 0 : 1, chunks);
}

static void ftlp_save_sparse(struct ssd *ssd, uint64_t digest, FtlpWriter *g,
                             SsdPersistPlan *counts);

/*
 * The section of @ssd in @schema: 3 (sparse), 2, or 1 for a test of old files.
 * The caller holds the workers paused with no request between fetch and the
 * FTL, so no list is in motion.
 */
static uint64_t ftlp_key(struct ssdparams *spp, int c, int l, int p);

static void ftlp_seal_oneshot_for_save(struct ssd *ssd)
{
    struct ssdparams *spp = &ssd->sp;
    struct line *line;
    uint64_t pk = 0;
    bool front = true;

    if (!spp->prog_oneshot) {
        return;
    }
    ssd_oneshot_seal_all(ssd, ssd_now(ssd));
    line = ssd->wp.curline;
    if (!line) {
        return;
    }
    pk = ftlp_key(spp, ssd->wp.ch, ssd->wp.lun, ssd->wp.pl);
    for (int c = 0; c < spp->nchs && front; c++) {
        for (int l = 0; l < spp->luns_per_ch && front; l++) {
            for (int p = 0; p < spp->pls_per_lun && front; p++) {
                struct nand_block *bk =
                    &ssd->ch[c].lun[l].pl[p].blk[line->id];
                uint32_t want = (uint32_t)ssd->wp.pg +
                                (ftlp_key(spp, c, l, p) < pk ? 1u : 0u);

                if ((uint32_t)bk->wp != want) {
                    front = false;
                }
            }
        }
    }
    if (!front) {
        /* Close the uneven sealed open line cleanly into victim_line_pq. */
        struct ppa ppa = { .ppa = 0 };

        ppa.g.blk = line->id;
        for (int c = 0; c < spp->nchs; c++) {
            ppa.g.ch = c;
            for (int l = 0; l < spp->luns_per_ch; l++) {
                ppa.g.lun = l;
                for (int p = 0; p < spp->pls_per_lun; p++) {
                    struct nand_block *bk;

                    ppa.g.pl = p;
                    bk = get_blk(ssd, &ppa);
                    for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
                        ppa.g.pg = pg;
                        if (get_pg(ssd, &ppa)->status == PG_FREE) {
                            get_pg(ssd, &ppa)->status = PG_INVALID;
                            bk->ipc++;
                            bk->wp++;
                            line->ipc++;
                            ssd->pd_pad_pages++;
                        }
                    }
                }
            }
        }
        line->close_time = ssd_age_now(ssd);
        line->close_seq = ssd->lm.next_close_seq++;
        pqueue_insert(ssd->lm.victim_line_pq, line);
        memset(&ssd->wp, 0, sizeof(ssd->wp));
        ssd_out_of_lines(ssd);
    }
}

/*
 * Traverse the same quiesced section for checkpoints and migration.
 * Sparse streams need counts up front. A seekable buffer patches them
 * in place, while a streaming writer checks them against its sizing pass.
 */
static bool ftlp_section(struct ssd *ssd, FtlpWriter *out, uint64_t digest,
                         int schema, bool incremental,
                         const SsdPersistPlan *plan)
{
    if (schema == FTLP_SCHEMA_SPARSE) {
        SsdPersistPlan counts = { 0 };

        if (plan) {
            counts = *plan;
        }
        ftlp_save_sparse(ssd, digest, out, &counts);
        if (plan && (counts.records != plan->records ||
                     counts.blocks != plan->blocks ||
                     counts.implicit_runs != plan->implicit_runs)) {
            return false;
        }
    } else {
        ftlp_save_hdr(ssd, out, digest, schema);
        ftlp_save_maps(ssd, out, incremental);
        if (out->failed) {
            return false;
        }
        ftlp_save_tail(ssd, out, schema);
    }
    return !out->failed;
}

GByteArray *ssd_persist_save(struct ssd *ssd, uint64_t digest, int schema,
                             bool incremental)
{
    GByteArray *buf = g_byte_array_new();
    FtlpWriter out = { .buf = buf };

    ftlp_seal_oneshot_for_save(ssd);
    ftlp_section(ssd, &out, digest, schema, incremental, NULL);
    ftlp_put32(&out, ftlp_crc(buf->data, buf->len));
    assert(buf->len <= (schema == FTLP_SCHEMA_SPARSE ?
                        ssd_persist_sparse_max_len(ssd) :
                        ssd_persist_max_len(ssd)));
    return buf;
}

bool ssd_persist_matches(const uint8_t *buf, size_t len, bool sparse)
{
    return len >= FTLP_HDR + 4 && !memcmp(buf, FTLP_MAGIC, 8) &&
           ldl_le_p(buf + 8) == (sparse ? FTLP_SCHEMA_SPARSE : FTLP_SCHEMA);
}

/* Coarse IUs have no page map, even with sparse allocation disabled. */
bool ssd_persist_sparse(const struct ssd *ssd)
{
    return ssd->sparse_maps || ssd_is_coarse_iu(ssd);
}

bool ssd_persist_plan(struct ssd *ssd, bool sparse, SsdPersistPlan *plan)
{
    struct line_mgmt *lm = &ssd->lm;

    if (!sparse && ssd_is_coarse_iu(ssd)) {
        return false;
    }
    *plan = (SsdPersistPlan) { .sparse = sparse };
    ftlp_seal_oneshot_for_save(ssd);
    if (sparse) {
        FtlpWriter counter = { 0 };

        ftlp_save_sparse(ssd, 0, &counter, plan);
        plan->bytes = counter.bytes + sizeof(uint32_t);
        return plan->bytes <= ssd_persist_sparse_max_len(ssd);
    } else {
        uint64_t listed = (uint64_t)lm->free_line_cnt + lm->full_line_cnt +
                          pqueue_size(lm->victim_line_pq);

        if (listed > lm->tt_lines) {
            return false;
        }
        /* Only listed lines contribute an ID to the three order lists. */
        plan->bytes = ssd_persist_max_len(ssd) -
                      (lm->tt_lines - listed) * sizeof(uint32_t);
        return true;
    }
}

bool ssd_persist_emit(struct ssd *ssd, uint64_t digest,
                      const SsdPersistPlan *plan, SsdPersistEmit emit,
                      void *opaque)
{
    g_autoptr(GByteArray) buf = g_byte_array_sized_new(FTLP_BATCH);
    FtlpWriter out = {
        .buf = buf, .emit = emit, .opaque = opaque, .crc = UINT32_MAX,
    };
    uint8_t trailer[4];
    int schema = plan->sparse ? FTLP_SCHEMA_SPARSE : FTLP_SCHEMA;

    if (!ftlp_section(ssd, &out, digest, schema, false, plan)) {
        return false;
    }
    ftlp_flush(&out);
    stl_le_p(trailer, out.crc ^ UINT32_MAX);
    return !out.failed && out.bytes + sizeof(trailer) == plan->bytes &&
           emit(opaque, trailer, sizeof(trailer));
}

typedef struct PersistFtlSink {
    int fd;
    int write_errno;
} PersistFtlSink;

static bool persist_emit_ftl(void *opaque, const uint8_t *data, size_t len)
{
    PersistFtlSink *sink = opaque;

    if (qemu_write_full(sink->fd, data, len) != len) {
        sink->write_errno = errno;
        return false;
    }
    return true;
}

bool ssd_persist_emit_fd(struct ssd *ssd, uint64_t digest,
                         const SsdPersistPlan *plan, int fd, int *write_errno)
{
    PersistFtlSink sink = { .fd = fd };
    bool ok = ssd_persist_emit(ssd, digest, plan, persist_emit_ftl, &sink);

    *write_errno = sink.write_errno;
    return ok;
}

typedef struct FtlpBlk {
    uint32_t erase_cnt;
    uint32_t ipc;
    uint32_t vpc;
    uint32_t wp;
    uint64_t read_cnt;
    uint32_t pe_limit;
    uint8_t overworn;
} FtlpBlk;

typedef struct FtlpLine {
    uint32_t ipc;
    uint32_t vpc;
    uint64_t close_seq;
    uint64_t close_age;
    uint64_t open_age;
    uint8_t flags;
    uint8_t state;
} FtlpLine;

/* Dense section metadata owned by the restore transaction. */
typedef struct FtlpState {
    const SsdPersistKey *key;
    uint32_t schema;
    /* Borrow the immutable section through validation and commit. */
    const uint8_t *map;
    const uint8_t *rmap;
    const uint8_t *st;
    const uint8_t *blk;
    uint32_t *spares;       /* per plane; schema 2 */
    FtlpLine *line;
    uint32_t *order[3];     /* free, full, victim heap */
    uint64_t norder[3];
    uint32_t wp_line;
    uint32_t wp_ch;
    uint32_t wp_lun;
    uint32_t wp_pl;
    uint32_t wp_pg;
    uint64_t scalars[FTLP_NSCALARS];
    uint64_t aging[FTLP_NAGING];
} FtlpState;

static void ftlp_free(FtlpState *s)
{
    g_free(s->spares);
    g_free(s->line);
    for (int i = 0; i < 3; i++) {
        g_free(s->order[i]);
    }
}

static bool ftlp_decode(struct ssd *ssd, const uint8_t *buf, size_t len,
                        const SsdPersistKey *key, FtlpState *s, Error **errp)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t tt_pgs = spp->tt_pgs;
    uint64_t tt_blks = spp->tt_blks;
    uint64_t tt_pls = spp->tt_pls;
    uint64_t tt_lines = ssd->lm.tt_lines;
    FtlpCursor c = { .b = buf, .len = len };
    const uint8_t *p;
    uint64_t blk_len;
    uint32_t naging;

    if (len < FTLP_HDR + 4 ||
        ldl_le_p(buf + len - 4) != ftlp_section_crc(buf, len - 4, key)) {
        error_setg(errp, "the FTL section is short or its CRC is wrong");
        return false;
    }
    c.len = len - 4;
    p = ftlp_take(&c, 8);
    s->schema = ftlp_u32(&c);
    naging = ftlp_u32(&c);
    if (!p || memcmp(p, FTLP_MAGIC, 8) || s->schema < 1 ||
        s->schema > FTLP_SCHEMA ||
        naging != (s->schema == 1 ? 0 : FTLP_NAGING)) {
        error_setg(errp, "the FTL section has another format");
        return false;
    }
    if (s->schema == 1 && key->aging) {
        error_setg(errp, "the FTL section has no aging state (schema 1), "
                   "and this device has an aging model");
        return false;
    }
    if (ftlp_u64(&c) != (s->schema == 1 ? key->digest1 : key->digest)) {
        error_setg(errp, "the FTL section comes from other FTL properties "
                   "(geometry, mapping, GC, NAND timing or aging)");
        return false;
    }
    if (ftlp_u64(&c) != tt_pgs || ftlp_u64(&c) != tt_blks ||
        ftlp_u64(&c) != tt_lines || ftlp_u64(&c) != FTLP_NSCALARS) {
        error_setg(errp, "the FTL section has another geometry");
        return false;
    }
    /* each array must fit before it is allocated */
    blk_len = s->schema == 1 ? tt_blks * FTLP_BLK1 :
                               tt_blks * FTLP_BLK + tt_pls * 4;
    if (len - c.off < tt_pgs * 17 + blk_len + tt_lines * FTLP_LINE) {
        error_setg(errp, "the FTL section is short");
        return false;
    }
    s->key = key;
    s->map = ftlp_take(&c, tt_pgs * sizeof(uint64_t));
    s->rmap = ftlp_take(&c, tt_pgs * sizeof(uint64_t));
    s->st = ftlp_take(&c, tt_pgs);
    if (c.bad) {
        error_setg(errp, "the FTL page tables are truncated");
        return false;
    }
    s->blk = ftlp_take(&c, tt_blks * (s->schema == 1 ? FTLP_BLK1 : FTLP_BLK));
    if (!s->blk) {
        error_setg(errp, "the FTL block table is truncated");
        return false;
    }
    s->spares = g_new0(uint32_t, tt_pls);
    s->line = g_new(FtlpLine, tt_lines);
    for (uint64_t i = 0; s->schema > 1 && i < tt_pls; i++) {
        s->spares[i] = ftlp_u32(&c);
    }
    for (uint64_t i = 0; i < tt_lines; i++) {
        s->line[i].ipc = ftlp_u32(&c);
        s->line[i].vpc = ftlp_u32(&c);
        s->line[i].close_seq = ftlp_u64(&c);
        s->line[i].close_age = ftlp_u64(&c);
        s->line[i].open_age = ftlp_u64(&c);
        s->line[i].flags = ftlp_u8(&c);
        s->line[i].state = ftlp_u8(&c);
        ftlp_take(&c, 6);
    }
    for (int k = 0; k < 3; k++) {
        s->norder[k] = ftlp_u64(&c);
        if (c.bad || s->norder[k] > tt_lines) {
            error_setg(errp, "the FTL section has a bad line list");
            return false;
        }
        s->order[k] = g_new(uint32_t, s->norder[k] + 1);
        for (uint64_t i = 0; i < s->norder[k]; i++) {
            s->order[k][i] = ftlp_u32(&c);
        }
    }
    s->wp_line = ftlp_u32(&c);
    s->wp_ch = ftlp_u32(&c);
    s->wp_lun = ftlp_u32(&c);
    s->wp_pl = ftlp_u32(&c);
    s->wp_pg = ftlp_u32(&c);
    for (int i = 0; i < FTLP_NSCALARS; i++) {
        s->scalars[i] = ftlp_u64(&c);
    }
    for (uint32_t i = 0; i < naging; i++) {
        s->aging[i] = ftlp_u64(&c);
    }
    if (c.bad || c.off != c.len) {
        error_setg(errp, "the FTL section has the wrong length");
        return false;
    }
    return true;
}

/* the order key of a die position in the pointer's traversal */
static uint64_t ftlp_key(struct ssdparams *spp, int c, int l, int p)
{
    if (spp->plane_first) {
        return ((uint64_t)l * spp->nchs + c) * spp->pls_per_lun + p;
    }
    return ((uint64_t)p * spp->luns_per_ch + l) * spp->nchs + c;
}

/*
 * The block size need not divide 65536. Drop staged pages whenever a
 * step crosses a batch boundary, even if it never lands on that boundary.
 */
static inline void ftlp_release_batch(const SsdPersistKey *key, uint64_t index,
                                      uint64_t step)
{
    if (key->release && (index & 0xffff) < step) {
        key->release(key->opaque);
    }
}

typedef FtlpBlk (*FtlpBlockAt)(const void *state, uint64_t index);

/*
 * Schema 1 ends at read_cnt. Schema 3 stores its bitmap flag in the
 * padding after the same block fields as schema 2.
 */
static FtlpBlk ftlp_block_fields(const uint8_t *p, bool aging)
{
    return (FtlpBlk) {
        .erase_cnt = ldl_le_p(p),
        .ipc = ldl_le_p(p + 4),
        .vpc = ldl_le_p(p + 8),
        .wp = ldl_le_p(p + 12),
        .read_cnt = ldq_le_p(p + 16),
        .pe_limit = aging ? ldl_le_p(p + 24) : 0,
        .overworn = aging ? p[28] : 0,
    };
}

static FtlpBlk ftlp_dense_block(const void *state, uint64_t index)
{
    const FtlpState *s = state;
    size_t stride = s->schema == 1 ? FTLP_BLK1 : FTLP_BLK;

    return ftlp_block_fields(s->blk + index * stride, s->schema > 1);
}

/* Wear-enabled schemas contain one record per physical block. */
static const char *ftlp_check_aging(struct ssd *ssd, FtlpState *s,
                                    FtlpBlockAt block_at, const void *state)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    uint64_t *a = s->aging;
    uint64_t pe_total = 0, overworn = 0, spares = 0, retired = 0;
    uint64_t grown = 0, sacrificed = 0;
    uint64_t eol = a[FTLP_A_EOL_WORD];
    uint64_t rl = a[FTLP_A_RECLAIM_LINE];

    for (uint64_t b = 0; b < (uint64_t)spp->tt_blks; b++) {
        FtlpBlk bk = block_at(state, b);

        ftlp_release_batch(s->key, b, 1);
        if (bk.overworn > 1 || (!ssd->wear_on && bk.pe_limit) ||
            (ssd->wear_on && !bk.pe_limit) ||
            (bk.overworn && (!bk.pe_limit ||
                              bk.erase_cnt < bk.pe_limit))) {
            return "a block erase limit or overworn mark is wrong";
        }
        pe_total += bk.pe_limit;
        overworn += bk.overworn;
    }
    for (uint64_t i = 0; i < (uint64_t)spp->tt_pls; i++) {
        if (s->spares[i] > (uint32_t)ssd->spare_lines) {
            return "a plane used more spare blocks than it has";
        }
        /*
         * A used spare slot holds the worn block it took out of service;
         * an unused one, a block never erased. So the count is the slot
         * the next swap takes.
         */
        for (uint32_t k = 0; k < (uint32_t)ssd->spare_lines; k++) {
            uint64_t idx = i * spp->blks_per_pl + lm->tt_lines -
                           ssd->spare_lines + k;
            FtlpBlk bk = block_at(state, idx);

            if (bk.overworn ||
                (k < s->spares[i]) != (bk.erase_cnt >= bk.pe_limit) ||
                (k >= s->spares[i] && bk.erase_cnt)) {
                return "a spare slot does not match the spares used";
            }
        }
        spares += s->spares[i];
    }
    /* the read-only end of life retires a worn block, never keeps it */
    if (ssd->eol_ro_mode && overworn) {
        return "an overworn block with eol_read_only";
    }
    for (int i = 0; i < lm->tt_lines; i++) {
        uint64_t worn = 0;

        if (s->line[i].state != FTLP_RETIRED) {
            continue;
        }
        retired++;
        /* a retirement counts each block worn out or sacrificed */
        for (uint64_t p = 0; p < (uint64_t)spp->tt_pls; p++) {
            FtlpBlk bk = block_at(state, p * spp->blks_per_pl + i);

            if (bk.overworn) {
                return "a retired line holds an overworn block";
            }
            worn += bk.erase_cnt >= bk.pe_limit;
        }
        /* a line retires only for a worn block */
        if (!worn) {
            return "a retired line holds no worn block";
        }
        grown += worn;
        sacrificed += spp->tt_pls - worn;
    }
    if (pe_total != a[FTLP_A_PE_TOTAL] || overworn != a[FTLP_A_OVERWORN] ||
        retired != a[FTLP_A_RETIRED] || spares + grown != a[FTLP_A_GROWN] ||
        sacrificed != a[FTLP_A_SACRIFICED]) {
        return "a wear total does not match the blocks and lines";
    }
    if (a[FTLP_A_WL_CREDIT] > 4ull * spp->pgs_per_line) {
        return "the wear levelling credit is out of range";
    }
    if (a[FTLP_A_MEDIA_RO] > 1 || a[FTLP_A_WL_ON] > 1 ||
        (a[FTLP_A_MEDIA_RO] && !ssd->eol_ro_mode) ||
        eol != (a[FTLP_A_MEDIA_RO] ? FTLP_EOL_RO : 0)) {
        return "the end-of-life state is wrong or has admitted writes";
    }
    /*
     * Only read_reclaim_limit and retention_limit_sec queue a rewrite here
     * (persist_ftl refuses the open-block limits), and only a closed line
     * is old. With no line queued the reason is the reset one.
     */
    if (a[FTLP_A_RECLAIM_WHY] > RECLAIM_AGE ||
        (rl == FTLP_NONE && a[FTLP_A_RECLAIM_WHY] != RECLAIM_READS) ||
        (rl != FTLP_NONE && a[FTLP_A_RECLAIM_WHY] == RECLAIM_READS &&
         !spp->read_reclaim_limit) ||
        (rl != FTLP_NONE && a[FTLP_A_RECLAIM_WHY] == RECLAIM_AGE &&
         (!spp->retention_limit_sec || rl >= (uint64_t)lm->tt_lines ||
          s->line[rl].state == FTLP_ACTIVE)) ||
        (rl != FTLP_NONE &&
         (rl >= (uint64_t)lm->tt_lines ||
          (s->line[rl].state != FTLP_FULL &&
           s->line[rl].state != FTLP_VICTIM &&
           s->line[rl].state != FTLP_ACTIVE)))) {
        return "the line queued for a rewrite holds no data";
    }
    return NULL;
}

/* A section may start at an unaligned offset inside a shard stream. */
static uint64_t ftlp_entry(const uint8_t *table, uint64_t index)
{
    return ldq_le_p(table + index * sizeof(uint64_t));
}

typedef struct FtlpLineUsage {
    uint64_t valid;
    uint64_t invalid;
} FtlpLineUsage;

/*
 * A shared FTL stores one map for all fixed namespace slices. Its owner
 * only describes the first slice. Use the same logical extent as realize,
 * excluding the spare physical pages beyond the last namespace.
 */
static void ftlp_lpn_bounds(struct ssd *ssd, uint64_t *lo, uint64_t *hi)
{
    NvmeNamespace *ns = ssd_ns(ssd);
    uint64_t page = (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;

    if (!ns) {
        *lo = 0;
        *hi = ssd->sp.tt_pgs;
    } else if (ssd->nr_ns_slices) {
        *lo = ssd->ns_slice_lo[0];
        *hi = DIV_ROUND_UP(bb_ftl_bytes(ssd_ctrl(ssd), ns), page);
    } else {
        *lo = ssd_ns_byte_base(ssd, ns) / page;
        *hi = *lo + DIV_ROUND_UP(ns->size, page);
    }
}

static bool ftlp_check(struct ssd *ssd, FtlpState *s, Error **errp)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    uint64_t tt_pgs = spp->tt_pgs;
    g_autofree FtlpLineUsage *usage = g_new0(FtlpLineUsage, lm->tt_lines);
    bool front = true;
    uint64_t pk = 0;
    int active = 0;
    g_autofree uint8_t *seen = g_new0(uint8_t, lm->tt_lines);
    uint64_t lpn_lo, lpn_hi;
    bool media_ro = s->aging[FTLP_A_MEDIA_RO];
    const char *why = NULL;

    ftlp_lpn_bounds(ssd, &lpn_lo, &lpn_hi);
    if (s->schema > 1) {
        why = ftlp_check_aging(ssd, s, ftlp_dense_block, s);
    }
    /*
     * Forward and reverse mapping. The LPNs of a namespace count from its
     * slice of the backend, as ssd_lpn_range() numbers them.
     */
    for (uint64_t l = 0; l < tt_pgs && !why; l++) {
        uint64_t i = ftlp_entry(s->map, l);

        ftlp_release_batch(s->key, l, 1);
        if (i == FTLP_NONE) {
            continue;
        }
        if (l < lpn_lo || l >= lpn_hi) {
            why = "a mapped LPN is outside the namespace";
        } else if (i >= tt_pgs || s->st[i] != PG_VALID ||
                   ftlp_entry(s->rmap, i) != l) {
            why = "a mapped LPN names a page that is not its own";
        }
    }
    /* Checking both directions proves unique ownership without a bitmap. */
    for (uint64_t i = 0; i < tt_pgs && !why; i++) {
        uint64_t l = ftlp_entry(s->rmap, i);

        ftlp_release_batch(s->key, i, 1);
        if (s->st[i] > PG_VALID) {
            why = "a page status is out of range";
        } else if (s->st[i] == PG_VALID &&
                   (l >= tt_pgs || ftlp_entry(s->map, l) != i)) {
            why = "a valid page has no LPN that maps to it";
        } else if (s->st[i] != PG_VALID && l != INVALID_LPN) {
            why = "a free or invalid page names an LPN";
        }
    }
    /* the pointer */
    if (!why && s->wp_line != UINT32_MAX) {
        if (s->wp_line >= (uint32_t)lm->tt_lines ||
            s->wp_ch >= (uint32_t)spp->nchs ||
            s->wp_lun >= (uint32_t)spp->luns_per_ch ||
            s->wp_pl >= (uint32_t)spp->pls_per_lun ||
            s->wp_pg >= (uint32_t)spp->pgs_per_blk) {
            why = "the write pointer is out of range";
        } else {
            pk = ftlp_key(spp, s->wp_ch, s->wp_lun, s->wp_pl);
        }
    }
    /* blocks: programmed pages first, counts that match them */
    for (uint64_t b = 0; b < (uint64_t)spp->tt_blks && !why; b++) {
        FtlpBlk bk = ftlp_dense_block(s, b);
        uint32_t line = b % spp->blks_per_pl;
        const uint8_t *st = s->st + b * spp->pgs_per_blk;
        uint32_t v = 0, inv = 0;

        if (line >= (uint32_t)lm->tt_lines) {
            why = "a block has no corresponding line";
            break;
        }
        ftlp_release_batch(s->key, b * spp->pgs_per_blk, spp->pgs_per_blk);
        if (bk.wp > (uint32_t)spp->pgs_per_blk) {
            why = "a block write pointer is out of range";
            break;
        }
        for (uint32_t pg = 0; pg < (uint32_t)spp->pgs_per_blk; pg++) {
            if ((pg < bk.wp) != (st[pg] != PG_FREE)) {
                why = "a block has a free page before its write pointer";
                break;
            }
            v += st[pg] == PG_VALID;
            inv += st[pg] == PG_INVALID;
        }
        if (!why && (bk.vpc != v || bk.ipc != inv)) {
            why = "a block count does not match its pages";
        }
        usage[line].valid += v;
        usage[line].invalid += inv;
        if (line == s->wp_line) {
            struct ppa at = ftlp_idx_ppa(ssd, b * spp->pgs_per_blk);
            uint64_t order = ftlp_key(spp, at.g.ch, at.g.lun, at.g.pl);

            front &= bk.wp == s->wp_pg + (order < pk);
        }
    }
    /* lines: their blocks agree with their state */
    for (int i = 0; i < lm->tt_lines && !why; i++) {
        FtlpLine *ln = &s->line[i];
        struct line *live = &lm->lines[i];
        uint64_t v = usage[i].valid, inv = usage[i].invalid;

        /*
         * Each block was checked against its page count, so no block can
         * compensate for a partial peer by exceeding its capacity.
         */
        bool erased = v + inv == 0;
        bool full = v + inv == (uint64_t)spp->pgs_per_line;

        if (ln->flags & ~(FTLP_CLOSE_SET | FTLP_OPEN_SET)) {
            why = "a line has unknown flags";
        } else if (((ln->flags & FTLP_CLOSE_SET) &&
                    ln->close_age > FTLP_AGE_MAX) ||
                   ((ln->flags & FTLP_OPEN_SET) &&
                    ln->open_age > FTLP_AGE_MAX)) {
            why = "a line age is out of range";
        } else if (s->schema == 1 && ln->state > FTLP_SPARE) {
            why = "a line state is out of range";
        } else if ((ln->state == FTLP_FULL || ln->state == FTLP_VICTIM) &&
                   !(ln->flags & FTLP_CLOSE_SET)) {
            /* a filled line always has its close time */
            why = "a closed line has no close time";
        } else if ((ln->state == FTLP_FULL || ln->state == FTLP_VICTIM) &&
                   ln->close_seq >= s->scalars[0]) {
            why = "a closed line is newer than the next close sequence";
        } else if (v != ln->vpc || inv != ln->ipc) {
            why = "a line count does not match its blocks";
        } else if (s->schema == 1 && (live->spare || live->reserve) !=
                   (ln->state == FTLP_SPARE)) {
            why = "a spare or reserve line differs from this device's";
        } else if (s->schema > 1 &&
                   (live->spare != (ln->state == FTLP_SPARE) ||
                    (ln->state == FTLP_RESERVE &&
                     (!live->reserve || media_ro)) ||
                    (live->reserve && !media_ro &&
                     ln->state != FTLP_RESERVE))) {
            why = "a spare or reserve line differs from this device's";
        } else if (ln->state == FTLP_RETIRED &&
                   (!ssd->wear_on || live->spare || live->reserve)) {
            why = "a line this device cannot retire is retired";
        } else if (ln->state == FTLP_SPARE || ln->state == FTLP_FREE ||
                   ln->state == FTLP_RESERVE || ln->state == FTLP_RETIRED) {
            if (!erased) {
                why = "a free line holds programmed pages";
            }
        } else if (ln->state == FTLP_FULL) {
            if (!full || inv) {
                why = "a full line is not full of valid pages";
            }
        } else if (ln->state == FTLP_VICTIM) {
            if (!full || !inv) {
                why = "a victim line has no invalid page or is open";
            }
        } else if (ln->state == FTLP_ACTIVE) {
            active++;
            if ((uint32_t)i != s->wp_line || !front) {
                why = "the open line does not end at the write pointer";
            }
        } else {
            why = "a line state is out of range";
        }
    }
    if (!why && active != (s->wp_line != UINT32_MAX)) {
        why = "the write pointer line is not the one open line";
    }
    /* the lists hold exactly the lines of their state, each once */
    for (int k = 0; k < 3 && !why; k++) {
        static const uint8_t state[3] = {
            FTLP_FREE, FTLP_FULL, FTLP_VICTIM,
        };
        uint64_t want = 0;

        for (int i = 0; i < lm->tt_lines; i++) {
            want += s->line[i].state == state[k];
        }
        if (want != s->norder[k]) {
            why = "a line list does not hold its lines";
            break;
        }
        for (uint64_t j = 0; j < s->norder[k]; j++) {
            uint32_t id = s->order[k][j];

            if (id >= (uint32_t)lm->tt_lines || seen[id] ||
                s->line[id].state != state[k]) {
                why = "a line list names a line twice or of another state";
                break;
            }
            seen[id] = 1;
        }
    }
    /* the victim heap: no parent above its child (pqueue order) */
    for (uint64_t j = 2; j <= s->norder[2] && !why; j++) {
        FtlpLine *child = &s->line[s->order[2][j - 1]];
        FtlpLine *parent = &s->line[s->order[2][j / 2 - 1]];
        uint64_t cp = ssd->policy->by_close_order ? child->close_seq :
                                                    child->vpc;
        uint64_t pp = ssd->policy->by_close_order ? parent->close_seq :
                                                    parent->vpc;

        if (pp > cp) {
            why = "the victim heap is out of order";
        }
    }
    if (why) {
        error_setg(errp, "the FTL section is not consistent: %s", why);
        return false;
    }
    return true;
}

static uint64_t ftlp_rebase(uint64_t now, uint64_t age, bool set)
{
    if (!set) {
        return 0;
    }
    return now > age ? now - age : 1;
}

static void ftlp_commit(struct ssd *ssd, FtlpState *s)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    uint64_t now = ssd_now(ssd);
    uint64_t *sv[FTLP_NSCALARS];
    uint64_t *av[FTLP_NAGING_U64];
    uint64_t max_age = 0;

    /*
     * The host clock can start lower than a saved age, as after a host
     * reboot: the line-time clock then moves ahead, so no age is cut.
     */
    for (int i = 0; i < lm->tt_lines; i++) {
        if (s->line[i].flags & FTLP_CLOSE_SET) {
            max_age = MAX(max_age, s->line[i].close_age);
        }
        if (s->line[i].flags & FTLP_OPEN_SET) {
            max_age = MAX(max_age, s->line[i].open_age);
        }
    }
    ssd->age_off = max_age >= now ? max_age - now + 1 : 0;
    now += ssd->age_off;

    /*
     * Store only an entry that changes. An empty entry of a fresh table
     * then stays untouched and costs no memory.
     */
    for (uint64_t l = 0; l < (uint64_t)spp->tt_pgs; l++) {
        struct ppa want = { .ppa = UNMAPPED_PPA };
        struct ppa have = get_maptbl_ent(ssd, l);
        struct ppa at = ftlp_idx_ppa(ssd, l);
        uint64_t idx = ftlp_entry(s->map, l);
        uint64_t reverse = ftlp_entry(s->rmap, l);

        ftlp_release_batch(s->key, l, 1);
        if (idx != FTLP_NONE) {
            want = ftlp_idx_ppa(ssd, idx);
        }
        if (have.ppa != want.ppa) {
            set_maptbl_ent(ssd, l, &want);
        }
        if (get_rmap_ent(ssd, &at) != reverse) {
            set_rmap_ent(ssd, reverse, &at);
        }
    }
    for (uint64_t b = 0; b < (uint64_t)spp->tt_blks; b++) {
        FtlpBlk bk = ftlp_dense_block(s, b);
        struct nand_block *blk = ftlp_blk(ssd, b);

        ftlp_release_batch(s->key, b * spp->pgs_per_blk, spp->pgs_per_blk);
        for (int pg = 0; pg < spp->pgs_per_blk; pg++) {
            uint8_t st = s->st[b * spp->pgs_per_blk + pg];

            if (blk->pg[pg].status != st) {
                blk->pg[pg].status = st;
            }
        }
        blk->erase_cnt = bk.erase_cnt;
        blk->ipc = bk.ipc;
        blk->vpc = bk.vpc;
        blk->wp = bk.wp;
        blk->read_cnt = bk.read_cnt;
        if (s->schema > 1) {
            blk->pe_limit = bk.pe_limit;
            blk->overworn = bk.overworn;
        }
    }
    for (uint64_t i = 0; s->schema > 1 && i < (uint64_t)spp->tt_pls; i++) {
        ftlp_pl(ssd, i)->spares_used = s->spares[i];
    }
    /* rebuild the lists from the fresh FTL's: none of them holds a victim */
    while (pqueue_size(lm->victim_line_pq)) {
        pqueue_pop(lm->victim_line_pq);
    }
    QTAILQ_INIT(&lm->free_line_list);
    memset(lm->first, 0, sizeof(lm->first));
    memset(lm->last, 0, sizeof(lm->last));
    QTAILQ_INIT(&lm->full_line_list);
    for (int i = 0; i < lm->tt_lines; i++) {
        struct line *line = &lm->lines[i];
        FtlpLine *ln = &s->line[i];

        line->ipc = ln->ipc;
        line->vpc = ln->vpc;
        line->close_seq = ln->close_seq;
        line->close_time = ftlp_rebase(now, ln->close_age,
                                       ln->flags & FTLP_CLOSE_SET);
        line->open_time = ftlp_rebase(now, ln->open_age,
                                      ln->flags & FTLP_OPEN_SET);
        line->pos = 0;
        if (s->schema > 1) {
            line->retired = ln->state == FTLP_RETIRED;
            line->reserve = ln->state == FTLP_RESERVE;
        }
    }
    for (uint64_t j = 0; j < s->norder[0]; j++) {
        ssd_free_line_append(lm, &lm->lines[s->order[0][j]]);
    }
    lm->free_line_cnt = s->norder[0];
    for (uint64_t j = 0; j < s->norder[1]; j++) {
        QTAILQ_INSERT_TAIL(&lm->full_line_list, &lm->lines[s->order[1][j]],
                           entry);
    }
    lm->full_line_cnt = s->norder[1];
    /* in heap order, each insert stays where it lands: the array returns */
    for (uint64_t j = 0; j < s->norder[2]; j++) {
        pqueue_insert(lm->victim_line_pq, &lm->lines[s->order[2][j]]);
    }
    if (s->wp_line == UINT32_MAX) {
        ssd->wp.curline = NULL;
    } else {
        ssd->wp.curline = &lm->lines[s->wp_line];
        ssd->wp.blk = s->wp_line;
        ssd->wp.ch = s->wp_ch;
        ssd->wp.lun = s->wp_lun;
        ssd->wp.pl = s->wp_pl;
        ssd->wp.pg = s->wp_pg;
    }
    ftlp_scalars(ssd, sv);
    for (int i = 0; i < FTLP_NSCALARS; i++) {
        *sv[i] = s->scalars[i];
    }
    if (s->schema == 1) {
        return;
    }
    ftlp_aging(ssd, av);
    for (int i = 0; i < FTLP_NAGING_U64; i++) {
        *av[i] = s->aging[i];
    }
    lm->retired_line_cnt = s->aging[FTLP_A_RETIRED];
    ssd->media_ro = s->aging[FTLP_A_MEDIA_RO];
    ssd->wl_on = s->aging[FTLP_A_WL_ON];
    ssd->read_reclaim_line = s->aging[FTLP_A_RECLAIM_LINE] == FTLP_NONE ? NULL :
                             &lm->lines[s->aging[FTLP_A_RECLAIM_LINE]];
    ssd->reclaim_why = s->aging[FTLP_A_RECLAIM_WHY];
}

/* Seed the encoded map cache from a committed section on incremental load. */
static void ftlp_cache_maps(struct ssd *ssd, const uint8_t *maps)
{
    uint64_t entries = (uint64_t)ssd->sp.tt_pgs * 2;
    size_t chunks = DIV_ROUND_UP(entries, SSD_MAP_CHUNK_ENTRIES);

    ssd->saved_maps = g_try_malloc_n(entries, sizeof(uint64_t));
    if (!ssd->saved_maps) {
        return;
    }
    ssd->map_dirty = g_try_malloc0(chunks);
    ssd->map_crc = g_try_malloc_n(chunks, sizeof(uint32_t));
    if (!ssd->map_dirty || !ssd->map_crc) {
        ssd_checkpoint_maps_drop(ssd);
        return;
    }
    memcpy(ssd->saved_maps, maps, entries * sizeof(uint64_t));
    for (size_t chunk = 0; chunk < chunks; chunk++) {
        uint64_t first = chunk * SSD_MAP_CHUNK_ENTRIES;
        uint64_t end = MIN(first + SSD_MAP_CHUNK_ENTRIES, entries);
        size_t offset = first * sizeof(uint64_t);
        size_t bytes = (end - first) * sizeof(uint64_t);

        ssd->map_crc[chunk] = ftlp_crc(ssd->saved_maps + offset, bytes);
    }
}

/*
 * Schema 3: Streaming sparse FTL persistence for sparse_maps and coarse-iu.
 * Borrow map and block records from the section. Validation can rescan
 * records to bound scratch memory independently of the populated pages.
 */
typedef struct FtlpImpRun {
    uint64_t start_leaf;
    uint64_t leaf_cnt;
} FtlpImpRun;

typedef struct FtlpMapRec {
    uint64_t lkey;      /* lpn (page) or liu (coarse-iu) */
    uint64_t pkey;      /* pgidx (page) or piu (coarse-iu) */
    uint64_t mask;      /* 1 (page) or sub_valid (coarse-iu) */
} FtlpMapRec;

typedef struct FtlpSparseBlk {
    uint64_t blk_idx;
    FtlpBlk  b;
    uint8_t  has_bits;
    const uint8_t *st_bits; /* points into section buffer during decode/check */
} FtlpSparseBlk;

typedef struct FtlpSparseState {
    uint32_t is_coarse;
    uint32_t iu_pages;
    uint64_t seq_fill_lpns;
    uint64_t nimp;
    const SsdPersistKey *key;
    const uint8_t *imp;
    uint64_t nrecs;
    const uint8_t *recs;
    uint64_t nblks;
    const uint8_t *blocks;
    const uint8_t **anchors;
    const uint8_t **hot;
    const uint8_t *window;
    uint64_t stride;
    uint64_t nanchors;
    uint32_t *spares;
    FtlpLine *line;
    uint32_t *order[3];
    uint64_t norder[3];
    uint32_t wp_line;
    uint32_t wp_ch;
    uint32_t wp_lun;
    uint32_t wp_pl;
    uint32_t wp_pg;
    uint64_t scalars[FTLP_NSCALARS];
    uint64_t aging[FTLP_NAGING];
} FtlpSparseState;

static void ftlp_sparse_free(FtlpSparseState *s)
{
    g_free(s->hot);
    g_free(s->anchors);
    g_free(s->spares);
    g_free(s->line);
    for (int i = 0; i < 3; i++) {
        g_free(s->order[i]);
    }
}

static void ftlp_save_sparse(struct ssd *ssd, uint64_t digest, FtlpWriter *g,
                             SsdPersistPlan *counts)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    bool is_coarse = ssd_is_coarse_iu(ssd);
    uint64_t now = ssd_age_now(ssd);
    uint64_t *sv[FTLP_NSCALARS];
    uint64_t *av[FTLP_NAGING_U64];
    size_t nimp_off;
    size_t nrecs_off;
    size_t nblks_off;
    uint64_t nimp = 0;
    uint64_t nrecs = 0;
    uint64_t nblks = 0;
    struct line *line;
    uint64_t n;

    ftlp_save_hdr(ssd, g, digest, FTLP_SCHEMA_SPARSE);
    ftlp_put32(g, is_coarse ? 1 : 0);
    ftlp_put32(g, (uint32_t)spp->iu_pages);
    ftlp_put64(g, is_coarse ? 0 : ssd->seq_fill_lpns);

    nimp_off = g->bytes;
    ftlp_put64(g, counts->implicit_runs);
    if (!is_coarse && ssd->map_live) {
        uint64_t leaf = 0;

        while (!g->failed && leaf < ssd->map_leaves) {
            uint64_t start;

            if (ssd->map_live[leaf] != SSD_LEAF_IMPLICIT_SEQ) {
                leaf++;
                continue;
            }
            start = leaf;
            while (leaf < ssd->map_leaves &&
                   ssd->map_live[leaf] == SSD_LEAF_IMPLICIT_SEQ) {
                leaf++;
            }
            ftlp_put64(g, start);
            ftlp_put64(g, leaf - start);
            nimp++;
        }
    }
    counts->implicit_runs = nimp;

    nrecs_off = g->bytes;
    ftlp_put64(g, counts->records);
    if (!is_coarse) {
        if (ssd->map_live) {
            for (uint64_t leaf = 0; !g->failed && leaf < ssd->map_leaves;
                 leaf++) {
                uint16_t st = ssd->map_live[leaf];
                uint64_t first;
                uint64_t end;

                if (!st || st == SSD_LEAF_IMPLICIT_SEQ) {
                    continue;
                }
                first = leaf * SSD_LEAF_ENTRIES;
                end = MIN(first + SSD_LEAF_ENTRIES, (uint64_t)spp->tt_pgs);
                for (uint64_t lpn = first; lpn < end; lpn++) {
                    struct ppa ppa = get_maptbl_ent(ssd, lpn);

                    if (mapped_ppa(&ppa)) {
                        ftlp_put64(g, lpn);
                        ftlp_put64(g, ppa2pgidx(ssd, &ppa));
                        nrecs++;
                    }
                }
            }
        } else {
            for (uint64_t lpn = 0; !g->failed && lpn < (uint64_t)spp->tt_pgs;
                 lpn++) {
                struct ppa ppa = get_maptbl_ent(ssd, lpn);

                if (mapped_ppa(&ppa)) {
                    ftlp_put64(g, lpn);
                    ftlp_put64(g, ppa2pgidx(ssd, &ppa));
                    nrecs++;
                }
            }
        }
    } else {
        uint64_t tt_ius = ssd_coarse_tt_ius(ssd);
        uint32_t iu_sh = (uint32_t)ctz32((uint32_t)spp->iu_pages);

        for (uint64_t liu = 0; !g->failed && liu < tt_ius; liu++) {
            uint64_t next_lpn = 0;
            struct ppa base;
            uint64_t valid;

            if (ssd_coarse_leaf_empty(ssd, liu << iu_sh, &next_lpn)) {
                uint64_t next_liu = next_lpn >> iu_sh;

                if (next_liu >= tt_ius) {
                    break;
                }
                liu = next_liu - 1;
                continue;
            }
            base = ssd_coarse_base_ppa(ssd, liu);
            valid = ssd_coarse_sub_valid(ssd, liu);
            if (mapped_ppa(&base) && valid) {
                ftlp_put64(g, liu);
                ftlp_put64(g, ssd_coarse_ppa_to_piu(ssd, &base));
                ftlp_put64(g, valid);
                nrecs++;
            }
        }
    }
    counts->records = nrecs;

    nblks_off = g->bytes;
    ftlp_put64(g, counts->blocks);
    for (uint64_t b = 0; !g->failed && b < (uint64_t)spp->tt_blks; b++) {
        struct nand_block *blk = ftlp_blk(ssd, b);
        uint8_t has_bits;

        if (!blk->erase_cnt && !blk->ipc && !blk->vpc && !blk->wp &&
            !blk->read_cnt && !blk->pe_limit && !blk->overworn) {
            continue;
        }
        has_bits = (blk->wp > 0 && blk->ipc > 0) ? 1 : 0;
        ftlp_put64(g, b);
        ftlp_put32(g, blk->erase_cnt);
        ftlp_put32(g, (uint32_t)blk->ipc);
        ftlp_put32(g, (uint32_t)blk->vpc);
        ftlp_put32(g, (uint32_t)blk->wp);
        ftlp_put64(g, blk->read_cnt);
        ftlp_put32(g, blk->pe_limit);
        ftlp_put8(g, blk->overworn);
        ftlp_put8(g, has_bits);
        ftlp_put8(g, 0);
        ftlp_put8(g, 0);
        if (has_bits) {
            size_t bbytes = DIV_ROUND_UP((uint32_t)blk->wp, 8);

            for (size_t byte = 0; byte < bbytes; byte++) {
                uint8_t bits = 0;

                for (int bit = 0; bit < 8; bit++) {
                    size_t pg = byte * 8 + bit;

                    if (pg < blk->wp && blk->pg[pg].status == PG_VALID) {
                        bits |= 1U << bit;
                    }
                }
                ftlp_put8(g, bits);
            }
        }
        nblks++;
    }
    if (g->failed) {
        return;
    }
    counts->blocks = nblks;

    for (uint64_t i = 0; !g->failed && i < (uint64_t)spp->tt_pls; i++) {
        ftlp_put32(g, ftlp_pl(ssd, i)->spares_used);
    }
    for (int i = 0; !g->failed && i < lm->tt_lines; i++) {
        line = &lm->lines[i];
        ftlp_put32(g, line->ipc);
        ftlp_put32(g, line->vpc);
        ftlp_put64(g, line->close_seq);
        ftlp_put64(g, ftlp_age(now, line->close_time));
        ftlp_put64(g, ftlp_age(now, line->open_time));
        ftlp_put8(g, (line->close_time ? FTLP_CLOSE_SET : 0) |
                     (line->open_time ? FTLP_OPEN_SET : 0));
        ftlp_put8(g, ftlp_line_state(ssd, line, 2));
        for (int k = 0; k < 6; k++) {
            ftlp_put8(g, 0);
        }
    }
    ftlp_put64(g, lm->free_line_cnt);
    QTAILQ_FOREACH(line, &lm->free_line_list, entry) {
        if (g->failed) {
            return;
        }
        ftlp_put32(g, line->id);
    }
    ftlp_put64(g, lm->full_line_cnt);
    QTAILQ_FOREACH(line, &lm->full_line_list, entry) {
        if (g->failed) {
            return;
        }
        ftlp_put32(g, line->id);
    }
    n = pqueue_size(lm->victim_line_pq);
    ftlp_put64(g, n);
    for (uint64_t i = 1; !g->failed && i <= n; i++) {
        ftlp_put32(g, ((struct line *)lm->victim_line_pq->d[i])->id);
    }
    ftlp_put32(g, ssd->wp.curline ? (uint32_t)ssd->wp.curline->id :
                                    UINT32_MAX);
    ftlp_put32(g, ssd->wp.ch);
    ftlp_put32(g, ssd->wp.lun);
    ftlp_put32(g, ssd->wp.pl);
    ftlp_put32(g, ssd->wp.pg);
    ftlp_scalars(ssd, sv);
    for (int i = 0; i < FTLP_NSCALARS; i++) {
        ftlp_put64(g, *sv[i]);
    }
    ftlp_aging(ssd, av);
    for (int i = 0; i < FTLP_NAGING_U64; i++) {
        ftlp_put64(g, *av[i]);
    }
    ftlp_put64(g, lm->retired_line_cnt);
    ftlp_put64(g, ssd->media_ro);
    ftlp_put64(g, ssd->wl_on);
    ftlp_put64(g, ssd->read_reclaim_line ?
                  (uint64_t)ssd->read_reclaim_line->id : FTLP_NONE);
    ftlp_put64(g, ssd->reclaim_why);
    if (g->buf && !g->emit) {
        stq_le_p(g->buf->data + nimp_off, nimp);
        stq_le_p(g->buf->data + nrecs_off, nrecs);
        stq_le_p(g->buf->data + nblks_off, nblks);
    }
}

static int ftlp_cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;

    return (x > y) - (x < y);
}

/*
 * Borrow fixed-width little-endian records. The section remains immutable
 * from decode through commit, including across file-backed page eviction.
 */
/*
 * Only file-backed immutable views provide release. Retire completed
 * windows of this traversal, preserving other streams and hot anchors.
 */
static void ftlp_window(FtlpSparseState *s, const uint8_t *pos, uint64_t i)
{
    if (!s->key->release || (i & 0xffff)) {
        return;
    }
    if (i && s->window && pos > s->window) {
        uintptr_t lo = QEMU_ALIGN_UP((uintptr_t)s->window,
                                     qemu_real_host_page_size());
        uintptr_t hi = (uintptr_t)pos & qemu_real_host_page_mask();

        if (hi > lo) {
            qemu_madvise((void *)lo, hi - lo, QEMU_MADV_DONTNEED);
        }
    }
    s->window = pos;
}

static inline void ftlp_sparse_release(FtlpSparseState *s, uint64_t i)
{
    ftlp_window(s, s->recs + (s->is_coarse ? 24 : 16) * i, i);
}

static FtlpImpRun ftlp_imp_run(const FtlpSparseState *s, uint64_t i)
{
    const uint8_t *p = s->imp + 16 * i;

    return (FtlpImpRun) { ldq_le_p(p), ldq_le_p(p + 8) };
}

static FtlpMapRec ftlp_map_record(const FtlpSparseState *s, uint64_t i)
{
    const uint8_t *p = s->recs + (s->is_coarse ? 24 : 16) * i;

    return (FtlpMapRec) {
        .lkey = ldq_le_p(p),
        .pkey = ldq_le_p(p + 8),
        .mask = s->is_coarse ? ldq_le_p(p + 16) : 1,
    };
}

/*
 * The source is read once. Oversized partitions pass only their keys
 * down the tree. Temporary files are private, native-endian and never
 * trusted after an I/O failure. Siblings share the same leaf workspace.
 */
#define FTLP_UNIQUE_BYTES (8U * 1024 * 1024)
#define FTLP_BUCKETS 8

static bool ftlp_unique_range(FtlpSparseState *s, FILE *input, uint64_t low,
                              uint64_t high, uint64_t count, uint8_t *work,
                              bool *io_error)
{
    FILE *parts[FTLP_BUCKETS] = { 0 };
    uint64_t counts[FTLP_BUCKETS] = { 0 };
    uint64_t width = high - low;
    uint64_t span = width / FTLP_BUCKETS + !!(width % FTLP_BUCKETS);
    bool bitmap = width <= FTLP_UNIQUE_BYTES * 8;
    uint64_t *keys = (uint64_t *)work;
    bool split = !bitmap && count > FTLP_UNIQUE_BYTES / sizeof(*keys);
    bool ok = false;

    if (count > width) {
        return false;
    }
    if (count < 2) {
        return true;
    }
    if (bitmap) {
        memset(work, 0, DIV_ROUND_UP(width, 8));
    }
    for (uint64_t i = 0; i < count; i++) {
        uint64_t unit;

        if (input) {
            if (fread(&unit, sizeof(unit), 1, input) != 1) {
                goto fail;
            }
        } else {
            ftlp_sparse_release(s, i);
            unit = ftlp_map_record(s, i).pkey;
        }
        if (unit < low || unit >= high) {
            goto fail;
        }
        if (split) {
            unsigned j = (unit - low) / span;

            if (!parts[j]) {
                parts[j] = tmpfile();
            }
            if (!parts[j] || fwrite(&unit, sizeof(unit), 1, parts[j]) != 1) {
                goto fail;
            }
            counts[j]++;
        } else if (bitmap) {
            uint64_t bit = unit - low;
            uint8_t mask = 1U << (bit % 8);

            if (work[bit / 8] & mask) {
                return false;
            }
            work[bit / 8] |= mask;
        } else {
            keys[i] = unit;
        }
    }
    if (split) {
        for (unsigned j = 0; j < FTLP_BUCKETS; j++) {
            uint64_t start;

            if (!parts[j]) {
                continue;
            }
            if (fflush(parts[j]) || fseek(parts[j], 0, SEEK_SET)) {
                goto fail;
            }
            start = low + j * span;
            if (!ftlp_unique_range(s, parts[j], start,
                                   start + MIN(span, high - start),
                                   counts[j], work, io_error)) {
                goto out;
            }
            fclose(parts[j]);
            parts[j] = NULL;
        }
    } else if (!bitmap) {
        qsort(keys, count, sizeof(*keys), ftlp_cmp_u64);
        for (uint64_t i = 1; i < count; i++) {
            if (keys[i] == keys[i - 1]) {
                return false;
            }
        }
    }
    ok = true;
    goto out;

fail:
    *io_error = true;
out:
    for (unsigned j = 0; j < FTLP_BUCKETS; j++) {
        if (parts[j]) {
            fclose(parts[j]);
        }
    }
    return ok;
}

static const char *ftlp_unique_physical(FtlpSparseState *s, uint64_t first,
                                        uint64_t last)
{
    uint64_t width = last - first + 1;
    size_t bytes = width <= FTLP_UNIQUE_BYTES * 8 ?
                   DIV_ROUND_UP(width, 8) :
                   MIN(s->nrecs * sizeof(uint64_t), FTLP_UNIQUE_BYTES);
    g_autofree uint8_t *work = g_try_malloc(bytes);
    bool io_error = false;

    if (!work) {
        return "cannot allocate physical ownership workspace";
    }
    if (ftlp_unique_range(s, NULL, first, last + 1, s->nrecs, work,
                          &io_error)) {
        return NULL;
    }
    return io_error ? "cannot stage physical ownership partitions" :
                      "two logical entries claim the same physical unit";
}

/*
 * Sparse block records have a 40-byte prefix and optional validity bits.
 * Index at most one million prefixes. Larger sections trade short scans
 * between anchors for bounded scratch memory. Decode verifies the entire
 * variable-width layout before any unchecked lookups.
 */
#define FTLP_SBLK_BYTES 40U
#define FTLP_MAX_ANCHORS (1U << 20)

static size_t ftlp_sblk_bits(const uint8_t *p)
{
    return p[37] ? DIV_ROUND_UP(ldl_le_p(p + 20), 8) : 0;
}

static const uint8_t *ftlp_next_sblk(const uint8_t *p)
{
    return p + FTLP_SBLK_BYTES + ftlp_sblk_bits(p);
}

static FtlpSparseBlk ftlp_sblk_read(const uint8_t *p)
{
    return (FtlpSparseBlk) {
        .blk_idx = ldq_le_p(p),
        .b = ftlp_block_fields(p + 8, true),
        .has_bits = p[37],
        .st_bits = p + FTLP_SBLK_BYTES,
    };
}

static FtlpBlk ftlp_sparse_wear_block(const void *state, uint64_t index)
{
    const FtlpSparseState *s = state;
    const uint8_t *p = s->anchors[index / s->stride];

    for (uint64_t i = index % s->stride; i; i--) {
        p = ftlp_next_sblk(p);
    }
    return ftlp_sblk_read(p).b;
}

#define FTLP_HOT_BLOCKS 4096

static const uint8_t *ftlp_sblk_find(const FtlpSparseState *s, uint64_t blk_idx)
{
    uint64_t lo = 0, hi = s->nanchors;
    const uint8_t *p;
    uint64_t count;

    unsigned slot = blk_idx % FTLP_HOT_BLOCKS;

    if (s->hot && s->hot[slot] && ldq_le_p(s->hot[slot]) == blk_idx) {
        return s->hot[slot];
    }
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;

        if (ldq_le_p(s->anchors[mid]) <= blk_idx) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (!lo) {
        return NULL;
    }
    p = s->anchors[lo - 1];
    count = MIN(s->stride, s->nblks - (lo - 1) * s->stride);
    for (uint64_t i = 0; i < count; i++) {
        uint64_t id = ldq_le_p(p);

        if (id >= blk_idx) {
            if (s->hot && id == blk_idx) {
                s->hot[slot] = p;
            }
            return id == blk_idx ? p : NULL;
        }
        p = ftlp_next_sblk(p);
    }
    return NULL;
}

static bool ftlp_sblk_pg_valid(const uint8_t *p, uint32_t pg)
{
    return p && pg < ldl_le_p(p + 20) &&
           (!p[37] || (p[FTLP_SBLK_BYTES + pg / 8] & (1U << (pg % 8))));
}

static bool ftlp_leaf_is_imp(const FtlpSparseState *s, uint64_t leaf)
{
    uint64_t lo = 0;
    uint64_t hi = s->nimp;

    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        FtlpImpRun run = ftlp_imp_run(s, mid);
        uint64_t start = run.start_leaf;
        uint64_t end = start + run.leaf_cnt;

        if (leaf >= start && leaf < end) {
            return true;
        }
        if (leaf < start) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    return false;
}

static bool ftlp_decode_sparse(struct ssd *ssd, const uint8_t *buf, size_t len,
                               const SsdPersistKey *key, FtlpSparseState *s,
                               Error **errp)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t tt_pgs = spp->tt_pgs;
    uint64_t tt_blks = spp->tt_blks;
    uint64_t tt_pls = spp->tt_pls;
    uint64_t tt_lines = ssd->lm.tt_lines;
    FtlpCursor c = { .b = buf, .len = len };
    const uint8_t *p;
    uint32_t schema;
    uint32_t naging;
    uint64_t rec_sz;

    if (len < FTLP_HDR + 24 + 4 ||
        ldl_le_p(buf + len - 4) != ftlp_section_crc(buf, len - 4, key)) {
        error_setg(errp, "the FTL section is short or its CRC is wrong");
        return false;
    }
    c.len = len - 4;
    p = ftlp_take(&c, 8);
    schema = ftlp_u32(&c);
    naging = ftlp_u32(&c);
    if (!p || memcmp(p, FTLP_MAGIC, 8) || schema != FTLP_SCHEMA_SPARSE ||
        naging != FTLP_NAGING) {
        error_setg(errp, "the FTL section has another format");
        return false;
    }
    if (ftlp_u64(&c) != key->digest) {
        error_setg(errp, "the FTL section comes from other FTL properties "
                   "(geometry, mapping, GC, NAND timing or aging)");
        return false;
    }
    if (ftlp_u64(&c) != tt_pgs || ftlp_u64(&c) != tt_blks ||
        ftlp_u64(&c) != tt_lines || ftlp_u64(&c) != FTLP_NSCALARS) {
        error_setg(errp, "the FTL section has another geometry");
        return false;
    }

    s->is_coarse = ftlp_u32(&c);
    s->iu_pages = ftlp_u32(&c);
    s->seq_fill_lpns = ftlp_u64(&c);
    if (s->is_coarse != (ssd_is_coarse_iu(ssd) ? 1U : 0U) ||
        s->iu_pages != (uint32_t)spp->iu_pages ||
        s->seq_fill_lpns > tt_pgs ||
        (s->is_coarse && s->seq_fill_lpns != 0)) {
        error_setg(errp, "the FTL section has incompatible IU or sparse mode");
        return false;
    }

    s->nimp = ftlp_u64(&c);
    if (c.bad || s->nimp > (ssd->map_live ? ssd->map_leaves : 0) ||
        s->nimp > (c.len - c.off) / 16) {
        error_setg(errp, "the FTL section has invalid implicit leaf runs");
        return false;
    }
    s->key = key;
    s->imp = ftlp_take(&c, 16 * s->nimp);

    s->nrecs = ftlp_u64(&c);
    rec_sz = s->is_coarse ? 24 : 16;
    if (c.bad ||
        s->nrecs > (s->is_coarse ? ssd_coarse_tt_ius(ssd) : tt_pgs) ||
        s->nrecs > (c.len - c.off) / rec_sz) {
        error_setg(errp, "the FTL section has invalid sparse map count");
        return false;
    }
    s->recs = ftlp_take(&c, rec_sz * s->nrecs);

    s->nblks = ftlp_u64(&c);
    if (c.bad || s->nblks > tt_blks ||
        s->nblks > (c.len - c.off) / FTLP_SBLK_BYTES) {
        error_setg(errp, "the FTL section has invalid sparse block count");
        return false;
    }
    if (s->nblks) {
        uint64_t previous = 0;

        s->blocks = c.b + c.off;
        s->stride = DIV_ROUND_UP(s->nblks, FTLP_MAX_ANCHORS);
        s->nanchors = DIV_ROUND_UP(s->nblks, s->stride);
        s->anchors = g_new(const uint8_t *, s->nanchors);
        s->hot = g_try_new0(const uint8_t *, FTLP_HOT_BLOCKS);
        for (uint64_t i = 0; i < s->nblks; i++) {
            uint64_t id;

            ftlp_window(s, c.b + c.off, i);
            p = ftlp_take(&c, FTLP_SBLK_BYTES);
            if (!p || ldl_le_p(p + 20) > (uint32_t)spp->pgs_per_blk ||
                p[37] > 1 || !ftlp_take(&c, ftlp_sblk_bits(p))) {
                error_setg(errp, "the FTL section has a bad sparse block");
                return false;
            }
            id = ldq_le_p(p);
            if (id >= tt_blks || (i && id <= previous)) {
                error_setg(errp, "sparse block indices are out of range "
                           "or unsorted");
                return false;
            }
            previous = id;
            if (!(i % s->stride)) {
                s->anchors[i / s->stride] = p;
            }
        }
    }

    if (c.len - c.off < tt_pls * 4 + tt_lines * FTLP_LINE) {
        error_setg(errp, "the FTL section is short");
        return false;
    }
    s->spares = g_new0(uint32_t, tt_pls);
    s->line = g_new(FtlpLine, tt_lines);
    for (uint64_t i = 0; i < tt_pls; i++) {
        s->spares[i] = ftlp_u32(&c);
    }
    for (uint64_t i = 0; i < tt_lines; i++) {
        s->line[i].ipc = ftlp_u32(&c);
        s->line[i].vpc = ftlp_u32(&c);
        s->line[i].close_seq = ftlp_u64(&c);
        s->line[i].close_age = ftlp_u64(&c);
        s->line[i].open_age = ftlp_u64(&c);
        s->line[i].flags = ftlp_u8(&c);
        s->line[i].state = ftlp_u8(&c);
        ftlp_take(&c, 6);
    }
    for (int k = 0; k < 3; k++) {
        s->norder[k] = ftlp_u64(&c);
        if (c.bad || s->norder[k] > tt_lines ||
            s->norder[k] > (c.len - c.off) / 4) {
            error_setg(errp, "the FTL section has a bad line list");
            return false;
        }
        s->order[k] = g_new(uint32_t, s->norder[k] + 1);
        for (uint64_t i = 0; i < s->norder[k]; i++) {
            s->order[k][i] = ftlp_u32(&c);
        }
    }
    s->wp_line = ftlp_u32(&c);
    s->wp_ch = ftlp_u32(&c);
    s->wp_lun = ftlp_u32(&c);
    s->wp_pl = ftlp_u32(&c);
    s->wp_pg = ftlp_u32(&c);
    for (int i = 0; i < FTLP_NSCALARS; i++) {
        s->scalars[i] = ftlp_u64(&c);
    }
    for (uint32_t i = 0; i < FTLP_NAGING; i++) {
        s->aging[i] = ftlp_u64(&c);
    }
    if (c.bad || c.off != c.len) {
        error_setg(errp, "the FTL section has the wrong length");
        return false;
    }
    return true;
}

static bool ftlp_check_sparse(struct ssd *ssd, FtlpSparseState *s,
                              Error **errp)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    uint64_t tt_pgs = spp->tt_pgs;
    uint64_t tt_blks = spp->tt_blks;
    uint64_t lpn_lo, lpn_hi;
    uint64_t total_blk_vpc = 0;
    uint64_t mapped_valid_pgs = 0;
    uint64_t pk = 0;
    int active = 0;
    bool media_ro = s->aging[FTLP_A_MEDIA_RO];
    g_autofree uint8_t *seen = g_new0(uint8_t, lm->tt_lines);
    g_autofree uint64_t *line_v = g_new0(uint64_t, lm->tt_lines);
    g_autofree uint64_t *line_inv = g_new0(uint64_t, lm->tt_lines);
    g_autofree uint64_t *line_erased = g_new0(uint64_t, lm->tt_lines);
    g_autofree uint64_t *line_full = g_new0(uint64_t, lm->tt_lines);
    const char *why = NULL;

    ftlp_lpn_bounds(ssd, &lpn_lo, &lpn_hi);
    /* Validate aging state: wear_on populates all tt_blks records. */
    if (ssd->wear_on) {
        FtlpState dense_aging = {
            .key = s->key,
            .schema = 2,
            .spares = s->spares,
            .line = s->line,
        };

        if (s->nblks != tt_blks) {
            why = "wear state is missing block pe_limit records";
        } else {
            /* Sorted, distinct IDs in [0, tt_blks) imply index == ID. */
            memcpy(dense_aging.aging, s->aging, sizeof(s->aging));
            why = ftlp_check_aging(ssd, &dense_aging, ftlp_sparse_wear_block,
                                   s);
        }
    } else {
        uint64_t *a = s->aging;
        uint64_t rl = a[FTLP_A_RECLAIM_LINE];

        for (uint64_t i = 0; i < (uint64_t)spp->tt_pls && !why; i++) {
            if (s->spares[i] != 0) {
                why = "a plane used spare blocks without wear enabled";
            }
        }
        if (!why && (a[FTLP_A_PE_TOTAL] || a[FTLP_A_OVERWORN] ||
                     a[FTLP_A_RETIRED] || a[FTLP_A_GROWN] ||
                     a[FTLP_A_SACRIFICED] || a[FTLP_A_MEDIA_RO] ||
                     a[FTLP_A_EOL_WORD] ||
                     a[FTLP_A_WL_CREDIT] > 4ull * spp->pgs_per_line ||
                     a[FTLP_A_WL_ON] > 1)) {
            why = "aging totals are non-zero without wear enabled";
        }
        if (!why &&
            (a[FTLP_A_RECLAIM_WHY] > RECLAIM_AGE ||
             (rl == FTLP_NONE && a[FTLP_A_RECLAIM_WHY] != RECLAIM_READS) ||
             (rl != FTLP_NONE && rl >= (uint64_t)lm->tt_lines))) {
            why = "the line queued for a rewrite is out of range";
        }
    }

    /* Validate sparse block records and accumulate per-line totals. */
    for (int i = 0; i < lm->tt_lines; i++) {
        line_erased[i] = (uint64_t)spp->tt_pls;
    }
    const uint8_t *pos = s->blocks;

    for (uint64_t i = 0; i < s->nblks && !why; i++) {
        FtlpSparseBlk block = ftlp_sblk_read(pos);
        const FtlpSparseBlk *sb = &block;
        uint32_t lid;

        ftlp_window(s, pos, i);
        pos = ftlp_next_sblk(pos);
        if (!ssd->wear_on && (sb->b.pe_limit || sb->b.overworn > 0)) {
            why = "a block erase limit or overworn mark is wrong";
            break;
        }
        if (sb->b.wp > (uint32_t)spp->pgs_per_blk) {
            why = "a block write pointer is out of range";
            break;
        }
        if (!sb->has_bits) {
            if (sb->b.ipc != 0 || sb->b.vpc != sb->b.wp) {
                why = "a block count does not match its pages";
                break;
            }
        } else {
            uint32_t v = 0;
            size_t bbytes = DIV_ROUND_UP(sb->b.wp, 8);

            if (!sb->b.wp || !sb->b.ipc) {
                why = "a block bitmap flag does not match its counts";
                break;
            }
            for (size_t k = 0; k < bbytes; k++) {
                uint8_t byte = sb->st_bits[k];

                if (k == bbytes - 1 && (sb->b.wp % 8) != 0) {
                    uint8_t mask = (uint8_t)((1U << (sb->b.wp % 8)) - 1);

                    if (byte & ~mask) {
                        why = "a block bitmap has bits past wp";
                        break;
                    }
                }
                v += (uint32_t)ctpop8(byte);
            }
            if (!why && (v != sb->b.vpc || sb->b.wp - v != sb->b.ipc)) {
                why = "a block count does not match its pages";
                break;
            }
        }

        lid = (uint32_t)(sb->blk_idx % (uint64_t)spp->blks_per_pl);
        line_v[lid] += sb->b.vpc;
        line_inv[lid] += sb->b.ipc;
        if (sb->b.wp > 0) {
            line_erased[lid]--;
        }
        if (sb->b.wp == (uint32_t)spp->pgs_per_blk) {
            line_full[lid]++;
        }
        total_blk_vpc += sb->b.vpc;
    }

    /* Validate implicit sequential runs. */
    if (!why && s->nimp > 0) {
        uint64_t max_leaf = DIV_ROUND_UP(s->seq_fill_lpns, SSD_LEAF_ENTRIES);
        uint64_t saved_seq = ssd->seq_fill_lpns;
        uint64_t prev_end = 0;

        ssd->seq_fill_lpns = s->seq_fill_lpns;
        for (uint64_t r = 0; r < s->nimp && !why; r++) {
            FtlpImpRun run = ftlp_imp_run(s, r);
            uint64_t st = run.start_leaf;
            uint64_t cnt = run.leaf_cnt;

            ftlp_window(s, s->imp + 16 * r, r);
            if (!cnt || st >= max_leaf || cnt > max_leaf - st ||
                (r && st <= prev_end)) {
                why = "implicit leaf runs overlap or exceed seq_fill_lpns";
                break;
            }
            prev_end = st + cnt;
            for (uint64_t lf = st; lf < st + cnt && !why; lf++) {
                uint64_t l0 = lf * SSD_LEAF_ENTRIES;
                uint64_t l1 = MIN(l0 + SSD_LEAF_ENTRIES, s->seq_fill_lpns);

                if (l0 < lpn_lo || l1 > lpn_hi) {
                    why = "an implicit LPN is outside the namespace";
                    break;
                }
                /*
                 * Fast line-level check when an entire full line lies inside
                 * this implicit run and all blocks of the line are 100% valid.
                 */
                if ((uint64_t)spp->pgs_per_line >= SSD_LEAF_ENTRIES &&
                    ((uint64_t)spp->pgs_per_line % SSD_LEAF_ENTRIES) == 0 &&
                    (l0 % (uint64_t)spp->pgs_per_line) == 0) {
                    uint64_t lid = l0 / (uint64_t)spp->pgs_per_line;
                    uint64_t lend = (lid + 1) * (uint64_t)spp->pgs_per_line;

                    if (lend <= (st + cnt) * SSD_LEAF_ENTRIES &&
                        lend <= s->seq_fill_lpns &&
                        lend <= lpn_hi &&
                        line_full[lid] == (uint64_t)spp->tt_pls &&
                        line_inv[lid] == 0 &&
                        line_v[lid] == (uint64_t)spp->pgs_per_line) {
                        mapped_valid_pgs += (uint64_t)spp->pgs_per_line;
                        lf += (uint64_t)spp->pgs_per_line /
                              SSD_LEAF_ENTRIES - 1;
                        continue;
                    }
                }
                for (uint64_t lpn = l0; lpn < l1; ) {
                    if ((lpn % (uint64_t)spp->pgs_per_line) == 0 &&
                        lpn + (uint64_t)spp->pgs_per_line <= l1) {
                        uint64_t lid = lpn / (uint64_t)spp->pgs_per_line;

                        if (line_full[lid] == (uint64_t)spp->tt_pls &&
                            line_inv[lid] == 0 &&
                            line_v[lid] == (uint64_t)spp->pgs_per_line) {
                            mapped_valid_pgs += (uint64_t)spp->pgs_per_line;
                            lpn += (uint64_t)spp->pgs_per_line;
                            continue;
                        }
                    }
                    {
                        struct ppa ppa = ssd_implicit_seq_ppa(ssd, lpn);
                        uint64_t bidx = ftlp_line_blk(spp, ppa.g.ch,
                                                      ppa.g.lun, ppa.g.pl,
                                                      ppa.g.blk);

                        if (!ftlp_sblk_pg_valid(ftlp_sblk_find(s, bidx),
                                                ppa.g.pg)) {
                            why = "an implicit LPN names an invalid physical "
                                  "page";
                            break;
                        }
                        mapped_valid_pgs++;
                        lpn++;
                    }
                }
            }
        }
        ssd->seq_fill_lpns = saved_seq;
    }

    /* Validate explicit mapping records and physical uniqueness. */
    if (!why && s->nrecs > 0) {
        uint64_t saved_seq = ssd->seq_fill_lpns;
        uint64_t prev = 0, first = UINT64_MAX, last = 0;
        bool increasing = true;

        ssd->seq_fill_lpns = s->seq_fill_lpns;
        for (uint64_t i = 0; i < s->nrecs && !why; i++) {
            FtlpMapRec rec = ftlp_map_record(s, i);

            ftlp_sparse_release(s, i);
            if (i && rec.lkey <= prev) {
                why = "sparse map records are not strictly ordered";
                break;
            }
            prev = rec.lkey;
            /* Strict order proves uniqueness without a second scan. */
            if (i && rec.pkey <= last) {
                increasing = false;
            }
            first = MIN(first, rec.pkey);
            last = MAX(last, rec.pkey);

            if (!s->is_coarse) {
                struct ppa ppa;
                uint64_t bidx;
                uint64_t imp_owner;

                if (rec.lkey < lpn_lo || rec.lkey >= lpn_hi ||
                    rec.pkey >= tt_pgs) {
                    why = "a mapped LPN or physical page is out of range";
                    break;
                }
                if (ftlp_leaf_is_imp(s, rec.lkey / SSD_LEAF_ENTRIES)) {
                    why = "an explicit map record overlaps an implicit leaf";
                    break;
                }
                ppa = ftlp_idx_ppa(ssd, rec.pkey);
                bidx = ftlp_line_blk(spp, ppa.g.ch, ppa.g.lun, ppa.g.pl,
                                     ppa.g.blk);
                if (!ftlp_sblk_pg_valid(ftlp_sblk_find(s, bidx), ppa.g.pg)) {
                    why = "a mapped LPN names a page that is not valid";
                    break;
                }
                imp_owner = ssd_implicit_seq_lpn(ssd, &ppa);
                if (imp_owner != INVALID_LPN &&
                    ftlp_leaf_is_imp(s, imp_owner / SSD_LEAF_ENTRIES)) {
                    why = "an explicit map record aliases an implicit page";
                    break;
                }
                mapped_valid_pgs++;
            } else {
                uint64_t tt_ius = ssd_coarse_tt_ius(ssd);
                uint32_t iu_pgs = s->iu_pages;
                uint64_t full_mask = iu_pgs >= 64 ? UINT64_MAX :
                                     ((1ULL << iu_pgs) - 1);
                struct ppa base;
                uint64_t bidx;

                if (rec.lkey >= tt_ius || rec.pkey >= tt_ius ||
                    !rec.mask || (rec.mask & ~full_mask)) {
                    why = "a coarse-iu map record is out of range";
                    break;
                }
                base = ssd_coarse_piu_to_ppa(ssd, rec.pkey);
                bidx = ftlp_line_blk(spp, base.g.ch, base.g.lun, base.g.pl,
                                     base.g.blk);
                const uint8_t *block = ftlp_sblk_find(s, bidx);

                for (uint32_t sub = 0; sub < iu_pgs; sub++) {
                    bool bit = ((rec.mask >> sub) & 1ULL) != 0;
                    uint64_t lpn = rec.lkey * iu_pgs + sub;
                    bool pv = ftlp_sblk_pg_valid(block,
                                                 (uint32_t)base.g.pg + sub);

                    if (bit && (lpn < lpn_lo || lpn >= lpn_hi)) {
                        why = "a mapped coarse-iu sub-page is outside ns";
                        break;
                    }
                    if (bit != pv) {
                        why = "a coarse-iu sub-page disagrees with block state";
                        break;
                    }
                    mapped_valid_pgs += bit;
                }
            }
        }
        ssd->seq_fill_lpns = saved_seq;
        if (!why && !increasing) {
            why = ftlp_unique_physical(s, first, last);
        }
    }

    if (!why && mapped_valid_pgs != total_blk_vpc) {
        why = "valid physical page count does not match mapped logical pages";
    }

    /* Validate write pointer. */
    if (!why && s->wp_line != UINT32_MAX) {
        if (s->wp_line >= (uint32_t)lm->tt_lines ||
            s->wp_ch >= (uint32_t)spp->nchs ||
            s->wp_lun >= (uint32_t)spp->luns_per_ch ||
            s->wp_pl >= (uint32_t)spp->pls_per_lun ||
            s->wp_pg >= (uint32_t)spp->pgs_per_blk ||
            (s->is_coarse && (s->wp_pg % s->iu_pages) != 0)) {
            why = "the write pointer is out of range";
        } else {
            pk = ftlp_key(spp, s->wp_ch, s->wp_lun, s->wp_pl);
        }
    }

    /* Validate lines and active frontier. */
    for (int i = 0; i < lm->tt_lines && !why; i++) {
        FtlpLine *ln = &s->line[i];
        struct line *live = &lm->lines[i];
        bool erased = line_erased[i] == (uint64_t)spp->tt_pls;
        bool full = line_full[i] == (uint64_t)spp->tt_pls;

        if (ln->flags & ~(FTLP_CLOSE_SET | FTLP_OPEN_SET)) {
            why = "a line has unknown flags";
        } else if (((ln->flags & FTLP_CLOSE_SET) &&
                    ln->close_age > FTLP_AGE_MAX) ||
                   ((ln->flags & FTLP_OPEN_SET) &&
                    ln->open_age > FTLP_AGE_MAX)) {
            why = "a line age is out of range";
        } else if ((ln->state == FTLP_FULL || ln->state == FTLP_VICTIM) &&
                   !(ln->flags & FTLP_CLOSE_SET)) {
            why = "a closed line has no close time";
        } else if ((ln->state == FTLP_FULL || ln->state == FTLP_VICTIM) &&
                   ln->close_seq >= s->scalars[0]) {
            why = "a closed line is newer than the next close sequence";
        } else if (line_v[i] != ln->vpc || line_inv[i] != ln->ipc) {
            why = "a line count does not match its blocks";
        } else if (live->spare != (ln->state == FTLP_SPARE) ||
                   (ln->state == FTLP_RESERVE &&
                    (!live->reserve || media_ro)) ||
                   (live->reserve && !media_ro &&
                    ln->state != FTLP_RESERVE)) {
            why = "a spare or reserve line differs from this device's";
        } else if (ln->state == FTLP_RETIRED &&
                   (!ssd->wear_on || live->spare || live->reserve)) {
            why = "a line this device cannot retire is retired";
        } else if (ln->state == FTLP_SPARE || ln->state == FTLP_FREE ||
                   ln->state == FTLP_RESERVE || ln->state == FTLP_RETIRED) {
            if (!erased) {
                why = "a free line holds programmed pages";
            }
        } else if (ln->state == FTLP_FULL) {
            if (!full || line_inv[i]) {
                why = "a full line is not full of valid pages";
            }
        } else if (ln->state == FTLP_VICTIM) {
            if (!full || !line_inv[i]) {
                why = "a victim line has no invalid page or is open";
            }
        } else if (ln->state == FTLP_ACTIVE) {
            uint32_t step = s->is_coarse ? s->iu_pages : 1;
            bool front = (uint32_t)i == s->wp_line;

            active++;
            for (int c = 0; front && c < spp->nchs; c++) {
                for (int l = 0; front && l < spp->luns_per_ch; l++) {
                    for (int p = 0; front && p < spp->pls_per_lun; p++) {
                        uint64_t bidx = ftlp_line_blk(spp, c, l, p, i);
                        const uint8_t *sb = ftlp_sblk_find(s, bidx);
                        uint32_t wp = sb ? ldl_le_p(sb + 20) : 0;
                        uint32_t want = s->wp_pg +
                                        (ftlp_key(spp, c, l, p) < pk ?
                                         step : 0);

                        front &= (wp == want);
                    }
                }
            }
            if (!front) {
                why = "the open line does not end at the write pointer";
            }
        } else {
            why = "a line state is out of range";
        }
    }
    if (!why && active != (s->wp_line != UINT32_MAX)) {
        why = "the write pointer line is not the one open line";
    }

    for (int k = 0; k < 3 && !why; k++) {
        static const uint8_t state[3] = {
            FTLP_FREE, FTLP_FULL, FTLP_VICTIM,
        };
        uint64_t want = 0;

        for (int i = 0; i < lm->tt_lines; i++) {
            want += s->line[i].state == state[k];
        }
        if (want != s->norder[k]) {
            why = "a line list does not hold its lines";
            break;
        }
        for (uint64_t j = 0; j < s->norder[k]; j++) {
            uint32_t id = s->order[k][j];

            if (id >= (uint32_t)lm->tt_lines || seen[id] ||
                s->line[id].state != state[k]) {
                why = "a line list names a line twice or of another state";
                break;
            }
            seen[id] = 1;
        }
    }
    for (uint64_t j = 2; j <= s->norder[2] && !why; j++) {
        FtlpLine *child = &s->line[s->order[2][j - 1]];
        FtlpLine *parent = &s->line[s->order[2][j / 2 - 1]];
        uint64_t cp = ssd->policy->by_close_order ? child->close_seq :
                                                    child->vpc;
        uint64_t pp = ssd->policy->by_close_order ? parent->close_seq :
                                                    parent->vpc;

        if (pp > cp) {
            why = "the victim heap is out of order";
        }
    }
    if (why) {
        error_setg(errp, "the FTL section is not consistent: %s", why);
        return false;
    }
    return true;
}

/*
 * An admin import may replace a populated FTL. Sparse records describe
 * the complete state, so omitted maps, blocks and page suffixes must be
 * empty even if the destination previously held unrelated data.
 */
static void ftlp_clear_sparse(struct ssd *ssd)
{
    const struct ssdparams *spp = &ssd->sp;

    ssd->seq_fill_lpns = 0;
    if (ssd_is_coarse_iu(ssd)) {
        ssd_coarse_reset_maps(ssd);
    } else {
        ssd_zero_lazy(ssd->maptbl, spp->tt_pgs * sizeof(*ssd->maptbl));
        ssd_zero_lazy(ssd->rmap, spp->tt_pgs * sizeof(*ssd->rmap));
        if (ssd->map_live) {
            memset(ssd->map_live, 0,
                   2 * ssd->map_leaves * sizeof(*ssd->map_live));
        }
    }
    ssd_zero_lazy(ssd->pg_states, spp->tt_pgs * sizeof(*ssd->pg_states));
    for (uint64_t i = 0; i < (uint64_t)spp->tt_blks; i++) {
        struct nand_block *blk = ftlp_blk(ssd, i);

        /* Keep the block's page storage and physical identity. */
        if (blk->wp || blk->ipc || blk->vpc || blk->erase_cnt ||
            blk->read_cnt || blk->pe_limit || blk->overworn) {
            blk->wp = blk->ipc = blk->vpc = 0;
            blk->erase_cnt = 0;
            blk->read_cnt = 0;
            blk->pe_limit = 0;
            blk->overworn = false;
        }
    }
}

static void ftlp_commit_sparse(struct ssd *ssd, FtlpSparseState *s)
{
    struct ssdparams *spp = &ssd->sp;
    struct line_mgmt *lm = &ssd->lm;
    uint64_t now = ssd_now(ssd);
    uint64_t *sv[FTLP_NSCALARS];
    uint64_t *av[FTLP_NAGING_U64];
    uint64_t max_age = 0;

    for (int i = 0; i < lm->tt_lines; i++) {
        if (s->line[i].flags & FTLP_CLOSE_SET) {
            max_age = MAX(max_age, s->line[i].close_age);
        }
        if (s->line[i].flags & FTLP_OPEN_SET) {
            max_age = MAX(max_age, s->line[i].open_age);
        }
    }
    ssd->age_off = max_age >= now ? max_age - now + 1 : 0;
    now += ssd->age_off;

    if (!s->is_coarse) {
        ssd->seq_fill_lpns = s->seq_fill_lpns;
        if (s->nimp > 0 && ssd->map_live) {
            uint64_t max_leaf = DIV_ROUND_UP(s->seq_fill_lpns,
                                             SSD_LEAF_ENTRIES);

            for (uint64_t r = 0; r < s->nimp; r++) {
                FtlpImpRun run = ftlp_imp_run(s, r);

                ftlp_window(s, s->imp + 16 * r, r);
                for (uint64_t lf = 0; lf < run.leaf_cnt; lf++) {
                    ssd->map_live[run.start_leaf + lf] =
                        SSD_LEAF_IMPLICIT_SEQ;
                }
            }
            for (uint64_t rlf = 0; rlf < ssd->map_leaves; rlf++) {
                ssd->map_live[ssd->map_leaves + rlf] = SSD_LEAF_IMPLICIT_SEQ;
            }
            for (uint64_t lf = 0; lf < max_leaf; lf++) {
                uint64_t l0;
                uint64_t l1;

                if (ftlp_leaf_is_imp(s, lf)) {
                    continue;
                }
                l0 = lf * SSD_LEAF_ENTRIES;
                l1 = MIN(l0 + SSD_LEAF_ENTRIES, s->seq_fill_lpns);
                for (uint64_t lpn = l0; lpn < l1; lpn++) {
                    struct ppa old_imp = ssd_implicit_seq_ppa(ssd, lpn);

                    set_rmap_ent(ssd, INVALID_LPN, &old_imp);
                }
            }
        }
    }
    for (uint64_t i = 0; i < s->nrecs; i++) {
        FtlpMapRec rec = ftlp_map_record(s, i);

        ftlp_sparse_release(s, i);
        if (s->is_coarse) {
            struct ppa base = ssd_coarse_piu_to_ppa(ssd, rec.pkey);

            ssd_coarse_restore_iu(ssd, rec.lkey, &base, rec.mask);
        } else {
            struct ppa ppa = ftlp_idx_ppa(ssd, rec.pkey);

            set_maptbl_ent(ssd, rec.lkey, &ppa);
            set_rmap_ent(ssd, rec.lkey, &ppa);
        }
    }

    const uint8_t *pos = s->blocks;

    for (uint64_t i = 0; i < s->nblks; i++) {
        FtlpSparseBlk block = ftlp_sblk_read(pos);
        const FtlpSparseBlk *sb = &block;
        struct nand_block *blk = ftlp_blk(ssd, sb->blk_idx);

        ftlp_window(s, pos, i);
        pos = ftlp_next_sblk(pos);

        if (sb->b.wp > 0) {
            if (!sb->has_bits) {
                for (uint32_t pg = 0; pg < sb->b.wp; pg++) {
                    blk->pg[pg].status = PG_VALID;
                }
            } else {
                for (uint32_t pg = 0; pg < sb->b.wp; pg++) {
                    bool pv = (sb->st_bits[pg / 8] &
                               (uint8_t)(1U << (pg % 8))) != 0;

                    blk->pg[pg].status = pv ? PG_VALID : PG_INVALID;
                }
            }
        }
        blk->erase_cnt = sb->b.erase_cnt;
        blk->ipc = (int)sb->b.ipc;
        blk->vpc = (int)sb->b.vpc;
        blk->wp = (int)sb->b.wp;
        blk->read_cnt = sb->b.read_cnt;
        blk->pe_limit = sb->b.pe_limit;
        blk->overworn = sb->b.overworn;
    }

    for (uint64_t i = 0; i < (uint64_t)spp->tt_pls; i++) {
        ftlp_pl(ssd, i)->spares_used = s->spares[i];
    }
    while (pqueue_size(lm->victim_line_pq)) {
        pqueue_pop(lm->victim_line_pq);
    }
    QTAILQ_INIT(&lm->free_line_list);
    memset(lm->first, 0, sizeof(lm->first));
    memset(lm->last, 0, sizeof(lm->last));
    QTAILQ_INIT(&lm->full_line_list);
    for (int i = 0; i < lm->tt_lines; i++) {
        struct line *line = &lm->lines[i];
        FtlpLine *ln = &s->line[i];

        line->ipc = ln->ipc;
        line->vpc = ln->vpc;
        line->close_seq = ln->close_seq;
        line->close_time = ftlp_rebase(now, ln->close_age,
                                       ln->flags & FTLP_CLOSE_SET);
        line->open_time = ftlp_rebase(now, ln->open_age,
                                      ln->flags & FTLP_OPEN_SET);
        line->pos = 0;
        line->retired = ln->state == FTLP_RETIRED;
        line->reserve = ln->state == FTLP_RESERVE;
    }
    for (uint64_t j = 0; j < s->norder[0]; j++) {
        ssd_free_line_append(lm, &lm->lines[s->order[0][j]]);
    }
    lm->free_line_cnt = s->norder[0];
    for (uint64_t j = 0; j < s->norder[1]; j++) {
        QTAILQ_INSERT_TAIL(&lm->full_line_list, &lm->lines[s->order[1][j]],
                           entry);
    }
    lm->full_line_cnt = s->norder[1];
    for (uint64_t j = 0; j < s->norder[2]; j++) {
        pqueue_insert(lm->victim_line_pq, &lm->lines[s->order[2][j]]);
    }
    if (s->wp_line == UINT32_MAX) {
        ssd->wp.curline = NULL;
    } else {
        ssd->wp.curline = &lm->lines[s->wp_line];
        ssd->wp.blk = s->wp_line;
        ssd->wp.ch = s->wp_ch;
        ssd->wp.lun = s->wp_lun;
        ssd->wp.pl = s->wp_pl;
        ssd->wp.pg = s->wp_pg;
    }
    ftlp_scalars(ssd, sv);
    for (int i = 0; i < FTLP_NSCALARS; i++) {
        *sv[i] = s->scalars[i];
    }
    ftlp_aging(ssd, av);
    for (int i = 0; i < FTLP_NAGING_U64; i++) {
        *av[i] = s->aging[i];
    }
    lm->retired_line_cnt = s->aging[FTLP_A_RETIRED];
    ssd->media_ro = s->aging[FTLP_A_MEDIA_RO];
    ssd->wl_on = s->aging[FTLP_A_WL_ON];
    ssd->read_reclaim_line = s->aging[FTLP_A_RECLAIM_LINE] == FTLP_NONE ? NULL :
                             &lm->lines[s->aging[FTLP_A_RECLAIM_LINE]];
    ssd->reclaim_why = s->aging[FTLP_A_RECLAIM_WHY];
}

typedef struct FtlpPrepared {
    struct ssd *ssd;
    SsdPersistKey key;
    GMappedFile *file;
    bool sparse;
    union {
        FtlpState dense;
        FtlpSparseState sparse_state;
    };
} FtlpPrepared;

struct SsdRestore {
    SsdPersistKey key;
    GPtrArray *sections;
    bool failed;
    bool committed;
};

static void ftlp_prepared_free(void *data)
{
    FtlpPrepared *section = data;

    if (section->sparse) {
        ftlp_sparse_free(&section->sparse_state);
    } else {
        ftlp_free(&section->dense);
    }
    g_clear_pointer(&section->file, g_mapped_file_unref);
    g_free(section);
}

SsdRestore *ssd_restore_new(const SsdPersistKey *key)
{
    SsdRestore *restore = g_new0(SsdRestore, 1);

    restore->key = *key;
    restore->sections = g_ptr_array_new_with_free_func(ftlp_prepared_free);
    return restore;
}

void ssd_restore_free(SsdRestore *restore)
{
    if (restore) {
        g_ptr_array_unref(restore->sections);
        g_free(restore);
    }
}

static void ftlp_release_file(void *opaque)
{
    GMappedFile *file = opaque;

    qemu_madvise(g_mapped_file_get_contents(file),
                 g_mapped_file_get_length(file), QEMU_MADV_DONTNEED);
}

static bool ftlp_prepare(SsdRestore *restore, struct ssd *ssd,
                          const uint8_t *data, size_t len, GMappedFile *file,
                          Error **errp)
{
    FtlpPrepared *section;
    SsdPersistKey *key;
    bool ok;

    assert(!restore->failed && !restore->committed);
    section = g_new0(FtlpPrepared, 1);
    section->ssd = ssd;
    key = &section->key;
    *key = restore->key;
    if (file) {
        section->file = g_mapped_file_ref(file);
        key->release = ftlp_release_file;
        key->opaque = file;
    }
    section->sparse = ssd_persist_matches(data, len, true);
    g_ptr_array_add(restore->sections, section);
    if (section->sparse) {
        FtlpSparseState *s = &section->sparse_state;

        ok = ftlp_decode_sparse(ssd, data, len, key, s, errp) &&
             ftlp_check_sparse(ssd, s, errp);
        /* Installation traverses blocks in order without the lookup index. */
        g_clear_pointer(&s->anchors, g_free);
        g_clear_pointer(&s->hot, g_free);
    } else if (ssd_is_coarse_iu(ssd)) {
        error_setg(errp, "coarse-IU restore requires a sparse FTL section");
        ok = false;
    } else {
        FtlpState *s = &section->dense;

        ok = ftlp_decode(ssd, data, len, key, s, errp) &&
             ftlp_check(ssd, s, errp);
    }
    restore->failed = !ok;
    if (key->release) {
        key->release(key->opaque);
    }
    return ok;
}

bool ssd_restore_add(SsdRestore *restore, struct ssd *ssd,
                     const uint8_t *data, size_t len, Error **errp)
{
    return ftlp_prepare(restore, ssd, data, len, NULL, errp);
}

bool ssd_restore_add_file(SsdRestore *restore, struct ssd *ssd,
                          GMappedFile *file, Error **errp)
{
    return ftlp_prepare(restore, ssd,
                        (const uint8_t *)g_mapped_file_get_contents(file),
                        g_mapped_file_get_length(file), file, errp);
}

void ssd_restore_commit(SsdRestore *restore)
{
    assert(!restore->failed && !restore->committed);
    restore->committed = true;
    for (guint i = 0; i < restore->sections->len; i++) {
        FtlpPrepared *section = g_ptr_array_index(restore->sections, i);
        struct ssd *ssd = section->ssd;

        /*
         * These transient entries refer to the old mappings. Drop them
         * only after every incoming namespace has passed preparation.
         */
        ssd_buffer_discard_range(ssd, 0, UINT64_MAX);
        rcache_drop_all(ssd);
        ssd_oneshot_drop_all(ssd);
        ssd_checkpoint_maps_drop(ssd);
        if (section->sparse) {
            ftlp_clear_sparse(ssd);
            ftlp_commit_sparse(ssd, &section->sparse_state);
        } else {
            ftlp_commit(ssd, &section->dense);
            if (!section->key.release && ssd->persist_incremental_cache) {
                ftlp_cache_maps(ssd, section->dense.map);
            }
        }
        ssd->rber_const_ready = false;
        /*
         * The stream carries line ages but no NAND availability deadlines.
         * The old receiver's reservations belong to the discarded mappings.
         */
        ssd_reset_busy_times(ssd);
    }
    /* Publish statistics only after all FTLs have been installed. */
    for (guint i = 0; i < restore->sections->len; i++) {
        FtlpPrepared *section = g_ptr_array_index(restore->sections, i);

        ssd_stats_publish(section->ssd);
    }
}

bool ssd_persist_load(struct ssd *ssd, const uint8_t *buf, size_t len,
                      const SsdPersistKey *key, bool commit, Error **errp)
{
    g_autoptr(SsdRestore) restore = ssd_restore_new(key);

    if (!ssd_restore_add(restore, ssd, buf, len, errp)) {
        return false;
    }
    if (commit) {
        ssd_restore_commit(restore);
    }
    return true;
}
