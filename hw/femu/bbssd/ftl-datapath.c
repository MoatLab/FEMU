/*
 * bbssd FTL datapath: the non-FDP host read / write / trim handlers run by the
 * FTL thread. They translate an LBA request into page mapping lookups and
 * updates, drive the NAND media timing, and trigger GC when the device runs low
 * on free lines. Split out of ftl.c; mapping, line/GC, timing, and the debug
 * hooks come from ftl-internal.h and the media layer.
 */
#include "qemu/osdep.h"
#ifdef HAVE_FEMU_LZ4
#include <lz4.h>
#endif
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-qemu.h"
#include "ftl-gc-fw-math.h"
#include "../femu-fsched.h"
#include "../femu-plugin-loader.h"

/*
 * The buffer's page index: open addressing with linear probing over a
 * power-of-two table at most half full, keyed by logical page number.
 * A lookup is one multiply and usually one or two probes, with no
 * allocation, where a balanced tree took a pointer chase and a compare
 * callback per level. The LRU list keeps the order; the index only finds.
 */
static inline uint32_t wb_home(const struct ssd *ssd, uint64_t lpn)
{
    return (uint32_t)((lpn * UINT64_C(0x9e3779b97f4a7c15)) >> 32) &
           ssd->wb_mask;
}

/* the bucket holding @lpn, or the empty bucket that ends its probe */
static uint32_t wb_probe(const struct ssd *ssd, uint64_t lpn)
{
    uint32_t i = wb_home(ssd, lpn);

    while (ssd->wb_hash[i] && ssd->wb_hash[i]->lpn != lpn) {
        i = (i + 1) & ssd->wb_mask;
    }
    return i;
}

static void wb_index_put(struct ssd *ssd, struct buffer_entry *e)
{
    ssd->wb_hash[wb_probe(ssd, e->lpn)] = e;
}

/* Close the hole of a deletion, as ftl-cache-index.h does. */
static void wb_index_del(struct ssd *ssd, uint64_t lpn)
{
    uint32_t hole = wb_probe(ssd, lpn);
    uint32_t i = (hole + 1) & ssd->wb_mask;

    if (!ssd->wb_hash[hole]) {
        return;
    }
    while (ssd->wb_hash[i]) {
        uint32_t home = wb_home(ssd, ssd->wb_hash[i]->lpn);

        if (((i - home) & ssd->wb_mask) >= ((i - hole) & ssd->wb_mask)) {
            ssd->wb_hash[hole] = ssd->wb_hash[i];
            hole = i;
        }
        i = (i + 1) & ssd->wb_mask;
    }
    ssd->wb_hash[hole] = NULL;
}

/* Double the table once it would pass half full. */
static void wb_index_grow(struct ssd *ssd)
{
    struct buffer_entry **old = ssd->wb_hash;
    uint32_t n = ssd->wb_mask + 1;

    ssd->wb_hash = g_new0(struct buffer_entry *, 2 * (size_t)n);
    ssd->wb_mask = 2 * n - 1;
    for (uint32_t i = 0; i < n; i++) {
        if (old[i]) {
            wb_index_put(ssd, old[i]);
        }
    }
    g_free(old);
}

/* Size the index for buffer_size pages; none when the buffer is off. */
void ssd_buffer_index_init(struct ssd *ssd)
{
    uint64_t n = 16;

    QTAILQ_INIT(&ssd->write_buffer);
    ssd->write_buffer_cnt = 0;
    ssd->wb_hash = NULL;
    ssd->wb_mask = 0;
    if (ssd->sp.buffer_size <= 0) {
        return;
    }
    while (n < 2 * (uint64_t)ssd->sp.buffer_size && n < (1ULL << 31)) {
        n <<= 1;
    }
    ssd->wb_hash = g_new0(struct buffer_entry *, n);
    ssd->wb_mask = (uint32_t)(n - 1);
}

/*
 * The write buffer models a DRAM staging area in front of the NAND: a host
 * write is accepted into it and only programmed later, so repeated writes to
 * the same page cost one program rather than several, and the program cost is
 * charged to whichever later event forces the page out.
 *
 * Normally it holds only page numbers. With power_loss enabled, payload
 * access also runs on the FTL thread. Each dirty entry saves the previous
 * durable bytes and per-LBA validity before the backend changes. Removing an
 * entry after programming commits those bytes; a power cut restores them.
 * This undo log consumes at most buffer_size pages plus their LBA state,
 * instead of duplicating the entire backend. FUA programs a full NAND page,
 * so dirty neighboring LBAs in that page become durable too.
 *
 * Everything below runs on the FTL thread, which is the only owner of the
 * buffer, the mapping, the line management and the NAND status. None of it is
 * serialised against the poller thread and none of it may be called from there.
 */
bool ssd_buffer_enabled(struct ssd *ssd)
{
    FemuCtrl *n = ssd_ctrl(ssd);

    /*
     * Without a cache the host can see, a power_loss buffer is one that
     * plp protects. A failed protection in WTM mode writes through.
     */
    if ((n->power_loss && !n->vwc && !n->plp) ||
        ssd->sp.buffer_size <= 0 || !ssd->wb_hash ||
        unlikely(qatomic_read(&n->plp_wt))) {
        return false;
    }

    /*
     * A controller that advertises a volatile write cache lets the host turn
     * it off (Set Features, Volatile Write Cache). A device whose cache is
     * disabled may not hold writes back, so the buffer stops accepting them
     * and ssd_write() drains what it still holds before going direct. A
     * controller that advertises no cache has nothing for the host to disable
     * and keeps buffering, which is what buffer_size alone has always meant.
     */
    if (n && n->vwc && !n->features.volatile_wc) {
        return false;
    }

    return true;
}

static uint64_t buffer_destage(struct ssd *ssd, int budget, uint64_t stime,
                               bool bg, bool allow_reuse);

/* the idle write-back has pages to write: the buffer is above its low mark */
bool ssd_buffer_bg_wants(struct ssd *ssd)
{
    int low = (int)(ssd->sp.buffer_size * ssd->sp.buffer_low_pcent);

    return ssd->sp.buffer_low_pcent > 0 && ssd_buffer_enabled(ssd) &&
           ssd->write_buffer_cnt > low;
}

/* Called above the low mark. Leave more dies free near the end of a drain. */
static int buffer_bg_budget(struct ssd *ssd, int excess)
{
    int cap = MIN(excess, ssd->sp.nchs * ssd->sp.luns_per_ch);
    int watermark, batch, span, target;

    if (!ssd->sp.buffer_adaptive) {
        return cap;
    }
    ssd_buffer_limits(ssd, &watermark, &batch);
    span = MAX(1, watermark - (int)(ssd->sp.buffer_size *
                                    ssd->sp.buffer_low_pcent));
    target = DIV_ROUND_UP((uint64_t)cap * MIN(excess, span), span);

    /* Keep up with net arrivals and drain at least one more if possible. */
    if (ssd->buffer_bg_left && excess > ssd->buffer_bg_left) {
        target = MAX(target, excess - ssd->buffer_bg_left + 1);
    }
    return MIN(cap, target);
}

/*
 * Background write-back (buffer_low_pcent): on an idle FTL thread, once
 * every die has finished its booked work, write back up to as many pages as
 * there are dies. Repeated while idle, this drains the buffer to the low
 * watermark at the speed of the media, so later reads meet dies that are
 * as busy as the write-back made them. It returns the latency of the
 * step, 0 for none.
 */
uint64_t ssd_buffer_bg_step(struct ssd *ssd, uint64_t now)
{
    int low = (int)(ssd->sp.buffer_size * ssd->sp.buffer_low_pcent);
    int before = ssd->write_buffer_cnt;
    uint64_t lat;

    /* a plm DTWIN holds it; a full buffer and a Flush still destage */
    if (!ssd_buffer_bg_wants(ssd) || unlikely(ssd->plm_hold) ||
        (ssd->sp.buffer_adaptive && ssd->buffer_bg_fence > now) ||
        ssd_media_last_end(ssd) > now) {
        return 0;
    }
    lat = buffer_destage(ssd, buffer_bg_budget(ssd, before - low), now, true,
                         true);
    if (ssd->sp.buffer_adaptive && before > ssd->write_buffer_cnt) {
        ssd->buffer_bg_left = MAX(0, ssd->write_buffer_cnt - low);
    }
    ssd->buffer_bg_pages += before - ssd->write_buffer_cnt;
    /* the pages left the buffer, but a Flush must still wait for them */
    ssd->buffer_bg_fence = MAX(ssd->buffer_bg_fence, now + lat);
    return lat;
}

/*
 * How many pages to write back once the watermark is reached. The batch is the
 * slack above it, so a buffer set to start writing back at 90% full moves 10%
 * of its pages each time it gets there, and the fill level oscillates in that
 * band instead of tracking the watermark exactly. Writing back in batches is
 * most of what makes a buffer worth modelling: pages that leave together can be
 * spread over channels and LUNs, which one-in-one-out eviction cannot do.
 */
void ssd_buffer_limits(struct ssd *ssd, int *watermark, int *batch)
{
    int size = ssd->sp.buffer_size;
    int wm = (int)(size * ssd->sp.buffer_thres_pcent);

    /* Even a one-page buffer can accept a page before writing it back. */
    *watermark = MAX(wm, 1);
    *batch = MAX(size - *watermark, 1);
}

/* Each fixed namespace starts on a page boundary. */
static uint64_t buffer_page_slba(struct ssd *ssd, NvmeNamespace *ns,
                                 uint64_t lpn)
{
    uint64_t offset = lpn * ssd_page_size(ssd) - ssd_ns_byte_base(ssd, ns);

    return offset >> ns->lbaf.lbads;
}

/*
 * events_file wb-fail: page @entry no longer holds the marked version.
 * With @req, a write of the whole page replaced it before a write-back,
 * so nothing failed: the slot records the supersession. Otherwise the
 * host deallocated it, or a cut dropped it.
 */
static void buffer_wbf_unmark(struct ssd *ssd, struct buffer_entry *entry,
                              NvmeRequest *req)
{
    NvmeNamespace *ns = ssd_lpn_ns(ssd, entry->lpn);
    uint16_t fslot = entry->wbf;

    entry->wbf = 0;
    ssd->wbf_marks--;
    femu_wbf_unmark(ssd_ctrl(ssd), fslot, req, ns->id,
                    buffer_page_slba(ssd, ns, entry->lpn));
}

/* free a buffer entry once its page no longer needs the buffer */
void ssd_buffer_remove(struct ssd *ssd, struct buffer_entry *entry)
{
    if (unlikely(entry->wbf)) {
        buffer_wbf_unmark(ssd, entry, NULL);
    }
    QTAILQ_REMOVE(&ssd->write_buffer, entry, b_entry);
    wb_index_del(ssd, entry->lpn);
    g_free(entry->undo);
    g_free(entry->lba_state);
    g_free(entry);
    ssd->write_buffer_cnt--;
    if (ssd->buffer_bg_left &&
        ssd->write_buffer_cnt <= (int)(ssd->sp.buffer_size *
                                       ssd->sp.buffer_low_pcent)) {
        ssd->buffer_bg_left = 0;
    }
}

/*
 * The caller looked up @lpn before admission. Only misses can trigger
 * write-back, which removes entries and cannot turn a miss into a hit.
 */
struct buffer_entry *ssd_buffer_accept(struct ssd *ssd, uint64_t lpn,
                                       struct buffer_entry *entry,
                                       size_t mask_words, uint64_t ready_ns)
{
    if (entry) {
        ssd->sp.write_hit_cnt++;
        entry->reused = true;
        entry->data_ready_ns = MAX(entry->data_ready_ns, ready_ns);
        if (QTAILQ_NEXT(entry, b_entry)) {
            QTAILQ_REMOVE(&ssd->write_buffer, entry, b_entry);
            QTAILQ_INSERT_TAIL(&ssd->write_buffer, entry, b_entry);
        }
        return entry;
    }

    entry = g_malloc0(sizeof(*entry) + mask_words * sizeof(*entry->written));
    entry->lpn = lpn;
    entry->data_ready_ns = ready_ns;
    if (2 * ((uint64_t)ssd->write_buffer_cnt + 1) >
        (uint64_t)ssd->wb_mask + 1) {
        wb_index_grow(ssd);
    }
    wb_index_put(ssd, entry);
    QTAILQ_INSERT_TAIL(&ssd->write_buffer, entry, b_entry);
    ssd->write_buffer_cnt++;
    if (ssd_ctrl(ssd)->bb_params.shared_data_cache) {
        rcache_reserve_write(ssd, lpn);
    }

    return entry;
}

/* the entry holding @lpn, or NULL */
struct buffer_entry *ssd_buffer_lookup(struct ssd *ssd, uint64_t lpn)
{
    return ssd->wb_hash ? ssd->wb_hash[wb_probe(ssd, lpn)] : NULL;
}

/*
 * Drop a page from the buffer without programming it. A page the host has
 * deallocated must be removed: otherwise the pending program runs later and
 * data the host discarded reappears. Returns whether the page was held.
 */
static bool ssd_buffer_discard(struct ssd *ssd, uint64_t lpn)
{
    struct buffer_entry *held = ssd_buffer_lookup(ssd, lpn);

    if (!held) {
        return false;
    }

    ssd_buffer_remove(ssd, held);
    return true;
}

/*
 * A held page may have no mapping yet. Find the entries independently
 * of the mapping walk: a short interval probes each of its pages, a long
 * one walks the buffer once, whichever touches fewer entries.
 */
void ssd_buffer_discard_range(struct ssd *ssd, uint64_t first, uint64_t last)
{
    struct buffer_entry *entry, *next;

    if (!ssd->write_buffer_cnt) {
        return;
    }
    if (last - first < (uint64_t)ssd->write_buffer_cnt) {
        for (uint64_t lpn = first; lpn <= last; lpn++) {
            ssd_buffer_discard(ssd, lpn);
        }
        return;
    }
    QTAILQ_FOREACH_SAFE(entry, &ssd->write_buffer, b_entry, next) {
        if (entry->lpn >= first && entry->lpn <= last) {
            ssd_buffer_remove(ssd, entry);
        }
    }
}

/*
 * Cost of touching the buffer rather than the media, for both a write it
 * accepts and a read it answers. Derived from the page read time the same way
 * the read cache derives its own hit latency, so the two agree on what DRAM
 * costs relative to NAND on this device.
 *
 * This is a duration, not a completion time: every latency the datapath returns
 * is added to the request's expire_time by the FTL thread.
 */
uint64_t ssd_buffer_hit_lat(struct ssd *ssd)
{
    uint64_t lat;

    /* the controller DRAM time of a page, when the user gives one */
    if (ssd->sp.dram_hit_ns) {
        return ssd->sp.dram_hit_ns;
    }
    lat = ssd->sp.pg_rd_lat ? ssd->sp.pg_rd_lat / 16 : 1000;

    /* a configured page read time under 16ns would otherwise round to free */
    return lat > 0 ? lat : 1;
}

uint64_t ssd_buffer_dram_lat(struct ssd *ssd, uint64_t lpn, uint64_t stime)
{
    uint64_t t, done, lat;

    if (likely(!ssd->dram_access)) {
        return ssd_buffer_hit_lat(ssd);
    }
    t = stime ? stime : ssd_now(ssd);
    done = ssd->dram_access(ssd->ctrl_opaque,
                            FEMU_DRAM_TAG_WB | (lpn * ssd->sp.pg_bytes),
                            ssd->sp.pg_bytes, t);
    lat = (done > t ? done - t : 0) + (uint64_t)ssd->sp.dram_hit_ns;
    return lat > 0 ? lat : 1;
}

/*
 * Release the buffer. Safe only because femu_exit() joins the FTL thread first;
 * the pages it still owes are meaningless once the volatile backing store goes.
 */
void ssd_free_write_buffer(struct ssd *ssd)
{
    struct buffer_entry *entry;

    while ((entry = QTAILQ_FIRST(&ssd->write_buffer)) != NULL) {
        QTAILQ_REMOVE(&ssd->write_buffer, entry, b_entry);
        g_free(entry->undo);
        g_free(entry->lba_state);
        g_free(entry);
    }
    ssd->write_buffer_cnt = 0;
    ssd->buffer_bg_left = 0;
    ssd->wbf_marks = 0;
    g_free(ssd->wb_hash);
    ssd->wb_hash = NULL;
    ssd->wb_mask = 0;
}

/* the bytes and LBA states of page @lpn of @ns, as they are now */
static void ssd_page_snapshot(struct ssd *ssd, NvmeNamespace *ns,
                              uint64_t lpn, uint8_t **undo, uint8_t **state)
{
    uint32_t page_size = ssd_page_size(ssd);
    uint8_t shift = ns->lbaf.lbads;
    uint64_t offset = lpn * page_size - ssd_ns_byte_base(ssd, ns);
    uint64_t slba = offset >> shift;
    uint32_t count = page_size >> shift;
    uint8_t *base = (uint8_t *)ssd_ctrl(ssd)->mbe->logical_space +
                    ns->backend_offset;

    *undo = g_memdup2(base + offset, page_size);
    *state = g_malloc(count);
    for (uint32_t i = 0; i < count; i++) {
        (*state)[i] = test_bit(slba + i, ns->util) |
                      (test_bit(slba + i, ns->uncorrectable) << 1) |
                      ((ns->sdc && test_bit(slba + i, ns->sdc)) << 2);
    }
}

/*
 * A direct (FUA or cache-off) write of page @lpn was booked. A buffered
 * copy of the page that this write replaces never reached the media, so
 * the generation keeps the bytes from before that copy, which stay the
 * last durable ones; else the page as it was before this write.
 */
static void ssd_durable_direct(struct ssd *ssd, NvmeNamespace *ns,
                               uint64_t lpn, struct buffer_entry *entry,
                               uint8_t **snap, uint8_t **snap_state)
{
    if (entry && entry->undo) {
        ssd_durable_push(ssd, ns, lpn, entry->undo, entry->lba_state,
                         ssd->last_prog_done);
        entry->undo = NULL;
        entry->lba_state = NULL;
        g_clear_pointer(snap, g_free);
        g_clear_pointer(snap_state, g_free);
        return;
    }
    ssd_durable_push(ssd, ns, lpn, *snap, *snap_state, ssd->last_prog_done);
    *snap = NULL;
    *snap_state = NULL;
}

/*
 * sdc misdirect: the bytes of [@first, @end) of this write land at the same
 * offsets of the first page after the command, in this namespace; those
 * blocks now hold data of another LBA. A namespace too small to have such
 * a page keeps the fault a lost write.
 */
static void buffer_misdirect(NvmeNamespace *ns, NvmeRequest *req,
                             uint32_t page_size, uint64_t first, uint64_t end)
{
    uint8_t shift = ns->lbaf.lbads;
    uint64_t pages = (ns->ns_blks << shift) / page_size;
    uint64_t lo = (req->slba << shift) / page_size;
    uint64_t hi = (((req->slba + req->nlb) << shift) - 1) / page_size;
    uint64_t y = (hi + 1) % MAX(pages, 1);
    uint64_t off;
    uint8_t *base = (uint8_t *)ns->ctrl->mbe->logical_space +
                    ns->backend_offset;

    if (pages <= hi - lo + 1) {
        return;
    }
    off = y * page_size + first % page_size;
    backend_lock_range(ns->ctrl->mbe, ns->backend_offset + y * page_size,
                       page_size);
    memcpy(base + off, req->write_data + first - (req->slba << shift),
           end - first);
    bitmap_set(ns->util, off >> shift, (end - first) >> shift);
    bitmap_set(ns->sdc, off >> shift, (end - first) >> shift);
    backend_unlock_range(ns->ctrl->mbe, ns->backend_offset + y * page_size,
                         page_size);
    nvme_track_dirty(ns->ctrl, ns, off >> shift, (end - first) >> shift);
}

/* Save the last durable bytes once, then apply only this write's LBAs. */
static void buffer_write_data(struct ssd *ssd, NvmeRequest *req, uint64_t lpn,
                              struct buffer_entry *entry)
{
    NvmeNamespace *ns = req->ns;
    uint32_t page_size = ssd_page_size(ssd);
    uint8_t idx = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t shift = ns->id_ns.lbaf[idx].lbads;
    uint64_t page_start = lpn * page_size - ssd_ns_byte_base(ssd, ns);
    uint64_t first = MAX(page_start, req->slba << shift);
    uint64_t end = MIN(page_start + page_size,
                       (req->slba + req->nlb) << shift);
    uint8_t *base = (uint8_t *)ssd_ctrl(ssd)->mbe->logical_space +
                    ns->backend_offset;
    uint64_t flip_lba = 0;
    int fault;

    if (!req->write_data) {
        return;
    }
    /* a read on another poller sees the page before or after, never part */
    backend_lock_range(ssd_ctrl(ssd)->mbe, ns->backend_offset + page_start,
                       page_size);
    if (entry) {
        uint32_t count = page_size >> shift;
        uint64_t slba = page_start >> shift;

        if (!entry->undo) {
            entry->undo = g_memdup2(base + page_start, page_size);
            entry->lba_state = g_malloc(count);
            for (uint32_t i = 0; i < count; i++) {
                entry->lba_state[i] = test_bit(slba + i, ns->util) |
                    (test_bit(slba + i, ns->uncorrectable) << 1) |
                    ((ns->sdc && test_bit(slba + i, ns->sdc)) << 2);
            }
        }
    }
    fault = femu_sdc_fault(ns, req, first >> shift, end >> shift, &flip_lba);
    if (fault != FEMU_SDC_LOST && fault != FEMU_SDC_MISDIRECT) {
        memcpy(base + first, req->write_data + first - (req->slba << shift),
               end - first);
    }
    nvme_mark_written(ns, first >> shift, (end - first) >> shift);
    if (fault == FEMU_SDC_FLIP) {
        base[flip_lba << shift] ^= 1;
        set_bit(flip_lba, ns->sdc);
    } else if (fault) {
        /* the old bytes stay: an older version than the host wrote */
        bitmap_set(ns->sdc, first >> shift, (end - first) >> shift);
    }
    backend_unlock_range(ssd_ctrl(ssd)->mbe, ns->backend_offset + page_start,
                         page_size);
    nvme_track_dirty(ns->ctrl, ns, first >> shift, (end - first) >> shift);
    if (fault == FEMU_SDC_MISDIRECT) {
        buffer_misdirect(ns, req, page_size, first, end);
    }
}

/*
 * events_file wb-fail: a write-back met the marked page @entry. It fails
 * as a program that never ran: the page gets back the bytes and block
 * states of its undo image, which the media still holds, and leaves the
 * buffer. A block whose buffered version that loses is a lost block:
 * mode=unc makes it read as an error, mode=old leaves the old data. A
 * block no buffered write changed keeps its data.
 */
static void buffer_wbf_fail(struct ssd *ssd, struct buffer_entry *entry)
{
    NvmeNamespace *ns = ssd_lpn_ns(ssd, entry->lpn);
    uint8_t shift = ns->lbaf.lbads;
    uint32_t lbas = ssd_page_size(ssd) >> shift;
    uint64_t slba = buffer_page_slba(ssd, ns, entry->lpn);
    uint16_t fslot = entry->wbf;
    bool unc = femu_wbf_mode(ssd_ctrl(ssd), fslot) == FEMU_FS_WB_UNC;
    g_autofree uint8_t *now = NULL;
    g_autofree uint8_t *state = NULL;
    uint64_t first = slba;
    uint64_t mask = 0;
    uint32_t lost = 0;

    entry->wbf = 0;
    ssd->wbf_marks--;
    /* the command that met it drained the buffer, whatever path it took */
    ssd_ctrl(ssd)->wbf_drained = true;
    if (entry->undo) {
        ssd_page_snapshot(ssd, ns, entry->lpn, &now, &state);
        ssd_page_restore(ssd, ns, entry->lpn, entry->undo, entry->lba_state);
        for (uint32_t i = 0; i < lbas; i++) {
            if (!femu_wb_lba_lost(now, entry->undo, state, entry->lba_state,
                                  i, 1u << shift)) {
                continue;
            }
            if (!lost++) {
                first = slba + i;
            }
            if (i < 64) {
                mask |= 1ull << i;
            }
            if (unc) {
                nvme_mark_uncorrectable(ns, slba + i, 1);
            }
        }
    }
    /* a version a lie called durable is gone, as at a cut */
    if (entry->lie && entry->undo) {
        ssd_ctrl(ssd)->fault_lie_lost++;
    }
    /* the failure takes the reference the mark held */
    femu_wbf_fail(ssd_ctrl(ssd), fslot, ns, slba, lbas, mask, lost, first);
    ssd_buffer_remove(ssd, entry);
}

/*
 * events_file wb-fail, as a Write puts page @entry in the buffer. A write
 * of the whole page replaces a marked version, which then never fails;
 * a partial write leaves the failed bytes in the page and keeps the
 * mark. A Write that a wb-fail line selected marks each page it buffers,
 * so a write-back in this same command meets the mark too.
 */
static void buffer_wbf_mark(struct ssd *ssd, NvmeRequest *req,
                            struct buffer_entry *entry)
{
    NvmeNamespace *ns = req->ns;
    uint8_t shift = ns->lbaf.lbads;
    uint32_t page_size = ssd_page_size(ssd);
    uint64_t start = entry->lpn * page_size - ssd_ns_byte_base(ssd, ns);

    if (entry->wbf && (req->slba << shift) <= start &&
        ((req->slba + req->nlb) << shift) >= start + page_size) {
        buffer_wbf_unmark(ssd, entry, req);
    }
    if (!req->fs_wbf) {
        return;
    }
    /* a page carries one mark: the older one keeps it */
    if (entry->wbf) {
        femu_wbf_mark(ssd_ctrl(ssd), req->fs_wbf, false);
        return;
    }
    entry->wbf = req->fs_wbf;
    ssd->wbf_marks++;
    femu_wbf_mark(ssd_ctrl(ssd), req->fs_wbf, true);
}

/* The caller is the FTL thread or an admin handler with processing paused. */
uint16_t bbssd_drain_namespace(NvmeNamespace *ns, uint64_t stime, int64_t *lat)
{
    int64_t elapsed;

    if (!ns->ctrl->power_loss || !ns->ssd) {
        return NVME_SUCCESS;
    }
    elapsed = ssd_buffer_destage(ns->ssd, 0, stime);
    if (unlikely(ns->ssd->sp.prog_oneshot)) {
        uint64_t os_lat = ssd_oneshot_seal_all(ns->ssd, stime);

        elapsed = MAX(elapsed, (int64_t)os_lat);
    }
    if (lat) {
        *lat = MAX(*lat, elapsed);
    }
    /* wb-fail: no success after a loss, and Write Fault wins */
    if (unlikely(ns->ctrl->wbf) && femu_wbf_pending(ns->ctrl, ns->id)) {
        return NVME_WRITE_FAULT;
    }
    return ns->ssd->write_buffer_cnt ? NVME_CAP_EXCEEDED | NVME_DNR :
                                      NVME_SUCCESS;
}

/*
 * Admin callers hold both pollers and the FTL thread paused. Every
 * namespace is written back, also after one fails; the first failure is
 * the result.
 */
uint16_t bbssd_flush_all(FemuCtrl *n)
{
    uint64_t now = femu_dev_now(n);
    uint16_t status = NVME_SUCCESS;

    for (uint32_t i = 0; i < n->namespace_limit; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        /*
         * A KV namespace has an ssd for timing, but no buffer or lines. A
         * shared namespace has the buffer of the controller that made it.
         */
        if (ns->allocated && ns->ssd && (NS_BBSSD(ns) || NS_CSD(ns))) {
            uint32_t nsh = ns->nr_ssd_shards > 1 ? ns->nr_ssd_shards : 1;

            for (uint32_t sh = 0; sh < nsh; sh++) {
                struct ssd *ssd = ns->nr_ssd_shards > 1 ? ns->ssd_shards[sh]
                                                        : ns->ssd;
                uint64_t lat;

                if (!ssd || (!ssd->sp.buffer_size && !ssd->sp.prog_oneshot)) {
                    continue;
                }
                lat = ssd_buffer_destage(ssd, 0, now);
                if (unlikely(ssd->sp.prog_oneshot)) {
                    lat = MAX(lat, ssd_oneshot_seal_all(ssd, now));
                }
                /* no command waits for these programs; a later Flush does */
                ssd->buffer_bg_fence = MAX(ssd->buffer_bg_fence, now + lat);
                if (ssd->write_buffer_cnt && !status) {
                    status = NVME_CAP_EXCEEDED | NVME_DNR;
                }
            }
        }
    }
    /* wb-fail: no success after a loss, and Write Fault wins */
    if (unlikely(n->wbf) && femu_wbf_pending(n, 0)) {
        status = NVME_WRITE_FAULT;
    }
    return status;
}

/* events_file power-loss: one buffered page at a cut, in buffer order */
typedef struct CutPage {
    uint64_t lpn;
    NvmeNamespace *ns;
    uint8_t *keep;              /* one byte a block, 1 to write it back */
    uint32_t kept;              /* blocks kept by the draws */
    bool lie;
    bool marked;                /* wb-fail: its write-back fails */
} CutPage;

/* roll back the blocks of @entry that @keep does not keep */
static void cut_restore_blocks(struct ssd *ssd, NvmeNamespace *ns,
                               const struct buffer_entry *entry,
                               const uint8_t *keep)
{
    uint32_t page_size = ssd_page_size(ssd);
    uint8_t shift = ns->lbaf.lbads;
    uint64_t offset = entry->lpn * page_size - ssd_ns_byte_base(ssd, ns);
    uint64_t slba = offset >> shift;
    uint8_t *base = (uint8_t *)ssd_ctrl(ssd)->mbe->logical_space +
                    ns->backend_offset;
    const uint8_t *state = entry->lba_state;
    uint64_t added = 0;
    uint64_t gone = 0;

    backend_lock_range(ssd_ctrl(ssd)->mbe, ns->backend_offset + offset,
                       page_size);
    for (uint32_t i = 0; i < page_size >> shift; i++) {
        if (keep[i]) {
            continue;
        }
        memcpy(base + offset + ((uint64_t)i << shift),
               entry->undo + ((uint64_t)i << shift), 1u << shift);
        if (state[i] & 1) {
            set_bit(slba + i, ns->util);
        } else {
            clear_bit(slba + i, ns->util);
        }
        femu_lsi_restore(ns, slba + i, state[i] & 2, &added, &gone);
        if (ns->sdc && (state[i] & 4)) {
            set_bit(slba + i, ns->sdc);
        } else if (ns->sdc) {
            clear_bit(slba + i, ns->sdc);
        }
    }
    femu_lsi_changed(ns, added, gone);
    backend_unlock_range(ssd_ctrl(ssd)->mbe, ns->backend_offset + offset,
                         page_size);
    rcache_invalidate(ssd, entry->lpn);
}

/*
 * events_file power-loss keep=: before the rollback, write back the
 * pages and blocks the draws keep. The draws run in buffer order. A page
 * with a block kept goes to the head of the buffer, its other blocks
 * rolled back first, and one write-back takes the kept pages in order:
 *
 *   buffer   p0 K   p1 R   p2 K        write-back   p0 p2   (head)
 *   then     the rollback below meets p1 and what found no room
 *
 * A marked kept page fails its write-back as at a PLP destage, and a page
 * that finds no room stays for the rollback: both count as rolled back.
 * Returns true when a page lost a block here.
 */
static bool bbssd_cut_keep(struct ssd *ssd, struct FemuFsCut *cut)
{
    g_autofree CutPage *pg = NULL;
    g_autofree struct buffer_entry **kept = NULL;
    struct buffer_entry *entry;
    uint32_t nr = 0;
    uint32_t nk = 0;
    bool lost = false;

    QTAILQ_FOREACH(entry, &ssd->write_buffer, b_entry) {
        nr += entry->undo != NULL;
    }
    pg = g_new0(CutPage, nr);
    kept = g_new0(struct buffer_entry *, nr);
    nr = 0;
    QTAILQ_FOREACH(entry, &ssd->write_buffer, b_entry) {
        CutPage *p;
        uint32_t lbas;

        /* a page with no undo image loses nothing at a cut */
        if (!entry->undo) {
            continue;
        }
        p = &pg[nr++];
        p->lpn = entry->lpn;
        p->ns = ssd_lpn_ns(ssd, entry->lpn);
        p->lie = entry->lie;
        p->marked = entry->wbf != 0;
        lbas = ssd_page_size(ssd) >> p->ns->lbaf.lbads;
        p->keep = g_malloc(lbas);
        p->kept = femu_fs_cut_draw(cut, p->keep, lbas);
        if (!p->kept) {
            continue;
        }
        if (p->kept < lbas) {
            cut_restore_blocks(ssd, p->ns, entry, p->keep);
        }
        kept[nk++] = entry;
    }
    for (uint32_t i = nk; i-- > 0;) {
        QTAILQ_REMOVE(&ssd->write_buffer, kept[i], b_entry);
        QTAILQ_INSERT_HEAD(&ssd->write_buffer, kept[i], b_entry);
    }
    if (nk) {
        buffer_destage(ssd, nk, femu_dev_now(ssd_ctrl(ssd)), false, false);
    }
    /* a kept page has left the buffer, unless its write-back failed */
    for (uint32_t i = 0; i < nr; i++) {
        CutPage *p = &pg[i];
        uint32_t lbas = ssd_page_size(ssd) >> p->ns->lbaf.lbads;
        bool done = p->kept && !p->marked &&
                    !ssd_buffer_lookup(ssd, p->lpn);

        /*
         * A torn page lost blocks of an acknowledged version. A page that
         * did not leave is rolled back below, and a failed one was: each
         * of those counts its own lie.
         */
        if (done && p->kept < lbas && p->lie) {
            ssd_ctrl(ssd)->fault_lie_lost++;
        }
        lost |= !done || p->kept < lbas;
        femu_fs_cut_page(cut, p->ns->id,
                         buffer_page_slba(ssd, p->ns, p->lpn),
                         done ? p->keep : NULL, lbas, p->lie);
        g_free(p->keep);
    }
    return lost;
}

/*
 * Called with the controller stopped; old mappings still name durable pages.
 * With @cut, its keep= writes back part of the buffer first, and @cut
 * gets the evidence.
 * Returns true when the cut dropped a buffered page.
 */
bool bbssd_power_loss(NvmeNamespace *ns, struct FemuFsCut *cut)
{
    bool lost = false;
    struct ssd *ssd = ns->ssd;
    struct buffer_entry *entry;
    uint32_t page_size = ssd_page_size(ssd);
    uint8_t idx = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t shift = ns->id_ns.lbaf[idx].lbads;
    uint8_t *base = (uint8_t *)ssd_ctrl(ssd)->mbe->logical_space +
                    ns->backend_offset;

    /* OCP SMART-21 resets on a power cycle */
    qatomic_set(&ssd->unaligned_writes, 0);
    /* the buffer is the ssd's: the first namespace that has it takes all */
    if (unlikely(cut) && ssd->write_buffer_cnt) {
        lost |= bbssd_cut_keep(ssd, cut);
    }
    QTAILQ_FOREACH(entry, &ssd->write_buffer, b_entry) {
        uint64_t offset = entry->lpn * page_size - ssd_ns_byte_base(ssd, ns);
        uint64_t slba = offset >> shift;
        uint64_t added = 0;
        uint64_t gone = 0;

        if (!entry->undo) {
            continue;
        }
        lost = true;
        /* an acknowledged version that a lie kept volatile is gone */
        if (entry->lie) {
            ssd_ctrl(ssd)->fault_lie_lost++;
        }
        backend_mark_dirty(ssd_ctrl(ssd)->mbe, ns->backend_offset + offset,
                           page_size);
        memcpy(base + offset, entry->undo, page_size);
        for (uint32_t i = 0; i < page_size >> shift; i++) {
            if (entry->lba_state[i] & 1) {
                set_bit(slba + i, ns->util);
            } else {
                clear_bit(slba + i, ns->util);
            }
            femu_lsi_restore(ns, slba + i, entry->lba_state[i] & 2, &added,
                             &gone);
            if (ns->sdc && (entry->lba_state[i] & 4)) {
                set_bit(slba + i, ns->sdc);
            } else if (ns->sdc) {
                clear_bit(slba + i, ns->sdc);
            }
        }
        femu_lsi_changed(ns, added, gone);
        rcache_invalidate(ssd, entry->lpn);
    }
    /* durable_at_done: programs that had not ended give their pages back */
    if (ssd_durable_on(ssd) && ssd_ns(ssd) == ns &&
        ssd_durable_cut(ssd, ssd_ctrl(ssd)->durable_cut)) {
        lost = true;
        /* the evidence names buffered pages only: it is not whole */
        if (cut) {
            cut->partial = true;
        }
    }
    /* two-pass program staging: coarse pages without a fine pass are lost */
    if (ssd->sp.prog_pass2_ns && ssd->pass2_staged_live) {
        ssd->pass2_cut_corrupted += ssd->pass2_staged_live;
        ssd->pass2_staged_live = 0;
        ssd->pass2_earliest_done_ns = 0;
        lost = true;
    }
    /* one-shot staging/latches: unconfirmed wordline pages are lost on cut */
    if (ssd->sp.prog_oneshot && ssd->prog_open_slots &&
        ssd_oneshot_power_loss(ssd)) {
        lost = true;
        if (cut) {
            cut->partial = true;
        }
    }
    while ((entry = QTAILQ_FIRST(&ssd->write_buffer))) {
        ssd_buffer_remove(ssd, entry);
    }
    return lost;
}

/*
 * awupf_lbas: a write of at most N blocks keeps the before-image of each
 * page it changes (see ssd_write()).
 */
static bool ssd_write_snap_all(struct ssd *ssd, NvmeRequest *req,
                               uint32_t nlb)
{
    return ssd_ctrl(ssd)->awupf_lbas && req->write_data &&
           nlb <= ssd_ctrl(ssd)->awupf_lbas;
}

/* such a write over more than one page is one transaction off the buffer */
static bool ssd_write_txn(struct ssd *ssd, NvmeRequest *req, uint32_t nlb,
                          uint64_t start_lpn, uint64_t end_lpn)
{
    return ssd_write_snap_all(ssd, req, nlb) && start_lpn != end_lpn;
}

/* the facts of a lie in this FTL step, before the FUA pages count */
static void ssd_lie_facts(NvmeNamespace *ns, uint8_t act, bool failed,
                          FemuFsLie *s)
{
    *s = (FemuFsLie) {
        .act = act,
        .failed = failed,
        .plp = femu_plp_ok(ns->ctrl),
        .buffer = ssd_buffer_enabled(ns->ssd),
    };
    /* a Flush exposes what the buffer holds; empty, it claims nothing */
    if (act == FEMU_FS_ACT_FLUSH_LIE) {
        s->pages = ns->ssd->write_buffer_cnt;
    }
}

/**
 * bbssd_flush_lie - whether a Flush that flush-lie selected skips its destage
 * @ns: the namespace of the Flush, which passed its checks
 *
 * The FTL thread asks before the destage; bbssd_lie_apply() asks the
 * same in the same step, so the two agree.
 */
bool bbssd_flush_lie(NvmeNamespace *ns)
{
    FemuFsLie s;

    ssd_lie_facts(ns, FEMU_FS_ACT_FLUSH_LIE, false, &s);
    return femu_fs_lie_why(&s) == FEMU_FS_WHY_NONE;
}

/**
 * bbssd_lie_apply - mark the pages a lie left volatile
 * @ns: the namespace of the command, or NULL
 * @req: the command, which the FTL has run
 * @act: FEMU_FS_ACT_FLUSH_LIE or FEMU_FS_ACT_FUA_LIE
 * @slba: the first block of a FUA Write, as the command line saw it
 * @nlb: its blocks
 * @pages: the buffered pages that took the lie mark
 *
 * A lying Flush skipped its destage, so every page in the buffer is one
 * the host now counts as durable. A lying FUA Write took the buffered
 * path, so each of its pages still in the buffer is such a page. A page
 * that a write-back in the command programmed is durable and stays
 * unmarked. With no such page the lie has no effect, reason durable.
 *
 * Returns FEMU_FS_WHY_NONE when the lie had its effect, else the reason.
 */
uint8_t bbssd_lie_apply(NvmeNamespace *ns, NvmeRequest *req, uint8_t act,
                        uint64_t slba, uint32_t nlb, uint32_t *pages)
{
    struct buffer_entry *entry;
    struct ssd *ssd;
    FemuFsLie s;
    uint64_t start_lpn;
    uint64_t end_lpn;
    uint8_t why;

    *pages = 0;
    if (!ns || !ns->ssd) {
        return FEMU_FS_WHY_CMD_FAILED;
    }
    ssd = ns->ssd;
    ssd_lie_facts(ns, act, req->status != NVME_SUCCESS, &s);
    if (act == FEMU_FS_ACT_FUA_LIE && !s.failed && !s.plp && s.buffer) {
        ssd_lpn_range(ssd, req, slba, nlb, &start_lpn, &end_lpn);
        s.atomic = ssd_write_txn(ssd, req, nlb, start_lpn, end_lpn);
        for (uint64_t lpn = start_lpn; !s.atomic && lpn <= end_lpn; lpn++) {
            entry = ssd_buffer_lookup(ssd, lpn);
            if (entry) {
                entry->lie = true;
                s.pages++;
            }
        }
    }
    why = femu_fs_lie_why(&s);
    if (why != FEMU_FS_WHY_NONE) {
        return why;
    }
    if (act == FEMU_FS_ACT_FLUSH_LIE) {
        QTAILQ_FOREACH(entry, &ssd->write_buffer, b_entry) {
            entry->lie = true;
        }
    }
    *pages = s.pages;
    return why;
}

/**
 * bbssd_wbf_facts - what the FTL did with a Write that wb-fail selected
 * @ns: the namespace of the Write, or NULL
 * @req: the Write, which the FTL has run
 * @slba: its first block, as the command line saw it
 * @nlb: its blocks
 * @atomic: set when the Write was one awupf transaction off the buffer
 *
 * Returns whether the write buffer took writes.
 */
bool bbssd_wbf_facts(NvmeNamespace *ns, NvmeRequest *req, uint64_t slba,
                     uint32_t nlb, bool *atomic)
{
    uint64_t start_lpn;
    uint64_t end_lpn;

    *atomic = false;
    if (!ns || !ns->ssd) {
        return false;
    }
    ssd_lpn_range(ns->ssd, req, slba, nlb, &start_lpn, &end_lpn);
    *atomic = ssd_write_txn(ns->ssd, req, nlb, start_lpn, end_lpn);
    return ssd_buffer_enabled(ns->ssd);
}

/*
 * Queue the line holding a page that has just been read for a rewrite if
 * read stress or retention age calls for one.
 */
void ssd_read_check_wear(struct ssd *ssd, struct ppa *ppa, uint64_t stime)
{
    struct ssdparams *spp = &ssd->sp;
    struct nand_block *blk = get_blk(ssd, ppa);

    /*
     * A block that is only part programmed takes read stress worse than a
     * full one, so firmware refreshes it at a lower read count. Checked
     * first: it is the lower limit. It also takes over a request already
     * queued for the same line, which only a refresh for this reason may
     * take out of a write pointer.
     */
    if (spp->pd_open_read_limit &&
        (!ssd->read_reclaim_line ||
         ssd->read_reclaim_line == get_line(ssd, ppa)) &&
        blk->wp > 0 && blk->wp < spp->pgs_per_blk &&
        blk->read_cnt >= (uint64_t)spp->pd_open_read_limit) {
        ssd->read_reclaim_line = get_line(ssd, ppa);
        ssd->reclaim_why = RECLAIM_OPEN;
    }

    /*
     * Enough reads against this block to be worth refreshing the line it
     * belongs to. Only note it here -- the rewrite happens on a write,
     * where relocation already costs something, rather than stalling this
     * read behind a whole line of it. One line is queued at a time, which
     * is the rate limit.
     */
    if (spp->read_reclaim_limit && !ssd->read_reclaim_line &&
        blk->read_cnt >= (uint64_t)spp->read_reclaim_limit) {
        ssd->read_reclaim_line = get_line(ssd, ppa);
        ssd->reclaim_why = RECLAIM_READS;
    }

    /*
     * Charge leaks out of a cell whether or not anything reads it, so data
     * that has merely sat programmed long enough is refreshed as well. A
     * line's close_time is when it was filled; one still being written has
     * none yet and cannot be old. Queued here and rewritten on a write for
     * the same reason as read stress: that is where relocation belongs.
     */
    if (spp->retention_limit_sec && !ssd->read_reclaim_line) {
        struct line *aged = get_line(ssd, ppa);
        uint64_t limit = (uint64_t)spp->retention_limit_sec *
                         NANOSECONDS_PER_SECOND;

        if (ssd_data_age_ns(ssd, aged->close_time, stime) >= limit) {
            ssd->read_reclaim_line = aged;
            ssd->reclaim_why = RECLAIM_AGE;
        }
    }
}

/*
 * Multi-plane commands. NAND can program or read the same page of one block
 * on several planes of a LUN with one command: the per-plane command,
 * address and data phases still take turns on the channel, but the array
 * work runs once on all the planes. Placement is unchanged; pages are held
 * per LUN until they stop forming such a group, then charged together.
 */
/* FDP shares this read path but keeps its own timing, so it is left alone */
static inline bool ssd_mp_reads(struct ssd *ssd)
{
    return ssd->sp.mp_read && !ssd->fdp_enabled;
}

static bool ssd_mp_fits(struct ssd_mp_batch *b, struct ppa *ppa,
                        uint64_t stime)
{
    struct ppa *first = &b->ppa[0];

    /* Each batch belongs to one LUN, so channel and LUN already match. */
    QEMU_BUILD_BUG_ON((1 << PL_BITS) > 32);
    return b->stime == stime && first->g.blk == ppa->g.blk &&
           first->g.pg == ppa->g.pg && !(b->planes & (1U << ppa->g.pl));
}

/* charge a LUN's held pages as one command and empty the batch */
static uint64_t ssd_mp_charge(struct ssd *ssd, struct ssd_mp_batch *b,
                              int cmd)
{
    struct nand_cmd ncmd = { 0 };
    uint64_t lat;
    int i;

    if (!b->n) {
        return 0;
    }
    ncmd.type = USER_IO;
    ncmd.cmd = cmd;
    ncmd.stime = b->stime;
    lat = ssd_advance_status_multiplane(ssd, b->ppa, b->n, &ncmd) +
          (b->stime - b->base);
    if (cmd == NAND_READ) {
        for (i = 0; i < b->n; i++) {
            ssd_read_check_wear(ssd, &b->ppa[i], b->stime);
        }
    }
    b->n = 0;
    b->planes = 0;
    return lat;
}

/*
 * Hold one page for a multi-plane command that starts at @stime, for a
 * request that started at @base; returns what any charge cost from @base.
 */
static uint64_t ssd_mp_add(struct ssd *ssd, struct ppa *ppa, uint64_t stime,
                           uint64_t base, int cmd)
{
    struct nand_lun *lun = get_lun(ssd, ppa);
    struct ssd_mp_batch *b = cmd == NAND_READ ? &lun->mp_rd : &lun->mp_prog;
    uint64_t lat = 0;

    if (b->n && !ssd_mp_fits(b, ppa, stime)) {
        lat = ssd_mp_charge(ssd, b, cmd);
    }
    if (!b->n) {
        set_bit(ppa->g.ch, ssd->mp_channels[cmd]);
        set_bit(ppa->g.lun, ssd->ch[ppa->g.ch].mp_luns[cmd]);
        b->stime = stime;
        b->base = base;
    }
    b->planes |= 1U << ppa->g.pl;
    b->ppa[b->n++] = *ppa;
    if (b->n == ssd->sp.pls_per_lun) {
        clear_bit(ppa->g.lun, ssd->ch[ppa->g.ch].mp_luns[cmd]);
        lat = MAX(lat, ssd_mp_charge(ssd, b, cmd));
    }
    return lat;
}

/* charge every held page of one kind; returns the longest latency */
static uint64_t ssd_mp_flush(struct ssd *ssd, int cmd);

/**
 * ssd_mp_drain_programs - charge every held multi-plane program now
 * @ssd: the FTL
 *
 * For a pSLC fold, which reads and erases pool pages: a page whose program
 * is still held would be read before it is written. Returns the latency
 * from the start of the request that holds them; 0 without mp_program.
 */
uint64_t ssd_mp_drain_programs(struct ssd *ssd)
{
    return ssd_mp_flush(ssd, NAND_WRITE);
}

static uint64_t ssd_mp_flush_channel(struct ssd *ssd, int ch, int cmd)
{
    struct ssd_channel *c = &ssd->ch[ch];
    unsigned long *pending = c->mp_luns[cmd];
    uint64_t lat = 0;

    for (int i = 0; i < BITS_TO_LONGS(ssd->sp.luns_per_ch); i++) {
        unsigned long bits = pending[i];

        pending[i] = 0;
        while (bits) {
            struct nand_lun *l = &c->lun[i * BITS_PER_LONG + ctzl(bits)];

            bits &= bits - 1;
            lat = MAX(lat, ssd_mp_charge(ssd, cmd == NAND_READ ?
                                         &l->mp_rd : &l->mp_prog, cmd));
        }
    }
    return lat;
}

static uint64_t ssd_mp_flush(struct ssd *ssd, int cmd)
{
    struct ssdparams *spp = &ssd->sp;
    unsigned long *channels = ssd->mp_channels[cmd];
    uint64_t lat = 0;

    if (!(cmd == NAND_READ ? ssd_mp_reads(ssd) : spp->mp_program)) {
        return 0;
    }
    /*
     * Keep channel then LUN order: changing it changes bus contention.
     * A full batch clears its LUN immediately. Leave the channel marked
     * until here so the add path need not check for other pending LUNs.
     */
    for (int i = 0; i < BITS_TO_LONGS(spp->nchs); i++) {
        unsigned long bits = channels[i];

        channels[i] = 0;
        while (bits) {
            int ch = i * BITS_PER_LONG + ctzl(bits);

            bits &= bits - 1;
            lat = MAX(lat, ssd_mp_flush_channel(ssd, ch, cmd));
        }
    }
    return lat;
}

/*
 * What the translation of @lpn adds to an access that starts at @stime, as
 * a duration when the mapping cache is active. With translation pages on flash
 * the CMT accesses their physical locations. FDP and hybrid modes charge
 * placeholder pages.
 */
/*
 * io_causes: the parts of a translation that took @T beyond the DRAM
 * lookup. The waits of the TP read it booked keep their owners; the rest
 * (the TP read itself, the wait for its earlier read or program, a TP read
 * in flight) is the map part.
 */
static void ssd_map_parts(struct ssd *ssd, uint64_t T)
{
    uint64_t w = 0;

    memset(&ssd->wc_map, 0, sizeof(ssd->wc_map));
    if (ssd->wc_tp_set) {
        ssd->wc_map = ssd->wc_tp;
        for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
            w += ssd->wc_tp.ns[c];
        }
    }
    ssd->wc_map.ns[FEMU_WAIT_MAP] += T > w ? T - w : 0;
}

/*
 * The same, and with io_causes the parts in wc_map (none for a DRAM-only
 * lookup).
 */
static uint64_t ssd_map_lat(struct ssd *ssd, uint64_t lpn, uint64_t stime,
                            bool is_write)
{
    /* the controller DRAM access of the lookup itself (l2p_dram_ns) */
    uint64_t dram = ssd->sp.l2p_dram_ns;
    uint64_t t;
    uint64_t T;

    if (ssd->wc_on) {
        memset(&ssd->wc_map, 0, sizeof(ssd->wc_map));
    }
    if (!ssd->cmt.capacity) {
        return dram;
    }
    /* the whole table in the host's memory (HMB): one PCIe round trip */
    if (ssd_ctrl(ssd) && qatomic_read(&ssd_ctrl(ssd)->hmb_active)) {
        if (ssd->wc_on) {
            ssd->wc_map.ns[FEMU_WAIT_MAP] = ssd_ctrl(ssd)->hmb_ns;
        }
        return dram + ssd_ctrl(ssd)->hmb_ns;
    }
    if (!ssd->tp_on) {
        return dram + cmt_touch(ssd, lpn, stime, is_write);
    }
    t = stime ? stime : ssd_now(ssd);
    ssd->wc_tp_set = false;
    T = cmt_access(ssd, lpn, t, is_write) - t;
    if (ssd->wc_on) {
        ssd_map_parts(ssd, T);
    }
    return dram + T;
}

/*
 * Translate and program @lpn for a host write or a write-back that starts
 * at @stime. Placement waits for the translation only when it depends on
 * the old mapping (hot/cold separation, with translation pages on flash);
 * otherwise the two run in parallel and the later one ends the page.
 */
static uint64_t ssd_program_lpn(struct ssd *ssd, uint64_t lpn, uint64_t stime,
                                uint64_t base, int stream, bool *placed);

static uint64_t ssd_map_and_program(struct ssd *ssd, uint64_t lpn,
                                    uint64_t stime, int stream, bool *placed);
static uint64_t ssd_gc_until_clear(struct ssd *ssd);

/*
 * One merge of a log-block mapping, as one collection pass. With
 * fw_gc_page_ns the copies return 0 and the pass returns its latest copy
 * program end, if that is later than its switch merge erases.
 */
static uint64_t ssd_map_reclaim(struct ssd *ssd)
{
    bool opened = ssd_gc_pass_begin(ssd);
    uint64_t p0 = ssd->sp.fw_gc_page_ns ? gc_clock(ssd) : 0;
    uint64_t lat;

    ssd->merge_end = 0;
    lat = ssd->mapping->reclaim(ssd, 1);
    if (ssd->sp.fw_gc_page_ns && ssd->merge_end) {
        lat = MAX(lat, gc_fw_merge_lat(ssd->merge_end, p0));
    }
    ssd_gc_pass_end(ssd, opened);
    return lat;
}

/*
 * An indirection unit of iu_pages pages (QLC drives map 16 KiB or more):
 * a write that covers only part of a unit reads the unit's other mapped
 * pages and programs them again with it. The reads go first; the programs
 * of the kept pages start when they end. Returns the latency, 0 when the
 * write covers whole units.
 */
static uint64_t ssd_iu_rmw(struct ssd *ssd, uint64_t start_lpn,
                           uint64_t end_lpn, uint64_t stime, int stream)
{
    uint64_t iu = ssd->sp.iu_pages;
    uint64_t first = start_lpn / iu * iu;
    uint64_t last = MIN((end_lpn / iu + 1) * iu, (uint64_t)ssd->sp.tt_pgs) - 1;
    uint64_t rd = 0;
    uint64_t maxlat = 0;

    for (int pass = 0; pass < 2; pass++) {
        for (uint64_t lpn = first; lpn <= last; lpn++) {
            struct ppa ppa;

            if (lpn >= start_lpn && lpn <= end_lpn) {
                continue;
            }
            ppa = get_maptbl_ent(ssd, lpn);
            if (!mapped_ppa(&ppa) || !valid_ppa(ssd, &ppa)) {
                continue;
            }
            if (pass == 0) {
                struct nand_cmd r = {
                    .type = GC_IO, .cmd = NAND_READ, .stime = stime,
                };

                rd = MAX(rd, ssd_advance_status(ssd, &ppa, &r));
            } else {
                if (ssd_host_out_of_lines(ssd)) {
                    break;
                }
                bool placed;

                maxlat = MAX(maxlat, ssd_gc_until_clear(ssd));
                maxlat = MAX(maxlat, rd + ssd_map_and_program(ssd, lpn,
                                                              stime + rd,
                                                              stream, &placed));
                /* an unplaced page keeps its old mapping, which still reads */
                if (!placed) {
                    break;
                }
                ssd->iu_rmw_pages++;
            }
        }
    }
    return maxlat;
}

static uint64_t ssd_map_and_program(struct ssd *ssd, uint64_t lpn,
                                    uint64_t stime, int stream, bool *placed)
{
    uint64_t map = ssd_map_lat(ssd, lpn, stime, true);
    uint64_t t = stime ? stime : ssd_now(ssd);
    /* the program helpers overwrite wc_map with their own lookups */
    FemuWaitParts mp;

    if (unlikely(ssd->wc_on)) {
        mp = ssd->wc_map;
    }

    /* a translation program is not the data page: @placed is the program's */
    if (ssd->tp_on && ssd->sp.hot_cold_sep && map) {
        uint64_t p = ssd_program_lpn(ssd, lpn, t + map, t, stream, placed);

        /* serial: the program waits for the translation */
        if (unlikely(ssd->wc_on)) {
            for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
                ssd->wc_last.ns[c] += mp.ns[c];
            }
        }
        return p;
    }
    {
        uint64_t p = ssd_program_lpn(ssd, lpn, stime, stime, stream, placed);

        /* parallel: the later one ends the page; the lookup wins a tie */
        if (unlikely(ssd->wc_on) && p <= map) {
            ssd->wc_last = mp;
        }
        return MAX(map, p);
    }
}

/*
 * Program one logical page: choose placement through the mapping scheme,
 * commit it, and charge the media. Shared by the ordinary write path and by
 * the eviction of a buffered page, so both cost the same. The program starts
 * at @stime, which is later than the request start @base when placement had
 * to wait for the translation; the latency counts from @base.
 */
static uint64_t ssd_program_lpn(struct ssd *ssd, uint64_t lpn, uint64_t stime,
                                uint64_t base, int stream, bool *placed)
{
    struct map_write_plan plan;
    struct nand_cmd swr = { 0 };
    struct ppa ppa;
    uint64_t lat;
    uint64_t more;
    bool pslc = false;
    FemuWaitParts mine;

    /* io_causes: a page that finds no place has no media wait */
    if (unlikely(ssd->wc_on)) {
        memset(&mine, 0, sizeof(mine));
        memset(&ssd->wc_last, 0, sizeof(ssd->wc_last));
    }

    /* log the overwrite before commit_write invalidates the old mapping */
    if (exp_lpn_watched(lpn)) {
        struct ppa old = ssd->mapping->translate(ssd, lpn);
        if (mapped_ppa(&old))
            EXP_LOG("[INVALIDATE:overwrite] lpn=%lu old " PPA_FMT "\n",
                    lpn, PPA_ARG(&old));
    }

    /*
     * x-place-fail: qtest makes this page find no place, before any change;
     * x-place-skip lets that many placements pass first.
     */
    if (unlikely(ssd_ctrl(ssd) &&
                 qatomic_read(&ssd_ctrl(ssd)->test_place_skip))) {
        uint32_t *skip = &ssd_ctrl(ssd)->test_place_skip;
        uint32_t v = qatomic_read(skip);

        /* a qom-set to 0 in between takes none */
        while (v && qatomic_cmpxchg(skip, v, v - 1) != v) {
            v = qatomic_read(skip);
        }
    } else if (unlikely(ssd_ctrl(ssd) &&
                        qatomic_read(&ssd_ctrl(ssd)->test_place_fail))) {
        uint32_t *left = &ssd_ctrl(ssd)->test_place_fail;
        uint32_t v = qatomic_read(left);

        /* take one count; a qom-set to 0 in between takes none */
        while (v && qatomic_cmpxchg(left, v, v - 1) != v) {
            v = qatomic_read(left);
        }
        if (v) {
            *placed = false;
            return stime > base ? stime - base : 0;
        }
    }

    /* mapping scheme picks placement (page/dftl: data class, no reclaim) */
    plan = ssd->mapping->prepare_write(ssd, lpn, USER_IO);
    if (unlikely(ssd->policy_plugin != NULL) &&
        ssd->policy_plugin->desc->classify_write) {
        FemuWriteHint hint = {
            .lpn = lpn,
            .slba = lpn * (uint64_t)ssd->sp.secs_per_pg,
            .nlb = (uint32_t)ssd->sp.secs_per_pg,
            .nsid = 1,
            .stream_id = stream >= 0 ? (uint16_t)stream : 0,
            .io_type = USER_IO,
            .now_ns = stime,
            .is_overwrite = ssd_lpn_mapped(ssd, lpn),
        };
        int pcls = femu_plugin_classify_write(ssd->policy_plugin, &hint);

        if (pcls == FEMU_PLUGIN_CLASS_HOT && ssd->sp.hot_cold_sep) {
            plan.target_class = FEMU_MAP_CLASS_HOT;
        } else if (pcls == FEMU_PLUGIN_CLASS_GC && ssd->sp.gc_frontier) {
            plan.target_class = FEMU_MAP_CLASS_GC;
        } else if (pcls == FEMU_PLUGIN_CLASS_DATA) {
            plan.target_class = FEMU_MAP_CLASS_DATA;
        }
    }

    /* the page content changes: drop any stale read-cache entry for it */
    rcache_invalidate(ssd, lpn);

    /* allocate from the class the scheme asked for and commit the mapping */
    if (stream >= 0) {
        /* Sub-SWS writes share their FTL page and line with its other LBAs. */
        ppa = ssd_stream_page(ssd, stream,
                              ssd_ctrl(ssd)->stream_slots[stream].tag);
    } else if (unlikely(ssd->tier) &&
               ftl_tier_host_page(ssd, &ppa, &stime, &base)) {
        /* a pSLC tier page, taken before the mapping changes */
        pslc = true;
    } else {
        ppa = get_new_page_class(ssd, plan.target_class);
        /* a through fold can take the dense page the caller secured */
        if (unlikely(ssd->tier) && !mapped_ppa(&ppa)) {
            if (ssd_out_of_lines(ssd)) {
                ftl_tier_place_failed(ssd);
                *placed = false;
                return MAX(stime > base ? stime - base : 0,
                           ftl_tier_take_drain(ssd));
            }
            ppa = get_new_page_class(ssd, plan.target_class);
        }
    }
    ssd->mapping->commit_write(ssd, lpn, &ppa);
    /*
     * Placed: the mapping names a new page and its program is booked. A
     * program held for a multi-plane batch counts; the caller's
     * ssd_mp_flush() charges it.
     */
    *placed = true;

    mark_page_valid(ssd, &ppa);
    if (unlikely(ssd->tier)) {
        ftl_tier_sample(ssd);
    }
    ssd->nand_write_pages++; /* write amplification: a user page programmed */
    if (unlikely(ssd->nr_ns_slices)) {
        ssd_ns_ctr_of(ssd, lpn)->nand_write_pages++;
    }
    /* only log + track pages that carry the marker string */
    if (femu_dbg_lpn_has_secret(ssd, lpn)) {
        exp_watch_lpn_add(lpn);
        exp_watch_blk[ppa.g.blk] = 1;
        EXP_LOG("[WRITE] lpn=%lu -> " PPA_FMT " (secret)\n",
                lpn, PPA_ARG(&ppa));
    }

    /* need to advance the write pointer here */
    if (stream >= 0) {
        ssd_stream_advance(ssd, stream);
    } else if (pslc) {
        ftl_tier_advance(ssd);
    } else {
        ssd_advance_write_pointer_class(ssd, plan.target_class);
    }

    if (ssd->sp.mp_program) {
        lat = ssd_mp_add(ssd, &ppa, stime, base, NAND_WRITE);
        if (unlikely(ssd->wc_on)) {
            memset(&mine, 0, sizeof(mine));
        }
    } else {
        swr.type = USER_IO;
        swr.cmd = NAND_WRITE;
        swr.stime = stime;
        lat = ssd_advance_status(ssd, &ppa, &swr) + (stime - base);
        if (unlikely(ssd->wc_on)) {
            mine = ssd->wc_last;
        }
    }
    /* held programs a fold for this page charged belong to this request */
    if (unlikely(ssd->tier)) {
        wc_max(ssd, &lat, &mine, ftl_tier_take_drain(ssd), NULL);
    }
    /* A full logical log cannot accept another program in this command. */
    if (ssd->mapping->reclaim_per_page &&
        ssd->mapping->needs_reclaim(ssd)) {
        /* the merge reads pages this command may still hold */
        more = ssd_mp_flush(ssd, NAND_WRITE);
        wc_max(ssd, &lat, &mine, more, NULL);
        more = ssd_map_reclaim(ssd);
        /* io_causes: the command does this collection itself, all gc */
        {
            FemuWaitParts gc = { .ns[FEMU_WAIT_GC] = more };

            wc_max(ssd, &lat, &mine, more, &gc);
        }
    }
    /* paced collection copies its share after the host page has its slot */
    if (ssd->sp.gc_pace) {
        ssd_pace_program(ssd);
    }
    if (ssd->wc_on) {
        ssd->wc_last = mine;
    }
    return lat;
}

/*
 * Force collection while free lines sit at the watermark, or until it stalls.
 * Held programs are charged first, since they were issued before the
 * collection. Returns what that charge cost.
 */
static uint64_t ssd_gc_until_clear(struct ssd *ssd)
{
    uint64_t lat = 0;
    bool opened;

    if (should_gc_high(ssd)) {
        lat = ssd_mp_flush(ssd, NAND_WRITE);
    }
    /* one clock for the loop: host time between victims adds nothing */
    opened = ssd_gc_pass_begin(ssd);
    while (should_gc_high(ssd)) {
        if (do_gc(ssd, true) == -1) {
            break;
        }
        ssd->gc_stall_passes++;
    }
    ssd_gc_pass_end(ssd, opened);
    return lat;
}

/*
 * Write buffered pages back to the media. This is the one place a buffered page
 * becomes a programmed one, and it owns everything that owning a host write
 * entails: GC backpressure, the mapping translation cost, the program itself,
 * and the mapping scheme's own reclaim. The direct write path charges the same
 * things, so a page costs the same whether it was buffered or not -- only when
 * it is charged differs.
 *
 * budget caps how many pages one call may program, or is 0 for "all of them".
 * The returned latency is charged to whichever event forced the progress: a
 * host write that found the buffer full, a flush, or teardown of the cache.
 */
static uint64_t buffer_destage(struct ssd *ssd, int budget, uint64_t stime,
                               bool bg, bool allow_reuse)
{
    struct buffer_entry *victim;
    uint64_t maxlat = 0, curlat;
    uint64_t book;
    uint64_t wait;
    bool protect;
    bool placed;
    int done = 0;
    uint64_t media0 = unlikely(ssd->tier) ? ssd_media_last_end(ssd) : 0;

    /* under FDP each page goes to the unit of its own placement handle */
    if (ssd->fdp_enabled) {
        return fdp_buffer_destage(ssd, budget, stime);
    }
    /* wb-fail: the command of this FTL step drains the buffer */
    if (unlikely(ssd_ctrl(ssd)->wbf)) {
        ssd_ctrl(ssd)->wbf_drained = true;
    }

    while (budget <= 0 || done < budget) {
        /* no line left: nothing can be placed */
        if (ssd_out_of_lines(ssd)) {
            break;
        }
        /*
         * An idle write-back with the pSLC tier stays bounded: it runs no
         * forced GC and no fold. If the next page needs one, it stops and
         * leaves the fold to upkeep, or the GC to a later write.
         */
        if (bg && unlikely(ssd->tier)) {
            enum ftl_tier_place where;

            if (should_gc_high(ssd)) {
                break;
            }
            where = ftl_tier_place_query(ssd, stime);
            if (where == FTL_TIER_PLACE_FOLD) {
                ftl_tier_bg_deferred(ssd);
                break;
            }
            if (where == FTL_TIER_PLACE_WAIT) {
                break;
            }
        }

        /*
         * Free space is consumed as pages are programmed, not as they are
         * accepted, so a long write-back has to keep checking rather than rely
         * on the single check the host write already made.
         */
        curlat = ssd_gc_until_clear(ssd);
        maxlat = (curlat > maxlat) ? curlat : maxlat;
        /* the collection above can consume the last line, so ask again */
        if (ssd_out_of_lines(ssd)) {
            break;
        }

        victim = QTAILQ_FIRST(&ssd->write_buffer);
        if (!victim) {
            break;
        }
        /* Keep hot pages available for coalescing. Full flushes stay FIFO. */
        if (allow_reuse && budget > 0 &&
            ssd_ctrl(ssd)->bb_params.buffer_reuse) {
            for (int i = 0; i < 16 && victim->reused &&
                 QTAILQ_NEXT(victim, b_entry); i++) {
                victim->reused = false;
                QTAILQ_REMOVE(&ssd->write_buffer, victim, b_entry);
                QTAILQ_INSERT_TAIL(&ssd->write_buffer, victim, b_entry);
                victim = QTAILQ_FIRST(&ssd->write_buffer);
            }
        }
        /* events_file wb-fail: the program of a marked page fails */
        if (unlikely(victim->wbf)) {
            buffer_wbf_fail(ssd, victim);
            done++;
            continue;
        }

        if (ssd_is_coarse_iu(ssd) && !ssd_durable_on(ssd)) {
            uint32_t iu_pgs = (uint32_t)ssd->sp.iu_pages;
            uint32_t iu_sh = (uint32_t)ctz32(iu_pgs);
            uint64_t liu = victim->lpn >> iu_sh;
            uint64_t base_lpn = liu << iu_sh;
            struct buffer_entry *sibs[64];
            uint64_t dirty_mask = 0;
            uint64_t iu_book = stime;
            uint32_t nsibs = 0;

            for (uint32_t s = 0; s < iu_pgs; s++) {
                struct buffer_entry *e = ssd_buffer_lookup(ssd, base_lpn + s);

                if (e && !e->wbf) {
                    sibs[nsibs++] = e;
                    dirty_mask |= (1ULL << s);
                    iu_book = MAX(iu_book, e->data_ready_ns);
                }
            }
            curlat = (iu_book - stime) +
                     ssd_coarse_program_iu(ssd, liu, dirty_mask, iu_book,
                                           &placed);
            maxlat = (curlat > maxlat) ? curlat : maxlat;
            if (!placed) {
                break;
            }
            for (uint32_t i = 0; i < nsibs; i++) {
                ssd_buffer_remove(ssd, sibs[i]);
                done++;
            }
            continue;
        }

        /*
         * durable_at_done: no program without room for its generation,
         * and none before a journal slot is free.
         */
        protect = ssd_durable_on(ssd) && victim->undo;
        book = MAX(stime, victim->data_ready_ns);
        wait = book - stime;
        if (protect) {
            if (!ssd_durable_room(ssd)) {
                break;
            }
            wait += ssd_durable_start(ssd, book, &book);
        }

        if (ssd_is_coarse_iu(ssd)) {
            uint32_t iu_sh = (uint32_t)ctz32((uint32_t)ssd->sp.iu_pages);
            uint64_t liu = victim->lpn >> iu_sh;
            uint32_t sub = (uint32_t)(victim->lpn &
                                      ((uint32_t)ssd->sp.iu_pages - 1));

            curlat = wait + ssd_coarse_program_iu(ssd, liu, 1ULL << sub, book,
                                                  &placed);
        } else {
            /* with dftl, the translation goes with the program */
            curlat = wait + ssd_map_and_program(ssd, victim->lpn, book, -1,
                                                &placed);
        }
        maxlat = (curlat > maxlat) ? curlat : maxlat;
        /*
         * The entry leaves only once its page is placed. One with nowhere
         * to go keeps its place at the head and the write-back stops.
         */
        if (!placed) {
            break;
        }
        /* its bytes before the buffered write stay until the program ends */
        if (protect) {
            ssd_durable_slot_used(ssd, ssd->last_prog_done);
            ssd_durable_push(ssd, ssd_lpn_ns(ssd, victim->lpn), victim->lpn,
                             victim->undo, victim->lba_state,
                             ssd->last_prog_done);
            victim->undo = NULL;
            victim->lba_state = NULL;
        }
        ssd_buffer_remove(ssd, victim);
        done++;
    }
    curlat = ssd_mp_flush(ssd, NAND_WRITE);
    maxlat = (curlat > maxlat) ? curlat : maxlat;
    /* pe_suspend: a read can move these programs until a Flush seals them */
    if (done) {
        ssd->buffer_unsealed = true;
    }

    /*
     * Schemes without per-page reclaim get one merge per batch: for a
     * log-block scheme that is a merge, and its NAND cost is charged inside
     * reclaim(). page and dftl have no reclaim and skip this.
     */
    if (done && !ssd->mapping->reclaim_per_page &&
        ssd->mapping->needs_reclaim && ssd->mapping->reclaim &&
        ssd->mapping->needs_reclaim(ssd)) {
        curlat = ssd_map_reclaim(ssd);
        maxlat = (curlat > maxlat) ? curlat : maxlat;
    }

    if (unlikely(ssd->tier)) {
        uint64_t end = ssd_media_last_end(ssd);

        ftl_tier_destaged(ssd, MAX(end, (stime ? stime : ssd_now(ssd)) +
                                        maxlat), done > 0 || end > media0);
    }
    return maxlat;
}

uint64_t ssd_buffer_destage(struct ssd *ssd, int budget, uint64_t stime)
{
    return buffer_destage(ssd, budget, stime, false, budget > 0);
}

/**
 * ssd_buffer_flush_seal - make the write-back programs stay where they are
 * @ssd: the device
 * @stime: start time of the Flush
 *
 * With pe_suspend, a read suspends a program on its LUN, and the program
 * then ends after its booked end. A Flush that waited for the booked end
 * would complete before its data is on the media. So the Flush waits for
 * the live end of the work on each LUN and seals the LUN there: no read
 * moves that work again (ssd_media_seal()).
 *
 *   booked  [prog 1][prog 2]           Flush waits until F
 *   a read before the Flush moved prog 1:
 *   live    [p][rd][prog 1 ][prog 2]|  seal at the live end: F moves here
 *   a read after the Flush, before F:   it starts at the seal
 *
 * All LUNs get a seal: a write-back also books collection, translation
 * pages and parity on other LUNs. Returns how long the Flush waits: 0 with
 * pe_suspend off, and 0 when the sealed work ended before @stime.
 */
uint64_t ssd_buffer_flush_seal(struct ssd *ssd, uint64_t stime)
{
    struct ssdparams *spp = &ssd->sp;
    struct ppa ppa = { .ppa = 0 };
    uint64_t end = 0;
    int ch;
    int lun;

    if (!spp->pe_suspend) {
        return 0;
    }
    if (ssd->buffer_unsealed) {
        for (ch = 0; ch < spp->nchs; ch++) {
            for (lun = 0; lun < spp->luns_per_ch; lun++) {
                ppa.g.ch = ch;
                ppa.g.lun = lun;
                end = MAX(end, ssd_media_seal(ssd, &ppa));
            }
        }
        ssd->buffer_flush_fence = MAX(ssd->buffer_flush_fence, end);
        ssd->buffer_unsealed = false;
        ssd->flush_seals++;
    }
    return ssd->buffer_flush_fence > stime ?
           ssd->buffer_flush_fence - stime : 0;
}

/**
 * ssd_flush_report - the Flush state under pe_suspend, for tests
 * @ssd: the device
 *
 * Four numbers in model time: the Flushes that sealed the LUNs, when the
 * newest Flush completes, when the newest program or erase ends, and the
 * reads that a seal made wait. All 0 with pe_suspend off. After a Flush,
 * with no write-back since, the third is at most the second.
 */
char *ssd_flush_report(struct ssd *ssd)
{
    return g_strdup_printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64,
                           ssd->flush_seals, ssd->flush_done,
                           nand_media_pe_end(&ssd->media),
                           ssd->media.seal_waits);
}

/*
 * Charge the media reads of one command that onfi_cache_read held back:
 * the pages of each LUN, in LPN order, as one read cache sequence. Their
 * counts and wear checks already ran in LPN order.
 */
static uint64_t ssd_read_seq_charge(struct ssd *ssd, const NandLoc *pend,
                                    uint32_t n, uint64_t stime)
{
    g_autofree NandLoc *grp = g_new(NandLoc, n);
    g_autofree bool *done = g_new0(bool, n);
    uint64_t lat, maxlat = 0;
    uint32_t i, j, k;

    for (i = 0; i < n; i++) {
        if (done[i]) {
            continue;
        }
        for (k = 0, j = i; j < n; j++) {
            if (!done[j] && pend[j].ch == pend[i].ch &&
                pend[j].lun == pend[i].lun) {
                grp[k++] = pend[j];
                done[j] = true;
            }
        }
        lat = ssd_advance_status_seq(ssd, grp, k, stime);
        maxlat = MAX(maxlat, lat);
    }
    return maxlat;
}

uint64_t ssd_read(struct ssd *ssd, NvmeRequest *req)
{
    struct ssdparams *spp = &ssd->sp;
    struct ppa ppa;
    uint64_t start_lpn, end_lpn;
    uint64_t lpn;
    uint64_t sublat, maxlat = 0;
    /*
     * The request start the media latencies count from. A start of 0 means
     * now; only a translation that delays the page needs that time at once.
     */
    uint64_t base = req->stime || !ssd->tp_on ? req->stime :
                    ssd_now(ssd);
    uint64_t map, dstart, wait;
    g_autofree NandLoc *pend = NULL;
    uint32_t npend = 0;
    uint64_t seq_stime = 0;
    /* an offline die with no parity has lost its pages (OCP event 0016h) */
    int lost_die = ssd_parity_on(spp) ? -1 : ssd_offline_die(ssd);
    bool lost = false;
    bool failed;
    FemuWaitParts best;

    if (unlikely(ssd->wc_on)) {
        memset(&best, 0, sizeof(best));
    }

    /* the Read Recovery Level bounds host Read commands only */
    ssd->rber_failed = false;
    ssd->rrl_read = req->cmd.opcode == NVME_CMD_READ;

    ssd_lpn_range(ssd, req, req->slba, req->nlb, &start_lpn, &end_lpn);

    if (end_lpn >= spp->tt_pgs) {
        ftl_err("read past device geometry: end_lpn=%" PRIu64 " tt_pgs=%"
                PRId64 "\n",
                end_lpn, ssd->sp.tt_pgs);
        req->status = NVME_LBA_RANGE | NVME_DNR;
        return 0;
    }

    /* normal IO read path */
    ssd->sp.read_cnt += end_lpn - start_lpn + 1;
    if (spp->onfi_cache_read) {
        pend = g_new(NandLoc, end_lpn - start_lpn + 1);
        /* as ssd_advance_status(): no start time means now */
        seq_stime = req->stime ? req->stime :
                    ssd_now(ssd);
    }
    for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
        /*
         * A page the write buffer is still holding is served from there: it
         * costs a DRAM access and does not reach the media. The buffer is
         * checked even when it has stopped accepting writes, since it can still
         * be holding pages that have not been written back yet.
         */
        if (ssd->write_buffer_cnt && ssd_buffer_lookup(ssd, lpn)) {
            sublat = ssd_buffer_dram_lat(ssd, lpn, base);
            wc_max(ssd, &maxlat, &best, sublat, NULL);
            ssd->sp.read_hit_cnt++;
            continue;
        }

        /* dump the FEMU_DUMP_LPN page on every read (config read once at init) */
        if (exp_dump_lpn_set && lpn == exp_dump_lpn)
            femu_dbg_dump_lpn(ssd, lpn);

        /*
         * dftl: the translation of the page. With translation pages on
         * flash the media read of the page waits for it; under FDP the
         * placeholder cost runs in parallel, as it always has.
         */
        map = ssd_map_lat(ssd, lpn, base, false);
        /* a translation alone can end the page: unmapped, or a cache hit */
        wc_max(ssd, &maxlat, &best, map, &ssd->wc_map);
        /* the media read follows the DRAM lookup (l2p_dram_ns, default 0) */
        dstart = base + (ssd->tp_on ? map : ssd->sp.l2p_dram_ns);
        wait = ssd->tp_on ? map : ssd->sp.l2p_dram_ns;

        ppa = ssd->mapping->translate(ssd, lpn);
        if ((!mapped_ppa(&ppa) || !valid_ppa(ssd, &ppa)) &&
            unlikely(ssd->inline_compress_mode || ssd->inline_dedup)) {
            if (ssd->dedup_owner && lpn < (uint64_t)spp->tt_pgs &&
                ssd->dedup_owner[lpn]) {
                ppa = ssd->mapping->translate(ssd, ssd->dedup_owner[lpn] - 1);
            } else if (ssd->comp_ext && lpn < (uint64_t)spp->tt_pgs &&
                       ssd->comp_ext[lpn].packed) {
                if (mapped_ppa(&ssd->comp_ext[lpn].ppa) &&
                    valid_ppa(ssd, &ssd->comp_ext[lpn].ppa)) {
                    ppa = ssd->comp_ext[lpn].ppa;
                } else if (mapped_ppa(&ssd->comp_last_ppa) &&
                           valid_ppa(ssd, &ssd->comp_last_ppa)) {
                    ppa = ssd->comp_last_ppa;
                }
            }
        }
        if (!mapped_ppa(&ppa) || !valid_ppa(ssd, &ppa)) {
            continue;
        }
        if (unlikely(spp->prog_oneshot) && ssd_oneshot_staged(ssd, &ppa)) {
            ssd->oneshot_staged_reads++;
            sublat = MAX(wait, ssd_buffer_dram_lat(ssd, lpn, dstart));
            wc_max(ssd, &maxlat, &best, sublat, NULL);
            continue;
        }

        /*
         * Optional DRAM read cache: a hit returns at DRAM latency and skips the
         * NAND read (and its channel/LUN occupancy); a miss inserts the LPN and
         * falls through to the media. No-op when disabled (bit-identical default).
         */
        sublat = rcache_touch(ssd, lpn, dstart);
        if (sublat) {
            wc_max(ssd, &maxlat, &best, sublat, NULL);
            continue;
        }
        /*
         * A page on the lost die does not decode, unless the fine pass of
         * its wordline has not run and the buffer still holds it. The
         * failed read leaves nothing in the read cache.
         */
        if (unlikely(lost_die >= 0) &&
            ppa.g.ch * spp->luns_per_ch + ppa.g.lun == lost_die &&
            !(spp->prog_pass2_ns && ssd_pass2_staged(ssd, &ppa))) {
            lost = true;
            rcache_invalidate(ssd, lpn);
        }

        if (ssd_mp_reads(ssd)) {
            sublat = ssd_mp_add(ssd, &ppa, dstart, base, NAND_READ);
            wc_max(ssd, &maxlat, &best, sublat, NULL);
            continue;
        }
        /* the media times the pages of each LUN after the loop */
        if (pend) {
            pend[npend++] = ssd_read_hold(ssd, &ppa, seq_stime);
            ssd_read_check_wear(ssd, &ppa, req->stime);
            continue;
        }

        struct nand_cmd srd = { 0 };
        srd.type = USER_IO;
        srd.cmd = NAND_READ;
        srd.stime = dstart;
        /* the flag holds this page's outcome, then the command's */
        failed = ssd->rber_failed;
        ssd->rber_failed = false;
        sublat = ssd_advance_status(ssd, &ppa, &srd) + wait;
        /* with TPs on flash the data read follows the translation */
        if (ssd->wc_on && ssd->tp_on) {
            for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
                ssd->wc_last.ns[c] += ssd->wc_map.ns[c];
            }
        }
        wc_max(ssd, &maxlat, &best, sublat, &ssd->wc_last);
        /* a page that did not decode is not in the read cache either */
        if (unlikely(ssd->rber_failed)) {
            rcache_invalidate(ssd, lpn);
        }
        ssd->rber_failed |= failed;
        ssd_read_check_wear(ssd, &ppa, req->stime);
    }
    sublat = ssd_mp_flush(ssd, NAND_READ);
    wc_max(ssd, &maxlat, &best, sublat, NULL);
    if (npend) {
        sublat = ssd_read_seq_charge(ssd, pend, npend, seq_stime);
        wc_max(ssd, &maxlat, &best, sublat, NULL);
    }
    if (ssd->wc_on) {
        ssd->wc_last = best;
    }
    /*
     * The media was read and its pages did not decode.
     * bb_ftl_process_req() counts and logs it by the final status.
     */
    if (unlikely(lost)) {
        req->status = NVME_UNRECOVERED_READ | NVME_DNR;
    } else if (unlikely(ssd->rber_failed)) {
        /* no decode corrected a codeword at this Read Recovery Level */
        req->status = NVME_UNRECOVERED_READ | NVME_DNR;
    }

    return maxlat;
}

/*
 * Host pages count when the device takes them. The namespace that owns
 * @lpn takes the same count.
 */
static void ssd_host_pages(struct ssd *ssd, uint64_t lpn, uint64_t pages)
{
    ssd->host_write_pages += pages;
    ssd->plm_wr_total += pages;
    if (unlikely(ssd->nr_ns_slices)) {
        ssd_ns_ctr_of(ssd, lpn)->host_write_pages += pages;
    }
}

/* give back the @pages from @lpn that a failed command never placed */
static void ssd_host_pages_back(struct ssd *ssd, uint64_t lpn, uint64_t pages)
{
    ssd->host_write_pages -= pages;
    if (unlikely(ssd->nr_ns_slices)) {
        ssd_ns_ctr_of(ssd, lpn)->host_write_pages -= pages;
    }
}

/*
 * Under pe_suspend without working PLP, a durable direct write (FUA,
 * power_loss, a configured write buffer skipped or disabled, or VWC
 * turned off) seals its programmed LUNs so no read moves the program
 * completion into the future after the host received completion.
 */
static bool ssd_write_needs_seal(struct ssd *ssd, bool fua)
{
    if (!ssd->sp.pe_suspend || !ssd_ctrl(ssd) || femu_plp_ok(ssd_ctrl(ssd))) {
        return false;
    }
    return fua || ssd->sp.buffer_size > 0 || ssd_ctrl(ssd)->power_loss ||
           (ssd_ctrl(ssd)->vwc && !ssd_ctrl(ssd)->features.volatile_wc);
}

static uint64_t ssd_write_seal_range(struct ssd *ssd, uint64_t first,
                                     uint64_t last, bool all_luns)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t end = 0;

    if (all_luns) {
        struct ppa ppa = { .ppa = 0 };
        int ch;
        int lun;

        for (ch = 0; ch < spp->nchs; ch++) {
            for (lun = 0; lun < spp->luns_per_ch; lun++) {
                ppa.g.ch = ch;
                ppa.g.lun = lun;
                end = MAX(end, ssd_media_seal(ssd, &ppa));
            }
        }
        return end;
    }
    for (uint64_t lpn = first; lpn <= last; lpn++) {
        struct ppa ppa = ssd->mapping->translate(ssd, lpn);

        if (mapped_ppa(&ppa) && valid_ppa(ssd, &ppa)) {
            end = MAX(end, ssd_media_seal(ssd, &ppa));
        }
    }
    return end;
}

static uint64_t ssd_write_direct_coarse(struct ssd *ssd, NvmeRequest *req,
                                        uint64_t start_lpn, uint64_t end_lpn,
                                        bool snap_all, bool *wl_done,
                                        uint64_t *maxlat, FemuWaitParts *best)
{
    struct ssdparams *spp = &ssd->sp;
    uint32_t iu_pgs = (uint32_t)spp->iu_pages;
    uint32_t iu_sh = (uint32_t)ctz32(iu_pgs);
    uint64_t lpn = start_lpn;
    FemuWaitParts stall = { 0 };
    uint64_t curlat;
    bool placed;

    while (lpn <= end_lpn) {
        uint64_t liu = lpn >> iu_sh;
        uint64_t iu_base = liu << iu_sh;
        uint64_t iu_end = MIN(end_lpn, iu_base + iu_pgs - 1);
        uint64_t wmask = 0;

        curlat = ssd_gc_until_clear(ssd);
        stall.ns[FEMU_WAIT_GC] = curlat;
        wc_max(ssd, maxlat, best, curlat, &stall);
        if (ssd_host_out_of_lines(ssd)) {
            req->status = NVME_CAP_EXCEEDED | NVME_DNR;
            ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
            break;
        }
        for (uint64_t p = lpn; p <= iu_end; p++) {
            wmask |= (1ULL << (p - iu_base));
            buffer_write_data(ssd, req, p, NULL);
        }
        curlat = ssd_coarse_program_iu(ssd, liu, wmask, req->stime, &placed);
        wc_max(ssd, maxlat, best, curlat, &ssd->wc_last);
        if (!placed) {
            req->status = NVME_CAP_EXCEEDED | NVME_DNR;
            ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
            break;
        }
        if (!snap_all && ssd->write_buffer_cnt) {
            for (uint64_t p = lpn; p <= iu_end; p++) {
                struct buffer_entry *held = ssd_buffer_lookup(ssd, p);

                if (held) {
                    ssd_buffer_remove(ssd, held);
                    ssd->buffer_unsealed = true;
                }
            }
        }
        if (spp->wl_spread) {
            ssd->wl_credit = MIN(ssd->wl_credit + (iu_end - lpn + 1),
                                 4ull * spp->pgs_per_line);
            if (!*wl_done) {
                *wl_done = do_wear_level(ssd) == 0;
            }
        }
        lpn = iu_end + 1;
    }
    return lpn;
}

static bool ssd_try_comp_dedup(struct ssd *ssd, NvmeNamespace *ns,
                               uint64_t lpn, uint64_t *hash_out,
                               bool *has_hash);
static void ssd_dedup_record(struct ssd *ssd, uint64_t lpn, uint64_t h);
static void ssd_comp_ext_link(struct ssd *ssd, uint64_t lpn, struct ppa ppa,
                              uint16_t off, uint16_t clen);

uint64_t ssd_write(struct ssd *ssd, NvmeRequest *req)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t start_lpn, end_lpn;
    uint64_t lpn;
    uint64_t curlat = 0, maxlat = 0;
    const NvmeRwCmd *rw = (const NvmeRwCmd *)&req->cmd;
    /* events_file fua-lie: the write takes the buffered path */
    bool fua = (le16_to_cpu(rw->control) & NVME_RW_FUA) &&
               likely(req->fs_lie != FEMU_FS_ACT_FUA_LIE);
    int stream = ssd_ctrl(ssd)->streams && req->cmd.opcode == NVME_CMD_WRITE ?
                 nvme_streams_open(req->ns, &req->cmd) : -1;
    int r;
    bool wl_done;
    bool opened;
    uint64_t passes = ssd->gc_stall_passes;
    uint8_t *snap = NULL;
    uint8_t *snap_state = NULL;
    bool buffer_full = false;
    uint64_t book;
    uint64_t wait;
    bool placed;
    bool drain;
    bool drained = false;
    bool txn;
    bool snap_all;
    uint8_t **txn_undo = NULL;
    uint8_t **txn_state = NULL;
    FemuWaitParts best;
    FemuWaitParts buf;
    FemuWaitParts stall;

    if (unlikely(ssd->wc_on)) {
        memset(&best, 0, sizeof(best));
        memset(&buf, 0, sizeof(buf));
        memset(&stall, 0, sizeof(stall));
    }

    ssd_lpn_range(ssd, req, req->slba, req->nlb, &start_lpn, &end_lpn);
    /*
     * awupf_lbas: a write of at most N blocks over more than one page runs
     * as one transaction. It skips the buffer, where its pages could commit
     * one at a time, and keeps every page's before-image until all are
     * placed. This request is one FTL step and a cut comes only between
     * steps, so a cut finds the write all old or all new. A short write
     * inside one page may buffer, but on the direct path it keeps its
     * before-image too, so a failed placement leaves no new byte.
     */
    snap_all = ssd_write_snap_all(ssd, req, req->nlb);
    txn = ssd_write_txn(ssd, req, req->nlb, start_lpn, end_lpn);

    if (end_lpn >= spp->tt_pgs) {
        ftl_err("write past device geometry: end_lpn=%" PRIu64 " tt_pgs=%"
                PRId64 "\n",
                end_lpn, ssd->sp.tt_pgs);
        req->status = NVME_LBA_RANGE | NVME_DNR;
        return 0;
    }

    /* one clock for the loop: host time between victims adds nothing */
    opened = ssd_gc_pass_begin(ssd);
    while (should_gc_high(ssd)) {
        /* perform GC here until !should_gc(ssd) */
        r = do_gc(ssd, true);
        if (r == -1)
            break;
        ssd->gc_stall_passes++;
    }
    ssd_gc_pass_end(ssd, opened);

    /* refresh at most one read-stressed line per write */
    do_read_reclaim(ssd);
    /* and move at most one line off a failed die (rain_rebuild) */
    ssd_rain_rebuild_step(ssd);
    wl_done = do_wear_level(ssd) == 0;

    /* pages the host wrote, whether or not the buffer absorbs them */
    ssd_host_pages(ssd, start_lpn, end_lpn - start_lpn + 1);
    ssd_count_partial_pages(ssd, req, req->slba, req->nlb);
    ssd->sp.write_cnt += end_lpn - start_lpn + 1;

    /*
     * With a write buffer configured the pages are accepted into it rather than
     * programmed, and what gets programmed is whatever they push past the
     * watermark. Without one the loop below programs each page directly,
     * exactly as it always has.
     *
     * Force Unit Access is the host asking for this write to be on the media
     * before it completes, so an FUA write takes the direct path even when the
     * buffer is on. Any copy the buffer is holding is dropped on the way past,
     * below: leaving it there would program the superseded version after this
     * one.
     */
    /* Program stream writes directly even when a cache is enabled. */
    /* with working plp the buffer is as durable as FUA asks (OCP NVMe-IO-3) */
    if (ssd_buffer_enabled(ssd) && (!fua || femu_plp_ok(ssd_ctrl(ssd))) &&
        stream < 0 && !txn &&
        (!ssd_ctrl(ssd)->power_loss || req->write_data)) {
        int watermark, batch;

        ssd_buffer_limits(ssd, &watermark, &batch);
        for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
            struct buffer_entry *entry = ssd_buffer_lookup(ssd, lpn);

            /*
             * Admission control, per page rather than once per request: a
             * request larger than the buffer must not be able to push
             * occupancy past the configured size. Writing back a bounded batch
             * also bounds the latency a single command can absorb.
             */
            if (!entry && ssd->write_buffer_cnt >= watermark) {
                int before = ssd->write_buffer_cnt;

                buffer_full = true;
                curlat = buffer_destage(ssd, batch, req->stime, false, true);
                /* a write-back that sets the latency is the one cause */
                buf.ns[FEMU_WAIT_BUFFER] = curlat;
                wc_max(ssd, &maxlat, &best, curlat, &buf);
                /*
                 * The write-back could not free anything, so the buffer is at
                 * its limit and no page found a place. Accepting more here
                 * would grow it past its configured size and report success
                 * for pages that can never be programmed; the direct path
                 * tells the host instead, and so does this one.
                 */
                if (ssd->write_buffer_cnt >= before &&
                    ssd->write_buffer_cnt >= watermark) {
                    req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                    ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
                    break;
                }
            }

            entry = ssd_buffer_accept(ssd, lpn, entry, 0, req->stime);
            buffer_write_data(ssd, req, lpn, entry);
            if (unlikely(ssd->wbf_marks || req->fs_wbf)) {
                buffer_wbf_mark(ssd, req, entry);
            }
        }

        /* accepting into DRAM is not free, even though it is not a program */
        if (unlikely(ssd->dram_access != NULL) && lpn > start_lpn) {
            for (uint64_t p = start_lpn; p < lpn; p++) {
                curlat = ssd_buffer_dram_lat(ssd, p, req->stime);
                wc_max(ssd, &maxlat, &best, curlat, NULL);
            }
        } else {
            curlat = ssd_buffer_hit_lat(ssd);
            wc_max(ssd, &maxlat, &best, curlat, NULL);
        }

        ssd->buffer_full_destages += buffer_full;
        ssd_note_gc_stall(ssd, passes);
        if (ssd->wc_on) {
            ssd->wc_last = best;
        }
        return maxlat;
    }

    /*
     * Going direct while pages are still buffered: either the host disabled
     * the write cache, or this is an FUA write. Anything the buffer holds for
     * a page this request also writes must not be programmed after it, as
     * that would put the older version on the media. Each such entry goes
     * once its page is placed below; one whose page finds no place stays
     * owed. A disabled cache then writes back the rest.
     */
    drain = ssd->write_buffer_cnt && !ssd_buffer_enabled(ssd);

    /*
     * events_file wb-fail: a direct program never takes a marked page
     * silently. The page is written back first, through the same failure
     * as any write-back, so this command is the one that drained it.
     * Before the snapshots of a transaction, which must see it failed.
     */
    if (unlikely(ssd->wbf_marks)) {
        for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
            struct buffer_entry *entry = ssd_buffer_lookup(ssd, lpn);

            if (entry && entry->wbf) {
                buffer_wbf_fail(ssd, entry);
            }
        }
        drain = ssd->write_buffer_cnt && !ssd_buffer_enabled(ssd);
    }

    /* a partial indirection unit: read and rewrite the rest of it */
    if (unlikely(spp->iu_pages > 1 && !ssd_is_coarse_iu(ssd))) {
        curlat = ssd_iu_rmw(ssd, start_lpn, end_lpn, req->stime, stream);
        wc_max(ssd, &maxlat, &best, curlat, NULL);
    }

    if (snap_all) {
        txn_undo = g_new0(uint8_t *, end_lpn - start_lpn + 1);
        txn_state = g_new0(uint8_t *, end_lpn - start_lpn + 1);
        for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
            ssd_page_snapshot(ssd, req->ns, lpn, &txn_undo[lpn - start_lpn],
                              &txn_state[lpn - start_lpn]);
        }
    }
    if (ssd_is_coarse_iu(ssd) && !ssd_durable_on(ssd)) {
        lpn = ssd_write_direct_coarse(ssd, req, start_lpn, end_lpn, snap_all,
                                      &wl_done, &maxlat, &best);
    } else {
        for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
            struct ppa target = { .ppa = INVALID_PPA };
            struct buffer_entry *held;
            uint64_t dedup_h = 0;
            bool dedup_has_h = false;

            if (unlikely(ssd->inline_compress_mode || ssd->inline_dedup) &&
                !ssd_is_coarse_iu(ssd) && !ssd_durable_on(ssd) && stream < 0) {
                if (ssd_try_comp_dedup(ssd, req->ns, lpn, &dedup_h,
                                       &dedup_has_h)) {
                    continue;
                }
            }

            curlat = ssd_gc_until_clear(ssd);
            if (unlikely(ssd->wc_on)) {
                stall.ns[FEMU_WAIT_GC] = curlat;
            }
            wc_max(ssd, &maxlat, &best, curlat, &stall);

            if (stream >= 0) {
                uint64_t stag = ssd_ctrl(ssd)->stream_slots[stream].tag;

                target = ssd_stream_page(ssd, stream, stag);
            }
            if (stream >= 0 ? !mapped_ppa(&target) :
                              ssd_host_out_of_lines(ssd)) {
                req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
                break;
            }

            book = req->stime;
            wait = 0;
            if (ssd_durable_on(ssd) && req->write_data) {
                if (!ssd_durable_room(ssd)) {
                    req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                    ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
                    break;
                }
                ssd_page_snapshot(ssd, req->ns, lpn, &snap, &snap_state);
                wait = ssd_durable_start(ssd, req->stime, &book);
            }
            buffer_write_data(ssd, req, lpn, NULL);
            if (ssd_is_coarse_iu(ssd)) {
                uint32_t iu_sh = (uint32_t)ctz32((uint32_t)spp->iu_pages);
                uint64_t liu = lpn >> iu_sh;
                uint32_t sub = (uint32_t)(lpn & ((uint32_t)spp->iu_pages - 1));

                curlat = wait + ssd_coarse_program_iu(ssd, liu, 1ULL << sub,
                                                      book, &placed);
            } else {
                curlat = wait + ssd_map_and_program(ssd, lpn, book, stream,
                                                    &placed);
            }
            wc_max(ssd, &maxlat, &best, curlat, &ssd->wc_last);
            if (!placed) {
                req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
                if (snap) {
                    ssd_page_restore(ssd, req->ns, lpn, snap, snap_state);
                    g_clear_pointer(&snap, g_free);
                    g_clear_pointer(&snap_state, g_free);
                }
                break;
            }
            held = (!snap_all && ssd->write_buffer_cnt) ?
                   ssd_buffer_lookup(ssd, lpn) : NULL;
            if (snap) {
                ssd_durable_slot_used(ssd, ssd->last_prog_done);
                ssd_durable_direct(ssd, req->ns, lpn, held, &snap,
                                   &snap_state);
            }
            if (held) {
                ssd_buffer_remove(ssd, held);
                ssd->buffer_unsealed = true;
            }
            if (unlikely(ssd->inline_compress_mode || ssd->inline_dedup)) {
                if (ssd->inline_compress_mode) {
                    struct ppa cur = get_maptbl_ent(ssd, lpn);

                    ssd->comp_last_ppa = cur;
                    if (ssd->comp_ext) {
                        for (uint32_t pi = 0; pi < ssd->comp_pending_cnt;
                             pi++) {
                            uint64_t plpn = ssd->comp_pending_lpns[pi];

                            if (plpn < (uint64_t)ssd->sp.tt_pgs &&
                                ssd->comp_ext[plpn].packed) {
                                ssd_comp_ext_link(ssd, plpn, cur,
                                                  ssd->comp_ext[plpn].offset,
                                                  ssd->comp_ext[plpn].comp_len);
                            }
                        }
                        ssd->comp_pending_cnt = 0;
                    }
                }
                if (dedup_has_h) {
                    ssd_dedup_record(ssd, lpn, dedup_h);
                }
            }
            if (spp->wl_spread) {
                ssd->wl_credit = MIN(ssd->wl_credit + 1,
                                     4ull * spp->pgs_per_line);
                if (!wl_done) {
                    wl_done = do_wear_level(ssd) == 0;
                }
            }
        }
    }
    if (snap_all) {
        /*
         * A page found no room: the write fails whole, so the pages it
         * changed get their bytes and LBA states back, and buffered copies
         * stay in the buffer with their undo records intact. Once every
         * page is placed, any superseded buffered entries leave the buffer.
         */
        for (uint64_t i = 0; i <= end_lpn - start_lpn; i++) {
            if (lpn <= end_lpn) {
                if (start_lpn + i <= lpn) {
                    ssd_page_restore(ssd, req->ns, start_lpn + i,
                                     txn_undo[i], txn_state[i]);
                }
            } else if (ssd->write_buffer_cnt) {
                struct buffer_entry *held =
                    ssd_buffer_lookup(ssd, start_lpn + i);

                if (held) {
                    ssd_buffer_remove(ssd, held);
                    ssd->buffer_unsealed = true;
                }
            }
            g_free(txn_undo[i]);
            g_free(txn_state[i]);
        }
        g_free(txn_undo);
        g_free(txn_state);
    }
    curlat = ssd_mp_flush(ssd, NAND_WRITE);
    wc_max(ssd, &maxlat, &best, curlat, NULL);
    /* a disabled write cache must not keep pages back at all */
    if (drain && ssd->write_buffer_cnt) {
        int before = ssd->write_buffer_cnt;

        curlat = ssd_buffer_destage(ssd, 0, req->stime);
        drained = ssd->write_buffer_cnt < before;
        buf.ns[FEMU_WAIT_BUFFER] = curlat;
        wc_max(ssd, &maxlat, &best, curlat, &buf);
    }
    /* the write waited for collection to make room */
    ssd_note_gc_stall(ssd, passes);

    /*
     * Let schemes without per-page reclaim collect once the writes have
     * committed -- for a log-block scheme that is a merge. The NAND cost is
     * charged inside reclaim(). One reclaim per request bounds the latency a
     * single command can absorb; page and dftl have no reclaim and skip this.
     */
    if (!ssd->mapping->reclaim_per_page &&
        ssd->mapping->needs_reclaim && ssd->mapping->reclaim &&
        ssd->mapping->needs_reclaim(ssd)) {
        FemuWaitParts gc;

        curlat = ssd_map_reclaim(ssd);
        /* io_causes: as in ssd_program_lpn(), a merge is all gc */
        memset(&gc, 0, sizeof(gc));
        gc.ns[FEMU_WAIT_GC] = curlat;
        wc_max(ssd, &maxlat, &best, curlat, &gc);
    }
    if (unlikely(spp->prog_oneshot) &&
        ((fua && !femu_plp_ok(ssd_ctrl(ssd))) ||
         (ssd_ctrl(ssd)->vwc && !ssd_ctrl(ssd)->features.volatile_wc))) {
        uint64_t base = req->stime ? req->stime : ssd_now(ssd);
        uint64_t os_lat = 0;

        if (drained ||
            (ssd_ctrl(ssd)->vwc && !ssd_ctrl(ssd)->features.volatile_wc)) {
            os_lat = ssd_oneshot_seal_all(ssd, base);
        } else if (!snap_all || lpn > end_lpn) {
            if (lpn > start_lpn) {
                os_lat = ssd_oneshot_seal_range(ssd, start_lpn, lpn - 1, base);
            }
        }
        wc_max(ssd, &maxlat, &best, os_lat, NULL);
    }
    if (ssd_write_needs_seal(ssd, fua)) {
        uint64_t base = req->stime ? req->stime : ssd_now(ssd);
        uint64_t end = 0;

        if (drained) {
            end = ssd_write_seal_range(ssd, 0, 0, true);
        } else if (!snap_all || lpn > end_lpn) {
            if (unlikely(spp->iu_pages > 1)) {
                uint64_t iu = spp->iu_pages;
                uint64_t last_iu = MIN((end_lpn / iu + 1) * iu,
                                       (uint64_t)spp->tt_pgs) - 1;

                end = ssd_write_seal_range(ssd, start_lpn / iu * iu,
                                           last_iu, false);
            } else if (lpn > start_lpn) {
                end = ssd_write_seal_range(ssd, start_lpn, lpn - 1, false);
            }
        }
        if (end > base) {
            wc_max(ssd, &maxlat, &best, end - base, NULL);
        }
    }

    if (ssd->wc_on) {
        ssd->wc_last = best;
    }
    return maxlat;
}

static const uint8_t *ssd_lpn_payload_ptr(struct ssd *ssd, NvmeNamespace *ns,
                                          uint64_t lpn)
{
    FemuCtrl *n = ssd_ctrl(ssd);
    uint64_t pg = ssd_page_size(ssd);
    NvmeNamespace *pns = ssd_lpn_ns(ssd, lpn);
    uint64_t ns_base;
    uint64_t lpn_off;
    uint64_t off;

    if (!pns) {
        pns = ns;
    }
    if (!n || !n->mbe || !n->mbe->logical_space || !pns ||
        ssd->nr_shards > 1) {
        return NULL;
    }
    ns_base = ssd_ns_byte_base(ssd, pns);
    if (lpn > UINT64_MAX / pg || lpn * pg < ns_base) {
        return NULL;
    }
    lpn_off = lpn * pg - ns_base;
    off = pns->backend_offset + lpn_off;
    if (off < pns->backend_offset || off + pg > (uint64_t)n->mbe->size) {
        return NULL;
    }
    return (const uint8_t *)n->mbe->logical_space + off;
}

static uint64_t ssd_page_fnv64(const uint8_t *buf, uint32_t len)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    uint32_t i = 0;

    for (; i + 8 <= len; i += 8) {
        h ^= ldq_he_p(buf + i);
        h *= 0x100000001b3ULL;
        h ^= h >> 33;
    }
    for (; i < len; i++) {
        h ^= buf[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static uint32_t ssd_measure_lz4_bytes(struct ssd *ssd, const uint8_t *buf,
                                      uint32_t pg_bytes,
                                      uint32_t fallback_pct)
{
    uint32_t floor_b = MAX(64U, pg_bytes / 10U);

    if (!buf || pg_bytes < 8) {
        return MAX(64U, (uint32_t)(((uint64_t)pg_bytes * fallback_pct) / 100U));
    }
#ifdef HAVE_FEMU_LZ4
    {
        int dst_cap = LZ4_compressBound((int)pg_bytes);
        g_autofree char *tmp = NULL;
        char *dst = (ssd && ssd->lz4_scratch &&
                     ssd->lz4_scratch_cap >= dst_cap) ?
                    ssd->lz4_scratch : (tmp = g_try_malloc((size_t)dst_cap));

        if (dst) {
            int csz = LZ4_compress_default((const char *)buf, dst,
                                           (int)pg_bytes, dst_cap);

            if (csz > 0) {
                uint32_t out = (uint32_t)csz;

                if (out < floor_b) {
                    out = floor_b;
                }
                return MIN(out, pg_bytes);
            }
        }
    }
#endif
    {
        uint16_t htab[256];
        uint32_t out = 0;
        uint32_t i = 0;

        memset(htab, 0xff, sizeof(htab));
        while (i + 4 <= pg_bytes) {
            uint32_t v = (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8) |
                         ((uint32_t)buf[i + 2] << 16) |
                         ((uint32_t)buf[i + 3] << 24);
            uint32_t slot = (v * 2654435761U) >> 24;
            uint16_t pos = htab[slot];

            htab[slot] = (uint16_t)i;
            if (pos != 0xffffU && pos < i &&
                buf[pos] == buf[i] && buf[pos + 1] == buf[i + 1] &&
                buf[pos + 2] == buf[i + 2] && buf[pos + 3] == buf[i + 3]) {
                uint32_t ml = 4;

                while (i + ml < pg_bytes && ml < 255 &&
                       buf[pos + ml] == buf[i + ml]) {
                    ml++;
                }
                out += 3;
                i += ml;
            } else {
                out += 1;
                i++;
            }
        }
        out += pg_bytes - i;
        if (out < floor_b) {
            out = floor_b;
        }
        return MIN(out, pg_bytes);
    }
}

static void ssd_comp_ext_unlink(struct ssd *ssd, uint64_t lpn)
{
    if (!ssd->comp_ext || lpn >= (uint64_t)ssd->sp.tt_pgs ||
        !ssd->comp_ext[lpn].packed) {
        return;
    }
    if (ssd->comp_head && mapped_ppa(&ssd->comp_ext[lpn].ppa) &&
        valid_ppa(ssd, &ssd->comp_ext[lpn].ppa)) {
        uint64_t pgidx = ppa2pgidx(ssd, &ssd->comp_ext[lpn].ppa);
        uint64_t prev = ssd->comp_ext[lpn].prev_lpn;
        uint64_t next = ssd->comp_ext[lpn].next_lpn;

        if (prev != INVALID_LPN) {
            ssd->comp_ext[prev].next_lpn = next;
        } else if (ssd->comp_head[pgidx] == lpn) {
            ssd->comp_head[pgidx] = next;
        }
        if (next != INVALID_LPN) {
            ssd->comp_ext[next].prev_lpn = prev;
        }
    }
    ssd->comp_ext[lpn].packed = false;
    ssd->comp_ext[lpn].ppa.ppa = UNMAPPED_PPA;
    ssd->comp_ext[lpn].prev_lpn = INVALID_LPN;
    ssd->comp_ext[lpn].next_lpn = INVALID_LPN;
    ssd->comp_ext[lpn].offset = 0;
    ssd->comp_ext[lpn].comp_len = 0;
}

static void ssd_comp_ext_link(struct ssd *ssd, uint64_t lpn, struct ppa ppa,
                              uint16_t off, uint16_t clen)
{
    if (!ssd->comp_ext || lpn >= (uint64_t)ssd->sp.tt_pgs) {
        return;
    }
    ssd_comp_ext_unlink(ssd, lpn);
    ssd->comp_ext[lpn].packed = true;
    ssd->comp_ext[lpn].ppa = ppa;
    ssd->comp_ext[lpn].offset = off;
    ssd->comp_ext[lpn].comp_len = clen;
    ssd->comp_ext[lpn].prev_lpn = INVALID_LPN;
    ssd->comp_ext[lpn].next_lpn = INVALID_LPN;
    if (ssd->comp_head && mapped_ppa(&ppa) && valid_ppa(ssd, &ppa)) {
        uint64_t pgidx = ppa2pgidx(ssd, &ppa);
        uint64_t head = ssd->comp_head[pgidx];

        ssd->comp_ext[lpn].next_lpn = head;
        if (head != INVALID_LPN) {
            ssd->comp_ext[head].prev_lpn = lpn;
        }
        ssd->comp_head[pgidx] = lpn;
    }
}

/*
 * Promote a packed compressed extent on @old_ppa to become the physical
 * page's primary maptbl/rmap anchor before @old_lpn releases @old_ppa.
 * Returns true if ownership transferred (caller must NOT invalidate @old_ppa).
 */
static bool ssd_comp_ext_promote(struct ssd *ssd, uint64_t old_lpn,
                                 const struct ppa *old_ppa)
{
    uint64_t pgidx;
    uint64_t anchor;
    struct ppa ppa;
    struct ppa unmapped = { .ppa = UNMAPPED_PPA };

    if (!ssd->comp_ext || !ssd->comp_head || !old_ppa) {
        return false;
    }
    ppa = *old_ppa;
    if (!mapped_ppa(&ppa) || !valid_ppa(ssd, &ppa)) {
        return false;
    }
    pgidx = ppa2pgidx(ssd, &ppa);
    anchor = ssd->comp_head[pgidx];
    if (anchor == INVALID_LPN || anchor >= (uint64_t)ssd->sp.tt_pgs ||
        anchor == old_lpn) {
        return false;
    }
    ssd_comp_ext_unlink(ssd, anchor);
    set_maptbl_ent(ssd, anchor, &ppa);
    set_rmap_ent(ssd, anchor, &ppa);
    set_maptbl_ent(ssd, old_lpn, &unmapped);
    if (ssd->tp_on) {
        tp_note(ssd, anchor);
        tp_note(ssd, old_lpn);
    }
    rcache_invalidate(ssd, old_lpn);
    return true;
}

void ssd_comp_ext_relocate(struct ssd *ssd, struct ppa *old_ppa,
                           struct ppa *new_ppa)
{
    uint64_t old_idx;
    uint64_t new_idx;
    uint64_t head;
    uint64_t cur;
    uint64_t tail;
    uint64_t dst_head;

    if (likely(!ssd->inline_compress_mode || !ssd->comp_ext ||
               !ssd->comp_head)) {
        return;
    }
    if (ssd->comp_last_ppa.ppa == old_ppa->ppa) {
        ssd->comp_last_ppa = *new_ppa;
    }
    old_idx = ppa2pgidx(ssd, old_ppa);
    head = ssd->comp_head[old_idx];
    if (head == INVALID_LPN) {
        return;
    }
    new_idx = ppa2pgidx(ssd, new_ppa);
    cur = head;
    tail = head;
    while (cur != INVALID_LPN) {
        ssd->comp_ext[cur].ppa = *new_ppa;
        tail = cur;
        cur = ssd->comp_ext[cur].next_lpn;
    }
    ssd->comp_head[old_idx] = INVALID_LPN;
    dst_head = ssd->comp_head[new_idx];
    ssd->comp_ext[tail].next_lpn = dst_head;
    if (dst_head != INVALID_LPN) {
        ssd->comp_ext[dst_head].prev_lpn = tail;
    }
    ssd->comp_head[new_idx] = head;
}

/*
 * Release @lpn from inline deduplication safely:
 * - If @lpn was an alias pointing to an owner, decrement owner's refcnt.
 * - If @lpn was an owner with surviving aliases (dedup_refcnt[lpn] > 0),
 *   promote the first surviving alias to own the physical PPA before @lpn
 *   is overwritten or deallocated so aliases never lose their mapped PPA.
 * Returns true if ownership of @lpn's physical PPA was transferred to a
 * promoted alias (so caller must NOT invalidate that PPA).
 */
static bool ssd_dedup_release_lpn(struct ssd *ssd, uint64_t lpn)
{
    if (!ssd->dedup_owner || !ssd->dedup_refcnt ||
        lpn >= (uint64_t)ssd->sp.tt_pgs) {
        return false;
    }
    if (ssd->dedup_owner[lpn]) {
        uint64_t own = ssd->dedup_owner[lpn] - 1;

        if (own < (uint64_t)ssd->sp.tt_pgs && ssd->dedup_refcnt[own] > 0) {
            ssd->dedup_refcnt[own]--;
        }
        ssd->dedup_owner[lpn] = 0;
        rcache_invalidate(ssd, lpn);
        return false;
    }
    if (ssd->dedup_refcnt[lpn] > 0) {
        uint64_t new_own = UINT64_MAX;
        uint16_t rem = ssd->dedup_refcnt[lpn];
        uint16_t promoted = 0;
        struct ppa old = get_maptbl_ent(ssd, lpn);
        struct ppa unmapped = { .ppa = UNMAPPED_PPA };

        for (uint64_t cand = 0; cand < (uint64_t)ssd->sp.tt_pgs; cand++) {
            if (ssd->dedup_owner[cand] == lpn + 1) {
                if (new_own == UINT64_MAX) {
                    new_own = cand;
                    ssd->dedup_owner[cand] = 0;
                } else {
                    ssd->dedup_owner[cand] = new_own + 1;
                    promoted++;
                }
                if (--rem == 0) {
                    break;
                }
            }
        }
        ssd->dedup_refcnt[lpn] = 0;
        if (new_own != UINT64_MAX) {
            ssd->dedup_refcnt[new_own] = promoted;
            if (mapped_ppa(&old) && valid_ppa(ssd, &old)) {
                set_maptbl_ent(ssd, new_own, &old);
                set_rmap_ent(ssd, new_own, &old);
                set_maptbl_ent(ssd, lpn, &unmapped);
                if (ssd->tp_on) {
                    tp_note(ssd, new_own);
                    tp_note(ssd, lpn);
                }
                rcache_invalidate(ssd, lpn);
                if (ssd->dedup_tbl) {
                    const uint8_t *obuf = ssd_lpn_payload_ptr(ssd, NULL,
                                                              new_own);
                    bool updated = false;

                    if (obuf) {
                        uint64_t h = ssd_page_fnv64(obuf,
                                                    (uint32_t)ssd_page_size(ssd));

                        for (uint32_t p = 0; p < 4; p++) {
                            uint32_t idx = (uint32_t)((h + p) &
                                                      ssd->dedup_mask);

                            if (ssd->dedup_tbl[idx].valid &&
                                ssd->dedup_tbl[idx].owner_lpn == lpn) {
                                ssd->dedup_tbl[idx].owner_lpn = new_own;
                                updated = true;
                            }
                        }
                    }
                    if (!updated) {
                        for (uint32_t i = 0; i <= ssd->dedup_mask; i++) {
                            if (ssd->dedup_tbl[i].valid &&
                                ssd->dedup_tbl[i].owner_lpn == lpn) {
                                ssd->dedup_tbl[i].owner_lpn = new_own;
                            }
                        }
                    }
                }
                return true;
            }
        }
    }
    return false;
}

static void ssd_unmap_existing_lpn(struct ssd *ssd, uint64_t lpn)
{
    struct ppa old;

    if (lpn >= (uint64_t)ssd->sp.tt_pgs) {
        return;
    }
    if (ssd_dedup_release_lpn(ssd, lpn)) {
        return;
    }
    old = get_maptbl_ent(ssd, lpn);
    if (mapped_ppa(&old) && valid_ppa(ssd, &old)) {
        if (ssd_comp_ext_promote(ssd, lpn, &old)) {
            return;
        }
        mark_page_invalid(ssd, &old);
        set_rmap_ent(ssd, INVALID_LPN, &old);
        old.ppa = UNMAPPED_PPA;
        set_maptbl_ent(ssd, lpn, &old);
        if (ssd->tp_on) {
            tp_note(ssd, lpn);
        }
        rcache_invalidate(ssd, lpn);
    }
}

/*
 * Try inline deduplication and/or inline hardware compression packing for @lpn.
 * Returns true when the write was absorbed without allocating a new NAND page.
 */
static bool ssd_try_comp_dedup(struct ssd *ssd, NvmeNamespace *ns,
                               uint64_t lpn, uint64_t *hash_out,
                               bool *has_hash)
{
    uint32_t pg_bytes = (uint32_t)ssd_page_size(ssd);
    const uint8_t *buf = NULL;

    *has_hash = false;
    *hash_out = 0;
    if (ssd->comp_ext && lpn < (uint64_t)ssd->sp.tt_pgs) {
        ssd_comp_ext_unlink(ssd, lpn);
    }
    if (ssd->inline_dedup && ssd->dedup_tbl && ssd->dedup_owner &&
        ssd->dedup_refcnt) {
        buf = ssd_lpn_payload_ptr(ssd, ns, lpn);
        if (buf) {
            uint64_t h = ssd_page_fnv64(buf, pg_bytes);

            *hash_out = h;
            *has_hash = true;
            for (uint32_t p = 0; p < 4; p++) {
                uint32_t idx = (uint32_t)((h + p) & ssd->dedup_mask);

                if (!ssd->dedup_tbl[idx].valid) {
                    break;
                }
                if (ssd->dedup_tbl[idx].hash == h &&
                    ssd->dedup_tbl[idx].owner_lpn != lpn) {
                    uint64_t own = ssd->dedup_tbl[idx].owner_lpn;
                    struct ppa oppa = own < (uint64_t)ssd->sp.tt_pgs ?
                        get_maptbl_ent(ssd, own) :
                        (struct ppa){ .ppa = UNMAPPED_PPA };
                    const uint8_t *obuf = ssd_lpn_payload_ptr(ssd, NULL, own);

                    if (mapped_ppa(&oppa) && valid_ppa(ssd, &oppa) &&
                        ssd->dedup_refcnt[own] < UINT16_MAX &&
                        obuf && memcmp(buf, obuf, pg_bytes) == 0) {
                        ssd_unmap_existing_lpn(ssd, lpn);
                        ssd->dedup_owner[lpn] = own + 1;
                        ssd->dedup_refcnt[own]++;
                        ssd->dedup_hits++;
                        ssd->dedup_pages_saved++;
                        ssd->comp_host_pages++;
                        ssd->comp_bytes_saved += pg_bytes;
                        return true;
                    }
                }
            }
        }
        /* No dedup match: release any prior alias/owner role of @lpn. */
        ssd_dedup_release_lpn(ssd, lpn);
    }
    if (ssd->inline_compress_mode && ssd->comp_ext) {
        uint32_t cbytes;

        if (ssd->inline_compress_mode == 1) {
            cbytes = MAX(64U, (uint32_t)(((uint64_t)pg_bytes *
                                          ssd->compress_ratio_pct) / 100U));
        } else {
            if (!buf) {
                buf = ssd_lpn_payload_ptr(ssd, ns, lpn);
            }
            cbytes = ssd_measure_lz4_bytes(ssd, buf, pg_bytes,
                                           ssd->compress_ratio_pct);
        }
        ssd->comp_host_pages++;
        if (ssd->comp_accum_bytes + cbytes < pg_bytes) {
            uint16_t off = (uint16_t)ssd->comp_accum_bytes;

            ssd_unmap_existing_lpn(ssd, lpn);
            ssd->comp_accum_bytes += cbytes;
            ssd_comp_ext_link(ssd, lpn, ssd->comp_last_ppa, off,
                              (uint16_t)cbytes);
            if (ssd->comp_pending_cnt < ARRAY_SIZE(ssd->comp_pending_lpns)) {
                ssd->comp_pending_lpns[ssd->comp_pending_cnt++] = lpn;
            }
            ssd->comp_pages_saved++;
            ssd->comp_bytes_saved += (pg_bytes - cbytes);
            return true;
        }
        /* About to program @lpn directly: preserve any packed peers on its old PPA. */
        if (lpn < (uint64_t)ssd->sp.tt_pgs) {
            struct ppa old = get_maptbl_ent(ssd, lpn);

            if (mapped_ppa(&old) && valid_ppa(ssd, &old)) {
                ssd_comp_ext_promote(ssd, lpn, &old);
            }
        }
        ssd->comp_accum_bytes = (ssd->comp_accum_bytes + cbytes) - pg_bytes;
        ssd->comp_phys_pages++;
    } else if (ssd->inline_dedup) {
        ssd->comp_host_pages++;
        ssd->comp_phys_pages++;
    }
    return false;
}

static void ssd_dedup_record(struct ssd *ssd, uint64_t lpn, uint64_t h)
{
    uint32_t target = (uint32_t)(h & ssd->dedup_mask);

    if (!ssd->dedup_tbl) {
        return;
    }
    for (uint32_t p = 0; p < 4; p++) {
        uint32_t idx = (uint32_t)((h + p) & ssd->dedup_mask);

        if (!ssd->dedup_tbl[idx].valid ||
            ssd->dedup_tbl[idx].owner_lpn == lpn) {
            target = idx;
            break;
        }
    }
    ssd->dedup_tbl[target].hash = h;
    ssd->dedup_tbl[target].owner_lpn = lpn;
    ssd->dedup_tbl[target].valid = true;
}

/*
 * Deallocate the logical pages in [start_lpn, end_lpn]: drop whatever the write
 * buffer still owes for them, unmap them, and invalidate the media pages they
 * held. Shared by DSM Deallocate and by Write Zeroes with the Deallocate bit,
 * which owe the device exactly the same thing.
 */
static void ssd_deallocate_lpns(struct ssd *ssd, uint64_t start_lpn,
                                uint64_t end_lpn)
{
    uint64_t next_note = ssd->tp_on ? start_lpn : UINT64_MAX;
    uint64_t deallocated = 0;
    uint64_t lpn;

    ssd_buffer_discard_range(ssd, start_lpn, end_lpn);
    for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
        struct ppa ppa;
        uint64_t skip_to;

        if (unlikely(ssd->comp_ext && lpn < (uint64_t)ssd->sp.tt_pgs)) {
            ssd_comp_ext_unlink(ssd, lpn);
        }
        if (unlikely(ssd->dedup_owner && lpn < (uint64_t)ssd->sp.tt_pgs)) {
            if (ssd_dedup_release_lpn(ssd, lpn)) {
                continue;
            }
        }

        if (ssd_is_coarse_iu(ssd)) {
            if (ssd_coarse_leaf_empty(ssd, lpn, &skip_to)) {
                if (skip_to > end_lpn) {
                    break;
                }
                lpn = skip_to - 1;
                continue;
            }
        } else if (unlikely(ssd->map_live) &&
                   !ssd->map_live[lpn / SSD_LEAF_ENTRIES]) {
            skip_to = (lpn / SSD_LEAF_ENTRIES + 1) * SSD_LEAF_ENTRIES;
            if (skip_to > end_lpn) {
                break;
            }
            lpn = skip_to - 1;
            continue;
        }

        ppa = ssd->mapping->translate(ssd, lpn);

        if (!mapped_ppa(&ppa) || !valid_ppa(ssd, &ppa)) {
            continue;
        }

        if (exp_lpn_watched(lpn))
            EXP_LOG("[INVALIDATE:trim] lpn=%lu old " PPA_FMT "\n",
                    lpn, PPA_ARG(&ppa));

        /* A custom scheme can override the common invalidation. */
        if (ssd->mapping->trim) {
            ssd->mapping->trim(ssd, lpn);
        } else {
            if (unlikely(ssd->inline_compress_mode &&
                         ssd_comp_ext_promote(ssd, lpn, &ppa))) {
                continue;
            }
            mark_page_invalid(ssd, &ppa);
            set_rmap_ent(ssd, INVALID_LPN, &ppa);
            ppa.ppa = UNMAPPED_PPA;
            set_maptbl_ent(ssd, lpn, &ppa);
            /*
             * No CMT replacement or TP publication during this walk.
             * Count every version change above, but dirty or queue each
             * translation page only on its first changed mapping.
             */
            if (unlikely(lpn >= next_note)) {
                uint64_t per = ssd->cmt.lpn_per_tp;

                tp_note(ssd, lpn);
                next_note = lpn - lpn % per + per;
            }
        }

        /* drop any stale read-cache entry for the deallocated page */
        rcache_invalidate(ssd, lpn);

        deallocated++;
    }
    /*
     * plm: a stalled preparation counts these toward its retry. DSM and
     * Write Zeroes with DEAC come here; a Copy counts as host pages, and
     * Format and Sanitize clear the stall in bbssd_deallocate_all().
     */
    ssd->plm_trim_pages += deallocated;
}

/*
 * Pollers clear the namespace allocation bits before submitting the trim.
 * Check every LBA intersecting a boundary page, including a wide LBA that
 * straddles two pages. Never infer the state of a neighbouring namespace.
 */
static bool ssd_page_deallocated(NvmeNamespace *ns, uint64_t base,
                                 uint64_t page, uint64_t pg)
{
    uint8_t shift = ns->lbaf.lbads;
    uint64_t first, past;

    if (!ns->util || page < base) {
        return false;
    }
    first = (page - base) >> shift;
    past = ((page - base + pg - 1) >> shift) + 1;
    if (past > ns->ns_blks) {
        return false;
    }
    while (first < past) {
        unsigned int bit = first % BITS_PER_LONG;
        unsigned int count = MIN(past - first, BITS_PER_LONG - bit);
        unsigned long word = qatomic_read(&ns->util[first / BITS_PER_LONG]);

        if ((word >> bit) & BITMAP_LAST_WORD_MASK(count)) {
            return false;
        }
        first += count;
    }
    return true;
}

/*
 * A previous discard may have cleared the rest of either boundary page.
 * Inspect at most two pages and keep the interior on the bulk unmap path.
 */
static void ssd_deallocate_range(struct ssd *ssd, NvmeNamespace *ns,
                                 uint64_t slba, uint64_t nlb)
{
    uint64_t pg = (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;
    uint64_t base = ssd_ns_byte_base(ssd, ns);
    uint64_t begin = base + (slba << ns->lbaf.lbads);
    uint64_t end = begin + (nlb << ns->lbaf.lbads);
    uint64_t first = begin / pg;
    uint64_t past = end / pg;
    uint64_t total_pgs = (uint64_t)ssd->sp.tt_pgs *
                         (ssd->nr_shards > 1 ? ssd->nr_shards : 1);

    if (!nlb || past > total_pgs ||
        (past == total_pgs && end % pg)) {
        return;
    }
    /* If both edges share a page, the trailing check alone decides. */
    if (first < past && begin % pg &&
        !ssd_page_deallocated(ns, base, first * pg, pg)) {
        first++;
    }
    if (end % pg && ssd_page_deallocated(ns, base, past * pg, pg)) {
        past++;
    }
    if (first < past) {
        if (unlikely(ssd->nr_shards > 1)) {
            uint64_t lfirst = ssd_shard_local_lpn(ssd, first);
            uint64_t llast = ssd_shard_local_lpn(ssd, past - 1);

            if (llast < (uint64_t)ssd->sp.tt_pgs) {
                ssd_deallocate_lpns(ssd, lfirst, llast);
            }
        } else {
            ssd_deallocate_lpns(ssd, first, past - 1);
        }
    }
}

/*
 * Write the translation pages a deallocate changed and has no CMT slot for:
 * one read and one program per TP for the whole command, charged to it.
 * Returns that time, or 0 without translation pages on flash.
 */
static uint64_t ssd_publish_cmd(struct ssd *ssd, uint64_t stime)
{
    uint64_t t = stime ? stime : ssd_now(ssd);

    if (!ssd->tp_on || !ssd->tp_fifo_cnt) {
        return 0;
    }
    return tp_publish(ssd, t, true) - t;
}

/*
 * Write Zeroes with the Deallocate bit: the blocks become deallocated, so the
 * FTL owes the same unmap DSM Deallocate does. The I/O layer has already zeroed
 * the backing store and cleared the allocation bits; without this the mapping
 * and the write buffer would still be holding the old pages.
 */
uint64_t ssd_write_zeroes(struct ssd *ssd, NvmeRequest *req)
{
    struct ssdparams *spp = &ssd->sp;
    const NvmeRwCmd *rw = (const NvmeRwCmd *)&req->cmd;
    uint64_t start_lpn, end_lpn;

    if (!(le16_to_cpu(rw->control) & NVME_WZ_DEAC)) {
        uint64_t lpn, curlat, maxlat = 0;
        uint64_t passes = ssd->gc_stall_passes;
        bool fua = (le16_to_cpu(rw->control) & NVME_RW_FUA) &&
                   likely(req->fs_lie != FEMU_FS_ACT_FUA_LIE);
        bool wl_done;
        bool opened;
        bool placed;

        /* durable_at_done staged the zeros: they are a write's payload */
        if (req->write_data) {
            return ssd_write(ssd, req);
        }

        /*
         * Without the bit the blocks hold written zeros rather than becoming
         * deallocated: the host reads zeros back, so the device has to put
         * them somewhere. Program the range as a write would. The I/O layer
         * has already zeroed the backing store; what is owed here is the media
         * cost and the page counts, which the command used to escape entirely.
         *
         * It goes straight to the media rather than through the write buffer,
         * since the host handed over no data to hold.
         */
        ssd_lpn_range(ssd, req, le64_to_cpu(rw->slba),
                      le16_to_cpu(rw->nlb) + 1, &start_lpn, &end_lpn);
        if (end_lpn >= spp->tt_pgs) {
            return 0;
        }

        opened = ssd_gc_pass_begin(ssd);
        while (should_gc_high(ssd)) {
            if (do_gc(ssd, true) == -1) {
                break;
            }
            ssd->gc_stall_passes++;
        }
        ssd_gc_pass_end(ssd, opened);
        wl_done = do_wear_level(ssd) == 0;

        ssd_host_pages(ssd, start_lpn, end_lpn - start_lpn + 1);
        /* the pair an ordinary write bumps; these pages are programmed too */
        ssd->sp.write_cnt += end_lpn - start_lpn + 1;
        ssd_count_partial_pages(ssd, req, le64_to_cpu(rw->slba),
                                le16_to_cpu(rw->nlb) + 1);

        if (ssd_is_coarse_iu(ssd)) {
            uint32_t iu_pgs = (uint32_t)spp->iu_pages;
            uint32_t iu_sh = (uint32_t)ctz32(iu_pgs);

            lpn = start_lpn;
            while (lpn <= end_lpn) {
                uint64_t liu = lpn >> iu_sh;
                uint64_t iu_base = liu << iu_sh;
                uint64_t iu_end = MIN(end_lpn, iu_base + iu_pgs - 1);
                uint64_t wmask = 0;

                curlat = ssd_gc_until_clear(ssd);
                maxlat = (curlat > maxlat) ? curlat : maxlat;
                if (ssd_host_out_of_lines(ssd)) {
                    req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                    ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
                    break;
                }
                for (uint64_t p = lpn; p <= iu_end; p++) {
                    wmask |= (1ULL << (p - iu_base));
                }
                curlat = ssd_coarse_program_iu(ssd, liu, wmask, req->stime,
                                               &placed);
                maxlat = (curlat > maxlat) ? curlat : maxlat;
                if (!placed) {
                    req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                    ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
                    break;
                }
                for (uint64_t p = lpn; p <= iu_end; p++) {
                    if (ssd->write_buffer_cnt && ssd_buffer_discard(ssd, p)) {
                        ssd->buffer_unsealed = true;
                    }
                }
                if (spp->wl_spread) {
                    ssd->wl_credit = MIN(ssd->wl_credit + (iu_end - lpn + 1),
                                         4ull * spp->pgs_per_line);
                    if (!wl_done) {
                        wl_done = do_wear_level(ssd) == 0;
                    }
                }
                lpn = iu_end + 1;
            }
        } else {
            for (lpn = start_lpn; lpn <= end_lpn; lpn++) {
                /* per page, for the reason ssd_write() gives */
                curlat = ssd_gc_until_clear(ssd);
                maxlat = (curlat > maxlat) ? curlat : maxlat;
                if (ssd_host_out_of_lines(ssd)) {
                    req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                    ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
                    break;
                }
                /* with dftl, the translation goes with the program */
                curlat = ssd_map_and_program(ssd, lpn, req->stime, -1,
                                             &placed);
                maxlat = (curlat > maxlat) ? curlat : maxlat;
                if (!placed) {
                    req->status = NVME_CAP_EXCEEDED | NVME_DNR;
                    ssd_host_pages_back(ssd, lpn, end_lpn - lpn + 1);
                    break;
                }
                if (ssd->write_buffer_cnt && ssd_buffer_discard(ssd, lpn)) {
                    ssd->buffer_unsealed = true;
                }
                if (spp->wl_spread) {
                    ssd->wl_credit = MIN(ssd->wl_credit + 1,
                                         4ull * spp->pgs_per_line);
                    if (!wl_done) {
                        wl_done = do_wear_level(ssd) == 0;
                    }
                }
            }
        }
        curlat = ssd_mp_flush(ssd, NAND_WRITE);
        maxlat = (curlat > maxlat) ? curlat : maxlat;
        if (lpn > start_lpn && ssd_write_needs_seal(ssd, fua)) {
            uint64_t base = req->stime ? req->stime : ssd_now(ssd);
            uint64_t end = ssd_write_seal_range(ssd, start_lpn, lpn - 1,
                                                false);

            if (end > base && end - base > maxlat) {
                maxlat = end - base;
            }
        }
        ssd_note_gc_stall(ssd, passes);
        ssd_rain_rebuild_step(ssd);

        return maxlat;
    }

    ssd_deallocate_range(ssd, req->ns, le64_to_cpu(rw->slba),
                         le16_to_cpu(rw->nlb) + 1);
    return ssd_publish_cmd(ssd, req->stime);
}

/*
 * Drop the mappings of the NAND pages [slba, slba + nlb) of @ns covers in
 * full, as a TCG erase needs (nvme-opal.c). A page it covers in part keeps
 * its mapping for the other LBAs. The caller has the dataplane and the FTL
 * thread stopped.
 */
void bbssd_deallocate_lbas(NvmeNamespace *ns, uint64_t slba, uint64_t nlb)
{
    if (unlikely(ns->nr_ssd_shards > 1)) {
        uint8_t lbads = ns->lbaf.lbads;
        uint64_t stripe_lbas = (1ULL << ns->shard_stripe_shift) >> lbads;
        uint64_t cur = slba;
        uint64_t rem = nlb;

        while (rem > 0) {
            uint64_t st = cur / stripe_lbas;
            uint64_t st_end = (st + 1ULL) * stripe_lbas;
            uint64_t chunk = MIN(rem, st_end - cur);
            uint32_t sid = (uint32_t)(st & (ns->nr_ssd_shards - 1U));
            struct ssd *ssd = ns->ssd_shards[sid];
            NvmeRequest req = { .ns = ns };
            uint64_t start_lpn, end_lpn;

            if (ssd && ssd->sp.tt_pgs &&
                ssd_lpn_range_full(ssd, &req, cur, chunk,
                                   &start_lpn, &end_lpn) &&
                start_lpn < ssd->sp.tt_pgs) {
                ssd_deallocate_lpns(ssd, start_lpn,
                                    MIN(end_lpn,
                                        (uint64_t)ssd->sp.tt_pgs - 1));
            }
            cur += chunk;
            rem -= chunk;
        }
        return;
    }

    struct ssd *ssd = ns->ssd;
    NvmeRequest req = { .ns = ns };
    uint64_t start_lpn;
    uint64_t end_lpn;

    if (!ssd || !ssd->sp.tt_pgs || !nlb ||
        !ssd_lpn_range_full(ssd, &req, slba, nlb, &start_lpn, &end_lpn) ||
        start_lpn >= ssd->sp.tt_pgs) {
        return;
    }
    ssd_deallocate_lpns(ssd, start_lpn,
                        MIN(end_lpn, (uint64_t)ssd->sp.tt_pgs - 1));
}

/*
 * Drop every mapping the namespace's FTL holds, as Format erases it. The host's
 * data is gone, so the pages it occupied are invalid: left mapped, garbage
 * collection would keep relocating data nobody can read any more. The caller
 * has the dataplane and the FTL thread paused.
 */
void bbssd_deallocate_all(NvmeNamespace *ns)
{
    uint32_t nsh = ns->nr_ssd_shards > 1 ? ns->nr_ssd_shards : 1;

    for (uint32_t s = 0; s < nsh; s++) {
        struct ssd *ssd = ns->nr_ssd_shards > 1 ? ns->ssd_shards[s] : ns->ssd;

        if (!ssd || !ssd->sp.tt_pgs) {
            continue;
        }
        /* plm: every line may be free now, so the preparation tries again */
        qatomic_set(&ssd->plm_stalled, false);
        /* durable_at_done: the namespace's data is gone, and so is its history */
        if (ssd_durable_on(ssd)) {
            ssd_durable_drop_ns(ssd, ns);
        }
        if (ssd->fdp_enabled) {
            ssd_deallocate_fdp_ns(ssd, ns);
        } else if (ssd_ctrl(ssd)->shared_ftl) {
            /*
             * Only the slice of @ns goes. The other namespaces keep their
             * pages, their buffered entries and the write-back fence their
             * Flush waits for. Page mapping only: no translation page.
             */
            uint64_t pg = (uint64_t)ssd->sp.secsz * ssd->sp.secs_per_pg;
            uint64_t base = ssd_ns_byte_base(ssd, ns);
            uint64_t last = MIN(DIV_ROUND_UP(base + ns->size, pg),
                                (uint64_t)ssd->sp.tt_pgs);

            if (last > base / pg) {
                ssd_deallocate_lpns(ssd, base / pg, last - 1);
            }
        } else {
            ssd_deallocate_lpns(ssd, 0, ssd->sp.tt_pgs - 1);
            /* the translation pages go with the data, unwritten */
            tp_discard_all(ssd);
            /* the data a pending write-back held is gone: Flush owes it nothing */
            ssd->buffer_bg_fence = 0;
            ssd->buffer_unsealed = false;
            ssd->buffer_flush_fence = 0;
            ssd->comp_last_ppa.ppa = UNMAPPED_PPA;
            ssd->comp_accum_bytes = 0;
            ssd->comp_pending_cnt = 0;
            if (ssd->comp_head) {
                memset(ssd->comp_head, 0xff,
                       (size_t)ssd->sp.tt_pgs * sizeof(*ssd->comp_head));
            }
            if (ssd->dedup_tbl) {
                memset(ssd->dedup_tbl, 0,
                       ((size_t)ssd->dedup_mask + 1) * sizeof(*ssd->dedup_tbl));
            }
        }
        /* plm: log 0Ah shows the new room at once, not at the next step */
        if (ssd->plm) {
            femu_plm_publish(ssd_ctrl(ssd));
        }
    }
}

uint64_t ssd_trim(struct ssd *ssd, NvmeRequest *req)
{
    struct ssdparams *spp = &ssd->sp;
    NvmeDsmRange *ranges = req->dsm_ranges;
    uint64_t slba, nlb;
    int range_idx = 0;
    int nr_ranges = req->dsm_nr_ranges;

    if (!ranges || nr_ranges <= 0) {
        ftl_err("TRIM: Invalid ranges or count\n");
        return 0;
    }

    while (nvme_dsm_next(ranges, nr_ranges, &range_idx, &slba, &nlb)) {
        ssd_deallocate_range(ssd, req->ns, slba, nlb);
    }

    /* Free the ranges array */
    nvme_req_release_dsm(req);
    req->dsm_attributes = 0;

    /* right after a TRIM, check whether the marker still remains in the backend */
    if (exp_log_enabled)
        femu_dbg_scan_secret(ssd, "after_trim");

    /*
     * Optional modeled TRIM cost: trim_lat_ns per processed DSM range, for the
     * metadata map updates a real SSD incurs on deallocate. Default 0 keeps TRIM
     * instant, bit-identical to the prior behavior.
     */
    if (spp->trim_lat_ns > 0) {
        return MAX((uint64_t)spp->trim_lat_ns * nr_ranges,
                   ssd_publish_cmd(ssd, req->stime));
    }
    return ssd_publish_cmd(ssd, req->stime);
}
