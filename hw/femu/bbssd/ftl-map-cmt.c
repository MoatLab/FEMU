/*
 * DFTL cached mapping table (CMT): a bounded cache of whole translation pages
 * over the flat maptbl, which stays the source of truth for lookups.
 *
 * Without FDP the translation pages live on flash (ftl-map-tp.c) and
 * cmt_access() reads and writes them there. Under FDP cmt_touch() keeps the
 * timing-only model: a miss reads, and a dirty eviction programs, a
 * placeholder page on the TP's home LUN, and GC and TRIM cost nothing.
 */
#include "qemu/osdep.h"
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-cache-index.h"

static uint64_t cmt_key(const void *slots, uint32_t slot)
{
    return ((const struct cmt_slot *)slots)[slot].tp_id;
}

static inline FtlCacheIndex cmt_index(struct ssd *ssd)
{
    return (FtlCacheIndex) {
        .hash = ssd->cmt.hash,
        .size = ssd->cmt.hash_sz,
        .slots = ssd->cmt.slots,
        .key = cmt_key,
    };
}

static int32_t cmt_lookup(struct ssd *ssd, uint64_t tp)
{
    uint32_t recent = ssd->cmt.recent;
    const struct cmt_slot *v = &ssd->cmt.slots[recent];
    FtlCacheIndex idx;

    /* Adjacent LPNs and the following mapping update often share a TP. */
    if (v->valid && v->tp_id == tp) {
        return recent;
    }
    idx = cmt_index(ssd);
    return idx.hash[cache_probe(idx, tp)];
}

static inline void cmt_hit(struct ssd *ssd, uint32_t slot, bool is_write)
{
    ssd->cmt.recent = slot;
    ssd->cmt.slots[slot].ref = true;
    if (is_write) {
        ssd->cmt.slots[slot].dirty = true;
    }
    ssd->cmt.hits++;
}

/* Commit a replacement only after a dirty victim can be written back. */
static void cmt_install(struct ssd *ssd, uint32_t victim, uint64_t tp,
                        bool dirty, uint64_t ready)
{
    FtlCacheIndex idx = cmt_index(ssd);
    struct cmt_slot *v = &ssd->cmt.slots[victim];

    if (v->valid) {
        cache_erase(idx, cache_probe(idx, v->tp_id));
    } else {
        ssd->cmt.used++;
    }
    *v = (struct cmt_slot) {
        .tp_id = tp, .valid = true, .ref = true, .dirty = dirty, .ready = ready,
    };
    idx.hash[cache_probe(idx, tp)] = victim;
    ssd->cmt.recent = victim;
}

/*
 * Pick a victim slot by clean-preferring CLOCK (CFLRU window): within a
 * bounded scan window prefer an empty slot or an unreferenced clean TP so
 * mixed read/write traffic avoids unnecessary TP flash write-backs. If no
 * clean victim is found in the window, evict the first unreferenced dirty
 * slot encountered or fall back to standard CLOCK.
 */
static uint32_t cmt_clock_evict(struct ssd *ssd)
{
    uint32_t cap = ssd->cmt.capacity;
    uint32_t window = MIN(cap, 16);
    int64_t first_dirty = -1;

    for (uint32_t scanned = 0; scanned < window; scanned++) {
        uint32_t s = ssd->cmt.hand;

        ssd->cmt.hand = cache_next(s, cap);
        if (!ssd->cmt.slots[s].valid) {
            return s;
        }
        if (!ssd->cmt.slots[s].ref) {
            if (!ssd->cmt.slots[s].dirty) {
                return s;
            }
            if (first_dirty < 0) {
                first_dirty = s;
            }
        } else {
            ssd->cmt.slots[s].ref = false;
        }
    }
    if (first_dirty >= 0) {
        ssd->cmt.hand = cache_next((uint32_t)first_dirty, cap);
        return (uint32_t)first_dirty;
    }
    for (;;) {
        uint32_t s = ssd->cmt.hand;

        ssd->cmt.hand = cache_next(s, cap);
        if (!ssd->cmt.slots[s].valid || !ssd->cmt.slots[s].ref) {
            return s;
        }
        ssd->cmt.slots[s].ref = false;
    }
}

/*
 * Charge the cached-mapping-table cost for one USER request's translation-page
 * access. Hit: O(1), set the reference bit, no added latency. Miss: charge a
 * translation-page read on the TP's home LUN (and a program if a dirty TP is
 * evicted), then install the TP. Timing-only: maptbl is unaffected. Returns the
 * added latency in ns.
 */
uint64_t cmt_touch(struct ssd *ssd, uint64_t lpn, uint64_t stime, bool is_write)
{
    struct ssdparams *spp = &ssd->sp;
    uint64_t tp_id = lpn / ssd->cmt.lpn_per_tp;
    int32_t slot = cmt_lookup(ssd, tp_id);
    uint64_t t = (stime || unlikely(ssd->dram_access != NULL)) ?
                 (stime ? stime : ssd_now(ssd)) : 0;
    uint64_t dram_lat = 0;
    uint64_t lat = 0;

    if (unlikely(ssd->dram_access != NULL)) {
        uint64_t done = ssd->dram_access(ssd->ctrl_opaque,
                                         FEMU_DRAM_TAG_CMT | (tp_id * 64ULL),
                                         64, t);

        if (done > t) {
            dram_lat = done - t;
            t = done;
        }
    }
    if (slot >= 0) {
        cmt_hit(ssd, slot, is_write);
        return dram_lat;
    }

    /* miss: model the translation-page access */
    if (!t) {
        t = stime ? stime : ssd_now(ssd);
    }
    ssd->cmt.misses++;
    uint32_t victim = cmt_clock_evict(ssd);

    /*
     * If a dirty translation page is evicted, write it back on ITS OWN home
     * LUN (not the incoming TP's), then serialize the new TP read after it so
     * the two accesses are charged once, in order, rather than both from t.
     */
    uint64_t wb_lat = 0;
    if (ssd->cmt.slots[victim].valid) {
        if (ssd->cmt.slots[victim].dirty) {
            uint32_t vhome = ssd->cmt.slots[victim].tp_id % spp->tt_luns;
            struct ppa vppa = {.ppa = 0};
            vppa.g.ch = vhome / spp->luns_per_ch;
            vppa.g.lun = vhome % spp->luns_per_ch;
            struct nand_cmd twr = {.type = MAP_IO, .cmd = NAND_WRITE,
                                   .stime = t};
            wb_lat = ssd_advance_status(ssd, &vppa, &twr);
        }
    }

    uint32_t home = tp_id % spp->tt_luns;
    struct ppa tppa = {.ppa = 0};
    tppa.g.ch = home / spp->luns_per_ch;
    tppa.g.lun = home % spp->luns_per_ch;
    struct nand_cmd trd = {.type = MAP_IO, .cmd = NAND_READ,
                           .stime = t + wb_lat};
    lat = dram_lat + wb_lat + ssd_advance_status(ssd, &tppa, &trd);

    cmt_install(ssd, victim, tp_id, is_write, 0);
    return lat;
}

int32_t cmt_slot_of(struct ssd *ssd, uint64_t tp)
{
    return ssd->cmt.capacity ? cmt_lookup(ssd, tp) : -1;
}

/* empty the CMT and write nothing back: its mappings are being discarded */
void cmt_drop_all(struct ssd *ssd)
{
    if (!ssd->cmt.capacity) {
        return;
    }
    memset(ssd->cmt.slots, 0, sizeof(*ssd->cmt.slots) * ssd->cmt.capacity);
    for (uint32_t i = 0; i < ssd->cmt.hash_sz; i++) {
        ssd->cmt.hash[i] = -1;
    }
    ssd->cmt.used = ssd->cmt.hand = ssd->cmt.recent = 0;
}

/**
 * cmt_access - the translation of @lpn for a host access, with TPs on flash
 * @ssd: the device
 * @lpn: the logical page
 * @stime: when the access starts
 * @is_write: the access changes the mapping
 *
 * A hit is ready when the slot's own fill ends. A miss evicts a slot by
 * CLOCK; a dirty victim is programmed at the TP pointer once its fill has
 * ended, in parallel with the read of the new TP, since the program holds
 * its own copy. A TP with no flash copy needs no read. A pending TP merges
 * its changes into the new slot and the slot is dirty.
 *
 * When the dirty victim has no page to go to (the free lines are down to
 * the forced reserve), nothing is evicted: the TP is read for this access
 * alone, and a write's change goes pending (tp_note()). So a host command
 * never fails for TP space. Returns the time the translation is ready.
 */
uint64_t cmt_access(struct ssd *ssd, uint64_t lpn, uint64_t stime,
                    bool is_write)
{
    uint64_t tp = lpn / ssd->cmt.lpn_per_tp;
    int32_t slot;
    struct cmt_slot *v;
    uint32_t victim;
    uint64_t ready;

    /*
     * Every lookup comes here: requests, Copy sources, write-back. After
     * the HMB went off, mark what changed under it before reading any TP.
     */
    tp_hmb_reconcile(ssd);
    if (unlikely(ssd->dram_access != NULL)) {
        uint64_t t = stime ? stime : ssd_now(ssd);

        stime = ssd->dram_access(ssd->ctrl_opaque,
                                 FEMU_DRAM_TAG_CMT | (tp * 64ULL), 64, t);
    }
    slot = cmt_lookup(ssd, tp);
    if (slot >= 0) {
        cmt_hit(ssd, slot, is_write);
        return MAX(stime, ssd->cmt.slots[slot].ready);
    }

    ssd->cmt.misses++;
    victim = cmt_clock_evict(ssd);
    v = &ssd->cmt.slots[victim];
    if (v->valid && v->dirty &&
        !tp_program(ssd, v->tp_id, false, MAX(stime, v->ready), true, NULL)) {
        return tp_read(ssd, tp, stime, true);
    }

    ready = tp_read(ssd, tp, stime, true);
    cmt_install(ssd, victim, tp, is_write || tp_pending(ssd, tp), ready);
    tp_pending_drop(ssd, tp);
    return ready;
}

/*
 * Allocate the CMT from cache_mb (0 = disabled), one slot per translation page.
 * The sizing is held in 64 bits and bounded so capacity and hash_sz stay within
 * uint32_t. lpn_per_tp is the number of PPAs a translation page holds.
 */
bool cmt_init(struct ssd *ssd, uint32_t cache_mb)
{
    struct ssdparams *spp = &ssd->sp;

    ssd->cmt.capacity = 0;
    if (!cache_mb) {
        return true;
    }
    /* the CMT models translation-page reads on a home LUN; without LUNs there is
     * nothing to model (and tp_id % tt_luns would divide by zero) */
    if (spp->tt_luns == 0) {
        return true;
    }
    uint64_t pgsz = (uint64_t)spp->secsz * spp->secs_per_pg;
    if (pgsz == 0) {
        pgsz = 4096;
    }
    ssd->cmt.lpn_per_tp = pgsz / sizeof(uint64_t); /* PPAs per translation page */
    if (ssd->cmt.lpn_per_tp < 1) {
        ssd->cmt.lpn_per_tp = 1;
    }
    uint64_t cap = ((uint64_t)cache_mb * 1024 * 1024) / pgsz;
    /* bound so capacity and hash_sz (a power of two) fit uint32_t */
    if (cap > FTL_CACHE_MAX_SLOTS) {
        cap = FTL_CACHE_MAX_SLOTS;
    }
    if (cap < 1) {
        cap = 1;
    }
    /* a test may ask for fewer slots than one MiB holds */
    if (ssd->test_cmt_slots) {
        cap = ssd->test_cmt_slots;
    }
    ssd->cmt.hash_sz = cache_hash_size((uint32_t)cap);
    ssd->cmt.slots = ssd_try_alloc(ssd, cap, sizeof(*ssd->cmt.slots),
                                   "mapping cache slots");
    ssd->cmt.hash = ssd->cmt.slots ?
                    ssd_try_alloc(ssd, ssd->cmt.hash_sz,
                                  sizeof(*ssd->cmt.hash),
                                  "mapping cache hash") : NULL;
    if (!ssd->cmt.hash) {
        return false;
    }
    /* a capacity marks the cache on, so it waits for both arrays */
    ssd->cmt.capacity = (uint32_t)cap;
    for (uint32_t i = 0; i < ssd->cmt.hash_sz; i++) {
        ssd->cmt.hash[i] = -1;
    }
    ssd_mem_hold(ssd, &ssd->mem_held.cmt, FEMU_MEM_MAPPING,
                 sizeof(*ssd->cmt.slots) * ssd->cmt.capacity +
                 sizeof(*ssd->cmt.hash) * ssd->cmt.hash_sz);
    ssd->cmt.used = ssd->cmt.hand = ssd->cmt.recent = 0;
    ssd->cmt.hits = ssd->cmt.misses = 0;
    return true;
}

/* release what cmt_init() took */
void cmt_destroy(struct ssd *ssd)
{
    ssd_mem_hold(ssd, &ssd->mem_held.cmt, FEMU_MEM_MAPPING, 0);
    g_free(ssd->cmt.slots);
    g_free(ssd->cmt.hash);
    ssd->cmt.slots = NULL;
    ssd->cmt.hash = NULL;
    ssd->cmt.capacity = 0;
}
