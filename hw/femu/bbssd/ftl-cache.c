/*
 * bbssd device DRAM read cache (opt-in; capacity 0 = disabled). A bounded set of
 * recently-read LPNs with a fixed slot array and an open-address hash index --
 * the same structure as a cached mapping table. Timing-only: it does not hold
 * data (NAND remains the source of truth), it only models the latency benefit of
 * a controller read cache. Runs on the single FTL thread. The eviction policy is
 * selectable: CLOCK (default), random, true LRU, or a scan-resistant 2Q variant.
 */
#include "qemu/osdep.h"
#include "ftl.h"
#include "ftl-internal.h"
#include "ftl-cache-index.h"
#include "../femu-plugin-loader.h"

static uint64_t rcache_key(const void *slots, uint32_t slot)
{
    return ((const struct rcache_slot *)slots)[slot].lpn;
}

static inline FtlCacheIndex rcache_index(struct ssd *ssd)
{
    return (FtlCacheIndex) {
        .hash = ssd->rcache.hash,
        .size = ssd->rcache.hash_sz,
        .slots = ssd->rcache.slots,
        .key = rcache_key,
    };
}

/* Pick a victim slot by CLOCK (second chance) and return its index. */
static uint32_t rcache_clock_evict(struct ssd *ssd)
{
    for (;;) {
        uint32_t s = ssd->rcache.hand;
        ssd->rcache.hand = cache_next(s, ssd->rcache.capacity);
        if (!ssd->rcache.slots[s].valid) {
            return s;
        }
        if (!ssd->rcache.slots[s].ref) {
            return s;
        }
        ssd->rcache.slots[s].ref = false;
    }
}

/*
 * Random eviction: pick a victim by a deterministic LCG over an internal counter
 * so a run is reproducible. A baseline for comparing against CLOCK's recency
 * approximation.
 */
static uint32_t rcache_random_evict(struct ssd *ssd)
{
    ssd->rcache.rand_state = ssd->rcache.rand_state * 6364136223846793005ull
                             + 1442695040888963407ull;
    return (uint32_t)((ssd->rcache.rand_state >> 33) % ssd->rcache.capacity);
}

/*
 * LRU uses the protected ring alone. The 2Q variant inserts cold pages
 * into the other ring and promotes on a hit. Each head is the oldest
 * slot and its predecessor is the most recent one. Under policy 3
 * (2Q/ARC), CLOCK is unused so rcache.hand counts resident protected
 * slots in oldest[1].
 */
static void rcache_unlink(struct ssd *ssd, int32_t slot)
{
    struct rcache_slot *slots = ssd->rcache.slots;
    struct rcache_slot *v = &slots[slot];
    int32_t *head = &ssd->rcache.oldest[v->ref];

    if (ssd->rcache.evict_policy == 3 && v->ref) {
        assert(ssd->rcache.hand > 0);
        ssd->rcache.hand--;
    }
    if (v->next == slot) {
        *head = -1;
        return;
    }
    slots[v->prev].next = v->next;
    slots[v->next].prev = v->prev;
    if (*head == slot) {
        *head = v->next;
    }
}

static void rcache_append(struct ssd *ssd, int32_t slot)
{
    struct rcache_slot *slots = ssd->rcache.slots;
    struct rcache_slot *v = &slots[slot];
    int32_t *head = &ssd->rcache.oldest[v->ref];

    if (ssd->rcache.evict_policy == 3 && v->ref) {
        ssd->rcache.hand++;
    }
    if (*head < 0) {
        *head = v->prev = v->next = slot;
        return;
    }
    v->next = *head;
    v->prev = slots[*head].prev;
    slots[v->prev].next = slot;
    slots[*head].prev = slot;
}

static uint32_t rcache_evict(struct ssd *ssd)
{
    int32_t victim;

    if (ssd->rcache.evict_policy == 0) {
        return rcache_clock_evict(ssd);
    }
    if (ssd->rcache.evict_policy == 1) {
        return rcache_random_evict(ssd);
    }
    victim = ssd->rcache.oldest[0];
    if (victim < 0) {
        victim = ssd->rcache.oldest[1];
    }
    rcache_unlink(ssd, victim);
    return victim;
}

/* The write buffer has priority over clean pages in the shared pool. */
static uint32_t rcache_limit(struct ssd *ssd)
{
    if (ssd->shared_data_cache) {
        return ssd->rcache.capacity - MIN(ssd->rcache.capacity,
                                          (uint32_t)ssd->write_buffer_cnt);
    }
    return ssd->rcache.capacity;
}

static uint32_t rcache_protected_cap(struct ssd *ssd)
{
    uint32_t limit = rcache_limit(ssd);
    uint32_t reserve = MAX(1U, limit / 4);
    uint32_t def;

    if (limit <= 1) {
        return 1;
    }
    def = limit <= reserve ? 1 : MAX(1U, limit - reserve);
    if (!ssd->rcache.target_prot) {
        ssd->rcache.target_prot = def;
    }
    if (ssd->rcache.target_prot >= limit) {
        ssd->rcache.target_prot = limit - 1;
    }
    return MAX(1U, ssd->rcache.target_prot);
}

static void rcache_ghost_record(struct ssd *ssd, int list, uint64_t lpn)
{
    uint8_t pos = ssd->rcache.ghost_head[list];

    ssd->rcache.ghost[list][pos] = lpn;
    ssd->rcache.ghost_valid[list][pos] = 1;
    ssd->rcache.ghost_head[list] = (pos + 1) & 63;
}

static bool rcache_ghost_take(struct ssd *ssd, int list, uint64_t lpn)
{
    for (int i = 0; i < 64; i++) {
        if (ssd->rcache.ghost_valid[list][i] &&
            ssd->rcache.ghost[list][i] == lpn) {
            ssd->rcache.ghost_valid[list][i] = 0;
            return true;
        }
    }
    return false;
}

static void rcache_demote_protected(struct ssd *ssd)
{
    uint32_t cap = rcache_protected_cap(ssd);

    while (ssd->rcache.hand >= cap && ssd->rcache.oldest[1] >= 0) {
        int32_t tail = ssd->rcache.oldest[1];

        rcache_unlink(ssd, tail);
        ssd->rcache.slots[tail].ref = false;
        rcache_append(ssd, tail);
    }
}

void rcache_reserve_write(struct ssd *ssd, uint64_t lpn)
{
    rcache_invalidate(ssd, lpn);
    while (ssd->rcache.resident > rcache_limit(ssd)) {
        int32_t slot;

        if (ssd->rcache.evict_policy >= 2) {
            slot = ssd->rcache.oldest[0];
            if (slot < 0) {
                slot = ssd->rcache.oldest[1];
            }
        } else {
            slot = (int32_t)rcache_evict(ssd);
            while (!ssd->rcache.slots[slot].valid) {
                slot = (int32_t)cache_next((uint32_t)slot,
                                           ssd->rcache.capacity);
            }
        }
        assert(slot >= 0 && ssd->rcache.slots[slot].valid);
        rcache_invalidate(ssd, ssd->rcache.slots[slot].lpn);
    }
}

/*
 * Consult the read cache for a USER read of `lpn`. On a hit, set the reference
 * bit and return the DRAM hit latency (the caller substitutes it for the NAND
 * read). On a miss, insert the LPN (evicting via the selected policy if full) and
 * return 0 so the caller pays the NAND read. No-op (returns 0) when disabled.
 */
uint64_t rcache_touch(struct ssd *ssd, uint64_t lpn, uint64_t stime)
{
    if (!ssd->rcache.capacity) {
        return 0;
    }

    FtlCacheIndex idx = rcache_index(ssd);
    uint32_t bucket = cache_probe(idx, lpn);
    int32_t slot = idx.hash[bucket];
    uint32_t victim;

    if (slot >= 0) {
        struct rcache_slot *v = &ssd->rcache.slots[slot];

        if (ssd->rcache.evict_policy >= 2) {
            if (!v->ref) {
                rcache_unlink(ssd, slot);
                if (ssd->rcache.evict_policy == 3) {
                    rcache_demote_protected(ssd);
                }
                v->ref = true;
                rcache_append(ssd, slot);
            } else if (v->next != ssd->rcache.oldest[1]) {
                rcache_unlink(ssd, slot);
                rcache_append(ssd, slot);
            }
        } else {
            v->ref = true;
        }
        ssd->rcache.hits++;
        if (unlikely(ssd->dram_access != NULL)) {
            uint64_t t = stime ? stime : ssd_now(ssd);
            uint64_t done = ssd->dram_access(
                ssd->ctrl_opaque,
                FEMU_DRAM_TAG_RCACHE | (lpn * ssd->sp.pg_bytes),
                ssd->sp.pg_bytes, t);
            uint64_t lat = (done > t ? done - t : 0) +
                           (uint64_t)ssd->sp.dram_hit_ns;

            return lat > 0 ? lat : 1;
        }
        return ssd->rcache.hit_lat;
    }

    ssd->rcache.misses++;
    if (unlikely(ssd->policy_plugin != NULL) &&
        ssd->policy_plugin->desc->admit_cache) {
        FemuCacheCand cc = {
            .lpn = lpn,
            .nsid = 1,
            .cache_used = ssd->rcache.resident,
            .cache_cap = ssd->rcache.capacity,
            .is_read = true,
            .now_ns = stime ? stime : ssd_now(ssd),
        };

        if (!femu_plugin_admit_cache(ssd->policy_plugin, &cc)) {
            return 0;
        }
    }
    uint32_t limit = rcache_limit(ssd);
    bool promote = ssd->rcache.evict_policy != 3;

    if (ssd->rcache.resident >= limit) {
        if (!ssd->rcache.resident) {
            return 0;
        }
        victim = rcache_evict(ssd);
        if (ssd->rcache.evict_policy == 3) {
            rcache_ghost_record(ssd, ssd->rcache.slots[victim].ref ? 1 : 0,
                                ssd->rcache.slots[victim].lpn);
        }
        cache_erase(idx, cache_probe(idx, ssd->rcache.slots[victim].lpn));
        bucket = cache_probe(idx, lpn);
        ssd->rcache.resident--;
    } else if (ssd->rcache.free_head >= 0) {
        victim = ssd->rcache.free_head;
        ssd->rcache.free_head = ssd->rcache.slots[victim].next;
    } else {
        assert(ssd->rcache.used < ssd->rcache.capacity);
        victim = ssd->rcache.used++;
    }
    if (ssd->rcache.evict_policy == 3) {
        if (rcache_ghost_take(ssd, 0, lpn)) {
            uint32_t cur = rcache_protected_cap(ssd);

            if (cur > 1) {
                ssd->rcache.target_prot = cur - 1;
            }
            rcache_demote_protected(ssd);
            promote = true;
        } else if (rcache_ghost_take(ssd, 1, lpn)) {
            uint32_t cur = rcache_protected_cap(ssd);

            if (cur + 1 < limit) {
                ssd->rcache.target_prot = cur + 1;
            }
            rcache_demote_protected(ssd);
            promote = true;
        }
    }
    ssd->rcache.resident++;
    ssd->rcache.slots[victim] = (struct rcache_slot) {
        .lpn = lpn,
        .valid = true,
        .ref = promote,
    };
    if (ssd->rcache.evict_policy >= 2) {
        rcache_append(ssd, victim);
    }
    idx.hash[bucket] = victim;
    return 0;
}

/* Reuse invalidated slots before evicting live data under any policy. */
void rcache_invalidate(struct ssd *ssd, uint64_t lpn)
{
    FtlCacheIndex idx;
    uint32_t bucket;
    int32_t slot;

    if (!ssd->rcache.capacity) {
        return;
    }
    idx = rcache_index(ssd);
    bucket = cache_probe(idx, lpn);
    slot = idx.hash[bucket];
    if (slot >= 0) {
        cache_erase(idx, bucket);
        if (ssd->rcache.evict_policy >= 2) {
            rcache_unlink(ssd, slot);
        }
        ssd->rcache.resident--;
        ssd->rcache.slots[slot].valid = false;
        ssd->rcache.slots[slot].next = ssd->rcache.free_head;
        ssd->rcache.free_head = slot;
    }
}

/*
 * Allocate the read cache from read_cache_mb (0 = disabled), one slot per NAND
 * page. The sizing is held in 64 bits and bounded so capacity and hash_sz stay
 * within uint32_t even for an absurdly large request. hit_lat defaults to ~1/16
 * of a page read (a DRAM-ish hit) when pg_rd_lat is known.
 */
bool rcache_init(struct ssd *ssd, uint32_t read_cache_mb,
                 uint32_t evict_policy)
{
    ssd->rcache.capacity = 0;
    ssd->rcache.hand = 0;
    if (read_cache_mb == 0) {
        return true;
    }
    uint32_t page_sz = (uint32_t)ssd->sp.secsz * ssd->sp.secs_per_pg;
    if (page_sz == 0) {
        page_sz = 4096;
    }
    uint64_t cap = ((uint64_t)read_cache_mb * 1024 * 1024) / page_sz;
    /* bound so capacity and hash_sz (a power of two) fit uint32_t */
    if (cap > FTL_CACHE_MAX_SLOTS) {
        cap = FTL_CACHE_MAX_SLOTS;
    }
    if (cap < 1) {
        cap = 1;
    }
    ssd->rcache.used = 0;
    ssd->rcache.resident = 0;
    ssd->rcache.free_head = -1;
    ssd->rcache.hand = 0;
    ssd->rcache.evict_policy = evict_policy; /* 0 = CLOCK, 1 = random, 2 = LRU, 3 = 2Q */
    ssd->rcache.rand_state = 0x9e3779b97f4a7c15ull; /* fixed seed -> reproducible */
    ssd->rcache.oldest[0] = ssd->rcache.oldest[1] = -1;
    ssd->rcache.target_prot = 0;
    memset(ssd->rcache.ghost_valid, 0, sizeof(ssd->rcache.ghost_valid));
    ssd->rcache.ghost_head[0] = ssd->rcache.ghost_head[1] = 0;
    ssd->rcache.hits = 0;
    ssd->rcache.misses = 0;
    /* a hit must return a nonzero latency: rcache_touch() signals a miss with 0 */
    ssd->rcache.hit_lat = ssd->sp.dram_hit_ns ? ssd->sp.dram_hit_ns :
                          ssd->sp.pg_rd_lat ? ssd->sp.pg_rd_lat / 16 : 1000;
    if (ssd->rcache.hit_lat < 1) {
        ssd->rcache.hit_lat = 1;
    }
    ssd->rcache.hash_sz = cache_hash_size((uint32_t)cap);
    ssd->rcache.slots = ssd_try_alloc(ssd, cap, sizeof(*ssd->rcache.slots),
                                      "read cache slots");
    ssd->rcache.hash = ssd->rcache.slots ?
                       ssd_try_alloc(ssd, ssd->rcache.hash_sz,
                                     sizeof(*ssd->rcache.hash),
                                     "read cache hash") : NULL;
    if (!ssd->rcache.hash) {
        return false;
    }
    /* a capacity marks the cache on, so it waits for both arrays */
    ssd->rcache.capacity = (uint32_t)cap;
    for (uint32_t i = 0; i < ssd->rcache.hash_sz; i++) {
        ssd->rcache.hash[i] = -1;
    }
    ssd_mem_hold(ssd, &ssd->mem_held.rcache, FEMU_MEM_OTHER,
                 sizeof(*ssd->rcache.slots) * ssd->rcache.capacity +
                 sizeof(*ssd->rcache.hash) * ssd->rcache.hash_sz);
    return true;
}

/* Empty the read cache in O(capacity) without freeing its arrays. */
void rcache_drop_all(struct ssd *ssd)
{
    if (!ssd->rcache.capacity) {
        return;
    }
    memset(ssd->rcache.slots, 0,
           sizeof(*ssd->rcache.slots) * ssd->rcache.capacity);
    for (uint32_t i = 0; i < ssd->rcache.hash_sz; i++) {
        ssd->rcache.hash[i] = -1;
    }
    ssd->rcache.used = 0;
    ssd->rcache.resident = 0;
    ssd->rcache.hand = 0;
    ssd->rcache.free_head = -1;
    ssd->rcache.oldest[0] = -1;
    ssd->rcache.oldest[1] = -1;
    ssd->rcache.target_prot = 0;
    memset(ssd->rcache.ghost_valid, 0, sizeof(ssd->rcache.ghost_valid));
    ssd->rcache.ghost_head[0] = ssd->rcache.ghost_head[1] = 0;
}

/* release what rcache_init() took */
void rcache_destroy(struct ssd *ssd)
{
    ssd_mem_hold(ssd, &ssd->mem_held.rcache, FEMU_MEM_OTHER, 0);
    g_free(ssd->rcache.slots);
    g_free(ssd->rcache.hash);
    ssd->rcache.slots = NULL;
    ssd->rcache.hash = NULL;
    ssd->rcache.capacity = 0;
    ssd->rcache.used = 0;
    ssd->rcache.resident = 0;
    ssd->rcache.hand = 0;
    ssd->rcache.free_head = -1;
    ssd->rcache.oldest[0] = -1;
    ssd->rcache.oldest[1] = -1;
    ssd->rcache.target_prot = 0;
    memset(ssd->rcache.ghost_valid, 0, sizeof(ssd->rcache.ghost_valid));
    ssd->rcache.ghost_head[0] = ssd->rcache.ghost_head[1] = 0;
}
