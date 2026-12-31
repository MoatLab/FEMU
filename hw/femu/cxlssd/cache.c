/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "cache.h"

bool femu_cxl_policy(const char *name, FemuCxlPolicy *policy)
{
    static const char * const names[] = {
        "fifo", "lifo", "clock", "s3-fifo", "adaptive"
    };
    unsigned i;

    for (i = 0; i < G_N_ELEMENTS(names); i++) {
        if (!g_strcmp0(name, names[i])) {
            *policy = i;
            return true;
        }
    }
    return false;
}

void femu_cxl_cache_init(FemuCxlCache *c, uint32_t pages, uint32_t ways,
                         FemuCxlPolicy policy)
{
    *c = (FemuCxlCache) {
        .ways = ways,
        .nsets = pages ? pages / ways : 0,
        .policy = policy,
        .upper_share = 32768,
        .entries = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                         NULL, g_free),
        .ghosts = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                         NULL, g_free),
    };
    /* G_QUEUE_INIT is all zeroes. Leave untouched sets demand-paged. */
    c->sets = g_new0(FemuCxlSet, c->nsets);
}

FemuCxlSet *femu_cxl_cache_set(FemuCxlCache *c, uint64_t lpn)
{
    return c->nsets ? &c->sets[lpn % c->nsets] : NULL;
}

static GQueue *entry_queue(FemuCxlSet *set, FemuCxlQueue queue)
{
    switch (queue) {
    case FEMU_CXL_SMALL:
        return &set->small;
    case FEMU_CXL_MAIN:
        return &set->main;
    default:
        return &set->pinned;
    }
}

static GQueue *entry_range_queue(const FemuCxlCache *c, FemuCxlSet *set,
                                 const FemuCxlEntry *e)
{
    if (c->policy != FEMU_CXL_ADAPTIVE || e->queue == FEMU_CXL_PINNED) {
        return NULL;
    }
    return &set->range_q[e->queue == FEMU_CXL_MAIN][e->lpn >= c->split];
}

static void entry_attach(FemuCxlCache *c, FemuCxlSet *set, FemuCxlEntry *e,
                         FemuCxlQueue queue)
{
    GQueue *rq;

    e->queue = queue;
    e->link.data = e;
    e->range_link.data = e;
    g_queue_push_tail_link(entry_queue(set, queue), &e->link);
    rq = entry_range_queue(c, set, e);
    if (rq) {
        g_queue_push_tail_link(rq, &e->range_link);
        set->upper += e->lpn >= c->split;
    }
}

static void entry_detach(FemuCxlCache *c, FemuCxlSet *set, FemuCxlEntry *e)
{
    GQueue *rq = entry_range_queue(c, set, e);

    g_queue_unlink(entry_queue(set, e->queue), &e->link);
    if (rq) {
        g_queue_unlink(rq, &e->range_link);
        set->upper -= e->lpn >= c->split;
    }
}

/* Moving the nodes themselves keeps links valid across rotations. */
static void entry_move(FemuCxlCache *c, FemuCxlSet *set, FemuCxlEntry *e,
                       FemuCxlQueue to)
{
    entry_detach(c, set, e);
    entry_attach(c, set, e, to);
}

/* Promote on reuse, demote the least recently used protected page. */
static void adaptive_touch(FemuCxlCache *c, uint64_t lpn, FemuCxlEntry *e)
{
    FemuCxlSet *set;
    unsigned unpinned;
    unsigned hot;

    c->upper_share = (63 * c->upper_share + (lpn >= c->split ? 65536 : 0) +
                      32) / 64;
    if (!e || e->queue == FEMU_CXL_PINNED || e->writeback) {
        return;
    }
    set = femu_cxl_cache_set(c, lpn);
    unpinned = c->ways - set->pinned.length;
    hot = unpinned == 1 ? 1 : unpinned / 2;
    c->cold_hits += e->queue == FEMU_CXL_SMALL;
    entry_move(c, set, e, FEMU_CXL_MAIN);
    while (set->main.length > hot) {
        entry_move(c, set, g_queue_peek_head(&set->main), FEMU_CXL_SMALL);
    }
}

FemuCxlEntry *femu_cxl_cache_find(FemuCxlCache *c, uint64_t lpn)
{
    FemuCxlEntry *e = g_hash_table_lookup(c->entries, &lpn);

    if (c->policy == FEMU_CXL_ADAPTIVE) {
        adaptive_touch(c, lpn, e);
    }
    if (e) {
        e->freq = MIN(e->freq + 1, 3);
        c->hits++;
    } else {
        c->misses++;
    }
    return e;
}

typedef struct FemuCxlGhost {
    uint64_t lpn;
    GList link;
} FemuCxlGhost;

static int set_index_cmp(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a;
    uint32_t y = *(const uint32_t *)b;

    return (x > y) - (x < y);
}

/* Both tables use page numbers as keys. A set may contain only ghosts. */
static void cache_collect_sets(GHashTable *table, uint32_t nsets,
                               uint32_t *ids)
{
    GHashTableIter it;
    gpointer key;

    g_hash_table_iter_init(&it, table);
    while (g_hash_table_iter_next(&it, &key, NULL)) {
        *ids++ = *(uint64_t *)key % nsets;
    }
}

uint32_t femu_cxl_cache_records(const FemuCxlCache *c)
{
    return g_hash_table_size(c->entries) + g_hash_table_size(c->ghosts);
}

enum { CXL_CACHE_BATCH = 8192 };

typedef struct CxlCacheWriter {
    FemuCxlCacheSink sink;
    void *opaque;
    uint64_t *words;
    uint32_t used;
    uint32_t remaining;
    bool little_endian;
} CxlCacheWriter;

static bool cache_emit_word(CxlCacheWriter *out, uint64_t word)
{
    if (!out->remaining) {
        return false;
    }
    out->remaining--;
    out->words[out->used++] = out->little_endian ?
                              GUINT64_TO_LE(word) : GUINT64_TO_BE(word);
    if (out->used == CXL_CACHE_BATCH || !out->remaining) {
        size_t bytes = out->used * sizeof(*out->words);

        out->used = 0;
        return out->sink(out->opaque, (const uint8_t *)out->words, bytes);
    }
    return true;
}

/*
 * Migration records are sent in queue order. A page number fits 32 bits
 * even at maximum capacity. The upper word holds frequency in bits 0..1,
 * dirty in bit 2, main in bit 3 or ghost in bit 4. No pointers cross.
 */
bool femu_cxl_cache_emit(const FemuCxlCache *c, uint32_t expected,
                         bool little_endian, FemuCxlCacheSink sink,
                         void *opaque)
{
    unsigned residents = g_hash_table_size(c->entries);
    unsigned count = femu_cxl_cache_records(c);
    g_autofree uint32_t *ids = NULL;
    g_autofree uint64_t *words = NULL;
    uint32_t limit = c->nsets;
    CxlCacheWriter out = {
        .sink = sink, .opaque = opaque, .remaining = count,
        .little_endian = little_endian,
    };

    if (c->pinned || count != expected) {
        return false;
    }
    if (!count) {
        return true;
    }
    out.words = words = g_new(uint64_t, MIN(count, (unsigned)CXL_CACHE_BATCH));
    /*
     * Avoid faulting in empty sets for a sparsely populated cache.
     * Sort only the occupied indices to retain deterministic set order.
     * Walk larger caches directly to cap index scratch at 64 KiB.
     */
    if (count <= c->nsets / 16 && count <= 16384) {
        ids = g_new(uint32_t, count);
        cache_collect_sets(c->entries, c->nsets, ids);
        cache_collect_sets(c->ghosts, c->nsets, ids + residents);
        qsort(ids, count, sizeof(*ids), set_index_cmp);
        limit = count;
    }
    for (uint32_t i = 0; i < limit; i++) {
        FemuCxlSet *set = &c->sets[ids ? ids[i] : i];
        GList *lists[] = { set->small.head, set->main.head };

        if (ids && i && ids[i] == ids[i - 1]) {
            continue;
        }
        for (unsigned j = 0; j < G_N_ELEMENTS(lists); j++) {
            for (GList *l = lists[j]; l; l = l->next) {
                FemuCxlEntry *e = l->data;
                uint64_t flags = e->freq | (e->dirty << 2) | (j << 3);
                uint64_t word = e->lpn | (flags << 32);

                if (!cache_emit_word(&out, word)) {
                    return false;
                }
            }
        }
        for (GList *l = set->ghost.head; l; l = l->next) {
            FemuCxlGhost *g = l->data;
            uint64_t word = g->lpn | (UINT64_C(16) << 32);

            if (!cache_emit_word(&out, word)) {
                return false;
            }
        }
    }
    return !out.remaining;
}

/* Restore into a new cache without counting accesses or running eviction. */
bool femu_cxl_cache_restore(FemuCxlCache *c, uint64_t pages, uint64_t word)
{
    uint64_t lpn = (uint32_t)word;
    uint32_t flags = word >> 32;
    FemuCxlSet *set = femu_cxl_cache_set(c, lpn);
    FemuCxlEntry *e;

    if (!set || lpn >= pages || flags > 16 ||
        (flags >= 8 && c->policy != FEMU_CXL_S3FIFO &&
         (c->policy != FEMU_CXL_ADAPTIVE || flags == 16)) ||
        g_hash_table_contains(c->entries, &lpn) ||
        g_hash_table_contains(c->ghosts, &lpn)) {
        return false;
    }
    if (flags == 16) {
        FemuCxlGhost *g;

        if (set->ghost.length >= c->ways) {
            return false;
        }
        g = g_new0(FemuCxlGhost, 1);
        g->lpn = lpn;
        g->link.data = g;
        g_queue_push_tail_link(&set->ghost, &g->link);
        g_hash_table_insert(c->ghosts, &g->lpn, g);
        return true;
    }
    if (set->small.length + set->main.length >= c->ways) {
        return false;
    }
    e = g_new0(FemuCxlEntry, 1);
    e->lpn = lpn;
    e->freq = flags & 3;
    e->dirty = flags & 4;
    entry_attach(c, set, e, flags & 8 ? FEMU_CXL_MAIN : FEMU_CXL_SMALL);
    g_hash_table_insert(c->entries, &e->lpn, e);
    return true;
}

static bool ghost_remove(FemuCxlCache *c, FemuCxlSet *set, uint64_t lpn)
{
    gpointer value;
    FemuCxlGhost *ghost;

    if (c->policy != FEMU_CXL_S3FIFO ||
        !g_hash_table_steal_extended(c->ghosts, &lpn, NULL, &value)) {
        return false;
    }
    ghost = value;
    g_queue_unlink(&set->ghost, &ghost->link);
    g_free(ghost);
    return true;
}

static uint32_t adaptive_goal(uint32_t ways, uint32_t upper_share)
{
    uint32_t goal = ((uint64_t)ways * upper_share + 32768) >> 16;

    if (ways > 1) {
        goal = CLAMP(goal, 1, ways - 1);
    }
    return goal;
}

static FemuCxlEntry *queue_victim(const GQueue *q, FemuCxlKeep keep,
                                  void *opaque)
{
    GList *l;

    for (l = q->head; l; l = l->next) {
        FemuCxlEntry *e = l->data;

        if (!keep || !keep(opaque, e->lpn)) {
            return e;
        }
    }
    return NULL;
}

/*
 * Soft way budgets follow recent demand in each address half. If a tenant
 * is above budget, reclaim its coldest page first. Otherwise use the oldest
 * probationary page across tenants. Pins and temporary holds always win.
 */
static FemuCxlEntry *adaptive_victim(FemuCxlCache *c, FemuCxlSet *set,
                                     FemuCxlKeep keep, void *opaque)
{
    uint32_t goal = adaptive_goal(c->ways - set->pinned.length,
                                  c->upper_share);

    if (set->upper == goal) {
        FemuCxlEntry *e = queue_victim(&set->small, keep, opaque);

        return e ? e : queue_victim(&set->main, keep, opaque);
    } else {
        bool pref = set->upper > goal;
        const GQueue *order[] = {
            &set->range_q[0][pref],
            &set->range_q[1][pref],
            &set->range_q[0][!pref],
            &set->range_q[1][!pref],
        };
        unsigned i;

        for (i = 0; i < G_N_ELEMENTS(order); i++) {
            FemuCxlEntry *e = queue_victim(order[i], keep, opaque);

            if (e) {
                return e;
            }
        }
        return NULL;
    }
}

static bool cache_evict(FemuCxlCache *c, FemuCxlSet *set,
                         FemuCxlEvict evict, FemuCxlKeep keep, void *opaque)
{
    GQueue *queue = &set->small;
    /* Pins take ways away; size the small queue from what is left. */
    uint32_t ways = c->ways - set->pinned.length;
    FemuCxlEntry *e;
    bool ghost = false;
    unsigned kept = 0;
    GQueue *forced = NULL;
    /* Each entry is rotated, demoted or promoted only a few times. */
    uint64_t budget = 8 * ((uint64_t)c->ways + 1);

    if (c->policy == FEMU_CXL_ADAPTIVE) {
        /* Clearing the set needs no budget calculation. */
        e = keep || set->small.length + set->main.length == ways ?
            adaptive_victim(c, set, keep, opaque) :
            g_queue_peek_head(set->small.length ? &set->small : &set->main);
        if (!e) {
            return false;
        }
        goto selected;
    }
    /*
     * @keep makes the policy pass over an entry: it goes to the far end of
     * its queue, as if just inserted, and the policy goes on with its own
     * rules. Each entry is passed over at most once in a row; when S3-FIFO
     * finds every entry of its queue kept, it tries the other queue, until
     * a promotion empties that one and the choice is made again.
     */
    for (;;) {
        if (!budget--) {
            return false;
        }
        if (forced && g_queue_is_empty(forced)) {
            forced = NULL;
        }
        if (forced) {
            queue = forced;
        } else if (c->policy == FEMU_CXL_S3FIFO && c->ways > 1) {
            queue = (set->small.length >= MAX(1, ways / 10) ||
                     g_queue_is_empty(&set->main)) ? &set->small : &set->main;
        }
        e = c->policy == FEMU_CXL_LIFO ? g_queue_peek_tail(queue) :
                                       g_queue_peek_head(queue);
        g_assert(e);
        if (c->policy == FEMU_CXL_CLOCK && e->freq) {
            e->freq = 0;
            g_queue_push_tail_link(queue, g_queue_pop_head_link(queue));
        } else if (c->policy == FEMU_CXL_S3FIFO && c->ways > 1 &&
                   queue == &set->small && e->freq > 1) {
            e->freq = 0;
            entry_move(c, set, e, FEMU_CXL_MAIN);
        } else if (c->policy == FEMU_CXL_S3FIFO &&
                   queue == &set->main && e->freq) {
            e->freq--;
            g_queue_push_tail_link(queue, g_queue_pop_head_link(queue));
        } else if (keep && keep(opaque, e->lpn)) {
            if (++kept > queue->length) {
                GQueue *other = queue == &set->small ? &set->main :
                                                       &set->small;

                if (forced || g_queue_is_empty(other)) {
                    return false;
                }
                forced = other;
                kept = 0;
                continue;
            }
            if (c->policy == FEMU_CXL_LIFO) {
                g_queue_push_head_link(queue, g_queue_pop_tail_link(queue));
            } else {
                g_queue_push_tail_link(queue, g_queue_pop_head_link(queue));
            }
            continue;
        } else {
            break;
        }
        kept = 0;
    }
    ghost = c->policy == FEMU_CXL_S3FIFO && queue == &set->small;
selected:
    /* Keep the entry resident if the media cannot accept its write. */
    if (evict && !evict(opaque, e)) {
        return false;
    }
    if (ghost) {
        FemuCxlGhost *g = g_new0(FemuCxlGhost, 1);

        g->lpn = e->lpn;
        g->link.data = g;
        g_queue_push_tail_link(&set->ghost, &g->link);
        g_hash_table_insert(c->ghosts, &g->lpn, g);
        if (set->ghost.length > c->ways) {
            FemuCxlGhost *old = g_queue_pop_head_link(&set->ghost)->data;

            g_hash_table_remove(c->ghosts, &old->lpn);
        }
    }
    entry_detach(c, set, e);
    g_hash_table_remove(c->entries, &e->lpn);
    c->evictions++;
    return true;
}

/* Add the entries of @queue whose freq is in [lo, hi], head first. */
static unsigned next_from(GQueue *queue, FemuCxlEntry *skip, unsigned lo,
                          unsigned hi, FemuCxlEntry **out, unsigned n,
                          unsigned max)
{
    GList *l;

    for (l = queue->head; l && n < max; l = l->next) {
        FemuCxlEntry *e = l->data;

        if (e != skip && e->freq >= lo && e->freq <= hi) {
            out[n++] = e;
        }
    }
    return n;
}

static GList *rq_skip(GList *l, const FemuCxlEntry *skip)
{
    while (l && l->data == skip) {
        l = l->next;
    }
    return l;
}

static unsigned adaptive_next_victims(FemuCxlCache *c, FemuCxlSet *set,
                                      FemuCxlEntry *victim,
                                      FemuCxlEntry **out, unsigned max)
{
    GList *rq[2][2];
    GList *tq[2] = { set->small.head, set->main.head };
    uint32_t rem_ways = set->small.length + set->main.length;
    uint32_t rem_upper = set->upper;
    unsigned n = 0;
    unsigned t;
    unsigned r;

    if (victim->queue != FEMU_CXL_PINNED &&
        (victim->link.prev || victim->link.next ||
         entry_queue(set, victim->queue)->head == &victim->link)) {
        rem_ways--;
        rem_upper -= victim->lpn >= c->split;
    }
    for (t = 0; t < 2; t++) {
        for (r = 0; r < 2; r++) {
            rq[t][r] = rq_skip(set->range_q[t][r].head, victim);
        }
    }
    while (n < max && rem_ways) {
        uint32_t goal = adaptive_goal(rem_ways, c->upper_share);
        FemuCxlEntry *e = NULL;

        if (rem_upper == goal) {
            for (t = 0; t < 2 && !e; t++) {
                while (tq[t]) {
                    FemuCxlEntry *cand = tq[t]->data;
                    bool hi = cand->lpn >= c->split;

                    tq[t] = tq[t]->next;
                    if (rq[t][hi] && rq[t][hi]->data == cand) {
                        rq[t][hi] = rq_skip(rq[t][hi]->next, victim);
                        e = cand;
                        break;
                    }
                }
            }
        } else {
            bool pref = rem_upper > goal;
            const unsigned tiers[4] = { 0, 1, 0, 1 };
            const unsigned regs[4] = { pref, pref, !pref, !pref };
            unsigned i;

            for (i = 0; i < 4; i++) {
                t = tiers[i];
                r = regs[i];
                if (rq[t][r]) {
                    e = rq[t][r]->data;
                    rq[t][r] = rq_skip(rq[t][r]->next, victim);
                    break;
                }
            }
        }
        g_assert(e);
        out[n++] = e;
        rem_ways--;
        rem_upper -= e->lpn >= c->split;
    }
    return n;
}

/*
 * The entries of @victim's set that the policy would evict after @victim
 * if no access came first, at most @max, first victim first. Hits, keeps
 * and the queue choice of S3-FIFO can change the order, so this is a
 * prediction. LIFO evicts the next inserted page, which is not yet here,
 * so it predicts nothing.
 */
unsigned femu_cxl_cache_next_victims(FemuCxlCache *c, FemuCxlEntry *victim,
                                     FemuCxlEntry **out, unsigned max)
{
    FemuCxlSet *set = femu_cxl_cache_set(c, victim->lpn);
    unsigned n = 0;

    if (!set) {
        return 0;
    }
    switch (c->policy) {
    case FEMU_CXL_FIFO:
        n = next_from(&set->small, victim, 0, UINT_MAX, out, n, max);
        break;
    case FEMU_CXL_CLOCK:
        /* Referenced entries lose their bit and come round again. */
        n = next_from(&set->small, victim, 0, 0, out, n, max);
        n = next_from(&set->small, victim, 1, UINT_MAX, out, n, max);
        break;
    case FEMU_CXL_S3FIFO:
        /* Small entries hit more than once move to main instead. */
        n = next_from(&set->small, victim, 0, c->ways > 1 ? 1 : UINT_MAX,
                      out, n, max);
        n = next_from(&set->main, victim, 0, 0, out, n, max);
        break;
    case FEMU_CXL_ADAPTIVE:
        n = adaptive_next_victims(c, set, victim, out, max);
        break;
    default:
        break;
    }
    return n;
}

FemuCxlEntry *femu_cxl_cache_insert(FemuCxlCache *c, uint64_t lpn,
                                   FemuCxlEvict evict, void *opaque)
{
    return femu_cxl_cache_insert_keep(c, lpn, evict, NULL, opaque);
}

FemuCxlEntry *femu_cxl_cache_insert_keep(FemuCxlCache *c, uint64_t lpn,
                                         FemuCxlEvict evict, FemuCxlKeep keep,
                                         void *opaque)
{
    FemuCxlSet *set;
    FemuCxlEntry *e;
    bool main;
    uint32_t tries;

    if (!c->nsets) {
        return NULL;
    }
    set = &c->sets[lpn % c->nsets];
    e = g_hash_table_lookup(c->entries, &lpn);
    if (e) {
        return e;
    }
    if (set->pinned.length == c->ways) {
        return NULL;
    }
    /* A ghost hit goes to main; take it before evictions add ghosts. */
    main = ghost_remove(c, set, lpn) && c->ways > 1;
    /*
     * An eviction callback can drop its locks (a write-back), and another
     * access may then insert this page or take the freed way: look again
     * after each eviction.
     */
    for (tries = 0; set->small.length + set->main.length >=
         c->ways - set->pinned.length; tries++) {
        if (!cache_evict(c, set, evict, keep, opaque)) {
            return NULL;
        }
        e = g_hash_table_lookup(c->entries, &lpn);
        if (e) {
            return e;
        }
        if (set->pinned.length == c->ways || tries >= c->ways) {
            return NULL;
        }
    }
    e = g_new0(FemuCxlEntry, 1);
    e->lpn = lpn;
    e->freq = c->policy == FEMU_CXL_CLOCK;
    entry_attach(c, set, e, main ? FEMU_CXL_MAIN : FEMU_CXL_SMALL);
    g_hash_table_insert(c->entries, &e->lpn, e);
    c->inserts++;
    return e;
}

/* Pinned entries stay; only small and main are evicted. */
bool femu_cxl_cache_clear(FemuCxlCache *c, FemuCxlEvict evict, void *opaque)
{
    uint32_t i;

    if (g_hash_table_size(c->entries) == c->pinned &&
        !g_hash_table_size(c->ghosts)) {
        return true;
    }
    for (i = 0; i < c->nsets; i++) {
        FemuCxlSet *set = &c->sets[i];

        while (set->small.length + set->main.length) {
            if (!cache_evict(c, set, evict, NULL, opaque)) {
                return false;
            }
        }
        while (set->ghost.head) {
            FemuCxlGhost *g = g_queue_pop_head_link(&set->ghost)->data;

            g_hash_table_remove(c->ghosts, &g->lpn);
        }
    }
    return true;
}

void femu_cxl_cache_destroy(FemuCxlCache *c)
{
    /* Hash tables own the entries, including their queue links. */
    g_clear_pointer(&c->entries, g_hash_table_destroy);
    g_clear_pointer(&c->ghosts, g_hash_table_destroy);
    g_clear_pointer(&c->sets, g_free);
    c->pinned = 0;
    c->nsets = 0;
}

bool femu_cxl_cache_all_pinned(FemuCxlCache *c, uint64_t lpn)
{
    FemuCxlSet *set = femu_cxl_cache_set(c, lpn);

    return set && set->pinned.length == c->ways;
}

uint32_t femu_cxl_cache_pin_room(FemuCxlCache *c, uint64_t lpn)
{
    FemuCxlSet *set = femu_cxl_cache_set(c, lpn);

    return set ? c->ways - set->pinned.length : 0;
}

void femu_cxl_cache_pin(FemuCxlCache *c, FemuCxlEntry *e)
{
    if (e->queue != FEMU_CXL_PINNED) {
        entry_move(c, femu_cxl_cache_set(c, e->lpn), e, FEMU_CXL_PINNED);
        c->pinned++;
    }
}

/* Requeue as a fresh insert would; under LIFO that makes it the next victim. */
void femu_cxl_cache_unpin(FemuCxlCache *c, FemuCxlEntry *e)
{
    if (e->queue == FEMU_CXL_PINNED) {
        entry_move(c, femu_cxl_cache_set(c, e->lpn), e,
                   c->policy == FEMU_CXL_S3FIFO && c->ways > 1 ?
                   FEMU_CXL_MAIN : FEMU_CXL_SMALL);
        c->pinned--;
    }
}

void femu_cxl_cache_unpin_all(FemuCxlCache *c)
{
    uint32_t i;

    for (i = 0; c->pinned && i < c->nsets; i++) {
        while (c->sets[i].pinned.head) {
            femu_cxl_cache_unpin(c, c->sets[i].pinned.head->data);
        }
    }
}

/* Drop one entry, pinned or not, without leaving a ghost behind. */
bool femu_cxl_cache_remove(FemuCxlCache *c, FemuCxlEntry *e,
                           FemuCxlEvict evict, void *opaque)
{
    FemuCxlSet *set = femu_cxl_cache_set(c, e->lpn);

    if (evict && !evict(opaque, e)) {
        return false;
    }
    if (e->queue == FEMU_CXL_PINNED) {
        c->pinned--;
    }
    entry_detach(c, set, e);
    ghost_remove(c, set, e->lpn);
    g_hash_table_remove(c->entries, &e->lpn);
    return true;
}

/*
 * Write back dirty pinned entries; they stay resident and pinned. Callers
 * revoke direct mappings first, so the dirty bit is current here.
 */
bool femu_cxl_cache_clean_pinned(FemuCxlCache *c, FemuCxlEvict wb,
                                 void *opaque)
{
    uint32_t i;

    for (i = 0; c->pinned && i < c->nsets; i++) {
        GList *l;

        for (l = c->sets[i].pinned.head; l; l = l->next) {
            FemuCxlEntry *e = l->data;

            if (!e->dirty) {
                continue;
            }
            if (wb && !wb(opaque, e)) {
                return false;
            }
            e->dirty = false;
        }
    }
    return true;
}

/* Whether every pinned entry still fits the geometry @pages / @ways. */
bool femu_cxl_cache_pins_fit(FemuCxlCache *c, uint32_t pages, uint32_t ways)
{
    g_autoptr(GHashTable) counts = NULL;
    uint32_t nsets = pages / ways;
    uint32_t i;

    if (!c->pinned) {
        return true;
    }
    if (!nsets || c->pinned > pages) {
        return false;
    }
    /* Even if all pins collide, they fit in one set. */
    if (c->pinned <= ways) {
        return true;
    }
    counts = g_hash_table_new(g_direct_hash, g_direct_equal);
    for (i = 0; i < c->nsets; i++) {
        GList *l;

        for (l = c->sets[i].pinned.head; l; l = l->next) {
            gpointer key = GUINT_TO_POINTER(((FemuCxlEntry *)l->data)->lpn %
                                            nsets);
            uint32_t n = GPOINTER_TO_UINT(g_hash_table_lookup(counts, key));

            if (n == ways) {
                return false;
            }
            g_hash_table_insert(counts, key, GUINT_TO_POINTER(n + 1));
        }
    }
    return true;
}

/*
 * Rebuild with a new geometry, keeping pinned pages pinned. The caller has
 * evicted everything else and written the pinned pages back, and checked
 * femu_cxl_cache_pins_fit(); event totals carry over.
 */
bool femu_cxl_cache_rebuild(FemuCxlCache *c, uint32_t pages, uint32_t ways)
{
    GQueue pins = G_QUEUE_INIT;
    GList *link;

    /* A write-back callback may have dropped the lock since preflight. */
    if (g_hash_table_size(c->entries) != c->pinned ||
        g_hash_table_size(c->ghosts) ||
        !femu_cxl_cache_pins_fit(c, pages, ways)) {
        return false;
    }

    /*
     * Only clean pinned entries remain. Keep the index and gather their
     * links in set order before releasing the old geometry. In particular
     * an unpinned resize needs no walk of the old sets.
     */
    for (uint32_t i = 0; pins.length < c->pinned && i < c->nsets; i++) {
        while ((link = g_queue_pop_head_link(&c->sets[i].pinned))) {
            g_queue_push_tail_link(&pins, link);
        }
    }
    g_free(c->sets);
    c->ways = ways;
    c->nsets = pages / ways;
    c->sets = g_new0(FemuCxlSet, c->nsets);
    while ((link = g_queue_pop_head_link(&pins))) {
        FemuCxlEntry *e = link->data;
        FemuCxlSet *set = femu_cxl_cache_set(c, e->lpn);

        /* Reset the same policy and direct mapping hints as a fresh pin. */
        e->freq = c->policy == FEMU_CXL_CLOCK;
        e->der_hits = 0;
        e->der_displaced = false;
        e->der_ahead = false;
        g_queue_push_tail_link(&set->pinned, link);
    }
    c->generation++;
    return true;
}

/*
 * Non-destructive live geometry resize: re-index pinned, hot (main), and cold
 * (small) entries into a new (@pages, @ways) set layout without flushing the
 * whole cache. Overflow unpinned entries in a narrower target set are evicted
 * cold-first via @evict. Returns false without modifying @c if the geometry is
 * invalid, pins do not fit, or any entry has an in-flight write-back.
 */
bool femu_cxl_cache_rehash(FemuCxlCache *c, uint32_t pages, uint32_t ways,
                           FemuCxlEvict evict, void *opaque)
{
    GQueue pins = G_QUEUE_INIT;
    GQueue hot = G_QUEUE_INIT;
    GQueue cold = G_QUEUE_INIT;
    GHashTableIter it;
    gpointer val;
    GList *link;

    if (!pages || !ways || ways > pages || pages % ways ||
        !femu_cxl_cache_pins_fit(c, pages, ways)) {
        return false;
    }
    g_hash_table_iter_init(&it, c->entries);
    while (g_hash_table_iter_next(&it, NULL, &val)) {
        FemuCxlEntry *e = val;

        if (e->writeback) {
            return false;
        }
    }

    g_hash_table_remove_all(c->ghosts);
    for (uint32_t i = 0; i < c->nsets; i++) {
        FemuCxlSet *old = &c->sets[i];

        g_queue_clear(&old->ghost);
        while ((link = g_queue_pop_head_link(&old->pinned))) {
            g_queue_push_tail_link(&pins, link);
        }
        while (old->main.head) {
            FemuCxlEntry *e = old->main.head->data;

            entry_detach(c, old, e);
            g_queue_push_tail_link(&hot, &e->link);
        }
        while (old->small.head) {
            FemuCxlEntry *e = old->small.head->data;

            entry_detach(c, old, e);
            g_queue_push_tail_link(&cold, &e->link);
        }
    }

    g_free(c->sets);
    c->ways = ways;
    c->nsets = pages / ways;
    c->sets = g_new0(FemuCxlSet, c->nsets);

    while ((link = g_queue_pop_head_link(&pins))) {
        FemuCxlEntry *e = link->data;
        FemuCxlSet *set = femu_cxl_cache_set(c, e->lpn);

        e->freq = c->policy == FEMU_CXL_CLOCK;
        e->der_hits = 0;
        e->der_displaced = false;
        e->der_ahead = false;
        entry_attach(c, set, e, FEMU_CXL_PINNED);
    }

    for (int pass = 0; pass < 2; pass++) {
        GQueue *src = pass == 0 ? &hot : &cold;

        while ((link = g_queue_pop_head_link(src))) {
            FemuCxlEntry *e = link->data;
            FemuCxlSet *set = femu_cxl_cache_set(c, e->lpn);
            FemuCxlQueue target = pass == 0 ? FEMU_CXL_MAIN : FEMU_CXL_SMALL;
            uint32_t occ = set->pinned.length + set->main.length +
                           set->small.length;

            if (occ >= c->ways) {
                if (evict) {
                    evict(opaque, e);
                }
                c->evictions++;
                g_hash_table_remove(c->entries, &e->lpn);
                continue;
            }
            if (target == FEMU_CXL_MAIN && c->policy == FEMU_CXL_ADAPTIVE) {
                uint32_t unpinned = c->ways - set->pinned.length;
                uint32_t hot_cap = unpinned == 1 ? 1 : unpinned / 2;

                if (set->main.length >= hot_cap) {
                    target = FEMU_CXL_SMALL;
                }
            }
            e->der_hits = 0;
            e->der_displaced = false;
            e->der_ahead = false;
            entry_attach(c, set, e, target);
        }
    }
    c->generation++;
    return true;
}
