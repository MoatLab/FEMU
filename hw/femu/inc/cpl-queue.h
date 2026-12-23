/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Per-poller I/O completion deadline queue: an O(1) 2-level bitmap-indexed
 * timing wheel at 2.048 us resolution (4,096 slots = 8.388 ms direct O(1)
 * window, well within the <= 5 us emulation accuracy budget for tens-of-us
 * NAND flash) backed by a 64-byte-cache-line-aligned 4-ary inline
 * {expire_time, req} overflow min-heap for multi-ms outliers and non-realtime
 * exact-ns clocks (replay_clock, test_oc12_clock, csd_pause).
 *
 * Deadlines round up to the end of their 2.048 us tick ((exp + 2047) >> 11)
 * so completions never fire before req->expire_time (keeping stage histograms
 * non-negative) while insert, peek_expire, and pop run in O(1) independent of
 * queue depth without touching NvmeRequest cache lines.
 */

#ifndef FEMU_CPL_QUEUE_H
#define FEMU_CPL_QUEUE_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef unlikely
#define unlikely(x) __builtin_expect(!!(x), 0)
#endif
#ifndef likely
#define likely(x)   __builtin_expect(!!(x), 1)
#endif

/*
 * 2.048 us (2,048 ns = 1 << 11 ns) per wheel slot; 4,096 slots (64 x 64
 * 2-level bitmap) cover 8.388 ms directly in O(1).
 */
#define FEMU_CPLQ_TICK_SHIFT  11
#define FEMU_CPLQ_TICK_NS     (1ULL << FEMU_CPLQ_TICK_SHIFT)
#define FEMU_CPLQ_WHEEL_SLOTS 4096U
#define FEMU_CPLQ_WHEEL_MASK  (FEMU_CPLQ_WHEEL_SLOTS - 1U)

/*
 * 16-byte inline key-value entry for the overflow 4-ary heap.
 * Active nodes sit densely at [3 .. 3 + heap_cnt - 1] so every 4-sibling
 * group ((i - 2) << 2 .. +3) aligns to one 64-byte cache line.
 */
#define FEMU_CPLQ_HEAP_ROOT 3

typedef struct FemuCplEnt {
    int64_t expire_time;
    void   *req;
} FemuCplEnt;

typedef struct FemuCplBucket {
    uint32_t head;
    uint32_t tail;
} FemuCplBucket;

typedef struct FemuCplNode {
    void    *req;
    uint32_t next;
    uint32_t pad;
} FemuCplNode;

typedef struct FemuCplQueue {
    /* Hot cache line 0: O(1) wheel cursors, counts, and top-level bitmap */
    size_t        w_cnt;
    uint64_t      min_tick;
    uint64_t      max_tick;
    uint64_t      w_top;
    size_t        heap_cnt;
    size_t        heap_cap;
    uint32_t      free_head;
    uint32_t      pool_used;
    uint32_t      pool_cap;
    uint32_t      pad0;
    FemuCplNode  *pool;     /* 1-indexed [1 .. pool_cap] LIFO node pool */
    FemuCplEnt   *heap;     /* 64-byte aligned 4-ary overflow min-heap */
    uint64_t      w_map[64];
    FemuCplBucket buckets[FEMU_CPLQ_WHEEL_SLOTS];
} FemuCplQueue;

static inline void *femu_cplq_alloc_aligned(size_t bytes)
{
    void *p = NULL;

    if (posix_memalign(&p, 64, bytes) != 0) {
        return NULL;
    }
    return p;
}

static inline FemuCplQueue *femu_cplq_init(size_t hint_cap)
{
    uint32_t p_cap = 4096;
    size_t h_cap = 256;
    FemuCplQueue *q;

    if (hint_cap > 0 && hint_cap < 256) {
        p_cap = 32;
        while (p_cap < hint_cap) {
            p_cap <<= 1;
        }
        h_cap = (size_t)p_cap + FEMU_CPLQ_HEAP_ROOT;
    }

    q = (FemuCplQueue *)femu_cplq_alloc_aligned(sizeof(*q));
    if (!q) {
        return NULL;
    }
    memset(q, 0, sizeof(*q));

    q->pool = (FemuCplNode *)femu_cplq_alloc_aligned(
        ((size_t)p_cap + 1) * sizeof(FemuCplNode));
    q->heap = (FemuCplEnt *)femu_cplq_alloc_aligned(
        h_cap * sizeof(FemuCplEnt));
    if (!q->pool || !q->heap) {
        free(q->pool);
        free(q->heap);
        free(q);
        return NULL;
    }
    q->pool_cap = p_cap;
    q->heap_cap = h_cap;
    return q;
}

static inline void femu_cplq_free(FemuCplQueue *q)
{
    if (!q) {
        return;
    }
    free(q->pool);
    free(q->heap);
    free(q);
}

static inline size_t femu_cplq_size(const FemuCplQueue *q)
{
    return q->w_cnt + q->heap_cnt;
}

static inline bool femu_cplq_pool_grow(FemuCplQueue *q)
{
    uint32_t new_cap = q->pool_cap << 1;
    FemuCplNode *np;

    if (new_cap <= q->pool_cap) {
        return false;
    }
    np = (FemuCplNode *)femu_cplq_alloc_aligned(
        ((size_t)new_cap + 1) * sizeof(FemuCplNode));
    if (!np) {
        return false;
    }
    memcpy(np, q->pool, ((size_t)q->pool_used + 1) * sizeof(FemuCplNode));
    free(q->pool);
    q->pool = np;
    q->pool_cap = new_cap;
    return true;
}

static inline bool femu_cplq_heap_grow(FemuCplQueue *q)
{
    size_t new_cap = q->heap_cap << 1;
    FemuCplEnt *nh;

    if (new_cap <= q->heap_cap) {
        return false;
    }
    nh = (FemuCplEnt *)femu_cplq_alloc_aligned(new_cap * sizeof(FemuCplEnt));
    if (!nh) {
        return false;
    }
    memcpy(nh + FEMU_CPLQ_HEAP_ROOT, q->heap + FEMU_CPLQ_HEAP_ROOT,
           q->heap_cnt * sizeof(FemuCplEnt));
    free(q->heap);
    q->heap = nh;
    q->heap_cap = new_cap;
    return true;
}

static inline void femu_cplq_heap_sift_up(FemuCplEnt *h, size_t i,
                                          FemuCplEnt moving)
{
    while (i > FEMU_CPLQ_HEAP_ROOT) {
        size_t p = (i >> 2) + 2;

        if (h[p].expire_time <= moving.expire_time) {
            break;
        }
        h[i] = h[p];
        i = p;
    }
    h[i] = moving;
}

static inline void femu_cplq_heap_sift_down(FemuCplEnt *h, size_t i,
                                            size_t end, FemuCplEnt moving)
{
    size_t c = (i - 2) << 2;

    while (c < end) {
        size_t mc = c;
        int64_t mexp = h[c].expire_time;

        if (likely(c + 3 < end)) {
            int64_t e1 = h[c + 1].expire_time;
            int64_t e2 = h[c + 2].expire_time;
            int64_t e3 = h[c + 3].expire_time;

            if (e1 < mexp) {
                mexp = e1;
                mc = c + 1;
            }
            if (e2 < mexp) {
                mexp = e2;
                mc = c + 2;
            }
            if (e3 < mexp) {
                mexp = e3;
                mc = c + 3;
            }
        } else {
            if (c + 1 < end && h[c + 1].expire_time < mexp) {
                mexp = h[c + 1].expire_time;
                mc = c + 1;
            }
            if (c + 2 < end && h[c + 2].expire_time < mexp) {
                mexp = h[c + 2].expire_time;
                mc = c + 2;
            }
        }
        if (moving.expire_time <= mexp) {
            break;
        }
        h[i] = h[mc];
        i = mc;
        c = (i - 2) << 2;
    }
    h[i] = moving;
}

static inline int femu_cplq_heap_insert(FemuCplQueue *q, void *req,
                                        int64_t exp)
{
    size_t pos = FEMU_CPLQ_HEAP_ROOT + q->heap_cnt;

    if (unlikely(pos >= q->heap_cap)) {
        if (!femu_cplq_heap_grow(q)) {
            return 1;
        }
    }
    q->heap_cnt++;
    femu_cplq_heap_sift_up(q->heap, pos,
                           (FemuCplEnt){ .expire_time = exp, .req = req });
    return 0;
}

static inline int femu_cplq_insert_mode(FemuCplQueue *q, void *req,
                                        int64_t exp, bool exact_ns)
{
    uint64_t tick;
    unsigned slot;
    uint32_t id;
    FemuCplBucket *b;

    if (unlikely(exact_ns || exp > INT64_MAX - (int64_t)FEMU_CPLQ_TICK_NS)) {
        return femu_cplq_heap_insert(q, req, exp);
    }

    tick = likely(exp > 0) ?
           (((uint64_t)exp + (FEMU_CPLQ_TICK_NS - 1ULL)) >>
            FEMU_CPLQ_TICK_SHIFT) : 0;

    if (q->w_cnt == 0) {
        q->min_tick = tick;
        q->max_tick = tick;
    } else if (likely(tick >= q->min_tick)) {
        if (unlikely(tick - q->min_tick >= FEMU_CPLQ_WHEEL_SLOTS)) {
            return femu_cplq_heap_insert(q, req,
                                         (int64_t)(tick <<
                                                   FEMU_CPLQ_TICK_SHIFT));
        }
        if (tick > q->max_tick) {
            q->max_tick = tick;
        }
    } else {
        if (unlikely(q->max_tick - tick >= FEMU_CPLQ_WHEEL_SLOTS)) {
            return femu_cplq_heap_insert(q, req,
                                         (int64_t)(tick <<
                                                   FEMU_CPLQ_TICK_SHIFT));
        }
        q->min_tick = tick;
    }

    if (likely(q->free_head != 0)) {
        id = q->free_head;
        q->free_head = q->pool[id].next;
    } else {
        if (unlikely(q->pool_used >= q->pool_cap)) {
            if (!femu_cplq_pool_grow(q)) {
                return 1;
            }
        }
        id = ++q->pool_used;
    }

    q->pool[id].req = req;
    q->pool[id].next = 0;

    slot = (unsigned)(tick & FEMU_CPLQ_WHEEL_MASK);
    b = &q->buckets[slot];
    if (b->tail) {
        q->pool[b->tail].next = id;
        b->tail = id;
    } else {
        unsigned w = slot >> 6;
        uint64_t bit = 1ULL << (slot & 63U);

        b->head = id;
        b->tail = id;
        q->w_map[w] |= bit;
        q->w_top |= (1ULL << w);
    }
    q->w_cnt++;
    return 0;
}

static inline int femu_cplq_insert(FemuCplQueue *q, void *req, int64_t exp)
{
    return femu_cplq_insert_mode(q, req, exp, false);
}

static inline int femu_cplq_insert_exact(FemuCplQueue *q, void *req,
                                         int64_t exp)
{
    return femu_cplq_insert_mode(q, req, exp, true);
}

/*
 * O(1) earliest deadline check without touching bucket arrays, pool nodes,
 * or NvmeRequest cache lines while requests are still in flight.
 */
static inline bool femu_cplq_peek_expire(const FemuCplQueue *q,
                                         int64_t *exp_out)
{
    int64_t w_exp;

    if (likely(q->heap_cnt == 0)) {
        if (!q->w_cnt) {
            return false;
        }
        *exp_out = (int64_t)(q->min_tick << FEMU_CPLQ_TICK_SHIFT);
        return true;
    }
    if (!q->w_cnt) {
        *exp_out = q->heap[FEMU_CPLQ_HEAP_ROOT].expire_time;
        return true;
    }
    w_exp = (int64_t)(q->min_tick << FEMU_CPLQ_TICK_SHIFT);
    *exp_out = w_exp <= q->heap[FEMU_CPLQ_HEAP_ROOT].expire_time ?
               w_exp : q->heap[FEMU_CPLQ_HEAP_ROOT].expire_time;
    return true;
}

static inline void *femu_cplq_peek(const FemuCplQueue *q)
{
    int64_t w_exp;

    if (likely(q->heap_cnt == 0)) {
        if (!q->w_cnt) {
            return NULL;
        }
        return q->pool[q->buckets[q->min_tick &
                                  FEMU_CPLQ_WHEEL_MASK].head].req;
    }
    if (!q->w_cnt) {
        return q->heap[FEMU_CPLQ_HEAP_ROOT].req;
    }
    w_exp = (int64_t)(q->min_tick << FEMU_CPLQ_TICK_SHIFT);
    if (w_exp <= q->heap[FEMU_CPLQ_HEAP_ROOT].expire_time) {
        return q->pool[q->buckets[q->min_tick &
                                  FEMU_CPLQ_WHEEL_MASK].head].req;
    }
    return q->heap[FEMU_CPLQ_HEAP_ROOT].req;
}

static inline void femu_cplq_advance_min_tick(FemuCplQueue *q, unsigned slot)
{
    unsigned w0 = slot >> 6;
    unsigned b0 = slot & 63U;
    uint64_t m = q->w_map[w0] & ~(1ULL << b0);
    uint64_t rem;

    q->w_map[w0] = m;
    if (!m) {
        q->w_top &= ~(1ULL << w0);
    }
    if (!q->w_cnt) {
        return;
    }
    rem = m & (~0ULL << b0);
    if (rem) {
        q->min_tick += (uint64_t)__builtin_ctzll(rem) - b0;
    } else {
        uint64_t hi = (w0 < 63U) ? (q->w_top & (~0ULL << (w0 + 1U))) : 0;
        unsigned w = hi ? (unsigned)__builtin_ctzll(hi) :
                          (unsigned)__builtin_ctzll(q->w_top);
        unsigned s = (w << 6) | (unsigned)__builtin_ctzll(q->w_map[w]);

        q->min_tick += (s - slot) & FEMU_CPLQ_WHEEL_MASK;
    }
}

static inline void *femu_cplq_pop_wheel(FemuCplQueue *q)
{
    unsigned slot = (unsigned)(q->min_tick & FEMU_CPLQ_WHEEL_MASK);
    FemuCplBucket *b = &q->buckets[slot];
    uint32_t id = b->head;
    uint32_t next_id = q->pool[id].next;
    void *ret = q->pool[id].req;

    q->pool[id].next = q->free_head;
    q->free_head = id;
    q->w_cnt--;

    if (likely(next_id != 0)) {
        b->head = next_id;
    } else {
        b->head = 0;
        b->tail = 0;
        femu_cplq_advance_min_tick(q, slot);
    }
    return ret;
}

static inline void *femu_cplq_pop_heap(FemuCplQueue *q)
{
    void *ret = q->heap[FEMU_CPLQ_HEAP_ROOT].req;

    q->heap_cnt--;
    if (q->heap_cnt > 0) {
        FemuCplEnt last = q->heap[FEMU_CPLQ_HEAP_ROOT + q->heap_cnt];

        femu_cplq_heap_sift_down(q->heap, FEMU_CPLQ_HEAP_ROOT,
                                 FEMU_CPLQ_HEAP_ROOT + q->heap_cnt, last);
    }
    return ret;
}

static inline void *femu_cplq_pop(FemuCplQueue *q)
{
    int64_t w_exp;

    if (likely(q->heap_cnt == 0)) {
        return q->w_cnt ? femu_cplq_pop_wheel(q) : NULL;
    }
    if (!q->w_cnt) {
        return femu_cplq_pop_heap(q);
    }
    w_exp = (int64_t)(q->min_tick << FEMU_CPLQ_TICK_SHIFT);
    if (w_exp <= q->heap[FEMU_CPLQ_HEAP_ROOT].expire_time) {
        return femu_cplq_pop_wheel(q);
    }
    return femu_cplq_pop_heap(q);
}

static inline void femu_cplq_remove_if(FemuCplQueue *q,
                                       int (*match)(void *, void *), void *arg)
{
    uint64_t top;
    size_t dst;

    if (!q) {
        return;
    }
    if (!match) {
        top = q->w_top;
        while (top) {
            unsigned w = (unsigned)__builtin_ctzll(top);
            uint64_t m = q->w_map[w];

            top &= top - 1ULL;
            q->w_map[w] = 0;
            while (m) {
                unsigned bit = (unsigned)__builtin_ctzll(m);
                unsigned s = (w << 6) | bit;

                m &= m - 1ULL;
                q->buckets[s].head = 0;
                q->buckets[s].tail = 0;
            }
        }
        q->w_top = 0;
        q->w_cnt = 0;
        q->free_head = 0;
        q->pool_used = 0;
        q->heap_cnt = 0;
        return;
    }

    if (q->w_cnt) {
        uint64_t old_min = q->min_tick;
        unsigned old_slot = (unsigned)(old_min & FEMU_CPLQ_WHEEL_MASK);
        uint64_t new_min = UINT64_MAX;
        uint64_t new_max = 0;

        top = q->w_top;
        while (top) {
            unsigned w = (unsigned)__builtin_ctzll(top);
            uint64_t m = q->w_map[w];

            top &= top - 1ULL;
            while (m) {
                unsigned bit = (unsigned)__builtin_ctzll(m);
                unsigned s = (w << 6) | bit;
                FemuCplBucket *b = &q->buckets[s];
                uint32_t cur = b->head;
                uint32_t nh = 0;
                uint32_t nt = 0;

                m &= m - 1ULL;
                while (cur) {
                    uint32_t nxt = q->pool[cur].next;

                    if (match(q->pool[cur].req, arg)) {
                        q->pool[cur].next = q->free_head;
                        q->free_head = cur;
                        q->w_cnt--;
                    } else {
                        q->pool[cur].next = 0;
                        if (nt) {
                            q->pool[nt].next = cur;
                        } else {
                            nh = cur;
                        }
                        nt = cur;
                    }
                    cur = nxt;
                }
                b->head = nh;
                b->tail = nt;
                if (!nh) {
                    q->w_map[w] &= ~(1ULL << bit);
                    if (!q->w_map[w]) {
                        q->w_top &= ~(1ULL << w);
                    }
                } else {
                    uint64_t t = old_min +
                                 ((s - old_slot) & FEMU_CPLQ_WHEEL_MASK);

                    if (t < new_min) {
                        new_min = t;
                    }
                    if (t > new_max) {
                        new_max = t;
                    }
                }
            }
        }
        if (q->w_cnt) {
            q->min_tick = new_min;
            q->max_tick = new_max;
        }
    }

    dst = 0;
    for (size_t i = 0; i < q->heap_cnt; i++) {
        FemuCplEnt e = q->heap[FEMU_CPLQ_HEAP_ROOT + i];

        if (!match(e.req, arg)) {
            q->heap[FEMU_CPLQ_HEAP_ROOT + dst] = e;
            dst++;
        }
    }
    if (dst == q->heap_cnt) {
        return;
    }
    q->heap_cnt = dst;
    if (dst > 1) {
        size_t end = FEMU_CPLQ_HEAP_ROOT + dst;
        size_t last_parent = ((end - 1) >> 2) + 2;

        for (size_t i = last_parent; i >= FEMU_CPLQ_HEAP_ROOT; i--) {
            femu_cplq_heap_sift_down(q->heap, i, end, q->heap[i]);
        }
    }
}

#endif /* FEMU_CPL_QUEUE_H */
