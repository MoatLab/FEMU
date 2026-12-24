/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The write plan of bbssd preconditioning (precon_fill_pct). Pure
 * functions with no FTL state: the FTL, the unit test
 * (tests/unit/test-precon-math.c) and the qtest that replays the plan
 * through NVMe writes all use this header, so all three write the same
 * pages in the same order.
 *
 * Phase 1 writes @fill distinct logical pages once each: either 0 to
 * fill - 1 in order (PRECON_FILL_SEQ) or a seeded cycle-walking Feistel
 * permutation over [0, pages) (PRECON_FILL_PERMUTED). Phase 2 overwrites
 * @overwrite pages chosen exclusively from that filled set: in order
 * ("seq"), uniformly ("rand"), or skewed ("hotcold").
 */
#ifndef __FEMU_BBSSD_FTL_PRECON_MATH_H
#define __FEMU_BBSSD_FTL_PRECON_MATH_H

#include <stdint.h>
#include <stdbool.h>

/* the most phase 2 writes, in percent of the filled pages */
#define PRECON_OVERWRITE_MAX_PCT 1000

/* step of the splitmix64 sequence */
#define PRECON_GOLDEN 0x9e3779b97f4a7c15ULL

enum {
    PRECON_FILL_SEQ = 0,
    PRECON_FILL_PERMUTED = 1,
};

enum {
    PRECON_PAT_RAND = 0,
    PRECON_PAT_SEQ = 1,
    PRECON_PAT_HOTCOLD = 2,
};

typedef struct PreconPlan {
    uint64_t pages;         /* addressable logical pages */
    uint64_t fill;          /* phase 1 pages */
    uint64_t overwrite;     /* phase 2 writes */
    uint64_t hot_pages;     /* hot subset of @fill (PRECON_PAT_HOTCOLD) */
    uint32_t hot_write_pct; /* % of phase 2 writes targeting @hot_pages */
    int      fill_mode;     /* PRECON_FILL_* */
    int      pattern;       /* PRECON_PAT_* */
    bool     seq;           /* true when pattern == PRECON_PAT_SEQ */
    uint64_t perm_keys[4];  /* Feistel round keys for PRECON_FILL_PERMUTED */
    uint32_t perm_half;     /* half-block bit width in [1, 32] */
    uint64_t state;         /* phase 2 splitmix64 state */
    uint64_t done;          /* writes planned so far, both phases */
} PreconPlan;

/* phase 1 pages: @fill_pct percent of @pages logical pages, rounded down */
static inline uint64_t precon_fill_pages(uint64_t pages, uint32_t fill_pct)
{
    return (uint64_t)(((unsigned __int128)pages * fill_pct) / 100);
}

/* phase 2 writes: @pct percent of @fill, rounded down */
static inline uint64_t precon_overwrite_pages(uint64_t fill, uint32_t pct)
{
    return (uint64_t)(((unsigned __int128)fill * pct) / 100);
}

/* the splitmix64 output after one step of @state */
static inline uint64_t precon_rand_next(uint64_t *state)
{
    uint64_t z = (*state += PRECON_GOLDEN);

    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/* stateless splitmix64 finalizer for Feistel round mixing */
static inline uint64_t precon_mix64(uint64_t z)
{
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/* a uniform value below @n from a 64-bit draw, with no modulo bias */
static inline uint64_t precon_scale(uint64_t z, uint64_t n)
{
    return (uint64_t)(((unsigned __int128)z * n) >> 64);
}

/* half-width k in [1, 32] such that 2^(2k) >= @pages (for @pages >= 2) */
static inline uint32_t precon_feistel_half_bits(uint64_t pages)
{
    uint64_t top = pages - 1;
    uint32_t bits = 0;

    while (top > 0) {
        bits++;
        top >>= 1;
    }
    if (bits < 2) {
        bits = 2;
    }
    return (bits + 1) / 2;
}

static inline void precon_perm_setup(uint64_t pages, uint64_t seed,
                                     uint64_t keys[4], uint32_t *half_out)
{
    uint64_t ks = seed ^ 0x5045524d55544531ULL;

    for (int r = 0; r < 4; r++) {
        keys[r] = precon_rand_next(&ks);
    }
    *half_out = pages > 1 ? precon_feistel_half_bits(pages) : 1;
}

/*
 * Bijective cycle-walking 4-round balanced Feistel permutation over
 * [0, @pages). Uses O(1) state and < 4 expected rounds per lookup.
 */
static inline uint64_t precon_permute_with(uint64_t idx, uint64_t pages,
                                           const uint64_t keys[4],
                                           uint32_t half)
{
    uint64_t mask;
    uint64_t x = idx;

    if (pages <= 1 || idx >= pages) {
        return 0;
    }
    /* half is in [1, 32], so (1ULL << half) never shifts by 64. */
    mask = (1ULL << half) - 1;
    do {
        uint64_t lo = x & mask;
        uint64_t hi = (x >> half) & mask;

        for (int r = 0; r < 4; r++) {
            uint64_t f = precon_mix64(hi ^ keys[r]) & mask;
            uint64_t next_lo = hi;
            uint64_t next_hi = (lo ^ f) & mask;

            lo = next_lo;
            hi = next_hi;
        }
        x = (hi << half) | lo;
    } while (x >= pages);
    return x;
}

static inline uint64_t precon_permute(uint64_t idx, uint64_t pages,
                                      uint64_t seed)
{
    uint64_t keys[4];
    uint32_t half;

    precon_perm_setup(pages, seed, keys, &half);
    return precon_permute_with(idx, pages, keys, half);
}

static inline void precon_plan_init_ex(PreconPlan *p, uint64_t pages,
                                       uint32_t fill_pct,
                                       uint32_t overwrite_pct,
                                       int fill_mode, int pattern,
                                       uint32_t hot_pct,
                                       uint32_t hot_write_pct,
                                       uint64_t seed)
{
    p->pages = pages;
    p->fill = precon_fill_pages(pages, fill_pct);
    p->overwrite = precon_overwrite_pages(p->fill, overwrite_pct);
    p->fill_mode = fill_mode;
    p->pattern = pattern;
    p->seq = (pattern == PRECON_PAT_SEQ);
    p->hot_pages = (pattern == PRECON_PAT_HOTCOLD) ?
                   precon_fill_pages(p->fill, hot_pct) : 0;
    p->hot_write_pct = hot_write_pct;
    precon_perm_setup(pages, seed, p->perm_keys, &p->perm_half);
    p->state = seed;
    p->done = 0;
}

static inline void precon_plan_init(PreconPlan *p, uint64_t pages,
                                    uint32_t fill_pct, uint32_t overwrite_pct,
                                    bool seq, uint64_t seed)
{
    precon_plan_init_ex(p, pages, fill_pct, overwrite_pct, PRECON_FILL_SEQ,
                        seq ? PRECON_PAT_SEQ : PRECON_PAT_RAND, 0, 0, seed);
}

/* writes of the whole plan */
static inline uint64_t precon_plan_total(const PreconPlan *p)
{
    return p->fill + p->overwrite;
}

/*
 * The logical page of the next write, or false when the plan is done.
 * The caller writes the pages in the order this returns them.
 */
static inline bool precon_plan_next(PreconPlan *p, uint64_t *lpn)
{
    uint64_t i = p->done;
    uint64_t idx;

    if (i >= precon_plan_total(p)) {
        return false;
    }
    p->done++;
    if (i < p->fill) {
        idx = i;
    } else if (p->pattern == PRECON_PAT_SEQ) {
        idx = (i - p->fill) % p->fill;
    } else if (p->pattern == PRECON_PAT_HOTCOLD &&
               p->hot_pages > 0 && p->hot_pages < p->fill) {
        uint64_t coin = precon_scale(precon_rand_next(&p->state), 100);
        uint64_t draw = precon_rand_next(&p->state);

        if (coin < p->hot_write_pct) {
            idx = precon_scale(draw, p->hot_pages);
        } else {
            idx = p->hot_pages + precon_scale(draw, p->fill - p->hot_pages);
        }
    } else {
        idx = precon_scale(precon_rand_next(&p->state), p->fill);
    }

    if (p->fill_mode == PRECON_FILL_PERMUTED) {
        *lpn = precon_permute_with(idx, p->pages, p->perm_keys, p->perm_half);
    } else {
        *lpn = idx;
    }
    return true;
}

#endif
