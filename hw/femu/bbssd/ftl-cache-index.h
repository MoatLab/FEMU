/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Linear probing for the read and translation caches. Only live slots
 * appear in the index. Both tables have a power-of-two count of buckets,
 * more than twice their slots, so a probe always ends at an empty bucket
 * and the home bucket is a multiply and a mask, not a division.
 */
#ifndef FEMU_FTL_CACHE_INDEX_H
#define FEMU_FTL_CACHE_INDEX_H

typedef struct FtlCacheIndex {
    int32_t *hash;
    uint32_t size;
    const void *slots;
    uint64_t (*key)(const void *slots, uint32_t slot);
} FtlCacheIndex;

/* the largest slot count cache_hash_size() takes */
#define FTL_CACHE_MAX_SLOTS ((1U << 30) - 1)

/* buckets for @slots slots: the least power of two above 2 * @slots */
static inline uint32_t cache_hash_size(uint32_t slots)
{
    uint32_t n = 2;

    while (n <= 2 * slots) {
        n <<= 1;
    }
    return n;
}

static inline uint32_t cache_home(uint64_t key, uint32_t size)
{
    return (uint32_t)((key * UINT64_C(0x9e3779b97f4a7c15)) >> 32) &
           (size - 1);
}

/* the slot after @i in a ring of @n slots, for the CLOCK hands */
static inline uint32_t cache_next(uint32_t i, uint32_t n)
{
    return i + 1 == n ? 0 : i + 1;
}

/* the bucket after @bucket in a table of @size buckets */
static inline uint32_t cache_bucket_next(uint32_t bucket, uint32_t size)
{
    return (bucket + 1) & (size - 1);
}

/* Return the matching bucket or the position for a new key. */
static inline uint32_t cache_probe(FtlCacheIndex idx, uint64_t key)
{
    uint32_t i = cache_home(key, idx.size);

    while (idx.hash[i] >= 0 && idx.key(idx.slots, idx.hash[i]) != key) {
        i = cache_bucket_next(i, idx.size);
    }
    return i;
}

/*
 * Close the hole left by one deletion. Shift an entry back only when
 * its probe from home passes the hole, including across bucket zero.
 * This visits each following bucket in the cluster once.
 */
static inline void cache_erase(FtlCacheIndex idx, uint32_t hole)
{
    uint32_t i = cache_bucket_next(hole, idx.size);

    while (idx.hash[i] >= 0) {
        uint64_t key = idx.key(idx.slots, idx.hash[i]);
        uint32_t home = cache_home(key, idx.size);

        if (hole < i ? (home <= hole || home > i) :
                       (home <= hole && home > i)) {
            idx.hash[hole] = idx.hash[i];
            hole = i;
        }
        i = cache_bucket_next(i, idx.size);
    }
    idx.hash[hole] = -1;
}

#endif
