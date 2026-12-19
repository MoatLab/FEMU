/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Linear probing for the read and translation caches. Only live slots
 * appear in the index. Both tables have more than twice as many buckets
 * as slots, so a probe always ends at an empty bucket.
 */
#ifndef FEMU_FTL_CACHE_INDEX_H
#define FEMU_FTL_CACHE_INDEX_H

typedef struct FtlCacheIndex {
    int32_t *hash;
    uint32_t size;
    const void *slots;
    uint64_t (*key)(const void *slots, uint32_t slot);
} FtlCacheIndex;

static inline uint32_t cache_home(uint64_t key, uint32_t size)
{
    return (key * 2654435761u) % size;
}

static inline uint32_t cache_next(uint32_t bucket, uint32_t size)
{
    return bucket + 1 == size ? 0 : bucket + 1;
}

/* Return the matching bucket or the position for a new key. */
static inline uint32_t cache_probe(FtlCacheIndex idx, uint64_t key)
{
    uint32_t i = cache_home(key, idx.size);

    while (idx.hash[i] >= 0 && idx.key(idx.slots, idx.hash[i]) != key) {
        i = cache_next(i, idx.size);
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
    uint32_t i = cache_next(hole, idx.size);

    while (idx.hash[i] >= 0) {
        uint64_t key = idx.key(idx.slots, idx.hash[i]);
        uint32_t home = cache_home(key, idx.size);

        if (hole < i ? (home <= hole || home > i) :
                       (home <= hole && home > i)) {
            idx.hash[hole] = idx.hash[i];
            hole = i;
        }
        i = cache_next(i, idx.size);
    }
    idx.hash[hole] = -1;
}

#endif
