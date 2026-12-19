/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_FEMU_WRITES_H
#define HW_FEMU_WRITES_H

#include <stdint.h>

/*
 * Keep the sum wide through scaling and division. Even with every namespace
 * contributing five 64-bit counts, the product with a 32-bit page size fits.
 */
static inline __uint128_t femu_media_pages(__uint128_t nand, __uint128_t gc,
                                           __uint128_t map, __uint128_t pad,
                                           __uint128_t parity)
{
    return nand + gc + map + pad + parity;
}

static inline uint64_t femu_count64(__uint128_t count)
{
    return count > UINT64_MAX ? UINT64_MAX : (uint64_t)count;
}

static inline uint64_t femu_waf_milli(__uint128_t pages, __uint128_t host)
{
    return host ? femu_count64(pages * 1000 / host) : 0;
}

static inline uint32_t femu_waf_milli32(__uint128_t pages, __uint128_t host)
{
    uint64_t waf = femu_waf_milli(pages, host);

    return waf > UINT32_MAX ? UINT32_MAX : (uint32_t)waf;
}

#endif
