/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FEMU_TRANSPORT_NVME_BLOCK_H
#define FEMU_TRANSPORT_NVME_BLOCK_H

#include "femu-model.h"
#include <time.h>
#include <errno.h>

static bool transport_paced;

static inline uint64_t transport_arrival(uint64_t *next, uint64_t step)
{
    struct timespec ts;
    uint64_t now = *next;

    if (transport_paced) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
    }
    *next += step;
    return now;
}

static inline void transport_complete(uint64_t deadline)
{
    if (transport_paced && deadline) {
        struct timespec ts = {
            .tv_sec = deadline / 1000000000,
            .tv_nsec = deadline % 1000000000,
        };

        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME,
                               &ts, NULL) == EINTR) {
        }
    }
}

static inline bool femu_transport_u64(const char *s, uint64_t *out)
{
    uint64_t v = 0;

    if (!s || !*s) {
        return false;
    }
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        uint64_t digit = *p - '0';

        if (v > (UINT64_MAX - digit) / 10) {
            return false;
        }
        v = v * 10 + digit;
    }
    *out = v;
    return true;
}

/* Both targets advertise one namespace. Only Flush accepts broadcast. */
static inline bool femu_block_nsid_valid(uint8_t opcode, uint32_t nsid)
{
    return nsid == 1 || (opcode == 0 && nsid == UINT32_MAX);
}

enum {
    FEMU_DSM_MAX_RANGES = 256,
    FEMU_DSM_RANGE_BYTES = 16,
    FEMU_DSM_DEALLOCATE = 1U << 2,
};

static inline uint32_t femu_block_load32(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* Call after fetching the full range list, before taking the engine lock. */
static inline void femu_block_decode_dsm(FtlDiscardRange *ranges,
                                         const uint8_t *data, uint32_t nr)
{
    for (uint32_t i = 0; i < nr; i++, data += FEMU_DSM_RANGE_BYTES) {
        ranges[i].attr = femu_block_load32(data);
        ranges[i].nlb = femu_block_load32(data + 4);
        ranges[i].slba = femu_block_load32(data + 8) |
                         ((uint64_t)femu_block_load32(data + 12) << 32);
    }
}

#endif
