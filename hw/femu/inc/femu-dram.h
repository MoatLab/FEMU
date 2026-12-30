/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Tier-1 first-order bank-level controller DRAM contention model.
 *
 * Models per-bank open-page row buffers (row hit: tCL, closed row: tRCD + tCL,
 * row conflict: tRP + tRCD + tCL) combined with an optional shared data-bus
 * bandwidth timeline (mbps). Consecutive rows interleave across banks:
 *   row_idx = addr / row_bytes
 *   bank    = row_idx & (nbanks - 1)
 *   row     = row_idx / nbanks
 *
 * Pure standard C header (Tier 1): no QEMU or GLib dependencies.
 */

#ifndef FEMU_INC_DRAM_H
#define FEMU_INC_DRAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FEMU_DRAM_MAX_BANKS     64u

/* Disjoint controller DRAM address-space tags so subsystems do not alias. */
#define FEMU_DRAM_TAG_STAGE     (0ULL << 56)
#define FEMU_DRAM_TAG_WB        (1ULL << 56)
#define FEMU_DRAM_TAG_RCACHE    (2ULL << 56)
#define FEMU_DRAM_TAG_CMT       (3ULL << 56)

typedef struct FemuDramBank {
    uint64_t ready_ns;
    uint64_t open_row;
    bool     row_valid;
} FemuDramBank;

typedef struct FemuDramModel {
    uint32_t nbanks;
    uint32_t row_bytes;
    uint32_t trp_ns;
    uint32_t trcd_ns;
    uint32_t tcl_ns;
    uint32_t mbps;
    uint64_t bus_avail_ns;
    uint64_t row_hits;
    uint64_t row_empty;
    uint64_t row_conflicts;
    FemuDramBank banks[FEMU_DRAM_MAX_BANKS];
} FemuDramModel;

static inline bool femu_dram_is_pow2(uint32_t v)
{
    return v != 0 && (v & (v - 1u)) == 0;
}

static inline void femu_dram_idle(FemuDramModel *d)
{
    uint32_t i;

    d->bus_avail_ns = 0;
    for (i = 0; i < FEMU_DRAM_MAX_BANKS; i++) {
        d->banks[i].ready_ns = 0;
        d->banks[i].open_row = 0;
        d->banks[i].row_valid = false;
    }
}

static inline void femu_dram_reset(FemuDramModel *d)
{
    femu_dram_idle(d);
    d->row_hits = 0;
    d->row_empty = 0;
    d->row_conflicts = 0;
}

static inline bool femu_dram_init(FemuDramModel *d, uint32_t nbanks,
                                  uint32_t row_bytes, uint32_t trp_ns,
                                  uint32_t trcd_ns, uint32_t tcl_ns,
                                  uint32_t mbps)
{
    if (!nbanks) {
        d->nbanks = 0;
        d->row_bytes = row_bytes;
        d->trp_ns = trp_ns;
        d->trcd_ns = trcd_ns;
        d->tcl_ns = tcl_ns;
        d->mbps = mbps;
        femu_dram_reset(d);
        return true;
    }
    if (nbanks > FEMU_DRAM_MAX_BANKS || !femu_dram_is_pow2(nbanks) ||
        row_bytes < 512u || row_bytes > 65536u ||
        !femu_dram_is_pow2(row_bytes)) {
        return false;
    }
    d->nbanks = nbanks;
    d->row_bytes = row_bytes;
    d->trp_ns = trp_ns;
    d->trcd_ns = trcd_ns;
    d->tcl_ns = tcl_ns;
    d->mbps = mbps;
    femu_dram_reset(d);
    return true;
}

/*
 * Book an access covering [addr, addr + bytes) starting no earlier than
 * @stime. Returns the completion timestamp in ns. Caller holds any required
 * synchronization when shared across threads.
 */
static inline uint64_t femu_dram_access(FemuDramModel *d, uint64_t addr,
                                        uint64_t bytes, uint64_t stime)
{
    uint64_t cur = addr;
    uint64_t rem = bytes;
    uint64_t max_done = stime;
    uint64_t rb;

    if (!d->nbanks || !bytes) {
        if (d->mbps && bytes) {
            uint64_t xfer = (bytes * 1000ULL + d->mbps - 1ULL) / d->mbps;
            uint64_t s = d->bus_avail_ns > stime ? d->bus_avail_ns : stime;

            d->bus_avail_ns = s + xfer;
            return d->bus_avail_ns;
        }
        return stime;
    }

    rb = d->row_bytes;
    while (rem > 0) {
        uint64_t row_off = cur & (rb - 1ULL);
        uint64_t chunk = rb - row_off;
        uint64_t row_idx = cur / rb;
        uint32_t bank_id = (uint32_t)(row_idx & (uint64_t)(d->nbanks - 1u));
        uint64_t row_id = row_idx / d->nbanks;
        FemuDramBank *b = &d->banks[bank_id];
        uint64_t t0 = b->ready_ns > stime ? b->ready_ns : stime;
        uint64_t cmd_ns;
        uint64_t xfer_ns = 0;
        uint64_t bus_start, done;

        if (chunk > rem) {
            chunk = rem;
        }
        if (!b->row_valid) {
            cmd_ns = (uint64_t)d->trcd_ns + (uint64_t)d->tcl_ns;
            b->open_row = row_id;
            b->row_valid = true;
            d->row_empty++;
        } else if (b->open_row == row_id) {
            cmd_ns = (uint64_t)d->tcl_ns;
            d->row_hits++;
        } else {
            cmd_ns = (uint64_t)d->trp_ns + (uint64_t)d->trcd_ns +
                     (uint64_t)d->tcl_ns;
            b->open_row = row_id;
            d->row_conflicts++;
        }
        if (d->mbps) {
            xfer_ns = (chunk * 1000ULL + d->mbps - 1ULL) / d->mbps;
        }
        bus_start = t0 + cmd_ns;
        if (d->mbps && d->bus_avail_ns > bus_start) {
            bus_start = d->bus_avail_ns;
        }
        done = bus_start + xfer_ns;
        if (d->mbps) {
            d->bus_avail_ns = done;
        }
        b->ready_ns = done;
        if (done > max_done) {
            max_done = done;
        }
        cur += chunk;
        rem -= chunk;
    }
    return max_done;
}

#endif /* FEMU_INC_DRAM_H */
