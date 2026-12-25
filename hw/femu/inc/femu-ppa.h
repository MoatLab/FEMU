/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Unified physical page address (PPA) constants and helpers shared across
 * FEMU's BBSSD and ZNS FTLs.
 *
 * Tier 1 header: pure C11 standard types only (no QEMU or GLib dependencies).
 */

#ifndef FEMU_PPA_H
#define FEMU_PPA_H

#include <stdbool.h>
#include <stdint.h>

#define FEMU_INVALID_PPA   (~(0ULL))
#define FEMU_INVALID_LPN   (~(0ULL))
#define FEMU_UNMAPPED_PPA  (~(0ULL))

static inline bool femu_ppa_is_mapped(uint64_t raw_ppa)
{
    return raw_ppa != FEMU_UNMAPPED_PPA;
}

#endif /* FEMU_PPA_H */
