/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Coherent CXL 3.1 Dynamic Capacity Device (DCD) support for femu-cxl-ssd.
 *
 * Implements CXL r3.1 Section 8.2.9.9.9 mailbox commands 4800h-4803h
 * (Get Dynamic Capacity Configuration, Get Dynamic Capacity Extent List,
 * Add Dynamic Capacity Response, Release Dynamic Capacity) with explicit
 * extent lifecycle states, access gating, cache invalidation, and FTL TRIM
 * on release.
 */
#ifndef FEMU_CXL_DCD_H
#define FEMU_CXL_DCD_H

#include <stdbool.h>
#include <stdint.h>

#define FEMU_CXL_DCD_MAX_REGIONS 8
#define FEMU_CXL_DCD_MAX_EXTENTS 64
#define FEMU_CXL_DCD_BLOCK_SIZE  (2ULL * 1024 * 1024)

typedef enum FemuCxlDcdState {
    FEMU_CXL_DCD_FREE = 0,
    FEMU_CXL_DCD_OFFERED,
    FEMU_CXL_DCD_ACTIVE,
    FEMU_CXL_DCD_REVOKING,
    FEMU_CXL_DCD_DRAINING,
    FEMU_CXL_DCD_RELEASED,
} FemuCxlDcdState;

typedef struct FemuCxlDcdExtent {
    uint64_t start_dpa;
    uint64_t len;
    uint64_t generation;
    uint8_t region_id;
    FemuCxlDcdState state;
} FemuCxlDcdExtent;

typedef struct FemuCxlDcd {
    uint32_t num_regions;
    uint64_t region_size;
    uint64_t block_size;
    uint32_t num_extents;
    uint32_t extent_list_gen;
    FemuCxlDcdExtent extents[FEMU_CXL_DCD_MAX_EXTENTS];
    uint64_t adds;
    uint64_t releases;
    uint64_t rejected_accesses;
    uint64_t cache_invalidations;
    uint64_t ftl_trims;
} FemuCxlDcd;

struct FemuCxlMedia;
struct CXLType3Dev;

void femu_cxl_dcd_init(struct FemuCxlMedia *s, struct CXLType3Dev *ct3d);
void femu_cxl_dcd_reset(struct FemuCxlMedia *s);
bool femu_cxl_dcd_dpa_active(const FemuCxlDcd *dcd, uint64_t dpa,
                             unsigned size);
bool femu_cxl_dcd_offer(struct FemuCxlMedia *s, uint64_t start_dpa,
                        uint64_t len);

#endif
