#ifndef __FEMU_ZFTL_H
#define __FEMU_ZFTL_H

#include "../nvme.h"
#include "../inc/femu-ppa.h"

#define INVALID_PPA     FEMU_INVALID_PPA
#define INVALID_LPN     FEMU_INVALID_LPN
#define UNMAPPED_PPA    FEMU_UNMAPPED_PPA



/* configure the shared NAND media layer for this ZNS device */
bool zns_nand_media_init(struct zns_ssd *zns, struct NandMedia *bus);
uint64_t zns_zone_reset(struct zns_ssd *zns, uint32_t zone_idx,
                        uint64_t zone_size_lbas, uint64_t lbasz, uint64_t stime);
uint64_t zns_ftl_set_slc(struct zns_ssd *zns, uint32_t zone_idx);
bool zns_ftl_zone_slc(struct zns_ssd *zns, uint32_t zone_idx);
void zns_ftl_clear_mappings(struct zns_ssd *zns, uint64_t start_lpn,
                            uint64_t end_lpn);
void zns_ftl_rebuild_wear_pools(struct zns_ssd *zns, uint32_t num_zones);
void zns_ftl_flush_all_caches(struct zns_ssd *zns, uint64_t stime);
bool zns_ftl_check_wear_pools(struct zns_ssd *zns, uint32_t num_zones);

#ifdef FEMU_DEBUG_ZFTL
#define ftl_debug(fmt, ...) \
    do { printf("[FEMU] ZFTL-Dbg: " fmt, ## __VA_ARGS__); } while (0)
#else
#define ftl_debug(fmt, ...) \
    do { } while (0)
#endif

#define ftl_err(fmt, ...) \
    do { fprintf(stderr, "[FEMU] ZFTL-Err: " fmt, ## __VA_ARGS__); } while (0)

#define ftl_log(fmt, ...) \
    do { printf("[FEMU] ZFTL-Log: " fmt, ## __VA_ARGS__); } while (0)


/*
 * FTL invariant checks. Off in the normal build to keep the I/O path
 * short; FEMU_DEBUG_FTL arms them together with the debug chatter, and
 * FEMU_FTL_ASSERT arms them alone, which is what the sanitizer build in
 * CI uses so a bound violation aborts instead of corrupting state.
 */
#if defined(FEMU_DEBUG_FTL) || defined(FEMU_FTL_ASSERT)
#define ftl_assert(expression) assert(expression)
#else
#define ftl_assert(expression)
#endif

#endif
