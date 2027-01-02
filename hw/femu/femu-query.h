/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * query-femu: the request the QMP command hands to a controller's FTL
 * thread, the copy of namespace state the thread fills in, and the copy of
 * a zoned namespace that the main loop takes under the zone lock.
 */
#ifndef HW_FEMU_FEMU_QUERY_H
#define HW_FEMU_FEMU_QUERY_H

#include "qapi/qapi-types-femu.h"
#include "nand/nand-media.h"

/* The most line or zone records one call reports per namespace. */
#define FEMU_QUERY_MAX_LINES        4096
#define FEMU_QUERY_DEFAULT_LINES    256

/* the events_file schedule of a controller (femu-events.c) */
struct FemuCtrl;
FemuEvents *femu_events_info(struct FemuCtrl *n, Error **errp);

typedef struct FemuQueryLine {
    uint32_t id;
    uint32_t vpc;
    uint32_t ipc;
    uint32_t erase_min;
    uint32_t erase_max;
    uint8_t cell_bits;
    FemuLineState state;
} FemuQueryLine;

typedef struct FemuQueryBlock {
    uint32_t ch;
    uint32_t lun;
    uint32_t pl;
    uint32_t blk;
    uint32_t erase_cnt;
    uint32_t pe_limit;
    bool overworn;
    bool failed;
} FemuQueryBlock;

typedef struct FemuQueryRuh {
    uint32_t id;
    FemuRuHandleType type;
    uint64_t host_bytes;
    uint64_t media_bytes;
} FemuQueryRuh;

typedef struct FemuQueryRg {
    uint32_t ch0;
    uint32_t nch;
    uint32_t lun0;
    uint32_t nlun;
    uint32_t free_units;
} FemuQueryRg;

typedef struct FemuQueryRu {
    uint32_t group;
    uint32_t unit;
    uint32_t handle;
    uint32_t vpc;
    uint32_t ipc;
    uint32_t erase_min;
    uint32_t erase_max;
    FemuReclaimUnitState state;
    bool has_handle;
} FemuQueryRu;

/*
 * One namespace. The caller fills nsid, generation, offset, max_lines and
 * the buffers; the FTL thread fills the rest. The buffers are sized from
 * the geometry before the request is posted, so the FTL thread never
 * allocates. With flexible data placement, the reclaim unit fields replace
 * the line fields.
 */
typedef struct FemuQueryNs {
    uint32_t nsid;
    uint64_t generation;
    int status;                 /* 0, or -ENOENT when the namespace changed */

    uint32_t nchs;
    uint32_t luns_per_ch;
    uint32_t pls_per_lun;
    uint32_t blks_per_pl;
    uint32_t pgs_per_blk;
    uint32_t page_size;
    uint32_t pgs_per_line;
    uint32_t tt_lines;
    uint64_t tt_secs;
    uint64_t tt_pgs;
    uint64_t tt_blks;

    uint64_t host_pages;
    uint64_t nand_pages;
    uint64_t gc_pages;
    /* an FTL that namespaces share: this namespace's own pages */
    bool ns_ctr_on;
    uint64_t ns_host_pages;
    uint64_t ns_nand_pages;
    uint64_t ns_gc_pages;
    uint64_t pad_pages;
    uint64_t bus_pages;
    uint64_t oneshot_cut_lost;
    bool parity_on;             /* die_parity */
    uint64_t parity_pages;
    uint64_t degraded_reads;
    bool rain_on;               /* rain_parity */
    uint64_t rain_failed;
    uint64_t rain_left;
    uint64_t rain_pages;
    uint64_t rain_lost_pages;
    uint64_t rain_lost_blocks;
    uint64_t map_pages;
    uint64_t map_reads;
    bool tp_on;                 /* translation pages on flash */
    uint64_t erases;
    bool maint_on;              /* maint_idle */
    uint64_t idle_reclaims;
    uint64_t idle_refreshes;
    bool gc_fw_on;              /* fw_gc_page_ns */
    uint64_t gc_fw_pages;
    uint64_t gc_fw_ns;

    bool buffer_on;             /* buffer_size */
    uint64_t buffer_bg_pages;

    bool precon_on;             /* this realize preconditioned it */
    uint64_t precon_fill;
    uint64_t precon_overwrite;
    uint64_t precon_nand;
    uint64_t precon_gc;
    uint64_t precon_map;
    uint64_t precon_pad;
    uint64_t precon_parity;
    uint64_t precon_erases;
    uint64_t precon_host;       /* pages the plan wrote */
    uint64_t precon_ms;
    char precon_state_digest[104];

    bool has_cap;
    uint64_t cap_raw_bytes;
    uint64_t cap_host_bytes;
    uint64_t cap_reserved_bytes;
    uint64_t cap_pslc_bytes;
    uint64_t cap_parity_bytes;
    uint64_t cap_meta_bytes;
    uint64_t cap_retired_bytes;

    uint32_t free_lines;
    uint32_t victim_lines;
    uint32_t full_lines;
    uint32_t retired_lines;
    uint32_t spare_lines;
    bool eol_mode;              /* read-only end of life is on */
    uint32_t reserve_lines;     /* lines still held for it */
    bool media_ro;
    uint32_t eol_cap;
    uint32_t eol_pages;
    uint32_t eol_reqs;

    uint32_t offset;
    uint32_t max_lines;
    uint32_t nr_lines;
    FemuQueryLine *lines;       /* max_lines entries, or NULL for a summary */
    uint8_t *state;             /* state_cap entries, or NULL for a summary */
    uint32_t state_cap;
    uint32_t max_blocks;
    uint32_t nr_blocks;
    FemuQueryBlock *blocks;     /* max_blocks entries, kind blocks only */
    uint64_t die_now_ns;
    uint64_t die_tau_ns;
    uint16_t die_ambient_k;
    uint32_t tt_dies;
    uint32_t max_dies;
    uint32_t nr_dies;
    NandDieStat *dies;          /* max_dies entries, kind dies only */
    bool has_most;              /* a booking waited: most is valid */
    uint32_t most;              /* index of the LUN with the most wait-ns */
    NandDieStat most_stat;

    bool fdp;
    uint32_t nrg;
    FemuQueryRg *rgs;           /* nrg entries, sized by the caller */
    uint32_t rus_per_rg;
    uint32_t pgs_per_ru;
    uint32_t ru_counts[FEMU_RECLAIM_UNIT_STATE__MAX];
    uint32_t nr_ruhs;
    FemuQueryRuh *ruhs;         /* nr_ruhs entries, sized by the caller */
    uint32_t max_rus;
    uint32_t nr_rus;
    FemuQueryRu *rus;           /* max_rus entries, or NULL for a summary */
    uint8_t *ru_state;          /* ru_state_cap entries, or NULL */
    uint32_t ru_state_cap;
    uint16_t nr_phs;
    uint16_t *phs;              /* the namespace's placement handle list */
    uint32_t ftl_nsid;          /* the namespace whose FTL this is */
    uint32_t shared_nsid;       /* shared_ftl: the namespace whose FTL */
} FemuQueryNs;

typedef struct FemuQueryReq {
    uint32_t nr_ns;
    FemuQueryNs *ns;
    int status;                 /* 0, or -ENODEV when the device went away */
    bool done;                  /* set last, with release order */
} FemuQueryReq;

typedef struct FemuQueryZone {
    uint64_t slba;
    uint64_t cap;
    uint64_t wp;
    uint32_t index;
    FemuZoneState state;
    FemuZoneType type;
    bool wp_valid;
    bool zrwa;
    bool slc;
} FemuQueryZone;

/*
 * One zoned namespace. The caller fills nsid, generation, offset, max_zones
 * and the buffer; zns_query_collect() fills the rest.
 */
typedef struct FemuQueryZoned {
    uint32_t nsid;
    uint64_t generation;

    uint32_t lba_size;
    uint64_t zone_size;
    uint64_t zone_cap;
    uint32_t max_open;
    uint32_t max_active;
    uint32_t num_zones;
    uint32_t counts[FEMU_ZONE_STATE__MAX];
    uint64_t page_overruns;
    uint64_t padding_bytes;
    uint64_t total_erases;
    bool wear_level;
    bool wear_pools_ok;
    uint32_t erase_min;
    uint32_t erase_max;
    uint64_t cap_raw_bytes;
    uint64_t cap_host_bytes;
    uint64_t cap_reserved_bytes;
    uint64_t cap_pslc_bytes;
    uint64_t cap_retired_bytes;

    uint32_t offset;
    uint32_t max_zones;
    uint32_t nr_zones;
    FemuQueryZone *zones;       /* max_zones entries, or NULL for a summary */
} FemuQueryZoned;

/*
 * One bbssd namespace for query-stats, from the copy that the FTL's
 * thread publishes between two requests; see femu-stats.c.
 */
typedef struct FemuStatsNs {
    uint32_t page_size;
    uint64_t host_pages;
    uint64_t nand_pages;
    uint64_t gc_pages;
    uint64_t erases;
    uint64_t pad_pages;
    bool tp_on;
    uint64_t map_pages;
    uint64_t map_reads;
    bool parity_on;
    uint64_t parity_pages;
    uint64_t degraded_reads;
    bool rain_on;
    uint64_t lost_pages;
    uint64_t lost_blocks;
    bool maint_on;
    uint64_t idle_reclaims;
    uint64_t idle_refreshes;
    bool ns_ctr_on;
    uint64_t ns_host_pages;
    uint64_t ns_nand_pages;
    uint64_t ns_gc_pages;
    bool fdp;                   /* the line counts below stay 0 */
    uint32_t free_lines;
    uint32_t victim_lines;
    uint32_t full_lines;
    uint32_t retired_lines;
    uint32_t spare_lines;
    uint32_t total_lines;
} FemuStatsNs;

struct FemuCtrl;
struct ssd;
struct NvmeNamespace;
struct FemuStageSet;

/* Run on the FTL thread between two requests. */
void femu_query_service(struct FemuCtrl *n, FemuQueryReq *req);
/* Fail a request no FTL thread will serve any more. */
void femu_query_cancel(FemuQueryReq *req);
/* Copy one bbssd namespace into @q. FTL thread only. */
void ssd_query_collect(struct ssd *ssd, FemuQueryNs *q);
void ssd_query_windows(struct NvmeNamespace *ns, FemuQueryNs *q);
void ssd_query_precon(struct ssd *ssd, FemuQueryNs *q);
uint32_t ssd_owner_nsid(struct ssd *ssd);
/*
 * Read the published counters of one bbssd namespace. Main loop, BQL.
 * False when the writer held the copy until @deadline (realtime ns).
 */
bool ssd_stats_read(struct ssd *ssd, uint32_t nsid, FemuStatsNs *s,
                    int64_t deadline);
/*
 * The stage sets of every poller, summed, with the seqlock copy. False when
 * a poller held its set until @deadline (realtime ns); @sum is then partial.
 */
bool femu_query_stage_total(struct FemuCtrl *n, struct FemuStageSet *sum,
                            int64_t deadline);
/* FTL thread: publish the query-stats counters when they are due. */
void femu_stats_tick(struct FemuCtrl *n, bool busy, bool idle);
/*
 * Copy one zoned namespace into @q under its zone lock. Main loop only.
 * Returns false, with @q unchanged, when a poller holds the lock.
 */
bool zns_query_collect(struct NvmeNamespace *ns, FemuQueryZoned *q);
/* The media layer of a zoned namespace or an OCSSD controller, or NULL. */
const NandMedia *zns_query_media(struct NvmeNamespace *ns);
const NandMedia *oc_query_media(struct FemuCtrl *n);

#endif
