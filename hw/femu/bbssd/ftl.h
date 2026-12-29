#ifndef __FEMU_FTL_H
#define __FEMU_FTL_H

#include "qemu/osdep.h"
#ifdef FEMU_UNIT_STANDALONE
#ifndef DIV_ROUND_UP
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#endif
#ifndef qemu_build_assert
#define qemu_build_assert(x) _Static_assert(x, #x)
#endif
#endif
#include "qemu/bitops.h"
#include "qemu/queue.h"
#ifdef FEMU_UNIT_STANDALONE
#include <pthread.h>
typedef struct {
    unsigned sequence;
} QemuSeqLock;
typedef pthread_mutex_t QemuMutex;
typedef pthread_t QemuThread;
typedef struct Error Error;
#else
#include "qemu/seqlock.h"
#include "qemu/thread.h"
#endif
#include "../inc/femu-model.h"
#include "../inc/femu-dram.h"
#include "../inc/pqueue.h"
#include "../femu-mem.h"
#include "../nand/nand.h"
#include "../nand/nand-media.h"
#include "ftl-ops.h"

#ifndef SCALE_US
#define SCALE_US 1000
#endif

struct rte_ring;
typedef struct NvmeRuHandle NvmeRuHandle;

#include "../inc/femu-ppa.h"

#define INVALID_PPA     FEMU_INVALID_PPA
#define INVALID_LPN     FEMU_INVALID_LPN
#define UNMAPPED_PPA    FEMU_UNMAPPED_PPA

/* forward declarations for FDP types */
typedef struct FemuReclaimGroup FemuReclaimGroup;
typedef struct FemuRuHandle FemuRuHandle;
typedef struct FemuReclaimUnit FemuReclaimUnit;

/* the optional pSLC tier (ftl-tier.c); NULL while tier_mode is off */
struct ftl_tier;

/* default pSLC page read, page program and block erase times, in ns */
#define FTL_TIER_READ_NS    25000ULL
#define FTL_TIER_PROG_NS    200000ULL
#define FTL_TIER_ERASE_NS   3500000ULL
/* default fill in % where a dynamic pool starts to give lines back */
#define FTL_TIER_SHRINK_PCT 50

enum {
    NAND_READ =  0,
    NAND_WRITE = 1,
    NAND_ERASE = 2,

    NAND_READ_LATENCY = 40000,
    NAND_PROG_LATENCY = 200000,
    NAND_ERASE_LATENCY = 2000000,
};

/* ECC read-latency wear model: P/E cycles per latency tier, and the tier cap */
enum {
    FEMU_ECC_PE_PER_TIER = NAND_ECC_PE_PER_TIER,
    FEMU_ECC_MAX_TIERS   = NAND_ECC_MAX_TIERS,
};

enum {
    USER_IO = 0,
    GC_IO = 1,
    MAP_IO = 2,     /* translation-page traffic at a placeholder address */
    TP_IO = 3,      /* a translation page at its real address */
};

/*
 * Owner tag of a translation page in rmap: the tag bit plus the TP id. Test
 * INVALID_LPN first: it is all ones, so it carries the tag bit too.
 */
#define TP_RMAP_TAG     (1ULL << 62)

/* what a line holds; a line never holds both */
enum {
    LINE_DATA = 0,
    LINE_TP = 1,    /* translation pages of mapping=dftl */
};

enum {
    SEC_FREE = 0,
    SEC_INVALID = 1,
    SEC_VALID = 2,

    PG_FREE = 0,
    PG_INVALID = 1,
    PG_VALID = 2
};

enum {
    FEMU_ENABLE_GC_DELAY = 1,
    FEMU_DISABLE_GC_DELAY = 2,

    FEMU_ENABLE_DELAY_EMU = 3,
    FEMU_DISABLE_DELAY_EMU = 4,

    FEMU_RESET_ACCT = 5,
    FEMU_ENABLE_LOG = 6,
    FEMU_DISABLE_LOG = 7,
};


#define BLK_BITS    (16)
#define PG_BITS     (16)
/* the largest NAND page and device bb_check_geometry() accepts */
#define FEMU_MAX_PAGE_BYTES     (16 * 1024 * 1024)
#define FEMU_MAX_NAND_BYTES     (UINT64_C(1) << 56)

#define SEC_BITS    (8)
#define PL_BITS     (4)
#define LUN_BITS    (7)
#define CH_BITS     (12)

/* describe a physical page addr */
struct ppa {
    union {
        struct {
            uint64_t blk : BLK_BITS;
            uint64_t pg  : PG_BITS;
            uint64_t sec : SEC_BITS;
            uint64_t pl  : PL_BITS;
            uint64_t lun : LUN_BITS;
            uint64_t ch  : CH_BITS;
            uint64_t rsv : 1;
        } g;

        uint64_t ppa;
    };
};

/* one byte per page; PG_FREE is 0, so an untouched page reads free */
struct nand_page {
    uint8_t status;
};

#define FTL_RBER_SCRIPT_MAX 64
#define FTL_RBER_STEPS_MAX  16    /* rr_steps limit */
#define FTL_RBER_BITS_MAX   1024  /* ecc_hard_bits, ecc_soft_bits limit */
#define FTL_RRL_DEFAULT     4
#define FTL_RRL_FAST_FAIL   15

struct nand_block {
    struct nand_page *pg;
    int npgs;
    int ipc; /* invalid page count */
    int vpc; /* valid page count */
    uint32_t erase_cnt;
    /*
     * Erases this block survives (blk_pe_limit, spread per block); 0 when
     * blocks do not wear out. A block past it is overworn: still in service.
     */
    uint32_t pe_limit;
    bool overworn;
    /*
     * An erase failed (erase_fail_ppm): the block is dead whatever its
     * count, and leaves service as a worn-out block does. uid names the
     * physical block, and moves with it in a spare swap.
     */
    bool failed;
    uint32_t uid;
    /* data pages programmed since the last erase; 0 < wp < npgs: open */
    int wp;
    /*
     * Reads of this block since it was last erased. Reading a page stresses the
     * others in the block, so read reclaim rewrites the line once this reaches
     * read_reclaim_limit; the largest value is also reported in log page C0h.
     */
    uint64_t read_cnt;
};

struct nand_plane {
    struct nand_block *blk;
    int nblks;
    uint64_t next_pl_avail_time;    /* plane_reads: when this plane is free */
    int spares_used;    /* blocks taken from this plane's spare lines */
};

/*
 * Pages of one LUN waiting to be charged as a single multi-plane command:
 * the same block and page on distinct planes, all requested at stime.
 */
struct ssd_mp_batch {
    struct ppa ppa[1 << PL_BITS];
    int n;
    uint32_t planes; /* one bit per held plane */
    uint64_t stime;
    /* the request start: a batch that waited for a translation starts later */
    uint64_t base;
};

struct nand_lun {
    struct nand_plane *pl;
    int npls;
    /* the program/erase barrier with plane_reads, else all array work */
    uint64_t next_lun_avail_time;
    uint64_t gc_endtime;
    struct ssd_mp_batch mp_prog;  /* programs not yet charged (mp_program) */
    struct ssd_mp_batch mp_rd;    /* reads not yet charged (mp_read) */
};

/* when all array work on @l ends: the P/E barrier or a plane read (plane_reads) */
static inline uint64_t nand_lun_end(const struct nand_lun *l)
{
    uint64_t end = l->next_lun_avail_time;

    for (int p = 0; p < l->npls; p++) {
        if (l->pl[p].next_pl_avail_time > end) {
            end = l->pl[p].next_pl_avail_time;
        }
    }
    return end;
}

struct ssd_channel {
    struct nand_lun *lun;
    /* Pending multi-plane batches indexed by NAND_READ or NAND_WRITE. */
    unsigned long mp_luns[2][BITS_TO_LONGS(1 << LUN_BITS)];
    int nluns;
    uint64_t next_ch_avail_time;
    uint64_t gc_endtime;
};

struct ssdparams {
    int secsz;        /* sector size in bytes */
    int secs_per_pg;  /* # of sectors per page */
    int pgs_per_blk;  /* # of NAND pages per block */
    int blks_per_pl;  /* # of blocks per plane */
    int pls_per_lun;  /* # of planes per LUN (Die) */
    int luns_per_ch;  /* # of LUNs per channel */
    int nchs;         /* # of channels in the SSD */

    int pg_rd_lat;    /* NAND page read latency in nanoseconds */
    int pg_wr_lat;    /* NAND page program latency in nanoseconds */
    int blk_er_lat;   /* NAND block erase latency in nanoseconds */
    int ch_xfer_lat;  /* channel transfer latency for one page in nanoseconds
                       * this defines the channel bandwith
                       */

    /* optional richer NAND timing model (all 0 = off, flat per-page latency) */
    int cell_pages;   /* pages per wordline = bits/cell: 1 SLC..5 PLC; 0 = off */
    int pgtype_lat;   /* model per-page-type (LSB/CSB/MSB) program latency, 0=off */
    int ecc_step_ns;  /* per-tier ECC read-latency adder vs P/E wear, 0=off */
    int ecc_retention_sec; /* retention age per ECC tier (s), 0=age adds none */
    int cmd_addr_lat; /* command+address bus phase (ns); 0 = off */
    int pg_xfer_lat;  /* page data-in/data-out bus phase (ns); 0 = off */
    int status_lat;   /* status/ready-poll bus phase (ns); 0 = off */
    int tplpbsy;      /* multi-plane program inter-plane busy (ns); 0 = off */
    int tplrbsy;      /* multi-plane read inter-plane busy (ns); 0 = off */
    int tplebsy;      /* multi-plane erase inter-plane busy (ns); 0 = off */
    int onfi_mode;    /* ONFI 6.0 timing mode 0 to 26; -1 = off */
    int onfi_mts;     /* payload rate (MT/s) instead of the mode's; 0 = mode */
    int onfi_spare_bytes; /* spare bytes moved with each page */
    int onfi_tccs_ns; /* tCCS (ns); 0 charges nothing */
    int onfi_col_cycles; /* column address cycles of the profile */
    int onfi_row_cycles; /* row address cycles of the profile */
    bool onfi_cb_parity; /* copyback only between pages of one parity */
    bool onfi_sca;       /* SCA protocol: commands on a CA bus */
    bool onfi_cache_read; /* reads of one command and LUN form a sequence */
    bool onfi_bus_guards; /* selection turnaround & decoupled SCA guards */
    uint8_t onfi_luns_per_target; /* LUNs sharing one CE# target */
    int trcbsy;          /* tRCBSY (ns); 0 = the typical value */
    int trim_lat_ns;  /* modeled cost per processed DSM/TRIM range, ns; 0 = off */
    int pe_suspend;   /* reads preempt an in-flight program/erase on the LUN; 0 = off */
    int tsusp_ns;     /* suspend overhead per preempting read (ns) */
    uint32_t pe_suspend_max;
    uint64_t suspend_max_shift_ns;
    int read_prio;    /* reads go ahead of queued programs/erases; 0 = off */
    uint32_t read_bypass_max;
    uint8_t preempt_policy;   /* NAND_PREEMPT_* */
    uint8_t prog_mode;        /* FEMU_PROG_* */
    bool prog_oneshot;        /* prog_mode >= FEMU_PROG_ONESHOT_BUF */
    uint64_t oneshot_prog_ns;
    uint64_t oneshot_latch_ns;
    uint32_t oneshot_flush_ms;
    int prog_pass2_ns;        /* fine program pass of a wordline; 0 = off */
    uint32_t prog_pass2_lag;  /* wordlines between coarse and fine, 1 or more */
    uint32_t pass2_stage_pages; /* finite staging capacity; 0 = unbounded */
    uint8_t vth_tracker_mode; /* 0 = off, 1 = online EMA, 2 = oracle bound */
    uint32_t ldpc_decoders;   /* finite LDPC decoder pool (0..64); 0 = inf */
    int wl_pages;             /* pages per wordline for the fine pass */
    int die_parity;           /* a parity program per full die stripe */
    int rain_parity;          /* in-line parity pages per stripe (RAIN) */
    int rain_rebuild;         /* move old lines off failed dies (RAIN) */
    /*
     * rain_parity failures, in pointer order t = lun * nchs + ch: their
     * count, each die's place in the failure list (INT_MAX: healthy), and
     * per epoch e the die of each member rank k at [e * dies + k].
     */
    int rain_nfail;
    int *rain_fidx;
    int *rain_rank;
    int parity_xor_ns;        /* controller time per parity page */
    int failed_die;           /* die read through its stripe; -1 = none */
    int tresume_ns;
    bool mp_program;  /* multi-plane programs: mp_program set and pls_per_lun > 1 */
    bool mp_read;     /* multi-plane reads: mp_read set and pls_per_lun > 1 */
    bool plane_first; /* write pointers step the plane before the channel */

    double gc_thres_pcent;
    int gc_thres_lines;
    int gc_idle_lines;  /* idle collection runs while fewer lines are free */
    uint8_t gc_bg_invalid_pcent; /* background victim floor; 0: 1/8 */
    double gc_thres_pcent_high;
    int gc_thres_lines_high;
    bool enable_gc_delay;

    /* below are all calculated values */
    uint64_t pg_bytes; /* bytes per NAND page (secsz * secs_per_pg) */
    uint8_t pg_shift;  /* log2(pg_bytes) when power of two, else 0 */
    int secs_per_blk; /* # of sectors per block */
    /* device-wide counts are 64-bit: a device can pass 2^31 pages */
    int64_t secs_per_pl;  /* # of sectors per plane */
    int64_t secs_per_lun; /* # of sectors per LUN */
    int64_t secs_per_ch;  /* # of sectors per channel */
    int64_t tt_secs;      /* # of sectors in the SSD */

    int64_t pgs_per_pl;   /* # of pages per plane */
    int64_t pgs_per_lun;  /* # of pages per LUN (Die) */
    int64_t pgs_per_ch;   /* # of pages per channel */
    int64_t tt_pgs;       /* total # of pages in the SSD */

    int blks_per_lun; /* # of blocks per LUN */
    int blks_per_ch;  /* # of blocks per channel */
    int64_t tt_blks;  /* total # of blocks in the SSD, below 2^31 */

    int secs_per_line;
    int pgs_per_line;
    int line_data_pgs;        /* pages of a line that hold data */
    int blks_per_line;
    int tt_lines;

    int pls_per_ch;   /* # of planes per channel */
    int tt_pls;       /* total # of planes in the SSD */

    int tt_luns;      /* total # of LUNs in the SSD */

    uint32_t hot_window_lines;
    bool hot_cold_sep;  /* place overwrites in blocks of their own */
    bool gc_frontier;   /* GC copies of untagged data go to gc_wp */
    /* reads a block may take before its line is rewritten; 0 = never */
    int read_reclaim_limit;
    /* seconds a line may hold data before it is rewritten; 0 = never */
    int retention_limit_sec;
    int age_scale;
    int wl_spread;
    bool gc_adaptive;
    bool gc_pace;
    bool gc_copyback; /* collection moves a page on its die when it can */
    /* a copy programs after its read; the victim erases after its copies */
    bool gc_erase_order;
    /* program disturb read terms; all 0 = off (see bb_decode_loc()) */
    int pd_edge_wls;
    int pd_edge_tiers;
    int pd_open_tiers;
    bool pd_open_age;
    int pd_wl_pages;  /* pages per wordline of the edge term */
    /* raw bit error model of host reads; rber_ppb 0 turns it off */
    uint32_t rber_ppb;
    bool rber_timing_only;
    uint32_t rber_pe_double;
    uint32_t rber_age_double_sec;
    uint32_t rber_read_double;
    uint32_t rber_write_temp_c;
    uint32_t rber_read_temp_c;
    uint32_t ldpc_soft_steps;
    uint32_t ldpc_soft_step_ns;
    uint32_t ecc_cw_bytes;
    uint32_t ecc_hard_bits;
    uint32_t ecc_soft_bits;
    uint32_t rr_steps;
    uint32_t rr_gain;
    uint32_t rr_floor_pct;
    uint32_t rr_soft_senses;
    uint32_t rr_set_ns;
    uint32_t ecc_hard_cw_ns;
    uint32_t ecc_soft_cw_ns;
    uint32_t rr_soft_ns;
    /* program disturb actions; 0 = off (see do_read_reclaim(), ssd_pd_pad()) */
    int pd_open_read_limit;
    int pd_open_close_sec;

    /* DRAM write buffer: pages held before they are programmed */
    int buffer_size;
    double buffer_thres_pcent;
    bool buffer_adaptive;
    double buffer_low_pcent;    /* background write-back target, 0 = off */
    int iu_pages;               /* indirection unit, pages; 1 = per page */
    int l2p_dram_ns;            /* DRAM time of one mapping lookup, ns */
    int dram_hit_ns;            /* DRAM time of one page hit; 0: legacy */
    int fw_gc_page_ns;          /* firmware time of one GC move; 0: none */

    /* buffer/cache effectiveness; 64-bit, a long run overflows an int */
    uint64_t read_hit_cnt;
    uint64_t read_cnt;
    uint64_t write_hit_cnt;
    uint64_t write_cnt;

    /* FDP: reclaim unit geometry */
    int lines_per_ru;
    int total_ru_cnt;
};

typedef struct line {
    int id;  /* line id, the same as corresponding block id */
    int ipc; /* invalid page count in this line */
    int vpc; /* valid page count in this line */
    QTAILQ_ENTRY(line) entry; /* in either {free,victim,full} list */
    /* position in the priority queue for victim lines */
    size_t                  pos;
    /* FDP: owning reclaim unit (NULL in non-FDP mode) */
    FemuReclaimUnit *my_ru;
    /* time the line filled, in ns; used by age-based GC policies */
    uint64_t close_time;
    /*
     * First program since the line was freed, in ns; only with pd_open_age
     * or pd_open_close_sec.
     */
    uint64_t open_time;
    /* order in which lines filled; the FIFO policy's key */
    uint64_t close_seq;
    uint64_t stream_tag;
    uint16_t rain_epoch;      /* rain_parity: failures when it opened */
    uint8_t cell; /* native NAND type in a mixed physical layout */
    int16_t prog_fid; /* active one-shot frontier slot, or -1 */
    /* set while the line is being rewritten, so it stays out of the lists */
    bool reclaiming;
    /* taken out of service for good: worn-out blocks and no room to spare */
    bool retired;
    /* one of the spare_lines: its blocks replace worn-out ones */
    bool spare;
    /* held erased for the writes in flight when the media goes read-only */
    bool reserve;
    /* FDP with more than one reclaim group: the group of this line */
    int rg;
    /* LINE_DATA or LINE_TP, set when a write pointer takes the line */
    int kind;
    /* the latest end of a copy program of a page collection moved out */
    uint64_t gc_fence;
    /*
     * fw_gc_page_ns check: the latest LUN end seen after a copy program of
     * a page moved out. An erase of the line that starts before it counts
     * in gc_copy_unsafe. It changes no booking.
     */
    uint64_t copy_seen;
} line;

/* wp: record next write addr */
struct write_pointer {
    struct line *curline;
    int ch;
    int lun;
    int pg;
    int blk;
    int pl;
    /*
     * The dies the pointer steps over: channels ch0 to ch0 + nch - 1 and
     * LUNs lun0 to lun0 + nlun - 1. nch 0 means every die, as in line mode.
     */
    int ch0;
    int nch;
    int lun0;
    int nlun;
};

struct line_mgmt {
    struct line *lines;
    /* free line list, we only need to maintain a list of blk numbers */
    struct line *first[MAX_FLASH_TYPE];
    struct line *last[MAX_FLASH_TYPE];
    QTAILQ_HEAD(free_line_list, line) free_line_list;
    pqueue_t *victim_line_pq;
    QTAILQ_HEAD(full_line_list, line) full_line_list;
    int tt_lines;
    int free_line_cnt;
    int full_line_cnt;
    int retired_line_cnt;
    uint64_t next_close_seq;
};

typedef struct buffer_entry {
    uint64_t lpn;
    uint64_t data_ready_ns; /* earliest model time payload is in DRAM */
    uint8_t *undo;
    uint8_t *lba_state;
    /*
     * Under FDP: the placement of the page's last write, and the 512-byte
     * pieces of the page the held writes cover (for fdp_written).
     */
    uint16_t ruhid;
    uint16_t rgid;
    /*
     * events_file: a lying Flush or FUA Write told the host this page was
     * durable. A write-back takes the mark with the entry; a cut or a
     * wb-fail that rolls the page back counts it (fault_lie_lost).
     */
    bool lie;
    bool reused;
    /*
     * events_file wb-fail: the fault slot (from 1) of a selected Write
     * whose version of the page this is, or 0. A write-back that meets
     * the mark fails the page instead of programming it.
     */
    uint16_t wbf;
    QTAILQ_ENTRY(buffer_entry) b_entry;
    /* Allocated only when the FTL tracks FDP written pieces. */
    unsigned long written[];
} buffer_entry;

/* Keep the fixed cost of a buffered page independent of FDP geometry. */
QEMU_BUILD_BUG_ON(sizeof(void *) == 8 && sizeof(buffer_entry) != 56);

enum {
    FEMU_PROG_PAGE = 0,
    FEMU_PROG_TWO_PASS = 1,
    FEMU_PROG_ONESHOT_BUF = 2,
    FEMU_PROG_ONESHOT_LATCH = 3,
};

typedef struct FemuProgSlot {
    int32_t  blk;
    uint32_t wl_start;
    uint8_t  wl_slots;
    uint8_t  present_mask;
    uint8_t  origin;
    uint8_t  prio;
    uint64_t open_ns;
    uint64_t ready_ns;
    uint64_t gen;
    int32_t  gc_src_line[NAND_MEDIA_MAX_PGTYPE];
} FemuProgSlot;

typedef struct FemuProgFrontier {
    struct line *line;
    int32_t      line_id;
    uint32_t     open_slots;
    uint64_t     touch_gen;
    FemuProgSlot *slots; /* tt_pls entries indexed by (ch*luns+lun)*pls+pl */
} FemuProgFrontier;

struct nand_cmd {
    int type;
    int cmd;
    uint8_t prio;
    int64_t stime; /* Coperd: request arrival time */
    uint64_t at;   /* set by ssd_advance_status(): the start it used */
};

/* ========== FDP FTL Structures ========== */

/* FDP GC strategy selection */
enum {
    GC_GLOBAL_GREEDY              = 0,
    GC_GLOBAL_CB                  = 1,
    GC_GLOBAL_RAND                = 2,
    GC_NOISY_RUH_CUSTOM           = 4,
    GC_PLACEMENT                  = 7,
    /* reached through gc_policy only */
    GC_GLOBAL_FIFO                = 5,
    GC_GLOBAL_DCHOICE             = 6,
};

typedef struct ru_mgmt {
    int mgmt_type; /* GC strategy: GC_GLOBAL_GREEDY, etc. */

    QTAILQ_HEAD(free_ru_list, FemuReclaimUnit) free_ru_list;
    pqueue_t *victim_ru_pq;  /* dense victims ordered by valid pages */
    QTAILQ_HEAD(full_ru_list, FemuReclaimUnit) full_ru_list;
    uint64_t tt_rus;
    uint64_t free_ru_cnt;           /* dense units only */
    /*
     * The static pSLC units of the group (tier_mode=static under FDP).
     * They keep their mode for life: free, a host frontier, or closed and
     * waiting for a fold. They are never collection victims or
     * destinations, so free_ru_cnt and the thresholds count dense units.
     */
    QTAILQ_HEAD(, FemuReclaimUnit) slc_free_list;
    QTAILQ_HEAD(, FemuReclaimUnit) slc_closed_list;
    uint64_t slc_tt;
    uint64_t slc_free_cnt;
    uint64_t slc_closed_cnt;
    int custom_gc_threshold;
    /* a handle's heap in one group: the units the handle holds there */
    int in_use;

    uint64_t gc_thres_rus;
    uint64_t gc_thres_rus_high;
    /* units a worn-out block took out of service (blk_pe_limit) */
    uint64_t retired_ru_cnt;
    double gc_thres_pcent;
    double gc_thres_pcent_high;
} ru_mgmt;

struct FemuReclaimUnit {
    uint16_t ruidx;
    uint16_t rgidx;
    NvmeReclaimUnit *nvme_ru;
    FemuRuHandle *ruh;
    struct write_pointer *ssd_wptr;
    struct line **lines;
    QTAILQ_ENTRY(FemuReclaimUnit) entry;
    int vpc;
    int ipc;
    int pos;       /* heap index in the per-RG (global) victim pqueue */
    int ruh_pos;   /* heap index in the per-RUH victim pqueue (PI RUHs) */
    int n_lines;
    int write_line; /* index within lines, reset on reuse */
    int npages;
    /*
     * Usable pages of each block: pgs_per_blk, or fewer for a unit
     * programmed one bit per NAND unit (pSLC). npages counts these.
     */
    int blk_pgs;

    /* retirement order for the fifo policy; 0 while the unit is free */
    uint64_t close_seq;
    /*
     * Bytes programmed since the unit was erased: host pages, write-backs,
     * relocations and pads. RUAMW is the room this leaves.
     */
    uint64_t prog_bytes;

    /* cost-benefit GC attributes */
    uint64_t last_invalidated_time;
    /* a refresh has taken the unit off every list for its move */
    bool slc;      /* a static pSLC unit: blk_pgs below pgs_per_blk */
    bool reclaiming;
    /* a worn-out block took the unit out of service: on no list, no data */
    bool retired;
    /* held erased for the writes in flight at the end of life */
    bool reserve;
};

struct FemuRuHandle {
    uint16_t ruh_type;
    uint16_t ruhid;
    int ru_in_use_cnt;
    int64_t ruh_live_pages_cnt;
    NvmeRuHandle *ruh;
    /*
     * Per reclaim group: the unit host writes go to, and the unit collection
     * moves the data of a persistently isolated handle into. NULL while the
     * group has no unit for it.
     */
    FemuReclaimUnit **rus;
    FemuReclaimUnit **gc_rus;
    /* what the host is shown while the handle has no unit: no room */
    NvmeReclaimUnit no_ru;
    /* persistently isolated handles: a victim heap per reclaim group */
    struct ru_mgmt *ru_mgmt;
    uint64_t hbmw;
    uint64_t mbmw;
    uint64_t mbe;
};

struct FemuReclaimGroup {
    int rgidx;
    FemuReclaimUnit *rus;
    int tt_nru;
    struct ru_mgmt *ru_mgmt;
    /* the dies of the group: a rectangle of channels and LUNs */
    int ch0;
    int nch;
    int lun0;
    int nlun;
};

/* one slot of the optional DRAM read cache (ftl-cache.c) */
struct rcache_slot {
    uint64_t lpn;
    int32_t prev;
    int32_t next;        /* recency ring or next free slot */
    bool valid;
    bool ref;            /* CLOCK reference or protected 2Q slot */
};

/* one slot of the optional DFTL cached mapping table (ftl-map-cmt.c) */
struct cmt_slot {
    uint64_t tp_id;
    bool valid;
    bool ref;   /* CLOCK reference bit */
    bool dirty; /* dirty TP: eviction costs a write-back */
    uint64_t ready; /* when the TP is in DRAM: the end of its fill read */
};

/* why the read path queued read_reclaim_line */
enum ssd_reclaim_why {
    RECLAIM_READS = 0,  /* read_reclaim_limit */
    RECLAIM_AGE,        /* retention_limit_sec */
    RECLAIM_OPEN,       /* pd_open_read_limit: reads of an open block */
};

/* the write counters of one namespace in an FTL that namespaces share */
/*
 * The counters query-stats reports, as of a point between two requests.
 * The thread that runs the FTL writes them under ssd->stats_seq; the main
 * loop reads them (femu-stats.c).
 */
struct ssd_stats_pub {
    uint64_t host_pages;
    uint64_t nand_pages;
    uint64_t gc_pages;
    uint64_t erases;
    uint64_t pad_pages;
    uint64_t map_pages;
    uint64_t map_reads;
    uint64_t parity_pages;
    uint64_t degraded_reads;
    uint64_t lost_pages;
    uint64_t lost_blocks;
    uint64_t idle_reclaims;
    uint64_t idle_refreshes;
    uint32_t free_lines;
    uint32_t victim_lines;
    uint32_t full_lines;
    uint32_t retired_lines;
    uint32_t spare_lines;
};

struct ssd_ns_ctr {
    uint64_t host_write_pages;
    uint64_t nand_write_pages;
    uint64_t gc_write_pages;
};

/* what preconditioning at realize did (precon_fill_pct) */
struct ssd_precon {
    bool done;
    uint64_t fill;          /* phase 1 pages */
    uint64_t overwrite;     /* phase 2 writes */
    uint64_t host;          /* pages the plan wrote */
    uint64_t nand;          /* pages it programmed */
    uint64_t gc;            /* pages its collection moved */
    uint64_t map;           /* translation pages it programmed */
    uint64_t pad;           /* pad pages it programmed */
    uint64_t parity;        /* parity pages it programmed */
    uint64_t erases;
    uint32_t waf_x1000;
    uint64_t ms;            /* host time of the run */
    char state_digest[104]; /* 6x16-hex state fingerprint after precon */
};

/* One writer per poller. Separate counters by a cache line. */
struct bb_read_count {
    uint64_t pages;
    uint8_t padding[56];
};

struct ssd {
    struct bb_read_count *inline_reads;
    uint32_t inline_slots;
    struct nand_block **inline_blocks; /* block array of each physical plane */
    char *ssdname;
    struct ssdparams sp;
    NandMedia media;    /* uniform NAND media-layer timing handle */
    struct ssd_channel *ch;
    /* Channels touched since the last flush of each command kind. */
    unsigned long mp_channels[2][BITS_TO_LONGS(1 << CH_BITS)];
    FemuMemAcct mem;    /* host memory of this FTL, see femu-mem.h */
    uint32_t mem_id;    /* names it in query-femu-memory */
    /* the bytes each optional part holds in @mem, set by ssd_mem_hold() */
    struct {
        uint64_t cmt, tp, map_priv, rcache, tier, durable, rain, die_stat;
        uint64_t media, ns_slices, oneshot;
    } mem_held;
    /* the allocation that stopped ssd_init(), and its size in bytes */
    const char *alloc_fail;
    uint64_t alloc_fail_bytes;
    bool alloc_injected;    /* x-ftl-fail-at, not the host, refused it */
    bool alloc_limited;     /* mem_limit, not the host, refused it */
    uint64_t budget_taken;  /* bytes this FTL took from the realize */
    /*
     * The L2P table and the reverse map hold the bitwise inverse of each
     * entry, so the empty value (all ones) is stored as 0 and an untouched
     * host page costs no memory. Use the accessors in ftl-internal.h.
     */
    uint16_t *map_live; /* live entries per 64 KiB leaf, forward then reverse */
    uint64_t map_leaves;
    uint64_t seq_fill_lpns; /* sequential preconditioning implicit bound */
    /* Encoded checkpoint maps and one dirty byte per 4 KiB of entries. */
    /* Logical start in the committed index. Zero means no known baseline. */
    uint64_t checkpoint_map_offset;
    uint8_t *saved_maps;
    uint8_t *map_dirty;
    uint32_t *map_crc;
    struct ppa *maptbl; /* page level mapping table */
    uint64_t *rmap;     /* reverse mapptbl, assume it's stored in OOB */
    /* the page states of all blocks; each blk->pg is a slice of it */
    struct nand_page *pg_states;
    uint64_t pg_states_used;    /* pages given to blocks at init */
    struct write_pointer wp;
    struct write_pointer stream_wp[32];
    struct write_pointer stream_gc_wp;
    uint64_t stream_tags[32];
    uint64_t stream_gc_tag;
    QTAILQ_HEAD(write_buffer, buffer_entry) write_buffer;   /* LRU order */
    /* lpn lookup: open addressing, a power-of-two table of entries */
    struct buffer_entry **wb_hash;
    uint32_t wb_mask;
    int write_buffer_cnt;
    uint32_t wbf_marks;     /* buffered pages with a wb-fail mark */
    struct write_pointer log_wp; /* LOG class; its line is taken on first use */
    struct write_pointer hot_wp; /* HOT class; likewise */
    struct write_pointer gc_wp;  /* GC class (gc_frontier); likewise */
    bool wl_active;     /* wear levelling copies into the data pointer */
    /* idle collection (gc_idle_ms), written by the FTL thread only */
    uint64_t gc_idle_ns;    /* quiet time before a step; 0: off */
    uint64_t gc_idle_wait;  /* quiet time chosen at last request end */
    uint64_t gc_idle_busy;  /* end of the last request and its media work */
    uint64_t gc_idle_fence; /* end of the last step's media work, or a retry */
    bool idle_fold_turn;
    uint64_t gc_idle_steps; /* steps run */
    uint64_t gc_idle_done;  /* victims reclaimed by steps */
    /*
     * maint_idle: idle steps also run the queued read reclaim and scan
     * closed lines for retention age, in turns with idle collection.
     */
    bool maint_idle;
    uint32_t maint_cursor;  /* next line id the retention scan reads */
    uint8_t maint_turn;     /* 0 queued reclaim, 1 scan, 2 collection */
    uint64_t idle_reclaims; /* read reclaims done by idle steps */
    uint64_t idle_refreshes; /* retention refreshes done by idle steps */
    bool gc_idle_hold;      /* qtest: no step runs on the FTL thread */
    uint32_t gc_idle_latch_ms; /* qtest: a step sleeps this long in the sweep */
    bool gc_idle_running;   /* qtest: a step is inside the sweep now */
    /*
     * plm: the window of NVM Set 1. The main loop sets plm_hold and
     * plm_prep under a pause; the rest is FTL thread state.
     */
    bool plm;               /* plm=on: this FTL is NVM Set 1 */
    bool plm_hold;          /* DTWIN: background work waits */
    bool plm_prep;          /* NDWIN: collect up to plm_lines */
    bool plm_stalled;       /* the last preparation step freed no line */
    int plm_lines;          /* plm_ndwin_lines */
    uint64_t plm_steps;     /* preparation steps run */
    uint64_t plm_trim_pages; /* pages that a deallocate unmapped */
    /* host pages taken; precon and a give-back never lower it */
    uint64_t plm_wr_total;
    uint64_t plm_stall_mark; /* plm_wr_total and trimmed pages at the stall */
    /*
     * plm: what GC did, for the NDWIN record of log C0h. The FTL thread
     * writes them; a window change reads them under a pause or in the
     * sweep.
     */
    bool plm_in_prep;       /* a preparation step runs */
    uint64_t plm_gc_lun_ns; /* LUN time GC bookings added, all LUNs */
    uint64_t plm_bg_victims; /* victims of background and idle passes */
    uint64_t plm_prep_victims; /* victims of preparation steps */
    uint64_t plm_forced_victims; /* victims of other forced passes */
    uint64_t plm_gc_wall_ns; /* FTL thread time inside GC passes */
    uint64_t plm_ahead_max; /* most media work ahead of now after a pass */
    /*
     * plm paced GC (plm_ndwin_gc_us): in NDWIN each source LUN copies at
     * most this far ahead of now. The open victim is pace_line, which
     * gc_pace never uses with plm. 0 keeps the burst preparation.
     */
    uint64_t plm_pace_ns;
    int *plm_pace_cur;      /* per source LUN: next page of pace_line there */
    int plm_pace_turn;      /* the LUN the next visit starts from */
    bool plm_pace_marked;   /* a progress mark below is set */
    int plm_pace_f0;        /* free lines at the mark */
    uint64_t plm_pace_w0;   /* plm_wr_total at the mark */
    uint64_t plm_pace_v0;   /* paced victims done at the mark */
    uint64_t plm_pace_victims; /* paced victims done */
    uint64_t plm_pace_c0;   /* gc_write_pages when the open victim opened */
    uint64_t plm_pace_wake; /* no step before this: no LUN has room */
    uint64_t plm_pace_waits; /* qtest: steps that copied nothing */
    /*
     * The open victim came from the background band (target met,
     * should_gc()), so the hold does not wait for it.
     */
    bool plm_pace_band;
    /* no band victim before plm_wr_total + plm_trim_pages reach this */
    uint64_t plm_band_mark;
    /*
     * The hold of a Set 14h reads these from the main loop with no pause:
     * the target is met with no paced victim open, and the latest end of
     * any GC booking. A host booking never sets plm_gc_end, but a GC
     * booking that waits behind host work on its LUN ends later.
     */
    bool plm_ready;
    uint64_t plm_gc_end;
    uint64_t plm_rd_max;    /* qtest: longest read wait, x-plm-pace */
    uint64_t plm_pace_now;  /* now of the last paced step that booked */
    struct line_mgmt lm;

    /* lockless ring for communication with NVMe IO thread */
    struct rte_ring **to_ftl;
    struct rte_ring **to_poller;
    bool *dataplane_started_ptr;
    QemuThread ftl_thread;

    /* FDP: reclaim group/unit/handle management */
    FemuReclaimGroup *rg;
    uint64_t nrg;
    /*
     * With more than one group each group has a line per block id, on its
     * own dies: nrg x blks_per_pl lines, group by group. NULL with one.
     */
    struct line *rg_lines;
    uint64_t fdp_mem;   /* FDP lines and victim heaps charged to @mem */
    bool fdp_published; /* the subsystem handles point at this FTL */
    int rg_dies;        /* dies in each group */
    uint16_t rg_next;   /* where the selection of a group starts next */
    uint8_t eng_rgif;   /* standalone placement identifier group bits */
    FemuReclaimUnit **rus;
    uint64_t nrus;
    FemuRuHandle *ruhs;
    uint64_t nruhs;
    bool fdp_enabled;
    int slc_blk_pgs;        /* FDP pSLC units: usable pages per block; 0 off */
    uint64_t slc_folds;     /* pSLC units folded and erased */
    bool fdp_debug;    /* enable FDP FTL tracing */

    /*
     * Optional DRAM read cache (timing-only; capacity 0 = disabled). It models
     * the latency benefit of a controller read cache but holds no data. Single
     * FTL thread, so no locking. See ftl-cache.c.
     */
    struct {
        uint32_t capacity;   /* number of cached pages (0 = off) */
        int32_t free_head;   /* invalidated slots, -1 when empty */
        uint32_t used;
        uint32_t resident;
        uint32_t hand;       /* CLOCK hand */
        uint32_t evict_policy; /* 0 = CLOCK, 1 = random, 2 = LRU, 3 = 2Q */
        uint64_t rand_state; /* LCG state for reproducible random eviction */
        int32_t oldest[2];   /* probationary and protected ring heads */
        uint32_t target_prot;/* adaptive protected target for policy 3 */
        uint64_t ghost[2][64]; /* B1/B2 recently evicted LPNs (policy 3) */
        uint8_t ghost_valid[2][64];
        uint8_t ghost_head[2];
        uint64_t hit_lat;    /* DRAM read-hit latency (ns) */
        uint64_t hits;
        uint64_t misses;
        struct rcache_slot *slots;
        int32_t *hash;       /* lpn hash -> slot idx, -1 empty */
        uint32_t hash_sz;
    } rcache;

    /*
     * Optional cached mapping table (DFTL/CMT) cost model (capacity 0 = disabled,
     * bit-identical). Demand-caches translation pages over the flat maptbl; a miss
     * charges a translation-page NAND read. Timing-only: maptbl stays the source
     * of truth. Single FTL thread, so no locking. See ftl-map-cmt.c.
     */
    struct {
        uint32_t capacity;   /* cached translation pages (0 = off) */
        uint32_t used;
        uint32_t hand;       /* CLOCK hand */
        uint32_t lpn_per_tp; /* LPNs covered by one translation page */
        uint32_t recent;     /* last translated slot, checked on reuse */
        uint64_t hits;
        uint64_t misses;
        struct cmt_slot *slots;
        int32_t *hash;       /* tp_id hash -> slot idx, -1 empty */
        uint32_t hash_sz;
    } cmt;

    /*
     * Translation pages on flash (mapping=dftl without FDP). The GTD names
     * the page that holds the current copy of each TP. tp_ver counts the
     * changes to the mappings of a TP and gtd_ver the count its flash copy
     * holds; a TP whose two differ is dirty in the CMT or pending. All of
     * it models mapping DRAM that a power loss does not clear.
     */
    bool tp_on;
    uint64_t n_tps;          /* TP ids: ceil(tt_pgs / lpn_per_tp) */
    uint64_t tp_live_max;    /* TPs the namespace can have: what realize keeps */
    struct ppa *gtd;         /* tp -> ppa, or UNMAPPED_PPA */
    uint32_t *tp_ver;
    uint32_t *gtd_ver;
    uint32_t hmb_seen;       /* the hmb_epoch the TPs were reconciled at */
    uint64_t *tp_done;       /* end of the last program of each TP */
    unsigned long *tp_pending; /* changed TPs with no CMT slot */
    unsigned long *tp_queued;  /* TPs that have an entry in tp_fifo */
    uint64_t *tp_fifo;       /* the pending TPs in the order they came */
    uint64_t tp_fifo_head;
    uint64_t tp_fifo_cnt;
    struct write_pointer tp_wp; /* TP lines; takes a line lazily */
    uint64_t map_write_pages;   /* TP programs */
    uint64_t map_read_pages;    /* TP reads */
    uint64_t tp_moves;          /* TPs collection relocated */
    /*
     * Loads of a TP whose flash copy was behind its mappings with no change
     * pending or dirty to bring it up to date: a change that was never
     * noted, so the loaded copy is wrong. Always 0; x-ftl-check counts it.
     */
    uint64_t tp_stale_loads;

    /* active L2P mapping scheme (page by default) + its opaque private state */
    const struct femu_mapping_ops *mapping;
    void *map_priv;

    /* base-path GC victim policy (greedy by default) */
    const struct femu_ftl_policy_ops *policy;
    /* sampling state for the random GC policies, seeded from gc_seed */
    uint64_t gc_rng;
    /* raw bit error model: generator (rber_seed) and C0h counters */
    uint64_t rber_rng;
    uint64_t rber_ctr[4];
    uint64_t rber_recovered;    /* host reads that needed retry or soft decode */
    uint64_t gc_untimed_reads;  /* collection reads with enable_gc_delay off */
    /* qtest only: decode draws given in place of the generator */
    double rber_script[FTL_RBER_SCRIPT_MAX];
    int rber_script_len;
    int rber_script_pos;
    bool rber_scripted;
    uint64_t rber_script_short; /* draws asked for past the script */
    uint64_t rber_last_extra_ns; /* time the last host read added */
    bool rber_failed;           /* the Read Recovery Level failed a read */
    bool rrl_read;              /* this ssd_read() is a host Read command */
    /* the last close_seq given to a retired reclaim unit */
    uint64_t ru_close_seq;

    uint32_t bad_blocks; /* factory bad-block count, reported via SMART; 0 = none */

    /*
     * Write-amplification accounting: NAND pages programmed on behalf of the
     * host, and pages programmed to relocate data the device already held. WAF
     * is (host + relocated) / host.
     */
    struct line *read_reclaim_line; /* line the read path asked to rewrite */
    enum ssd_reclaim_why reclaim_why; /* why that line was queued */
    uint64_t read_reclaims;         /* lines rewritten for read stress */
    uint64_t overworn_blocks;       /* in service past their erase limit */
    uint64_t wl_credit;             /* host pages wear levelling may spend */
    uint64_t wl_relocations;        /* lines moved by wear levelling */
    uint64_t wl_pages;              /* pages they copied, also in gc pages */
    struct line *pace_line;         /* victim paced collection is copying */
    int pace_cursor;                /* next page of it, in reclaim order */
    uint64_t pace_v0;               /* its valid pages when chosen */
    uint64_t pace_acc;              /* credit: V0 per host page programmed */
    bool pace_failed;               /* a copy found no room ... */
    uint64_t pace_fail_gen;         /* ... in this request */
    uint64_t pace_gen;              /* requests the FTL has started */
    uint64_t pace_copies;           /* pages paced steps copied */
    uint64_t pace_lines;            /* lines paced steps finished */
    uint64_t pace_takeovers;        /* paced lines a forced pass finished */
    uint64_t partial_page_writes;   /* NAND pages host writes covered in part */
    uint64_t unaligned_writes;      /* host writes that start inside a page */
    uint64_t gc_stalled_writes;     /* host writes that collected first */
    uint64_t gc_stall_passes;       /* forced passes run inside host writes */
    uint64_t buffer_full_destages;  /* writes that emptied a full buffer */
    uint64_t buffer_bg_pages;       /* pages written back while idle */
    int buffer_bg_left;             /* residual pages above low after a step */
    uint64_t buffer_bg_fence;       /* end of write-backs no command waits for */
    /*
     * pe_suspend: a read can move a write-back program past its booked end.
     * A Flush waits for the live end of the LUN work and seals each LUN.
     */
    bool buffer_unsealed;           /* write-back programs no Flush sealed */
    uint64_t buffer_flush_fence;    /* the time the newest Flush sealed */
    uint64_t flush_seals;           /* Flushes that sealed the LUNs */
    uint64_t flush_done;            /* when the newest Flush completes */
    uint64_t iu_rmw_pages;          /* pages rewritten to complete an IU */
    bool wl_on;                     /* the wear gap is wide: levelling runs */
    uint64_t grown_bad_blocks;      /* worn-out blocks taken out of service */
    uint64_t sacrificed_blocks;     /* good blocks retired with their line */
    /* usable lines retirement keeps; under FDP, units of each group */
    int wear_floor_lines;
    int wear_start_lines;   /* retirement room at realization */
    int spare_lines;                /* lines held back as spare blocks */
    bool wear_on;                   /* blk_pe_limit set */
    /*
     * Held by the FTL thread while wear changes blocks, lines and the
     * counts above, and by SMART readers, so a reader never sees a block
     * half swapped. Only exists with wear_on.
     */
    QemuMutex wear_lock;
    uint64_t wear_pe_total;         /* sum of every block's erase limit */
    /*
     * Read-only end of life (eol_read_only). eol_word holds the read-only
     * bit, the admitted write requests and the pages they may still
     * program; the reserve lines hold at least eol_cap erased pages, so
     * every admitted write can finish once collection stops for good.
     */
    bool eol_ro_mode;
    bool media_ro;                  /* FTL thread's copy of the bit */
    bool wear_lock_on;              /* wear_lock is set up */
    int eol_reserve_lines;
    /* under FDP: the erased units each reclaim group holds back */
    uint64_t fdp_eol_reserve;
    uint64_t eol_cap;               /* most pages admitted at once */
    uint64_t eol_word;
    uint64_t retention_refreshes;   /* lines rewritten for retention age */
    /*
     * Added to ssd_now() for line close and open times only. A persist_ftl
     * load sets it when a saved data age exceeds the new host clock.
     */
    uint64_t age_off;
    uint32_t erase_fail_ppm;        /* erase_fail_ppm */
    uint64_t erase_fails;           /* blocks an erase failure killed */
    uint64_t pd_open_reclaims;      /* lines rewritten for open-block reads */
    uint64_t pd_pad_pages;          /* pages programmed to close open lines */
    uint64_t pass2_programs;        /* fine program passes (prog_pass2_ns) */
    uint64_t pass2_staged_reads;    /* reads served before the fine pass */
    uint64_t pass2_staged_live;     /* pages currently held in staging DRAM */
    uint64_t pass2_stage_stalls;    /* write stalls waiting for fine pass */
    uint64_t pass2_stage_stall_ns;  /* cumulative staging backpressure ns */
    uint64_t pass2_earliest_done_ns;
    uint64_t pass2_cut_corrupted;   /* staged pages lost on power cut */
    /* Phase 6A: FDP cross-RUH interference research counters (QMP only). */
    uint64_t fdp_same_ruh_overwrites;
    uint64_t fdp_cross_ruh_overwrites;
    uint64_t fdp_mixed_reclaims;
    /* Phase 6E: Vth tracking & finite LDPC decoder contention state. */
    uint8_t *vth_blk_step;          /* per-block EMA retry step (online) */
    uint64_t ldpc_avail_ns[64];
    uint64_t vth_steps_saved;
    uint64_t ldpc_contended;
    uint64_t ldpc_wait_ns;
    uint64_t rber_soft_steps_total;
    /* Inline hardware compression & deduplication (off by default) */
    uint8_t  inline_compress_mode;  /* 0=off, 1=fixed, 2=lz4 */
    uint32_t compress_ratio_pct;
    bool     inline_dedup;
    uint32_t comp_accum_bytes;
    struct ppa comp_last_ppa;
    uint64_t comp_pending_lpns[64];
    uint32_t comp_pending_cnt;
    uint64_t *comp_head;            /* per phys-page packed extent list head */
    struct {
        struct ppa ppa;
        uint64_t   prev_lpn;
        uint64_t   next_lpn;
        uint16_t   offset;
        uint16_t   comp_len;
        bool       packed;
    } *comp_ext;                    /* per-LPN compressed extent metadata */
    char    *lz4_scratch;           /* reusable LZ4 output scratch buffer */
    int      lz4_scratch_cap;
    uint64_t comp_host_pages;
    uint64_t comp_phys_pages;
    uint64_t comp_pages_saved;
    uint64_t comp_bytes_saved;
    struct {
        uint64_t hash;
        uint64_t owner_lpn;
        bool valid;
    } *dedup_tbl;
    uint32_t dedup_mask;
    uint64_t *dedup_owner;          /* 1-indexed owner_lpn; 0 = unique */
    uint16_t *dedup_refcnt;         /* per-owner alias reference count */
    uint64_t dedup_hits;
    uint64_t dedup_pages_saved;
    uint64_t parity_pages;          /* die parity programs (die_parity) */
    int rain_cursor;                /* next line the rebuild looks at */
    uint64_t rain_rebuild_pages;    /* pages the rebuild moved */
    uint64_t rain_lost_pages;       /* pages the loss scans removed */
    uint64_t rain_lost_blocks;      /* blocks the loss scans marked lost */
    uint64_t degraded_reads;        /* reads of the failed die (atomic) */
    /*
     * The offline die now, plus one, so that a zeroed FTL has none; atomic.
     * ssd_offline_die() reads it.
     */
    int fail_die;
    uint64_t pd_pad_closes;         /* lines or units those pads closed */
    uint64_t host_write_pages;  /* pages the host wrote (WAF denominator) */
    uint64_t nand_write_pages;  /* user pages programmed into NAND */
    uint64_t gc_write_pages;    /* data pages the device relocated itself */
    uint64_t bus_write_pages;   /* pages transferred across NAND channel DQ */
    /* Explicit one-shot program frontier state (prog_mode=oneshot-*) */
    FemuProgFrontier *prog_frontiers;
    FemuProgSlot     *prog_slots_mem;
    int16_t          *prog_free_fids;
    uint64_t         *latch_reg_ready;
    int               prog_nfrontiers;
    int               prog_nfree_fids;
    uint64_t          prog_open_slots;
    uint64_t          prog_gen;
    int32_t           cur_gc_src_line;
    uint8_t           cur_host_prio;
    uint64_t          oneshot_groups;
    uint64_t          oneshot_seals;
    uint64_t          oneshot_pad_pages;
    uint64_t          oneshot_staged_reads;
    uint64_t          oneshot_cut_lost;
    /* Optional controller DRAM bank-level contention callback (WS-5) */
    uint64_t        (*dram_access)(void *opaque, uint64_t addr,
                                   uint64_t bytes, uint64_t stime);
    /* Tier-2 RBER/RRL controller bridge (keeps ftl-rber.c free of nvme.h) */
    uint32_t          rber_age_temp_k;
    uint32_t          rber_age_pe;
    uint32_t          rr_depth_ns;
    bool              rrl_enabled;
    uint8_t          *rrl_level_ptr;
    double          (*retention_factor)(void *opaque, uint64_t now,
                                        uint64_t span);
    /* Tier-2 debug/experiment backing store view (keeps ftl-exp.c clean) */
    uint8_t          *mbe_base;
    uint64_t          mbe_size;
    /* Optional runtime policy plugin instance (Wave 1b FemuPolicyOps) */
    struct FemuPluginInstance *policy_plugin;
    /* Reusable scratch buffers for plugin select_victim (zero per-GC alloc) */
    void             *plugin_vcands;
    struct line     **plugin_vptrs;
    size_t            plugin_vcap;
    /* Precomputed RBER constants (eliminates per-read log2/div calls) */
    double            rber_base_lg;
    double            rber_cap;
    double            rber_cap_lg;
    double            rber_inv_pe_double;
    double            rber_inv_age_double;
    double            rber_inv_read_double;
    double            rber_temp_lg;
    bool              rber_const_ready;
    /* Single-namespace sharded FTL metadata (Wave 2a ftl_shards > 1) */
    uint32_t          shard_id;
    uint32_t          nr_shards;
    bool              persist_incremental_cache;
    uint32_t          shard_stripe_pgs;
    uint8_t           shard_stripe_pg_shift;
    uint8_t           shard_shift;
    /* Standalone engine FW core & DRAM bank models (unused on QEMU hot path) */
    FemuDramModel     eng_dram;
    uint32_t          eng_fw_cores;
    uint32_t          eng_fw_submit_ns;
    uint32_t          eng_fw_complete_ns;
    uint64_t          eng_fw_avail_ns[64];
    uint64_t          eng_wb_release_ns; /* batch slot reuse barrier */
    uint64_t          eng_write_done_ns; /* Flush waits for issued media work */
    uint32_t          eng_oneshot_pending;
    uint32_t          eng_oneshot_wl_pages;
    uint64_t          eng_oneshot_last_latch_ns;
    struct ppa        eng_oneshot_last_ppa;
    uint64_t          eng_oneshot_lpns[5]; /* up to five bits per cell */
    char              eng_physical_digest[65];
    /*
     * Namespaces that share this FTL (shared_ftl, or FDP): the first LPN of
     * each slice, in namespace order, and its write counters. A page counts
     * for the namespace whose slice holds its LPN.
     */
    uint32_t nr_ns_slices;
    uint64_t *ns_slice_lo;
    /*
     * durable_at_done (ftl-durable.c): the generations of booked host
     * programs that have not ended, in program order. gen_cap slots each
     * hold the end of the program that used it last (a min-heap); a
     * program starts no earlier than its slot is free. gen_max bounds the
     * list itself; gen_first is at most the earliest pending end.
     * last_prog_done is the end of the last host program booked.
     */
    QTAILQ_HEAD(, ssd_gen) gens;
    uint32_t nr_gens;
    uint32_t gen_cap;
    uint32_t gen_max;
    int64_t *gen_slot;
    int64_t gen_first;
    struct ssd_gen **gen_heap;
    uint32_t gen_heap_len;
    uint32_t gen_heap_cap;
    GHashTable *gen_by_lpn;
    uint64_t durable_waits;
    int64_t last_prog_done;
    /*
     * io_causes: the media tracks owners, and wc_last holds the waits of
     * the latency the last helper returned.
     */
    bool wc_on;
    FemuWaitParts wc_last;
    /*
     * io_causes with dftl: the parts of the last translation, and the
     * waits of the TP read it booked (wc_tp_set says one was booked)
     */
    FemuWaitParts wc_map;
    FemuWaitParts wc_tp;
    bool wc_tp_set;
    struct ssd_ns_ctr *ns_ctr;
    /* query-stats: see struct ssd_stats_pub and ssd_stats_publish() */
    QemuSeqLock stats_seq;
    struct ssd_stats_pub stats_pub;
    /* the controller and pass that last published: one copy per pass */
    const void *stats_pub_by;
    uint64_t stats_pub_pass;
    uint64_t *stats_ns_pub;     /* per slice: host, NAND and GC pages */
    int *copyback_next;         /* one search cursor per victim block */
    int copyback_slots;
    uint64_t gc_copyback_pages; /* of those, pages moved on their die */
    /*
     * fw_gc_page_ns: when the GC firmware line is free (device time), the
     * moves that took a slot on it, and the firmware time of those slots.
     */
    uint64_t gc_fw_free;
    uint64_t gc_fw_pages;
    uint64_t gc_fw_ns;
    /*
     * fw_gc_page_ns checks (x-gc-fw), read from the media bookings: the
     * programs asked to start before their slot or read end, the least and
     * the most program end minus read end over gc_fw_gaps moves, and the
     * erases asked to start before a copy program of their line ended.
     */
    uint64_t gc_fw_short;
    uint64_t gc_fw_gap_min;
    uint64_t gc_fw_gap_max;
    uint64_t gc_fw_gaps;
    uint64_t gc_copy_unsafe;
    /* fw_gc_page_ns: the latest copy program end of the open merge pass */
    uint64_t merge_end;
    /*
     * gc_erase_order: the device time at the start of the open collection
     * pass, 0 when no pass is open (ssd_gc_pass_begin(), gc_clock()).
     */
    uint64_t gc_pass_ns;
    /*
     * x-gc-clock: the start of the outermost pass, the erased lines with a
     * fence, and the most a fence or an erase start passed that start.
     */
    uint64_t gc_check_ns;
    uint64_t gc_check_victims;
    uint64_t gc_check_span;
    /*
     * Lines that forced collection freed with GC delay on, and when the NAND
     * work of the last of them ends on every LUN. A front end that blocks
     * writes until collection is done waits until then.
     */
    uint64_t forced_gc_timed;
    uint64_t forced_gc_end;
    /*
     * x-gc-order: erased lines with a timed copy, those whose erase was
     * booked before their latest copy end, the erases whose start (the
     * LUN end or the booked time) was before it, and the copy programs
     * sealed under pe_suspend or read_prio. src_seals counts the seals
     * of the source LUNs before the reads.
     */
    uint64_t gc_order_victims;
    uint64_t gc_order_early;
    uint64_t gc_order_lun_early;
    uint64_t gc_order_seals;
    uint64_t gc_order_src_seals;
    /* the fence of the line being erased, for the check above; 0 = none */
    uint64_t gc_erase_fence;

    /*
     * Wear: erases summed over every block, kept as a running total so the
     * average cycle count does not cost a walk of the geometry, and the
     * endurance that average is measured against. A zero rating means the
     * device was given no endurance figure and reports no life estimate.
     */
    uint64_t total_erases;
    /* NAND commands charged to the media layer, by NandMediaOp */
    uint64_t media_ops[3];
    /* the planes those commands used: what energy is spent per */
    uint64_t media_plane_ops[3];
    /*
     * A running hash of the id of each line or reclaim unit collected, in
     * order, so a test can tell two victim orders with the same counts apart.
     */
    uint64_t victim_digest;
    bool mixed_nand;
    uint64_t tier_pe_total;
    uint32_t rated_pe_cycles;

    bool debug_ftl; /* check FTL invariants on the GC path (off by default) */

    /*
     * Fault insertion, off by default. A period of N returns a media error on
     * every Nth read or write, counted rather than randomised so a run
     * reproduces exactly.
     */
    uint32_t err_read_unc_period;
    uint64_t err_read_counter;
    uint64_t err_read_injected;
    uint32_t err_write_fail_period;
    uint64_t err_write_counter;
    uint64_t err_write_injected;

    /* the pSLC tier in front of the dense lines; NULL when it is off */
    struct ftl_tier *tier;
    struct ssd_precon precon;
    /* qtest control of preconditioning: background collection is off */
    bool precon_break;
    bool precon_fast;
    uint64_t precon_skipped;
    uint64_t idle_next_ns;    /* background passes it took out */

    void *ctrl_opaque;
    void *ns_opaque;
    bool explicit_clock;
    uint64_t model_now_ns;
    bool sparse_maps;
    bool shared_data_cache;
    uint32_t test_cmt_slots;
    uint8_t lba_shift;
    uint64_t ns_size_bytes;
    uint8_t engine_config_sha256[32]; /* standalone checkpoint identity */
    GHashTable *eng_wb_index;
    bool eng_payload_incomplete;
    uint8_t *payload_space;
    bool payload_owned;
    FemuPayloadMode payload_mode;
    FemuDepMode dep_mode;
    FemuDepRing model_dep_ring;
    /* FDP: 512-byte pieces of the FTL space the FTL holds as written */
    unsigned long *fdp_written;
    uint64_t fdp_written_bits;
};

/*
 * GC levels in free lines (or FDP reclaim units of one group). avail is the
 * spare: units left once every namespace of the FTL is full.
 */
typedef struct BbGcLevels {
    bool spare;     /* the percentages count spare units (gc_thres_base) */
    bool fallback;  /* auto found too few spare units: raw levels kept */
    int need;       /* spare units the spare levels need: hi + open + 2 */
    int hi;         /* forced: collect while free units <= hi */
    int bg;         /* background: one pass while free units <= bg */
    int idle;       /* idle collection while free units < idle */
    int open;       /* write pointers that can each hold a unit open */
    int64_t avail;  /* spare units */
} BbGcLevels;

bool bb_gc_base_valid(const char *base);
/* "base hi bg avail open" of namespace 1 (x-gc-lines) */
char *ssd_gc_levels_report(struct ssd *ssd);
uint8_t bb_rain_spare(int64_t lines, int64_t rows, int dies, int nfail,
                      int64_t need);
void fdp_slc_tick(struct ssd *ssd);
/* the pSLC tier state and its broken rules, for x-tier-check */
char *ssd_tier_report(struct ssd *ssd);
int64_t ssd_gc_frontier_lpn(struct ssd *ssd);

typedef enum SsdGcIdleOutcome {
    SSD_GC_IDLE_AT_TARGET,  /* enough free lines: nothing to do */
    SSD_GC_IDLE_NONE,       /* no victim taken, nothing copied */
    SSD_GC_IDLE_PARTIAL,    /* pages copied, victim not erased */
    SSD_GC_IDLE_RECLAIMED,  /* victim erased, no net free line */
    SSD_GC_IDLE_GAIN,       /* victim erased, one more free line */
} SsdGcIdleOutcome;

uint64_t ssd_media_last_end(struct ssd *ssd);
/* pe_suspend: no read moves the work booked so far on the LUN of @ppa */
uint64_t ssd_media_seal(struct ssd *ssd, struct ppa *ppa);
uint64_t ssd_media_seal_any(struct ssd *ssd, struct ppa *ppa);
uint64_t ssd_media_seal_read(struct ssd *ssd, struct ppa *ppa);
bool ssd_gc_idle_due(struct ssd *ssd, uint64_t now);
SsdGcIdleOutcome ssd_gc_idle_step(struct ssd *ssd, uint64_t now);
void ssd_gc_idle_note(struct ssd *ssd, uint64_t req_end);
bool ssd_plm_prep_due(struct ssd *ssd, uint64_t now);
void ssd_plm_prep_step(struct ssd *ssd);
bool ssd_plm_pace_due(struct ssd *ssd);
void ssd_plm_pace_step(struct ssd *ssd);
void ssd_plm_pace_release(struct ssd *ssd);

/* plm: NDWIN or its hold, with paced GC in place of the burst */
static inline bool ssd_plm_paced(struct ssd *ssd)
{
    return ssd->plm_pace_ns && qatomic_read(&ssd->plm_prep);
}
/* raw bit error model of host reads (ftl-rber.c) */
void ftl_rber_init_tables(void);
uint64_t ssd_rber_read(struct ssd *ssd, struct ppa *ppa, const NandLoc *loc,
                       uint64_t done, uint64_t reads);
#ifndef FEMU_SSD_RBER_COUNTERS_DECLARED
#define FEMU_SSD_RBER_COUNTERS_DECLARED
void ssd_rber_counters(struct ssd *ssd, uint64_t out[4]);
#endif
uint64_t ssd_media_read_pass(struct ssd *ssd, struct ppa *ppa,
                             const NandLoc *loc, uint64_t t);
uint64_t ssd_buffer_bg_step(struct ssd *ssd, uint64_t now);
bool ssd_buffer_bg_wants(struct ssd *ssd);
uint64_t ssd_mp_drain_programs(struct ssd *ssd);
void ssd_free_write_buffer(struct ssd *ssd);
void ssd_free(struct ssd *ssd);
char *ssd_state_digest(struct ssd *ssd);

/* durable_at_done (ftl-durable.c) */
bool ssd_durable_on(struct ssd *ssd);
bool ssd_durable_init(struct ssd *ssd);
void ssd_durable_drop_all(struct ssd *ssd);
void ssd_durable_retire(struct ssd *ssd, int64_t now);
bool ssd_durable_room(struct ssd *ssd);
void ssd_rain_close(struct ssd *ssd, struct write_pointer *wp);
bool ssd_rain_fail_ok(struct ssd *ssd, int die, Error **errp);
bool ssd_rain_fail(struct ssd *ssd, int die, Error **errp);
bool ssd_rain_loss_due(struct ssd *ssd, int die);
bool ssd_rain_init(struct ssd *ssd);
void ssd_rain_free(struct ssd *ssd);
void ssd_rain_rebuild_step(struct ssd *ssd);
void ssd_rain_check(struct ssd *ssd, uint64_t *nfail, uint64_t *left,
                    uint64_t *pages);
uint64_t ssd_durable_start(struct ssd *ssd, uint64_t stime, uint64_t *book);
void ssd_durable_slot_used(struct ssd *ssd, int64_t done);
void ssd_durable_free(struct ssd *ssd);
int64_t ssd_durable_deadline(struct ssd *ssd);
bool ssd_durable_cut(struct ssd *ssd, int64_t c);
void ssd_durable_counts(struct ssd *ssd, uint64_t *lpns, uint64_t *gens,
                        uint64_t *ended);

/* true when the named mapping scheme allocates through the LOG write pointer */
bool femu_mapping_name_uses_log_class(const char *name);
bool femu_mapping_scheme_known(const char *name);
bool femu_ftl_policy_known(const char *name);
uint64_t ssd_buffer_destage(struct ssd *ssd, int budget, uint64_t stime);
/* pe_suspend: the wait of a Flush at @stime for the write-back programs */
uint64_t ssd_buffer_flush_seal(struct ssd *ssd, uint64_t stime);
/* the Flush seals, Flush end, program end and seal waits (x-flush-check) */
char *ssd_flush_report(struct ssd *ssd);
char *ssd_gc_order_report(struct ssd *ssd);
char *ssd_gc_clock_report(struct ssd *ssd);
char *ssd_gc_fw_report(struct ssd *ssd);
void ssd_release_stream(struct ssd *ssd, unsigned slot);

uint64_t ssd_host_now(const struct ssd *ssd);

/* now on the clock that times the controller's I/O, in ns and in us */
static inline uint64_t ssd_now(struct ssd *ssd)
{
    return ssd->explicit_clock ? ssd->model_now_ns : ssd_host_now(ssd);
}

static inline uint64_t ssd_now_us(struct ssd *ssd)
{
    return ssd_now(ssd) / SCALE_US;
}

/*
 * The clock of collection bookings: the start of the open pass, else now.
 * A pass reads the device clock once, so the host CPU time the pass takes
 * does not move its NAND work. The busy-until time of each LUN still puts
 * the work of the pass in order.
 */
static inline uint64_t gc_clock(struct ssd *ssd)
{
    return ssd->gc_pass_ns ? ssd->gc_pass_ns : ssd_now(ssd);
}

/* now on the clock of line close and open times, which data ages use */
/* a block at its erase limit, or killed by an erase failure */
static inline bool ssd_blk_dead(const struct nand_block *blk)
{
    return blk->failed || (blk->pe_limit && blk->erase_cnt >= blk->pe_limit);
}

/* splitmix64 finalizer, for the stateless per-block draws */
static inline uint64_t ftl_mix64(uint64_t x)
{
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

/*
 * Whether a uniform 64-bit draw @h falls under @ppm parts per million:
 * h * 10^6 < ppm * 2^64, which holds when the high 64 bits of h * 10^6
 * are below ppm. The product splits at bit 32, so no term overflows.
 */
static inline bool ftl_ppm_hit(uint64_t h, uint32_t ppm)
{
    uint64_t lo = (h & 0xffffffffULL) * 1000000;
    uint64_t hi = ((h >> 32) * 1000000 + (lo >> 32)) >> 32;

    return hi < ppm;
}

static inline uint64_t ssd_age_now(struct ssd *ssd)
{
    return ssd_now(ssd) + ssd->age_off;
}

/* NAND media-layer bridge (hw/femu/bbssd/ftl-media.c) */
bool bb_nand_media_init(struct ssd *ssd);
void bb_nand_media_refresh_timing(struct ssd *ssd);
void ssd_wait_note(FemuWaitParts *p, const NandOpCause *w);

/*
 * io_causes: @lat becomes the new maximum when it is strictly larger, as
 * in "max = lat > max ? lat : max"; then @best takes the waits of its
 * branch (@parts, or none for a NULL branch without a media wait), and
 * overtaken or faster parallel branches accumulate into @best->overlap_ns.
 */
static inline void wc_max(struct ssd *ssd, uint64_t *maxlat,
                          FemuWaitParts *best, uint64_t lat,
                          const FemuWaitParts *parts)
{
    if (unlikely(ssd->wc_on)) {
        femu_wait_parts_branch(maxlat, best, lat, parts);
        return;
    }
    if (lat > *maxlat) {
        *maxlat = lat;
    }
}

uint64_t ssd_advance_status(struct ssd *ssd, struct ppa *ppa,
                            struct nand_cmd *ncmd);
uint64_t ssd_advance_status_multiplane(struct ssd *ssd, struct ppa *ppas,
                                       int nppas, struct nand_cmd *ncmd);
NandLoc ssd_read_hold(struct ssd *ssd, struct ppa *ppa, uint64_t stime);
uint64_t ssd_advance_status_seq(struct ssd *ssd, const NandLoc *locs, int n,
                                uint64_t stime);
bool ssd_copyback_ok(struct ssd *ssd, struct ppa *src, struct ppa *dst);
uint64_t ssd_advance_copyback(struct ssd *ssd, struct ppa *src,
                              struct ppa *dst, uint64_t start);

#ifdef FEMU_DEBUG_FTL
#define ftl_debug(fmt, ...) \
    do { printf("[FEMU] FTL-Dbg: " fmt, ## __VA_ARGS__); } while (0)
#else
#define ftl_debug(fmt, ...) \
    do { } while (0)
#endif

#define ftl_err(fmt, ...) \
    do { fprintf(stderr, "[FEMU] FTL-Err: " fmt, ## __VA_ARGS__); } while (0)

#define ftl_log(fmt, ...) \
    do { printf("[FEMU] FTL-Log: " fmt, ## __VA_ARGS__); } while (0)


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

/* FDP debug logging */
#define fdp_log(fmt, ...) \
    do { fprintf(stderr, "[FEMU] FDP-Log: " fmt, ## __VA_ARGS__); } while (0)

/* FDP conditional trace: only emits when ssd->fdp_debug is set */
#define FDP_TRACE(ssd, fmt, ...) do { \
    if ((ssd)->fdp_debug) \
        fprintf(stderr, "[FEMU] FDP-Trace: " fmt, ## __VA_ARGS__); \
} while (0)

/* the die that is offline now, failed or injected; -1 when none is */
static inline int ssd_offline_die(struct ssd *ssd)
{
    return qatomic_read(&ssd->fail_die) - 1;
}

/* true when @ssd has an initialized logical-to-physical mapping table */
static inline bool ssd_has_l2p(const struct ssd *ssd)
{
    return ssd && (ssd->maptbl != NULL || ssd->map_priv != NULL);
}

/* true when @lpn has a page; works across flat, implicit-seq, and coarse-iu */
static inline bool ssd_lpn_mapped(const struct ssd *ssd, uint64_t lpn)
{
    if (ssd->mapping && ssd->mapping->translate) {
        return ssd->mapping->translate((struct ssd *)ssd, lpn).ppa !=
               UNMAPPED_PPA;
    }
    return ssd->maptbl && ssd->maptbl[lpn].ppa != 0;
}

void ssd_reset_busy_times(struct ssd *ssd);
uint64_t ssd_oneshot_flush_idle(struct ssd *ssd, uint64_t now);

#endif
