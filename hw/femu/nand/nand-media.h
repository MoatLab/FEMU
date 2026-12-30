#ifndef __FEMU_NAND_MEDIA_H
#define __FEMU_NAND_MEDIA_H

/*
 * Uniform NAND media-layer API.
 *
 * NAND is the composable media layer: SLC/MLC/TLC/QLC/PLC chips with per-type
 * read/program/erase timing, organized across channels x LUNs x planes. The
 * bbssd FTL (with FDP, CSD, KV and CXL on top of it) and ZNS run on top and
 * talk to the NAND backend through this one interface, as do Open-Channel
 * 1.2 and 2.0. The media owns the timing
 * policy and the busy-timeline op math; it never includes any controller header and
 * never branches on controller type -- a controller normalizes its own address into a
 * NandLoc and configures the media's policy/timing to reproduce its behavior.
 *
 * The per-resource availability accumulators (next_*_avail_time) physically live in the
 * controller's own device-state structs for now and are accessed through the
 * NandTimelineOps vtable; the media reads/writes them but does not allocate them.
 */

#include <stdint.h>
#include <stdbool.h>

#define NAND_MEDIA_MAX_FLASH  6   /* matches MAX_FLASH_TYPE in nand.h */
#define NAND_MEDIA_MAX_PGTYPE 6

typedef enum NandMediaOp {
    NAND_MEDIA_READ = 0,
    NAND_MEDIA_PROGRAM,
    NAND_MEDIA_ERASE,
    NAND_MEDIA_COPYBACK,
} NandMediaOp;

/*
 * Which array-level resource holds the op, set at init. OCSSD uses the LUN
 * rule.
 */
typedef enum NandArrayContend {
    NAND_CONTEND_LUN_ONLY = 0,    /* bbssd, CSD, KV, CXL: one rule per LUN */
    NAND_CONTEND_PLANE_ONLY,      /* ZNS: plane rule, no lun rule */
    NAND_CONTEND_LUN_AND_PLANE,   /* ZNS with zns_lun_contention */
    /*
     * bbssd and CSD with plane_reads: a read binds its plane and waits for
     * the LUN's program/erase barrier; a program or erase binds the LUN and
     * every plane. Plain channel model only.
     */
    NAND_CONTEND_LUN_PE_PLANE_READ,
} NandArrayContend;

/*
 * bbssd and ZNS both pick STAGED when any bus phase is set, else OFF; OCSSD
 * 1.2 picks STAGED with oc12_channel_timing on.
 */
typedef enum NandChannelMode {
    NAND_CH_OFF = 0,           /* no channel accounting */
    NAND_CH_NOOP,              /* no mode selects it */
    NAND_CH_STAGED,            /* cmd/addr, data-xfer, status bus phases */
} NandChannelMode;

/*
 * Normalized physical location + per-op metadata. The controller's decode() fills
 * every field: flash_type (ZNS: per-block nand_type; else the device default),
 * page_type (bbssd: pg % cell_pages; OC12: from the page; ZNS/OC20: 0),
 * pe_cycles (bbssd blk->erase_cnt for ECC wear; else 0).
 */
/* the work a booking belongs to; OTHER when the caller does not say */
enum {
    NAND_ORIGIN_OTHER = 0,
    NAND_ORIGIN_HOST,
    NAND_ORIGIN_GC,
    NAND_ORIGIN_TP,
    NAND_ORIGIN_MAP,
    NAND_ORIGIN_PARITY,
};

typedef struct NandLoc {
    uint32_t ch;
    uint32_t lun;
    uint32_t pl;
    uint32_t blk;
    uint32_t pg;
    uint8_t  flash_type;
    uint8_t  page_type;
    /* NAND_ORIGIN_*: who books the op, for wait causes (io_causes) */
    uint8_t  origin;
    /* Normalized SQ priority rank: 0 background/unset, 1 low .. 4 urgent */
    uint8_t  prio;
    uint32_t pe_cycles;
    uint32_t age_sec;   /* seconds since the data was programmed; 0 = untracked */
    /*
     * ECC tiers the caller adds for a read, on top of the wear and age tiers,
     * under the same cap; 0 for every mode that does not set it.
     */
    uint8_t  extra_tiers;
    /* Pages covered by a grouped program window (0 = 1 page) */
    uint8_t  prog_npg;
    /* Non-zero when programming a full-sequence one-shot wordline group */
    uint8_t  oneshot;
    /* Non-zero when data-in was already latched via nand_media_latch_din() */
    uint8_t  latch_confirm;
    /*
     * Sectors the data phase moves, when the controller transfers part of a
     * page (OC 1.2); 0 = the whole page. Needs cfg.secs_per_page.
     */
    uint32_t xfer_secs;
} NandLoc;

typedef enum NandPreemptPolicy {
    NAND_PREEMPT_LEGACY = 0,  /* any read may suspend or bypass P/E */
    NAND_PREEMPT_HOST,        /* host reads suspend non-host P/E, bypass all */
    NAND_PREEMPT_SQ_PRIO,     /* strict prio > for suspend, >= for bypass */
} NandPreemptPolicy;

/*
 * ECC read time wear model shared by the modes: a read pays ecc_step_ns
 * more for each NAND_ECC_PE_PER_TIER erases of its block, up to
 * NAND_ECC_MAX_TIERS steps.
 */
enum {
    NAND_ECC_PE_PER_TIER = 750,
    NAND_ECC_MAX_TIERS   = 4,
};

typedef struct NandMediaTiming {
    /* flat scalars (bbssd-compat) */
    int64_t rd_ns;
    int64_t wr_ns;
    int64_t er_ns;
    /* flash-type-indexed table (ZNS, and bbssd with nand_cell_type) */
    int64_t rd_table_ns[NAND_MEDIA_MAX_FLASH][NAND_MEDIA_MAX_PGTYPE];
    int64_t wr_table_ns[NAND_MEDIA_MAX_FLASH][NAND_MEDIA_MAX_PGTYPE];
    int64_t er_table_ns[NAND_MEDIA_MAX_FLASH];
    /* bbssd page-type program multiplier (pgtype_lat): mult x1000 by page_type */
    int32_t pgtype_mult[NAND_MEDIA_MAX_PGTYPE];
    bool    pgtype_lat;
    /* channel bus phases (bbssd staged) */
    int64_t cmd_addr_ns;
    int64_t page_xfer_ns;
    int64_t status_ns;
    /*
     * Per-op bus phases of the ONFI profile (nand/onfi.c). Each is 0 unless
     * the profile is on; a 0 command field falls back to cmd_addr_ns and a
     * 0 extra adds nothing, so the staged model keeps its lengths.
     */
    int64_t rd_cmd_ns;       /* read command and address, tWB */
    int64_t wr_cmd_ns;       /* program command and address, tADL */
    int64_t er_cmd_ns;       /* erase command and address, tWB */
    int64_t cb_rd_cmd_ns;    /* copyback read command and address, tWB */
    int64_t cb_wr_cmd_ns;    /* copyback program command, no data, tWB */
    int64_t din_burst_ns;    /* write preamble and postamble of a data in */
    int64_t wr_post_ns;      /* confirm cycle after data in, tWB */
    int64_t dout_pre_ns;     /* command and preamble before a data out */
    int64_t dout_post_ns;    /* postamble hold and tRHW after a data out */
    int64_t dout_mp_pre_ns;  /* per-plane column select of a multi-plane read */
    /*
     * SCA only (policy.ca_separate). The command, status and select
     * fields above are then CA bus lengths. A data burst owns the DQ bus
     * from its SCE packet to the hold after its SCT packet: din_burst_ns
     * (write) or dout_edge_ns (read) plus the page.
     */
    int64_t din_gap_ns;      /* program command end to its burst (tCDL) */
    int64_t dout_edge_ns;    /* read burst without the page */
    int64_t ccs_ns;          /* column select end to the read burst */
    int64_t sca_packet_ns;   /* the SCE and SCT packets on the CA bus */
    int64_t sca_tail_ns;     /* SCT start to the end of its burst */
    /*
     * Read cache sequence (policy.cache_read): the busy time of each 31h
     * or 3Fh copy, the 31h or 3Fh cycle with tWB, and the 78h status that
     * selects the LUN before it when several LUNs share the channel.
     */
    int64_t trcbsy_ns;
    int64_t rc_step_ns;
    int64_t rc_sel_ns;
    /* multi-plane inter-plane busy */
    int64_t tplpbsy_ns;
    int64_t tplrbsy_ns;
    int64_t tplebsy_ns;
    /* ECC wear-on-read: see NAND_ECC_PE_PER_TIER for the usual tier size */
    int64_t ecc_step_ns;
    int32_t ecc_pe_per_tier;
    int32_t ecc_max_tiers;
    int32_t ecc_retention_per_tier_sec;
    /* program/erase suspend overhead (ns) paid by a read that preempts an
     * in-flight P/E on its LUN/plane (policy.pe_suspend); 0 = free suspend */
    int64_t tsusp_ns;
    /* added to the suspended program/erase when it resumes; 0 = none */
    int64_t tresume_ns;
    /*
     * Optional erase-specific suspend/resume overhead (ns). When non-zero,
     * these override tsusp_ns/tresume_ns while an erase is in flight; 0
     * keeps symmetric program/erase suspend times.
     */
    int64_t tsusp_erase_ns;
    int64_t tresume_erase_ns;
    /*
     * Minimum uninterrupted P/E progress (ns) required after a suspended read
     * window ends before another suspension is permitted; 0 = no guard.
     */
    int64_t min_susp_gap_ns;
    /* Full-sequence one-shot group program override (ns); 0 = table/wr_ns */
    int64_t oneshot_wr_ns;
    /* Target selection & decoupled SCA turnaround guards (policy.bus_guards) */
    int64_t tcs_ns;
    int64_t ca_turn_ns;
    int64_t sca_tcdl_ns;
    int64_t sca_tscd_min_ns;
    int64_t sca_tscd_max_ns;
    int64_t sca_twpre2_ns;
} NandMediaTiming;

typedef struct NandMediaPolicy {
    NandArrayContend   array_contend;
    NandChannelMode channel_mode;
    bool            pe_suspend;   /* reads preempt an in-flight program/erase on the
                                   * LUN/plane (all rules, staged or plain channel) */
    uint32_t        max_suspends; /* suspensions one program/erase allows; 0 = any */
    bool            read_prio;    /* a read goes ahead of queued P/E */
    /*
     * Track which pages queued program/erase work writes, so that no read
     * suspends or overtakes the work that writes its own page. read_prio
     * implies it; the two-pass program sets it. Off, pe_suspend keeps its
     * older rule.
     */
    bool            page_deps;
    bool            ecc_on_read;
    bool            use_flat_timing;  /* true: scalar fields; false: table */
    /*
     * Book every read's data-out window, however many are outstanding, in a
     * list that grows; false keeps the 32-entry list and its fallback.
     */
    bool            bus_res_unbounded;
    /*
     * ONFI profile ordering (staged bus only). onfi_order: a read sends its
     * status before its data out, and a program ends at its status.
     * page_reg_hold: an op sends its command only when its LUN is ready,
     * and holds the LUN until its data out (read) or status (program,
     * erase, copyback) ends. mp_status_per_plane: a multi-plane program or
     * erase reads one status per plane (78h with several LUNs).
     */
    bool            onfi_order;
    bool            page_reg_hold;
    bool            mp_status_per_plane;
    /*
     * SCA protocol (staged bus, with the ONFI bits): commands, addresses
     * and status use a CA bus per channel, and the channel bus carries
     * only data bursts. Init grows the window lists.
     */
    bool            ca_separate;
    /*
     * Read cache (staged bus, with the ONFI bits): nand_media_read_seq()
     * times the reads of one LUN as one cache sequence.
     */
    bool            cache_read;
    /* Pairwise origin/SQ-priority preemption rule and queued bypass cap */
    NandPreemptPolicy preempt_policy;
    uint32_t        read_bypass_max;
    /*
     * Reservation-aware ONFI target selection guards (Conv. tCS, SCA
     * bi-directional CA turnaround) and decoupled SCA SCE/DQ/SCT phases.
     */
    bool            bus_guards;
    uint32_t        luns_per_target;
    /*
     * 6/8-plane IMPR constraints and die peak-current (Icc) droop budget
     * under NAND_CONTEND_LUN_PE_PLANE_READ (all 0/false = legacy unlimited).
     */
    uint32_t        impr_max_planes;
    bool            impr_same_pgtype;
    uint32_t        die_icc_max_ma;
    uint32_t        plane_read_ma;
} NandMediaPolicy;

/*
 * Busy-timeline accessors. Each controller returns pointers into its own per-(ch,lun,
 * plane) device-state.
 */
typedef struct NandTimelineOps {
    uint64_t *(*ch_avail)(void *opaque, uint32_t ch);
    uint64_t *(*lun_avail)(void *opaque, const NandLoc *loc);
    uint64_t *(*plane_avail)(void *opaque, const NandLoc *loc);
    /*
     * Optional per-LUN lock around the array reservation; both NULL = no
     * locking. Only OCSSD 1.2 sets them, to its channel lock, since several
     * pollers time its commands; bbssd and ZNS each have one FTL thread.
     */
    void      (*lock_lun)(void *opaque, const NandLoc *loc);
    void      (*unlock_lun)(void *opaque, const NandLoc *loc);
    /*
     * Optional: told of each bus phase of non-zero length, [start, end) on
     * @ch. No controller sets it; the unit tests use it to check that no
     * two phases overlap.
     */
    void      (*bus_phase)(void *opaque, uint32_t ch, uint64_t start,
                           uint64_t end);
    /* optional, as bus_phase, for each CA bus phase (policy.ca_separate) */
    void      (*ca_phase)(void *opaque, uint32_t ch, uint64_t start,
                          uint64_t end);
    /* A shared bus owner serializes reservations from independent FTLs. */
    void      (*lock_channel)(void *opaque, uint32_t ch);
    void      (*unlock_channel)(void *opaque, uint32_t ch);
    /* Optional charge for additional bus storage, under the channel lock. */
    void      (*bus_grow)(void *opaque, uint64_t bytes);
} NandTimelineOps;

typedef struct NandMediaConfig {
    /* Optional array-time slopes. The controller owns the temperature. */
    const uint16_t *temperature_k;
    uint32_t channel_mw;
    uint16_t channel_hot_k;
    uint64_t die_tau_ns;
    uint32_t die_r;
    uint16_t die_ambient_k;
    uint32_t die_energy_nj[NAND_MEDIA_COPYBACK + 1];
    uint32_t temp_ppm_per_k;
    uint32_t block_ppm;
    uint32_t suspend_floor_ns;
    uint64_t suspend_max_shift_ns;
    uint32_t jitter_ppm;
    uint32_t tail_ppm;
    uint32_t tail_pct;
    uint32_t timing_seed;
    uint32_t wear_ppm_per_pe;
    uint32_t nchs;
    uint32_t luns_per_ch;
    uint32_t planes_per_lun;
    uint32_t secs_per_page;   /* divides NandLoc.xfer_secs; 0 = whole pages */
    uint8_t  flash_row;       /* the timing table row a query reports */
    NandMediaTiming  timing;
    NandMediaPolicy  policy;
    const NandTimelineOps *timeline;
    void                  *timeline_opaque;
    /* Optional owner of the channel timelines and reservation lists. */
    struct NandMedia      *shared_bus;
} NandMediaConfig;

/* Keep the metadata dependency in sync with ECC and timing variation. */
static inline bool nand_media_needs_pe_cycles(const NandMediaConfig *cfg)
{
    return cfg->timing.ecc_step_ns || cfg->wear_ppm_per_pe ||
           cfg->jitter_ppm || cfg->tail_ppm;
}

/*
 * A read's data-out is booked on the channel for the window in which it will
 * happen, [array done, +xfer), not from the moment the read was issued. The
 * windows live here, per channel; the controller's ch_avail accumulator keeps
 * meaning "the bus is busy until", for phases that use it now. Bounded so the
 * lookup stays a short scan; a channel that has more reads in flight than this
 * falls back to booking the bus from now, as before. policy.bus_res_unbounded
 * lifts the bound for a controller whose model never had it.
 */
#define NAND_BUS_RES_MAX 32

/*
 * ONFI ordering with a grown list: when an op starts and more than this
 * many windows end at or before the latest op start time, the channel
 * keeps the newest half of the cap. The op can then add a few more. An
 * op older than what is left starts no earlier than the end of the
 * newest window that went (NandBusResList.low).
 */
#define NAND_BUS_HISTORY_MAX 1024
#define NAND_RES_NO_TARGET   0xffffu
#define NAND_RES_MERGED      0x01u

typedef struct NandBusRes {
    uint64_t start;
    uint64_t end;
    uint16_t target;
    uint8_t  flags;
} NandBusRes;

typedef struct NandBusResList {
    NandBusRes *base; /* allocation or fixed channel slice */
    uint32_t head;    /* first live window in the circular array */
    int n;
    int cap;
    /*
     * No later bus phase may start before @low. Ordinary staged timing
     * advances it to the last pruned end. With ONFI ordering @high is
     * the latest op start time seen on the channel. A bounded list
     * keeps @low at @high. A grown list raises @low only when more than
     * @hist_cap windows end at or before @high, so an older op can still
     * use an idle gap before @high.
     */
    uint64_t high;
    uint64_t low;
    uint32_t hist_cap;
    uint16_t pruned_target;
    uint8_t  pruned_flags;
    bool growable; /* a separate allocation for this channel's windows */
} NandBusResList;

/* Capacity starts at NAND_BUS_RES_MAX and doubles on growth. */
static inline NandBusRes *nand_bus_window(const NandBusResList *l, uint32_t i)
{
    return &l->base[(l->head + i) & (l->cap - 1)];
}

/*
 * What occupies an array position, which the busy-until timelines do not say:
 * when the latest program or erase there ends, and when the latest read there
 * ends. Program/erase suspend needs both to let a read preempt only a program
 * or erase. One per LUN, or per plane under a plane-only rule.
 */
/* the program/erase windows read_prio keeps per array position */
#define NAND_PRIO_WINDOWS 16
/* the page count of a window that writes its whole block: an erase */
#define NAND_PRIO_ALL_PAGES UINT32_MAX

typedef struct NandSuspendState {
    uint64_t pe_end;
    uint64_t rd_end;
    uint64_t prio_rd_end;
    /* no read starts before this (nand_media_seal()); 0 = none */
    uint64_t seal;
    uint32_t nsusp;     /* suspensions of the program/erase in flight */
    bool     pe_is_erase; /* true when the in-flight P/E is an erase */
    uint64_t budget_end; /* the end of the work those suspensions shifted */
    /* read_prio: the queued program/erase windows, sorted by start */
    uint8_t nwin;
    uint64_t win_floor;  /* the latest end of a dropped window */
    uint64_t win_start[NAND_PRIO_WINDOWS];
    uint64_t win_end[NAND_PRIO_WINDOWS];
    /* what each window writes: block, pages [pg, pg + npg), planes */
    uint32_t win_blk[NAND_PRIO_WINDOWS];
    uint32_t win_pg[NAND_PRIO_WINDOWS];
    uint32_t win_npg[NAND_PRIO_WINDOWS];
    uint32_t win_planes[NAND_PRIO_WINDOWS];
    uint8_t  win_origin[NAND_PRIO_WINDOWS];
    uint8_t  win_prio[NAND_PRIO_WINDOWS];
    uint8_t  win_op[NAND_PRIO_WINDOWS];
    uint64_t shift_acc_ns;
    uint32_t bypass_cnt;
    uint8_t  pe_origin;
    uint8_t  pe_prio;
} NandSuspendState;

/*
 * die_stats: what one LUN's bookings saw. A booking is one array phase
 * (a multi-plane group is one, a copyback two). wait_ns sums how long
 * bookings waited for the LUN after they could start; array_ns sums the
 * array time booked, so it can exceed the elapsed time.
 */
typedef struct NandDieStat {
    uint64_t ops;
    uint64_t waits;
    uint64_t wait_ns;
    uint64_t array_ns;
    uint64_t energy_nj;
    uint64_t end_ns;
    uint64_t rise_uk;
    uint64_t peak_uk;
    uint64_t channel_ready; /* first die of each channel owns its budget */
} NandDieStat;

uint64_t nand_die_rise_uk(const NandDieStat *d, uint64_t now, uint64_t tau);

typedef int (*NandPreemptCb)(void *opaque, uint32_t ch, uint32_t lun,
                             uint8_t cur_op, uint8_t incoming_op,
                             uint32_t suspends_done, uint64_t remaining_ns,
                             uint64_t now_ns);

typedef struct NandMedia {
    NandMediaConfig cfg;
    NandPreemptCb preempt_cb;
    void *preempt_opaque;
    NandBusResList *bus_res;   /* nchs entries; NULL unless NAND_CH_STAGED */
    NandBusResList *ca_res;    /* nchs CA buses; NULL unless ca_separate */
    NandSuspendState *susp;    /* NULL unless pe_suspend or read_prio */
    /*
     * Thermal throttle: array time in percent of nominal, read atomically;
     * NULL means 100. The controller publishes it (femu-thermal.c).
     */
    const uint32_t *throttle_pct;
    /*
     * die_slow: array time in percent of nominal for each LUN, indexed
     * ch * luns_per_ch + lun and read atomically; NULL means 100 for all.
     * The controller owns the table and keeps it for the media's life.
     */
    const uint32_t *lun_pct;
    /* die_stats: one entry per LUN, ch * luns_per_ch + lun; NULL is off */
    NandDieStat *die_stat;
    /* reads that a seal made start after their request time */
    uint64_t seal_waits;
    /* Preemption and bypass rejection counters */
    uint64_t susp_rej_raw;
    uint64_t susp_rej_floor;
    uint64_t susp_rej_gap;
    uint64_t susp_rej_max;
    uint64_t susp_rej_shift;
    uint64_t susp_rej_policy;
    uint64_t prio_rej_policy;
    uint64_t prio_rej_bypass;
    /* IMPR plane/page-type/Icc droop stagger counter & last-plane page type */
    uint64_t impr_staggers;
    uint8_t *plane_pgtype;
    /*
     * Wait causes: per LUN, the owner of the LUN word, then of each plane
     * word (NAND_BY()); 0 is no owner. NULL unless nand_media_track().
     */
    uint8_t *owner;
} NandMedia;

uint64_t nand_media_last_end(const NandMedia *m);

typedef struct NandOpCompletion {
    uint64_t done_ns;
    uint64_t latency_ns;
} NandOpCompletion;

/*
 * The owner of a timeline word: the origin and the op of the booking that
 * last moved it forward.
 */
#define NAND_BY(origin, op)  ((uint8_t)(((origin) << 2) | ((op) + 1)))
#define NAND_BY_ORIGIN(by)   ((by) >> 2)
#define NAND_BY_OP(by)       (((by) & 3) - 1)

/*
 * What one booking waited for: @wait_ns from the time the op could start
 * to its array start, @by the owner of the word that set that start (0
 * without a wait), and @ecc_ns the ECC tier time of a read.
 */
typedef struct NandOpCause {
    uint64_t wait_ns;
    uint64_t ecc_ns;
    uint8_t  by;
} NandOpCause;

void nand_media_init(NandMedia *m, const NandMediaConfig *cfg);
int nand_media_try_init(NandMedia *m, const NandMediaConfig *cfg);
bool nand_media_needs_memory(const NandMediaConfig *cfg);
uint32_t nand_media_cap_row(NandMediaTiming *t, int fast, int slow,
                            int npt);
/* unit tests only: allocation @at of the next media builds fails */
void nand_media_test_fail(uint32_t at);
void nand_media_destroy(NandMedia *m);
void nand_media_idle(NandMedia *m);
void nand_media_set_preempt_cb(NandMedia *m, NandPreemptCb cb, void *opaque);

/*
 * Keep the owner of each timeline word from now on. Each booking then takes
 * the locked path; the times it books do not change. Only the plain array
 * rules record owners: no staged channel, ONFI, SCA, suspend or read
 * priority. Returns -1 when out of memory.
 */
int nand_media_track(NandMedia *m);
uint64_t nand_media_owner_bytes(const NandMedia *m);
/* the owner of the LUN word of @loc (@plane < 0) or of plane @plane */
uint8_t nand_media_owner(const NandMedia *m, const NandLoc *loc, int plane);
/* the bytes the media holds now: bus lists, suspend state and owners */
uint64_t nand_media_bytes(const NandMedia *m);
uint64_t nand_media_cfg_bytes(const NandMediaConfig *cfg);

/* single-chip op; returns completion (done_ns absolute, latency_ns = done - stime) */
/*
 * Book @ns of array time on @loc from @stime, as a program would, with no
 * bus phase: a second program pass of the wordline of pages [@pg, @pg +
 * @npg) in @loc's block, whose data the die already holds. Returns when
 * it ends.
 */
uint64_t nand_media_hold(NandMedia *m, const NandLoc *loc, uint32_t pg,
                         uint32_t npg, uint64_t stime, uint64_t ns);

NandOpCompletion nand_media_op(NandMedia *m, const NandLoc *loc,
                               NandMediaOp op, uint64_t stime);
/* nand_media_op(), and with tracking on, what it waited for in @cause */
NandOpCompletion nand_media_op_cause(NandMedia *m, const NandLoc *loc,
                                     NandMediaOp op, uint64_t stime,
                                     NandOpCause *cause);

/*
 * pe_suspend: keep the work booked on the array position of @loc where it
 * is, up to @t. A read there that nand_media_op() books then reaches the
 * array at @t or after it, so a suspension moves only work that runs at or
 * after @t. @t is at most the time the position is busy until: programs
 * and erases start there and do not look at the seal. The time never
 * falls. Returns the seal time, or 0 without pe_suspend, where it does
 * nothing. The caller serializes it with the operations on the position.
 */
uint64_t nand_media_seal(NandMedia *m, const NandLoc *loc, uint64_t t);

/*
 * nand_media_seal(), under pe_suspend or read_prio. With read_prio, a read
 * that reaches the array at the seal or after it does not go ahead of the
 * work booked before the seal. Returns 0 with neither policy.
 */
uint64_t nand_media_seal_any(NandMedia *m, const NandLoc *loc, uint64_t t);

/*
 * pe_suspend: when the newest program or erase of all array positions ends,
 * with each suspension up to now in it. 0 without pe_suspend.
 */
uint64_t nand_media_pe_end(const NandMedia *m);

/*
 * Multi-plane group: one parallel array op + per-plane bus + inter-plane busy.
 * Used for erases: line GC, FDP GC and KV reclaim erase a block on every plane
 * of a LUN at once. Host reads and programs still go one page at a time.
 */
NandOpCompletion nand_media_multiplane(NandMedia *m, const NandLoc *locs, int nlocs,
                                       NandMediaOp op, uint64_t stime);
/* nand_media_multiplane(), and the cause of the group as one booking */
NandOpCompletion nand_media_multiplane_cause(NandMedia *m, const NandLoc *locs,
                                             int nlocs, NandMediaOp op,
                                             uint64_t stime,
                                             NandOpCause *cause);

/*
 * On-chip copyback: src read + dst program on one die, with no data phase on
 * the channel. In the staged model the read books its command/address and
 * status phases and the program its command/address. The caller checks that
 * src and dst share a die and a plane; bbssd line collection calls this when
 * gc_copyback is set.
 */
NandOpCompletion nand_media_copyback(NandMedia *m, const NandLoc *src,
                                     const NandLoc *dst, uint64_t stime);

/**
 * nand_media_read_cache_seq - time reads of one LUN as a read cache sequence
 * @m: the media
 * @locs: @n pages of one LUN, in the order the host asked for them
 * @n: number of pages, at least 1
 * @stime: start time of every page
 * @out: @n completions, one per page; may be NULL
 *
 * With policy.cache_read and more than one page: 00h-30h for the first
 * page, then 31h for the next page of a block, 00h-addr-31h for any other
 * page, and 3Fh after the last (ONFI 6.0 Section 6.15). Otherwise each
 * page is a nand_media_op() read, in order. Returns the last completion.
 * The sequence runs even when plain reads would end first; callers other
 * than tests use nand_media_read_seq().
 */
NandOpCompletion nand_media_read_cache_seq(NandMedia *m, const NandLoc *locs,
                                           int n, uint64_t stime,
                                           NandOpCompletion *out);

/**
 * nand_media_read_seq_cost - idle durations of a group of reads
 * @m: the media
 * @locs: @n pages of one LUN, as for nand_media_read_seq()
 * @n: number of pages, at least 1
 * @plain: the time @n plain reads take, one after another
 * @seq: the time one read cache sequence takes
 *
 * Both start on an idle LUN and idle buses. They use the phase lengths
 * that the two engines book. With at least two pages, policy.cache_read,
 * the ONFI order, the page register hold and LUN contention (the checks
 * nand_media_read_seq() makes), they equal the engines' end times on a
 * fresh media. Outside those conditions they are estimates only.
 */
void nand_media_read_seq_cost(NandMedia *m, const NandLoc *locs, int n,
                              uint64_t *plain, uint64_t *seq);

/**
 * nand_media_read_seq - time reads of one LUN, as a sequence if it is faster
 * @m: the media
 * @locs: @n pages of one LUN, in the order the host asked for them
 * @n: number of pages, at least 1
 * @stime: start time of every page
 * @out: @n completions, one per page; may be NULL
 *
 * As nand_media_read_cache_seq(), but when the idle sequence of
 * nand_media_read_seq_cost() would end after the plain reads, each page is
 * a nand_media_op() read, in order. The choice uses only timing fields and
 * the page list, so it does not change with bus traffic. Returns the last
 * completion.
 */
NandOpCompletion nand_media_read_seq(NandMedia *m, const NandLoc *locs, int n,
                                     uint64_t stime, NandOpCompletion *out);

/* the extra correction time a read of @loc takes; 0 when the model is off */
uint64_t nand_media_read_ecc_ns(NandMedia *m, const NandLoc *loc);

/*
 * Book one page of command + data-in transfer on @loc->ch into a die page
 * latch without booking array tPROG; returns when the bus transfer finishes.
 */
uint64_t nand_media_latch_din(NandMedia *m, const NandLoc *loc,
                              uint64_t stime);

/*
 * The bus phase lengths an op is charged, after the fallbacks: a command
 * field of 0 takes cmd_addr_ns, and every bus phase is 0 when the staged
 * bus is off. The tPL*BSY gaps apply with the bus on or off.
 */
typedef struct NandMediaPhases {
    bool     staged;              /* channel_mode is NAND_CH_STAGED */
    bool     onfi_order;
    bool     page_reg_hold;
    bool     mp_status_per_plane;
    bool     sca;                 /* commands and status use the CA bus */
    bool     cache_read;          /* reads of one LUN form cache sequences */
    uint64_t page_xfer_ns;
    uint64_t rd_cmd_ns;
    uint64_t wr_cmd_ns;
    uint64_t er_cmd_ns;
    uint64_t cb_rd_cmd_ns;
    uint64_t cb_wr_cmd_ns;
    uint64_t status_ns;
    uint64_t dout_pre_ns;
    uint64_t dout_post_ns;
    uint64_t dout_mp_pre_ns;      /* per-plane select of a multi-plane read */
    uint64_t din_burst_ns;
    uint64_t wr_post_ns;
    uint64_t din_gap_ns;          /* SCA: program command end to its burst */
    uint64_t dout_edge_ns;        /* SCA: read burst without the page */
    uint64_t trcbsy_ns;           /* the next three are 0 without cache_read */
    uint64_t rc_step_ns;
    uint64_t rc_sel_ns;
    uint64_t tplrbsy_ns;
    uint64_t tplpbsy_ns;
    uint64_t tplebsy_ns;
    /*
     * Base array times the media uses, before ECC and other additions:
     * the scalars with flat timing, else page 0 of the flash_row table row.
     */
    bool     flat_timing;
    bool     pgtype_timing;       /* flat, with per-page-type program times */
    uint64_t rd_base_ns;
    uint64_t wr_base_ns;
    uint64_t er_base_ns;
} NandMediaPhases;

void nand_media_phases(const NandMedia *m, NandMediaPhases *out);

#endif /* __FEMU_NAND_MEDIA_H */
