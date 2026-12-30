/* SPDX-License-Identifier: GPL-2.0-or-later */
/* FEMU NVMe request, submission/completion queue, and I/O stage types. */

#ifndef FEMU_REQ_H
#define FEMU_REQ_H

typedef struct NvmeAerHold {
    uint16_t cid;
    uint16_t sqid;
    uint16_t cqid;
    uint16_t sq_head;
} NvmeAerHold;

typedef struct NvmeAsyncEvent {
    QSIMPLEQ_ENTRY(NvmeAsyncEvent) entry;
    NvmeAerResult result;
    uint32_t nsid;      /* completion dword 1, for an event about a namespace */
} NvmeAsyncEvent;

/*
 * io_stages: one histogram per stage of an I/O command, in log2 buckets of
 * nanoseconds; bucket i holds [2^i, 2^(i+1)) ns and bucket 0 also holds 0.
 */
#define FEMU_STAGE_BUCKETS 40

enum {
    FEMU_STAGE_SUBMIT,          /* fetch to handoff to the FTL ring */
    FEMU_STAGE_FTL,             /* handoff to return from the FTL */
    FEMU_STAGE_HOLD,            /* return to ready: the later of due and return */
    FEMU_STAGE_POST_DELAY,      /* ready to the posted entry */
    FEMU_STAGE_TOTAL,           /* fetch to the posted entry */
    FEMU_STAGE_PAST_DUE,        /* due time to the posted entry; not in total */
    FEMU_STAGE_NR,
};

typedef struct FemuStageHist {
    uint64_t count;
    uint64_t sum_ns;
    uint64_t max_ns;
    uint64_t buckets[FEMU_STAGE_BUCKETS];
} FemuStageHist;

/* the commands whose total time fell in one bucket */
typedef struct FemuStageBand {
    uint64_t count;
    uint64_t total_ns;
    uint64_t past_due_ns;               /* sum of their past-due times */
} FemuStageBand;

/*
 * io_causes: FEMU_WAIT_* categories and FemuWaitParts live in
 * inc/femu-model.h so core storage models share them without nvme.h.
 */

enum { FEMU_STAGE_READ, FEMU_STAGE_WRITE, FEMU_STAGE_CLASSES };
/* io_causes also has a Flush class; the stage_ns sets do not */
#define FEMU_CAUSE_FLUSH    FEMU_STAGE_CLASSES
#define FEMU_CAUSE_CLASSES  (FEMU_STAGE_CLASSES + 1)

/*
 * io_causes: the Read or Write commands of a set by total-time bucket.
 * win counts each covered command once, under its largest cause, or
 * under FEMU_WAIT_NCAT (none); ns sums every critical-path cause of
 * every covered command; overlap_ns sums non-critical parallel branch
 * waits; residual_ns and model_ns track intrinsic service conservation.
 * uncovered counts the commands the FTL gave no causes.
 */
typedef struct FemuCauseTab {
    uint64_t win[FEMU_WAIT_NCAT + 1][FEMU_STAGE_BUCKETS];
    uint64_t ns[FEMU_WAIT_NCAT][FEMU_STAGE_BUCKETS];
    uint64_t overlap_ns[FEMU_WAIT_NCAT][FEMU_STAGE_BUCKETS];
    uint64_t residual_ns[FEMU_STAGE_BUCKETS];
    uint64_t model_ns[FEMU_STAGE_BUCKETS];
    uint64_t uncovered[FEMU_STAGE_BUCKETS];
} FemuCauseTab;

/* one per poller, written only by that poller */
typedef struct FemuStageSet {
    FemuStageHist st[FEMU_STAGE_NR];
    uint64_t returned_after_due;    /* back from the FTL after its due time */
    QemuSeqLock seq;                /* odd while the poller adds a command */
    FemuStageBand bands[FEMU_STAGE_BUCKETS];
    FemuCauseTab causes[FEMU_CAUSE_CLASSES];    /* io_causes, by class */
} FemuStageSet;

/* a firmware image FEMU holds in a slot (nvme-fw.c) */
typedef struct FemuFwImage {
    bool valid;
    char fr[8];
    uint32_t svn;               /* security version */
} FemuFwImage;

/* firmware slots, the running image and the staged download */
typedef struct FemuFw {
    FemuFwImage slot[8];        /* 1 to fw_slots; slot 1 is host read only */
    FemuFwImage running;
    uint8_t running_slot;
    uint8_t pending;            /* slot to run at the next reset, or 0 */
    uint32_t floor;             /* lowest security version allowed to run */
    char floor_fr[8];           /* revision that set it; zeros: no floor */
    uint8_t *stage;
    unsigned long *held;        /* 4 KiB units of stage the host sent */
    bool fresh;                 /* a Download since the last Commit or reset */
    /* the PEL event of the Commit in progress */
    bool reached;
    char old_fr[8];
    char req_fr[8];
} FemuFw;

/* one bucket set of the OCP latency monitor: 4 buckets x Read, Write, DSM */
typedef struct FemuOcpLatSet {
    uint32_t count[4][3];
    uint64_t stamp[4][3];       /* NVMe Timestamp at completion, or all ones */
    uint16_t lat_ms[4][3];      /* measured latency in ms; 0 is invalid */
    uint16_t units;             /* bit per pair: 1 = host Timestamp basis */
    /* not in the log: full-resolution latency, completion time, window end */
    int64_t lat_ns[4][3];
    int64_t done_ns[4][3];
    int64_t win_end[4][3];
} FemuOcpLatSet;

/* the host Timestamp baseline of the latency stamps (OCP 2.7 22.2.3.4) */
typedef struct FemuOcpLatBase {
    bool set;                   /* a host Timestamp arrived */
    uint64_t ms;                /* the value the host set */
    int64_t anchor_ms;          /* power-on milliseconds at that set */
    int64_t t;                  /* monitor clock at that set */
} FemuOcpLatBase;

/* the state a log read copies */
typedef struct FemuOcpLatState {
    bool enabled;
    uint16_t timer_threshold;   /* 5-minute steps; 0 = never move to static */
    uint8_t thr[4];             /* A to D: (v + 1) x 5 ms */
    uint16_t config;            /* bit per pair: 0 first event, 1 largest */
    uint8_t min_window;         /* 100 ms steps, mode 1 only */
    uint16_t debug_enable;
    int64_t epoch_ns;           /* start of the active interval */
    int64_t cfg_t;              /* the last C5h; older completions drop */
    int64_t pon_ms;             /* power-on time, for stamps without a host base */
    FemuOcpLatBase base, prev;  /* the latest host baseline, the one before */
    FemuOcpLatSet act, st;
} FemuOcpLatState;

/*
 * The OCP 2.7 latency monitor of one controller (feature C5h, log C3h).
 * Writers take @lock, then write under @seq; a log read only reads @seq.
 */
typedef struct FemuOcpLat {
    QemuMutex lock;
    QemuSeqLock seq;
    FemuOcpLatState s;
} FemuOcpLat;

typedef struct NvmeZoneChange {
    uint32_t zone;
    uint32_t gen;
} NvmeZoneChange;

/* A single-zone command keeps its only record in the request. */
typedef struct NvmeZoneChanges {
    union {
        NvmeZoneChange one;
        NvmeZoneChange *many;
    };
    uint32_t nr;
    uint32_t capacity;
} NvmeZoneChanges;

typedef struct FemuReqCause {
    FemuIssue     issue;
    FemuWaitParts wait;
} FemuReqCause;

typedef struct NvmeRequest {
    /*
     * Cache line 0 (0..63): hot submission, FTL timing, and CQE fields
     * shared between the poller and FTL worker threads on every I/O.
     */
    struct NvmeSQueue       *sq;
    struct NvmeNamespace    *ns;
    uint64_t                slba;
    int64_t                 stime;
    int64_t                 expire_time;
    int64_t                 reqlat;
    NvmeCqe                 cqe;
    /*
     * Cache line 1 (64..127): hot command flags, poller free-list / pqueue
     * linkage, submit timestamp, xfer_bytes, and compact boolean flags.
     */
    uint32_t                nlb;
    uint16_t                status;
    uint16_t                is_write;
    uint16_t                ctrl;
    uint16_t                poller_idx; /* poller that submitted this request */
    uint16_t                ftl_shard;  /* owning shard when ftl_shards > 1 */
    uint8_t                 cmd_opcode;
    bool                    ftl_multi_shard; /* spans stripes or flush/dsm */
    QTAILQ_ENTRY(NvmeRequest) entry;
    /* position in the priority queue for delay emulation */
    size_t                  pos;
    /* the submit time; stime moves past it when a write books the link */
    int64_t                 t_submit;
    /*
     * Bytes this command really moved, for the modes whose transfer size is not
     * a block count. Zero everywhere else; the block arithmetic applies there.
     */
    uint64_t                xfer_bytes;
    /* a Write Zeroes that only deallocates programs no data */
    bool                    wz_deac;
    /* a Cancel found it before its FTL step (cancel=on, femu-cancel.c) */
    bool                    cancel;
    bool                    dsa_pending; /* async Intel DSA copy in flight */
    /* the write paid its host-link transfer before the media */
    bool                    link_early;
    /* x-opal: served from the MBR shadow or as zeros, not the media */
    bool                    opal_synth;
    /* io_causes: whether the FTL filled sq->req_cause for this command */
    bool                    wait_covered;
    /* End-of-life admission state (FemuCtrl.eol_admit) */
    bool                    eol_held;
    bool                    eol_ro;
    /* Cache line 2 (128..191): 64-byte NVMe command copy (exact CL start). */
    NvmeCmd                 cmd;

    /*
     * Cache line 3+ (cold): completion / mode / fault / fused / DMA fields
     * untouched by the BBSSD/NoSSD fast paths. Packed by alignment so total
     * struct size is an odd multiple of 64 bytes (zero L1D set conflicts).
     */
    struct NvmeCQueue       *cq;
    /* when the CQE was written: one sample for every latency it feeds */
    int64_t                 t_cqe;
    /* Power-loss writes stage all data followed by all metadata. */
    uint8_t                 *write_data;
    /*
     * fused_cw: a Compare carries the Write of its pair here until the pair
     * runs, with the staged bytes of each (nvme-fused.c)
     */
    struct NvmeRequest      *fused;
    uint8_t                 *fused_cmp;
    uint8_t                 *fused_wr;
    uint64_t                meta_size;
    uint64_t                mptr;
    void                    *meta_buf;
    int64_t                 wake_ns;    /* PS3 exit latency first */
    /* kpio: the key id of a tagged Write Zeroes, from its admission */
    uint64_t                kpio_kid;
    /* io_stages: when the poller handed it to the FTL ring, and got it back */
    int64_t                 t_handoff;
    int64_t                 t_return;
    /* ZNS */
    void                    *opaque;
    /*
     * The invalidation batch a linked CXL medium must apply before this
     * command completes, so its cache no longer holds what it replaced.
     */
    uint64_t                cxl_seq;
    /* DSM (Dataset Management) related fields */
    NvmeDsmRange            *dsm_ranges;
    /* The FTL can consume the descriptor before the poller logs its CQE. */
    uint64_t                trace_slba;
    uint32_t                trace_nlb;
    /*
     * Placement identifiers a Reclaim Unit Handle Update named, in host order,
     * for the FTL thread, which owns the units behind them.
     */
    uint16_t                *fdp_pids;
    /*
     * Set by a mode that finishes the command on a thread of its own. The
     * poller hands the request to it instead of the FTL ring, and the mode
     * puts it on that poller's completion ring when it is done.
     */
    void            (*defer)(FemuCtrl *n, struct NvmeRequest *req, int poller);
    /*
     * The program and Memory Range Set an Execute on a compute namespace
     * holds until its completion is posted or the command is dropped; zero
     * when it holds none. See femu_csd_req_done().
     */
    uint64_t                csd_use;
    /*
     * The wb-fail report=once failures this completion holds: they are
     * consumed when its CQE posts, and pending again if it never does.
     */
    uint64_t                wbf_tok;
    /* events_file hang: match count and select record id */
    uint64_t                fs_match;
    uint64_t                fs_cause;
    QEMUSGList              qsg;
    QEMUIOVector            iov;
    /*
     * Zones whose media reset or finish the poller deferred to the FTL thread.
     */
    NvmeZoneChanges         zone_resets;
    NvmeZoneChanges         zone_finishes;
    /* the bytes of the fused pair, fixed at staging */
    uint32_t                fused_bytes;
    int                     dsm_nr_ranges;
    uint32_t                dsm_attributes;
    /* a zoned write: the generation of its zone when it was placed */
    uint32_t                zone_gen;
    /* reservation preempt-and-abort generation observed at submission */
    uint32_t                resv_gen;
    uint32_t                nr_fdp_pids;
    uint32_t                eol_pages;
    /* events_file delay (ms) added after shared link/fw bookings */
    uint32_t                fs_delay_ms;
    /* where a staging fault is in the fused command, 0 if none */
    uint16_t                fused_eloc;
    /* FDP (Flexible Data Placement) */
    uint16_t                fdp_dspec;
    /* events_file wb-fail slot (from 1) and hang line (from 1) */
    uint16_t                fs_wbf;
    uint16_t                fs_line;
    /* the fused pair ran / Write error entry waits for final status */
    bool                    fused_ran;
    bool                    fused_log;
    uint8_t                 fdp_dtype;
    /* events_file: lie action (FEMU_FS_ACT_*) and hang flag */
    uint8_t                 fs_lie;
    uint8_t                 fs_hang;
    /* ZNS: write was admitted against an active ZRWA window */
    bool                    zrwa_write;
} QEMU_ALIGNED(64) NvmeRequest;

/*
 * A check that failed only after it read the stored data still read the
 * media, so the FTL charges that read: a miscompare, or a protection error
 * of a Verify, which checks stored data only. A Compare checks the host
 * buffer's protection first, so its protection errors may not have read
 * anything. The I/O layer sets req->slba and req->nlb before either check.
 */
static inline bool nvme_req_media_checked(const NvmeRequest *req)
{
    uint16_t sc = req->status & 0x7ff;

    switch (req->cmd.opcode) {
    case NVME_CMD_COMPARE:
        return sc == NVME_CMP_FAILURE;
    case NVME_CMD_VERIFY:
        return sc == NVME_E2E_GUARD_ERROR || sc == NVME_E2E_APP_ERROR ||
               sc == NVME_E2E_REF_ERROR;
    default:
        return false;
    }
}

typedef struct DMAOff {
    QEMUSGList *qsg;
    int ndx;
    dma_addr_t ptr;
    dma_addr_t len;
} DMAOff;

enum {
    FEMU_SHUT_NONE,
    FEMU_SHUT_DONE,
    FEMU_SHUT_FAILED,   /* a flush failed: no shutdown until a reset */
    FEMU_SHUT_PROGRESS, /* shutdown_ms: SHST 01b until the timer */
};

enum {
    FEMU_TIM_BOOKED_CMD_IN      = 1u << 0,
    FEMU_TIM_BOOKED_FW_SUBMIT   = 1u << 1,
    FEMU_TIM_BOOKED_DPU         = 1u << 2,
    FEMU_TIM_BOOKED_PAYLOAD_IN  = 1u << 3,
    FEMU_TIM_BOOKED_PAYLOAD_OUT = 1u << 4,
    FEMU_TIM_BOOKED_DRAM_CRYPTO = 1u << 5,
    FEMU_TIM_BOOKED_FW_COMPLETE = 1u << 6,
    FEMU_TIM_BOOKED_CMD_OUT     = 1u << 7,
};

enum {
    FEMU_FW_STAGE_COMPLETE = 0,
    FEMU_FW_STAGE_SUBMIT   = 1,
    FEMU_FW_STAGE_SPLIT    = 2,
};

typedef struct FemuReqTiming {
    int64_t  arrival_ns;
    int64_t  submit_fw_done_ns;
    int64_t  ingress_done_ns;
    int64_t  media_ready_ns;
    int64_t  media_done_ns;
    int64_t  egress_done_ns;
    int64_t  complete_fw_done_ns;
    uint32_t booked_mask;
} FemuReqTiming;

typedef QTAILQ_HEAD(sq_req_list, NvmeRequest) NvmeSqReqList;
typedef QTAILQ_HEAD(out_req_list, NvmeRequest) NvmeOutReqList;
typedef QTAILQ_HEAD(sq_list, NvmeSQueue) NvmeSqList;
typedef QTAILQ_HEAD(cq_req_list, NvmeRequest) NvmeCqReqList;

typedef struct NvmeSQueue {
    /* Poller-owned and read-mostly submission queue fields. */
    struct FemuCtrl *ctrl;
    uint8_t     phys_contig;
    uint8_t     qprio;          /* QPRIO of Create I/O SQ: 0 urgent to 3 low */
    uint16_t    sqid;
    uint16_t    cqid;
    uint8_t     hiops_ram_hint;
    uint32_t    head;
    uint32_t    size;
    uint64_t    dma_addr;
    uint64_t    dma_addr_hva;
    uint64_t    dma_map_len;    /* bytes mapped at dma_addr_hva */
    uint64_t    *prp_list;
    NvmeRequest *io_req;
    FemuReqTiming *req_timing;  /* sidecar when timing models are on */
    FemuReqCause *req_cause;    /* sidecar when io_causes is on */
    struct NvmeCplGroup *backlog;
    NvmeSqReqList req_list;
    NvmeOutReqList out_req_list;
    QTAILQ_ENTRY(NvmeSQueue) entry;

    uint64_t    db_addr;
    uint64_t    db_addr_hva;
    uint64_t    eventidx_addr;
    uint64_t    eventidx_addr_hva;
    uint32_t    last_eventidx;
    /*
     * Commands an Abort found still queued, by slot: the CID as it appears
     * in the entry, with NVME_ABORT_MARKED set. Kept here because only the
     * host writes the queue itself.
     */
    uint32_t    *abort_cid;
    uint32_t    nr_aborts;

    /*
     * Doorbell-written tail isolated onto its own cache line so vCPU MMIO
     * doorbell stores do not false-share with poller-owned head/req_list.
     */
    uint32_t    tail QEMU_ALIGNED(64);
} QEMU_ALIGNED(64) NvmeSQueue;

static inline FemuReqTiming *nvme_req_timing(const NvmeRequest *req)
{
    NvmeSQueue *sq = req->sq;

    return (sq && sq->req_timing) ? &sq->req_timing[req - sq->io_req] : NULL;
}

static inline FemuReqCause *nvme_req_cause(const NvmeRequest *req)
{
    NvmeSQueue *sq = req->sq;

    return (sq && sq->req_cause) ? &sq->req_cause[req - sq->io_req] : NULL;
}

/* Queue depths need not be powers of two. Positions are already in range. */
static inline uint32_t nvme_ring_next(uint32_t pos, uint32_t size)
{
    return pos + 1 == size ? 0 : pos + 1;
}

static inline uint32_t nvme_ring_prev(uint32_t pos, uint32_t size)
{
    return pos ? pos - 1 : size - 1;
}

static inline void nvme_inc_sq_head(NvmeSQueue *sq)
{
    sq->head = nvme_ring_next(sq->head, sq->size);
}

static inline bool nvme_sq_empty(const NvmeSQueue *sq)
{
    return sq->head == qatomic_read(&sq->tail);
}

typedef struct NvmeCQueue {
    /* Read-mostly / management fields. */
    struct FemuCtrl *ctrl;
    uint8_t     phys_contig;
    uint16_t    cqid;
    uint16_t    irq_enabled;
    uint32_t    vector;
    uint32_t    size;
    uint64_t    dma_addr;
    uint64_t    dma_addr_hva;
    uint64_t    dma_map_len;    /* bytes mapped at dma_addr_hva */
    uint64_t    *prp_list;
    EventNotifier guest_notifier;
    QEMUTimer   *timer;
    QEMUBH      *irq_bh;        /* notifies when there is no irqfd route */
    NvmeSqList sq_list;
    NvmeCqReqList req_list;
    int32_t     virq;
    bool        irqfd_on;       /* pollers may signal guest_notifier */
    bool        irqfd_attached; /* guest_notifier is attached to virq (BQL) */
    uint32_t    irqfd_users;    /* pollers that may signal guest_notifier */
    MSIMessage  msg;
    uint64_t    db_addr;
    uint64_t    db_addr_hva;
    uint64_t    eventidx_addr;
    uint64_t    eventidx_addr_hva;
    bool        is_active;

    /*
     * Poller-owned completion posting cache line: post_lock, tail, phase, and
     * shadow eventidx cursor stay together away from doorbell-written head.
     */
    QemuSpin    post_lock QEMU_ALIGNED(64);
    uint32_t    tail;
    uint32_t    last_eventidx;
    uint8_t     phase;

    /*
     * Doorbell-written head isolated onto its own cache line so vCPU MMIO
     * doorbell updates do not false-share with poller CQE writes.
     */
    uint32_t    head QEMU_ALIGNED(64);
} QEMU_ALIGNED(64) NvmeCQueue;

static inline void femu_check_req_layout(void)
{
    QEMU_BUILD_BUG_ON(offsetof(NvmeRequest, cmd) != 128);
    QEMU_BUILD_BUG_ON(sizeof(NvmeRequest) % 64 != 0);
    QEMU_BUILD_BUG_ON((offsetof(NvmeSQueue, head) / 64) ==
                      (offsetof(NvmeSQueue, tail) / 64));
    QEMU_BUILD_BUG_ON((offsetof(NvmeCQueue, head) / 64) ==
                      (offsetof(NvmeCQueue, tail) / 64));
}

/*
 * One FIFO per (poller, CQ) pair with at least one attached SQ. Only
 * nonempty FIFOs are linked into the poller's retry list. The poller
 * owns the links and requests unless the dataplane is paused.
 */
typedef QTAILQ_HEAD(, NvmeCplGroup) NvmeCplBacklog;

typedef struct NvmeCplGroup {
    QTAILQ_ENTRY(NvmeCplGroup) entry;
    union cq_req_list pending;
    NvmeCplBacklog *owner;
    NvmeCQueue *cq;
    unsigned users; /* SQ references, changed under the BQL */
    bool full; /* FIFO head is waiting for CQ space */
} NvmeCplGroup;

static inline void nvme_backlog_push(NvmeRequest *req)
{
    NvmeCplGroup *group = req->sq->backlog;

    if (QTAILQ_EMPTY(&group->pending)) {
        group->full = false;
        QTAILQ_INSERT_TAIL(group->owner, group, entry);
    }
    QTAILQ_INSERT_TAIL(&group->pending, req, entry);
}


/*
 * Interrupt coalescing (Feature 08h) of one interrupt vector: entries posted
 * since its last interrupt, when the first of them was posted, whether one
 * carries an error, and the queue to notify through. The aggregation
 * threshold counts per vector, so queues that share a vector share this.
 */
struct NvmeIcVector {
    QemuSpin    lock;
    uint16_t    held_word;
    uint8_t     held_bit;
    bool        held;
    uint16_t    io_users; /* interrupt-enabled I/O CQs, managed under BQL */
    uint32_t    pending;
    int64_t     first_ns;
    bool        urgent;
    NvmeCQueue  *cq;
};


#endif /* FEMU_REQ_H */
