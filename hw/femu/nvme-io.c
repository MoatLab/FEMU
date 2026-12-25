#include "qemu/osdep.h"
#include "./nvme.h"
#include "./dsa-copy.h"
#ifdef CONFIG_LINUX
#include <sys/prctl.h>
#endif
#if defined(__AVX__) || defined(__SSE2__)
#include <immintrin.h>
#endif
#include "nvme-pi.h"
#include "nvme-opal.h"
#include "csd/csd.h"
#include "kvssd/kvssd.h"
#include "femu-plugin-loader.h"
#include "trace.h"

/*
 * Hybrid DSA/CPU copy split (Copier-style additive capacity).
 * FEMU_DSA_RATIO = percent of qualifying reads offloaded to Intel DSA
 * (default 100); the remainder use the CPU copy path so CPU cores and
 * DSA engines execute in parallel.
 */
static int hiops_dsa_ratio = -1;
static int hiops_dsa_acc[NVME_MAX_QS + 1];

static inline bool hiops_dsa_take(int index_poller)
{
    int *acc;

    if (unlikely(hiops_dsa_ratio < 0)) {
        const char *e = getenv("FEMU_DSA_RATIO");
        int r = e ? atoi(e) : 100;

        hiops_dsa_ratio = (r < 0) ? 0 : (r > 100) ? 100 : r;
    }
    if (hiops_dsa_ratio == 100) {
        return true;
    }
    if (hiops_dsa_ratio == 0 || index_poller <= 0 ||
        index_poller > NVME_MAX_QS) {
        return false;
    }
    acc = &hiops_dsa_acc[index_poller];
    *acc += hiops_dsa_ratio;
    if (*acc >= 100) {
        *acc -= 100;
        return true;
    }
    return false;
}

static void nvme_dsa_reap(DsaCopyCtx *dc)
{
    void *done[DSA_BATCH_RING * DSA_BATCH_MAX];
    int k = dsa_copy_reap(dc, done, ARRAY_SIZE(done));

    for (int i = 0; i < k; i++) {
        NvmeRequest *req = done[i];

        qatomic_store_release(&req->dsa_pending, false);
    }
}

static uint16_t nvme_io_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req);

static void nvme_post_cqe(NvmeCQueue *cq, NvmeRequest *req);
static void nvme_cq_notify(FemuCtrl *n, NvmeCQueue *cq);

static int nvme_stage_bucket(uint64_t v)
{
    return v ? MIN(63 - clz64(v), FEMU_STAGE_BUCKETS - 1) : 0;
}

/* one writer per set; atomic stores so a QMP read sees each word whole */
static void nvme_stage_add(FemuStageHist *h, int64_t ns)
{
    uint64_t v = ns > 0 ? ns : 0;
    int b = nvme_stage_bucket(v);

    qatomic_set(&h->count, h->count + 1);
    qatomic_set(&h->sum_ns, h->sum_ns + v);
    if (v > h->max_ns) {
        qatomic_set(&h->max_ns, v);
    }
    qatomic_set(&h->buckets[b], h->buckets[b] + 1);
}

/* KV Store and Retrieve share the block Write and Read opcodes. */
static inline bool nvme_host_rw(uint8_t op)
{
    return op == NVME_CMD_READ || op == NVME_CMD_WRITE ||
           op == NVME_CMD_ZONE_APPEND || op == NVME_CMD_OC_READ ||
           op == NVME_CMD_OC_WRITE;
}

/* KV reports the transferred value length, not the host buffer capacity. */
static inline uint64_t nvme_payload_bytes(const NvmeRequest *req)
{
    if (NS_KVSSD(req->ns) || NS_SLM(req->ns) || NS_CP(req->ns)) {
        return req->xfer_bytes;
    }
    /* A Format can change the block size after a fused pair was staged. */
    if (unlikely(req->fused_bytes)) {
        return req->fused_bytes;
    }
    return (uint64_t)req->nlb << NVME_ID_NS_LBADS(req->ns);
}

/*
 * Count once on the execution owner, before any CQ retries. Power-loss
 * emulation executes on the FTL thread. Fused writes settle separately.
 */
void nvme_account_host_io(FemuCtrl *n, int index, const NvmeRequest *req)
{
    FemuPollerCtr *ctr = &n->poller_ctr[index];
    uint64_t bytes;

    if (req->status != NVME_SUCCESS || !req->ns ||
        !nvme_host_rw(req->cmd_opcode) || NS_SLM(req->ns) || NS_CP(req->ns)) {
        return;
    }
    bytes = nvme_payload_bytes(req);
    /* The main loop samples these counters for SMART and query-stats. */
    if (req->cmd_opcode == NVME_CMD_READ ||
        req->cmd_opcode == NVME_CMD_OC_READ) {
        qatomic_set(&ctr->nr_host_rd_cmds, ctr->nr_host_rd_cmds + 1);
        qatomic_set(&ctr->nr_host_rd_bytes, ctr->nr_host_rd_bytes + bytes);
    } else {
        qatomic_set(&ctr->nr_host_wr_cmds, ctr->nr_host_wr_cmds + 1);
        qatomic_set(&ctr->nr_host_wr_bytes, ctr->nr_host_wr_bytes + bytes);
    }
}

static bool nvme_link_applies(const NvmeRequest *req)
{
    if (!req->ns || req->status != NVME_SUCCESS) {
        return false;
    }
    if (NS_SLM(req->ns) || NS_CP(req->ns)) {
        return req->xfer_bytes != 0;
    }
    return nvme_host_rw(req->cmd_opcode);
}

/*
 * The bytes a command passes through the media side of the controller: data
 * it reads from or programs to the media. A Copy decrypts its source and
 * encrypts its destination. A failed command moved no data.
 */
static uint64_t nvme_media_payload(const NvmeRequest *req)
{
    if (!req->ns || req->status != NVME_SUCCESS) {
        return 0;
    }
    if (nvme_host_rw(req->cmd_opcode) || NS_KVSSD(req->ns) ||
        NS_SLM(req->ns) || NS_CP(req->ns)) {
        return nvme_payload_bytes(req);
    }
    switch (req->cmd_opcode) {
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY:
        return nvme_payload_bytes(req);
    case NVME_CMD_WRITE_ZEROES:
        return req->wz_deac ? 0 : nvme_payload_bytes(req);
    case NVME_CMD_COPY:
        return 2 * nvme_payload_bytes(req);
    default:
        return 0;
    }
}

/*
 * Whether a write books its link transfer before its media. Only where the
 * media is booked later, on the FTL thread, from req->stime: bbssd, FDP and
 * CSD block namespaces with no write buffer, and NoSSD. KV and OCSSD book
 * media inside nvme_io_cmd(), ZNS and the write buffer hold pages with no
 * arrival time, power_loss checks the command on the FTL thread, and CP
 * Execute keeps its own arrival time; all of them keep the old order.
 */
static bool nvme_link_write_first(FemuCtrl *n, const NvmeRequest *req)
{
    NvmeNamespace *ns = req->ns;

    if (req->cmd_opcode != NVME_CMD_WRITE || !ns || n->power_loss ||
        n->cxl_ssd || NS_SLM(ns) || NS_CP(ns)) {
        return false;
    }
    if (NS_NOSSD(ns)) {
        return true;
    }
    return NS_BBSSD(ns) || NS_CSD(ns);
}

/*
 * Only pollers book controller resources unless GC shares firmware cores.
 * Reset clears their timelines after pausing the dataplane.
 */
static inline void nvme_resource_lock(FemuCtrl *n, QemuSpin *lock)
{
    if (n->nr_pollers > 1 || unlikely(n->fw_gc_shared)) {
        qemu_spin_lock(lock);
    }
}

static inline void nvme_resource_unlock(FemuCtrl *n, QemuSpin *lock)
{
    if (n->nr_pollers > 1 || unlikely(n->fw_gc_shared)) {
        qemu_spin_unlock(lock);
    }
}

uint64_t femu_ctrl_dram_access(FemuCtrl *n, uint64_t addr, uint64_t bytes,
                               uint64_t stime)
{
    uint64_t done;

    qemu_spin_lock(&n->dram_lock);
    done = femu_dram_access(&n->dram_model, addr, bytes, stime);
    n->dram_next_avail_time = n->dram_model.bus_avail_ns;
    qemu_spin_unlock(&n->dram_lock);
    return done;
}

/*
 * One shared buffer port for both directions. Count the media side and
 * the host side as one reservation. Internal Copy already includes both
 * legs. Compare also transfers a reference buffer from the host.
 */
static void nvme_dram_book(FemuCtrl *n, NvmeRequest *req, uint64_t bytes)
{
    uint64_t start, duration;

    if (nvme_link_applies(req) || req->cmd_opcode == NVME_CMD_COMPARE) {
        bytes *= 2;
    }
    if (unlikely(n->dram_banks > 0)) {
        uint8_t shift = req->ns ? req->ns->lbaf.lbads : 9;
        uint64_t addr = FEMU_DRAM_TAG_STAGE |
                        ((req->slba << shift) & ((1ULL << 56) - 1ULL));

        req->expire_time = (int64_t)femu_ctrl_dram_access(
            n, addr, bytes, (uint64_t)req->expire_time);
        return;
    }
    duration = DIV_ROUND_UP(bytes * 1000, n->dram_mbps);
    nvme_resource_lock(n, &n->dram_lock);
    start = MAX(n->dram_next_avail_time, (uint64_t)req->expire_time);
    n->dram_next_avail_time = start + duration;
    req->expire_time = n->dram_next_avail_time;
    nvme_resource_unlock(n, &n->dram_lock);
}

static inline uint64_t nvme_link_time_ns(const FemuCtrl *n, uint64_t bytes,
                                         uint32_t mbps)
{
    uint32_t mtu;
    uint32_t hdr;
    uint64_t wire = bytes;

    if (!mbps || !bytes) {
        return 0;
    }
    mtu = n->fabric ? n->fabric->mtu_bytes : n->fabric_mtu_bytes;
    hdr = n->fabric ? n->fabric->hdr_bytes : n->fabric_hdr_bytes;
    if (mtu) {
        uint64_t pkts = DIV_ROUND_UP(bytes, mtu);

        wire = bytes + pkts * hdr;
        return DIV_ROUND_UP(wire * 1000, mbps);
    }
    if (n->fabric_cmd_framing) {
        return DIV_ROUND_UP(wire * 1000, mbps);
    }
    return wire * 1000 / mbps;
}

/*
 * Book @bytes on the link in one direction, no earlier than @ready, and
 * return when the data arrives. The link is one physical resource, so
 * transfers queue behind each other through a next-available time, kept
 * per direction: a read and a write travel opposite ways.
 */
static int64_t nvme_link_book(FemuCtrl *n, bool to_device, uint64_t bytes,
                              int64_t ready)
{
    uint64_t trans_ns = nvme_link_time_ns(n, bytes, n->pcie_bandwidth_mbps);
    uint64_t *next;
    uint64_t start;

    if (unlikely(n->fabric)) {
        FemuFabric *f = n->fabric;
        uint64_t shared_ns = n->pcie_fabric_mbps ?
                             nvme_link_time_ns(n, bytes, f->mbps) : trans_ns;
        uint64_t endpoint_ns = n->pcie_fabric_mbps ? trans_ns : 0;

        /*
         * Explicit fabric rate models store-and-forward. The fabric lock
         * protects both stages so opposite traversals never nest locks.
         * Without an explicit rate only the shared link is charged.
         */
        next = to_device ? &n->pcie_rx_next_avail_time :
                           &n->pcie_tx_next_avail_time;
        qemu_spin_lock(&f->lock);
        start = ready;
        if (!to_device && endpoint_ns) {
            *next = MAX(*next, start) + endpoint_ns;
            start = *next;
        }
        start = MAX(f->next[to_device], start) + shared_ns;
        f->next[to_device] = start;
        if (to_device && endpoint_ns) {
            *next = MAX(*next, start) + endpoint_ns;
            start = *next;
        }
        qemu_spin_unlock(&f->lock);
        return start + n->pcie_prop_delay_ns;
    }
    nvme_resource_lock(n, &n->pcie_lock);
    next = to_device ? &n->pcie_rx_next_avail_time :
                       &n->pcie_tx_next_avail_time;
    start = MAX(*next, (uint64_t)ready);
    *next = start + trans_ns;
    nvme_resource_unlock(n, &n->pcie_lock);
    return (int64_t)(start + trans_ns + n->pcie_prop_delay_ns);
}

/* add a command's past-due time to the band of its total time */
static void nvme_stage_band_add(FemuStageSet *set, int64_t total,
                                int64_t past_due)
{
    uint64_t t = total > 0 ? total : 0;
    uint64_t l = past_due > 0 ? past_due : 0;
    FemuStageBand *bd = &set->bands[nvme_stage_bucket(t)];

    qatomic_set(&bd->count, bd->count + 1);
    qatomic_set(&bd->total_ns, bd->total_ns + t);
    qatomic_set(&bd->past_due_ns, bd->past_due_ns + l);
}

/*
 * io_causes: a part of 1000 ns or less is not a cause. The largest part
 * wins; on a tie the first cause in FEMU_WAIT_* order does.
 */
#define FEMU_WAIT_FLOOR_NS 1000

static void nvme_cause_add(FemuCauseTab *tab, const NvmeRequest *req,
                           int64_t total)
{
    FemuReqCause *rc = nvme_req_cause(req);
    int b = nvme_stage_bucket(total > 0 ? total : 0);
    int win = FEMU_WAIT_NCAT;
    uint64_t top = FEMU_WAIT_FLOOR_NS;

    /* a cancel can still turn the status after the FTL */
    if (!rc || !req->wait_covered || req->status != NVME_SUCCESS) {
        qatomic_set(&tab->uncovered[b], tab->uncovered[b] + 1);
        return;
    }
    for (int c = 0; c < FEMU_WAIT_NCAT; c++) {
        uint64_t v = rc->wait.ns[c];
        uint64_t ov = rc->wait.overlap_ns[c];

        if (v > top) {
            top = v;
            win = c;
        }
        if (v) {
            qatomic_set(&tab->ns[c][b], tab->ns[c][b] + v);
        }
        if (ov) {
            qatomic_set(&tab->overlap_ns[c][b], tab->overlap_ns[c][b] + ov);
        }
    }
    if (rc->wait.residual_ns) {
        qatomic_set(&tab->residual_ns[b],
                    tab->residual_ns[b] + rc->wait.residual_ns);
    }
    if (rc->wait.model_ns) {
        qatomic_set(&tab->model_ns[b],
                    tab->model_ns[b] + rc->wait.model_ns);
    }
    qatomic_set(&tab->win[win][b], tab->win[win][b] + 1);
}

/*
 * io_stages: add one posted command to this poller's histograms. The stages
 * meet at "ready", the later of the due time and the return from the FTL,
 * so submit, ftl, hold and post-delay add up to total. past-due, from the
 * due time to the post, is the completion-time metric and is not in the
 * sum. A command with no handoff or return stamp (it did not go through the
 * FTL ring) counts only in post-delay, past-due and total. A command that a
 * namespace retired has no due time, and is not counted.
 */
static void nvme_stages_note_set(FemuCtrl *n, FemuStageSet *set,
                                 NvmeRequest *req, int64_t post, bool hold,
                                 int cls)
{
    int64_t ready = req->expire_time;

    /* a query copies the whole set of this poller between two commands */
    seqlock_write_begin(&set->seq);
    if (req->t_handoff && req->t_return) {
        ready = MAX(req->expire_time, req->t_return);
        nvme_stage_add(&set->st[FEMU_STAGE_SUBMIT],
                       req->t_handoff - req->t_submit);
        nvme_stage_add(&set->st[FEMU_STAGE_FTL],
                       req->t_return - req->t_handoff);
        nvme_stage_add(&set->st[FEMU_STAGE_HOLD], ready - req->t_return);
        if (req->t_return > req->expire_time) {
            qatomic_set(&set->returned_after_due,
                        set->returned_after_due + 1);
        }
    }
    nvme_stage_add(&set->st[FEMU_STAGE_POST_DELAY], post - ready);
    nvme_stage_add(&set->st[FEMU_STAGE_PAST_DUE], post - req->expire_time);
    nvme_stage_add(&set->st[FEMU_STAGE_TOTAL], post - req->t_submit);
    /* qtest only: stop between the histograms and the band of a command */
    if (unlikely(hold && qatomic_read(&n->test_stage_hold_ms))) {
        g_usleep(qatomic_read(&n->test_stage_hold_ms) * 1000ULL);
    }
    nvme_stage_band_add(set, post - req->t_submit, post - req->expire_time);
    if (n->io_causes && cls >= 0) {
        nvme_cause_add(&set->causes[cls], req, post - req->t_submit);
    }
    seqlock_write_end(&set->seq);
}

/*
 * The class of @req for stage_ns: NVM and zoned namespaces only, as other
 * command sets reuse these opcodes. Copy counts at its destination.
 */
static int nvme_stage_class(NvmeRequest *req)
{
    NvmeNamespace *ns = req->ns;

    if (!ns || !(NS_BBSSD(ns) || NS_NOSSD(ns) || NS_ZNSSD(ns))) {
        return -1;
    }
    switch (req->cmd_opcode) {
    case NVME_CMD_READ:
        return FEMU_STAGE_READ;
    case NVME_CMD_WRITE:
    case NVME_CMD_WRITE_ZEROES:
    case NVME_CMD_ZONE_APPEND:
    case NVME_CMD_COPY:
        return FEMU_STAGE_WRITE;
    default:
        return -1;
    }
}

/* the cause class of @req: its stage class, or the Flush class */
static int nvme_cause_class(NvmeRequest *req, int cls)
{
    NvmeNamespace *ns = req->ns;

    if (cls < 0 && req->cmd_opcode == NVME_CMD_FLUSH && ns &&
        (NS_BBSSD(ns) || NS_NOSSD(ns) || NS_ZNSSD(ns))) {
        return FEMU_CAUSE_FLUSH;
    }
    return cls;
}

static void nvme_stages_note(FemuCtrl *n, int index_poller, NvmeRequest *req,
                             int64_t post)
{
    int cls;

    if (req->expire_time < req->t_submit) {
        return;
    }
    /* One event per CQE, independent of per-namespace aggregation. */
    trace_femu_io_stages(n->devname, req->sq ? req->sq->sqid : 0,
                         le16_to_cpu(req->cqe.cid), le32_to_cpu(req->cmd.nsid),
                         req->cmd.opcode, req->t_submit, req->t_handoff,
                         req->t_return, req->expire_time, post);
    /* io_causes needs the class also without stage_ns */
    cls = n->io_causes || n->stage_ns_sets ? nvme_stage_class(req) : -1;
    nvme_stages_note_set(n, &n->stage_sets[index_poller], req, post, true,
                         n->io_causes ? nvme_cause_class(req, cls) : cls);
    if (unlikely(n->stage_ns_sets) && req->ns &&
        req->ns->id <= FEMU_STAGE_NS && cls >= 0) {
        nvme_stages_note_set(n, nvme_stage_ns_set(n, index_poller,
                                                  req->ns->id, cls),
                             req, post, false, cls);
    }
}

/*
 * Several submission queues may report to one completion queue, and with more
 * than one poller two of them can be posting to it at the same time.
 */
static inline void nvme_cq_lock(FemuCtrl *n, NvmeCQueue *cq)
{
    if (n->nr_pollers > 1) {
        qemu_spin_lock(&cq->post_lock);
    }
}

static inline void nvme_cq_unlock(FemuCtrl *n, NvmeCQueue *cq)
{
    if (n->nr_pollers > 1) {
        qemu_spin_unlock(&cq->post_lock);
    }
}

/*
 * Each poller owns its scratch space across sweeps. Sparse sweeps only
 * touch the bitmap words they use. For dense sweeps one byte per CQ
 * avoids a read-modify-write and a bit search for each notification.
 */
typedef struct NvmeCqBatch {
    bool flags[NVME_MAX_QS + 1];
    bool dense;
    uint32_t groups;
    uint64_t bits[DIV_ROUND_UP(NVME_MAX_QS + 1, 64)];
} NvmeCqBatch;

static inline void nvme_batch_add(NvmeCqBatch *batch, NvmeCQueue *cq)
{
    unsigned group = cq->cqid / 64;
    uint32_t flag = 1U << group;
    uint64_t bit = UINT64_C(1) << (cq->cqid % 64);

    QEMU_BUILD_BUG_ON(ARRAY_SIZE(batch->bits) > 32);
    if (batch->dense) {
        batch->flags[cq->cqid] = true;
        return;
    }
    /* Word zero covers the common case without a summary lookup. */
    if (likely(!group)) {
        batch->bits[0] |= bit;
    } else if (batch->groups & flag) {
        batch->bits[group] |= bit;
    } else {
        batch->bits[group] = bit;
        batch->groups |= flag;
    }
}

static inline void nvme_notify_posted(FemuCtrl *n, unsigned id)
{
    NvmeCQueue *cq = n->cq[id];

    /* Publish EventIdx before the host takes the interrupt. */
    nvme_update_cq_eventidx(cq);
    nvme_cq_notify(n, cq);
}

static inline unsigned nvme_notify_word(FemuCtrl *n, unsigned group,
                                        uint64_t bits)
{
    unsigned count = 0;

    while (bits) {
        nvme_notify_posted(n, group * 64 + ctz64(bits));
        bits &= bits - 1;
        count++;
    }
    return count;
}

static void nvme_batch_notify(FemuCtrl *n, NvmeCqBatch *batch)
{
    unsigned count = 0;

    if (batch->dense) {
        for (unsigned i = 1; i <= n->nr_io_queues; i++) {
            if (batch->flags[i]) {
                batch->flags[i] = false;
                nvme_notify_posted(n, i);
                count++;
            }
        }
    } else {
        count = nvme_notify_word(n, 0, batch->bits[0]);
        batch->bits[0] = 0;
        while (batch->groups) {
            unsigned group = ctz32(batch->groups);

            batch->groups &= batch->groups - 1;
            count += nvme_notify_word(n, group, batch->bits[group]);
        }
    }

    /* Switch only between sweeps. Repeated CQIDs count once. */
    batch->dense = count > 1 && count * 2 >= n->nr_io_queues;
}

typedef enum NvmePostResult {
    NVME_POST_OK,
    NVME_POST_FULL,
    NVME_POST_FENCED,
} NvmePostResult;

/*
 * A full queue takes nothing until the host frees a slot (Base 2.3,
 * 3.3.1.2.1); writing anyway overwrites entries it has not read yet.
 *
 * events_file: a slot that the host freed after a fence takes nothing.
 * The check before the lock can read the fence before it is set, and a
 * poller that stops there can then post into that slot.
 */
static NvmePostResult nvme_try_post_cqe(FemuCtrl *n, NvmeCQueue *cq,
                                        NvmeRequest *req)
{
    NvmePostResult result = NVME_POST_OK;
    bool need_lock = n->nr_pollers > 1 &&
                     !(QTAILQ_FIRST(&cq->sq_list) == req->sq &&
                       !QTAILQ_NEXT(req->sq, entry));

    if (need_lock) {
        qemu_spin_lock(&cq->post_lock);
    }
    if (nvme_cq_full(cq)) {
        result = NVME_POST_FULL;
    } else if (unlikely(n->fsched)) {
        /* the head read above is before the fence read */
        smp_rmb();
        if (qatomic_read(&n->fs_fence)) {
            result = NVME_POST_FENCED;
        }
    }
    if (result == NVME_POST_OK) {
        nvme_post_cqe(cq, req);
    }
    if (need_lock) {
        qemu_spin_unlock(&cq->post_lock);
    }

    return result;
}

/* The common case avoids touching the individual group. */
static inline bool nvme_cq_waiting(FemuCtrl *n, int poller, NvmeSQueue *sq)
{
    return unlikely(!QTAILQ_EMPTY(&n->cpl_backlog[poller])) &&
           !QTAILQ_EMPTY(&sq->backlog->pending);
}

/*
 * A newly due command follows any earlier blocked completion. Even if
 * the guest frees space in mid-sweep, only the FIFO head may use it.
 */
static inline bool nvme_post_ready(FemuCtrl *n, int poller, NvmeCQueue *cq,
                                   NvmeRequest *req)
{
    FemuPollerCtr *ctr = &n->poller_ctr[poller];
    bool full;

    if (nvme_cq_waiting(n, poller, req->sq)) {
        full = req->sq->backlog->full;
    } else {
        NvmePostResult result = nvme_try_post_cqe(n, cq, req);

        if (result == NVME_POST_OK) {
            return true;
        }
        full = result == NVME_POST_FULL;
    }
    nvme_backlog_push(req);
    if (full) {
        req->sq->backlog->full = true;
        qatomic_set(&ctr->nr_cq_full, ctr->nr_cq_full + 1);
    }
    return false;
}

/* Count a command once, when its CQE is visible, even after a retry. */
static inline void nvme_account_post(FemuCtrl *n, int index_poller,
                                     NvmeRequest *req)
{
    FemuPollerCtr *ctr = &n->poller_ctr[index_poller];

    ctr->nr_tt_ios++;
    ctr->nr_model_ns += req->reqlat;
    if (unlikely(n->fsched)) {
        ctr->nr_fs_cqes++;
    }
    if (unlikely(n->stage_sets)) {
        nvme_stages_note(n, index_poller, req, req->t_cqe);
    }
}

/* Retry the completions this poller is holding for a full completion queue. */
static bool nvme_post_backlog(FemuCtrl *n, int index_poller,
                              NvmeCqBatch *batch)
{
    NvmeCplBacklog *backlog = &n->cpl_backlog[index_poller];
    NvmeCplGroup *group, *next;
    bool posted = false;

    QTAILQ_FOREACH_SAFE(group, backlog, entry, next) {
        NvmeCQueue *cq = group->cq;
        NvmeRequest *req;
        bool notified = false;

        /* Avoid bouncing a shared lock while the host is still behind. */
        if (n->nr_pollers > 1 && nvme_cq_may_be_full(cq)) {
            group->full = true;
            continue;
        }
        while ((req = QTAILQ_FIRST(&group->pending))) {
            NvmePostResult result;

            /* A fence set during this pass stops every queue. */
            if (unlikely(n->fsched) && qatomic_read(&n->fs_fence)) {
                return posted;
            }
            result = nvme_try_post_cqe(n, cq, req);
            if (result != NVME_POST_OK) {
                group->full = result == NVME_POST_FULL;
                break;
            }
            QTAILQ_REMOVE(&group->pending, req, entry);
            nvme_account_post(n, index_poller, req);
            /* Namespace retirement clears the completion deadline. */
            if (req->expire_time &&
                femu_io_now(n) - req->expire_time >= 20000) {
                n->poller_ctr[index_poller].nr_tt_late_ios++;
            }
            QTAILQ_INSERT_HEAD(&req->sq->req_list, req, entry);
            if (!notified) {
                nvme_batch_add(batch, cq);
                posted = notified = true;
            }
        }
        if (QTAILQ_EMPTY(&group->pending)) {
            QTAILQ_REMOVE(backlog, group, entry);
        }
    }
    return posted;
}

/*
 * Keep the last valid position if the shadow is outside the ring. Acquire
 * pairs with the host's barrier before its shadow doorbell store so new SQEs
 * are visible before the poller reads them.
 */
static inline void nvme_poll_sq_tail(NvmeSQueue *sq)
{
    uint32_t pos;

    if (qatomic_load_acquire(&sq->db_addr_hva)) {
        pos = le32_to_cpu(qatomic_load_acquire((uint32_t *)sq->db_addr_hva));
    } else if (qatomic_load_acquire(&sq->db_addr)) {
        if (nvme_addr_read(sq->ctrl, sq->db_addr, &pos, sizeof(pos))) {
            return;
        }
        pos = le32_to_cpu(pos);
        smp_rmb(); /* order shadow tail read before SQE fetch */
    } else {
        /*
         * Without a shadow doorbell, MMIO writes update sq->tail directly.
         * Never write back a stale snapshot or a concurrent doorbell is lost.
         */
        (void)qatomic_load_acquire(&sq->tail);
        return;
    }

    if (pos < sq->size && pos != qatomic_read(&sq->tail)) {
        qatomic_set(&sq->tail, pos);
    }
}

static void nvme_update_sq_eventidx(NvmeSQueue *sq)
{
    uint32_t ei;

    /*
     * The dbbuf (shadow doorbell) eventidx is a pure MMIO-suppression hint.
     * The guest skips its SQ-tail doorbell write (a VM-exit) when
     * need_event(ei, new, old) is false, i.e. when its new tail has not
     * crossed our published eventidx `ei`. FEMU busy-polls the SQ tail from
     * the shadow doorbell every sweep before choosing work and never
     * blocks on a guest notification, so it
     * never needs one. Publishing ei == sq->tail (the value the guest just
     * wrote -- what upstream QEMU's trap-driven model does) is wrong for a
     * poller: the guest crosses it on its very next submission and takes a
     * doorbell exit every time. Publish an eventidx the guest cannot reach in
     * any single legal advance (max outstanding is size - 1), i.e. one slot
     * behind the current position, so need_event() stays false for all batch
     * sizes and the doorbell MMIO is suppressed.
     *
     * INVARIANT: this is correct ONLY while the poller sweeps every active
     * queue unconditionally. If FEMU ever adopts adaptive/halt polling, this
     * MUST revert to echoing the position (== upstream QEMU) or the guest will
     * suppress the only wakeup and the device will stall.
     *
     * Skip unconfigured hints and queues whose size is not yet visible.
     */
    if (!sq->size || (!sq->eventidx_addr_hva && !sq->eventidx_addr)) {
        return;
    }
    ei = cpu_to_le32(nvme_ring_prev(qatomic_read(&sq->tail), sq->size));

    if (qatomic_load_acquire(&sq->eventidx_addr_hva)) {
        if (qatomic_read(&sq->last_eventidx) != ei) {
            uint32_t *hint = (uint32_t *)sq->eventidx_addr_hva;

            qatomic_store_release(hint, ei);
            qatomic_set(&sq->last_eventidx, ei);
        }
        return;
    }

    if (qatomic_load_acquire(&sq->eventidx_addr)) {
        if (qatomic_read(&sq->last_eventidx) != ei) {
            nvme_addr_write(sq->ctrl, sq->eventidx_addr, &ei, sizeof(ei));
            qatomic_set(&sq->last_eventidx, ei);
        }
    }
}

/*
 * Adaptive-polling R1 arming: echo the current SQ tail directly into EventIdx
 * so the guest's next submission crosses it and rings the BAR0 doorbell.
 */
static void nvme_arm_sq_eventidx(NvmeSQueue *sq)
{
    uint32_t ei;

    if (!sq || !sq->size || (!sq->eventidx_addr_hva && !sq->eventidx_addr)) {
        return;
    }
    ei = cpu_to_le32(qatomic_read(&sq->tail));
    if (qatomic_load_acquire(&sq->eventidx_addr_hva)) {
        uint32_t *hint = (uint32_t *)sq->eventidx_addr_hva;

        if (qatomic_read(hint) != ei) {
            qatomic_store_release(hint, ei);
        }
        qatomic_set(&sq->last_eventidx, UINT32_MAX);
        return;
    }
    if (qatomic_load_acquire(&sq->eventidx_addr)) {
        nvme_addr_write(sq->ctrl, sq->eventidx_addr, &ei, sizeof(ei));
        qatomic_set(&sq->last_eventidx, UINT32_MAX);
    }
}

static inline void nvme_copy_cmd(NvmeCmd *dst, NvmeCmd *src)
{
#if defined(__AVX__)
    __m256i *d256 = (__m256i *)dst;
    const __m256i *s256 = (const __m256i *)src;

    _mm256_store_si256(&d256[0], _mm256_load_si256(&s256[0]));
    _mm256_store_si256(&d256[1], _mm256_load_si256(&s256[1]));
#elif defined(__SSE2__)
    __m128i *d128 = (__m128i *)dst;
    const __m128i *s128 = (const __m128i *)src;

    _mm_store_si128(&d128[0], _mm_load_si128(&s128[0]));
    _mm_store_si128(&d128[1], _mm_load_si128(&s128[1]));
    _mm_store_si128(&d128[2], _mm_load_si128(&s128[2]));
    _mm_store_si128(&d128[3], _mm_load_si128(&s128[3]));
#else
    *dst = *src;
#endif
}

/*
 * The commands that change media: Write, Write Zeroes, Write Uncorrectable,
 * Copy and a deallocating Dataset Management. A failed power-loss protection
 * in ROM mode refuses these, as the end of life does.
 */
static bool nvme_media_write_class(const NvmeCmd *cmd)
{
    switch (cmd->opcode) {
    case NVME_CMD_WRITE:
    case NVME_CMD_WRITE_ZEROES:
    case NVME_CMD_COPY:
    case NVME_CMD_WRITE_UNCOR:
        return true;
    case NVME_CMD_DSM:
        return le32_to_cpu(cmd->cdw11) & NVME_DSMGMT_AD;
    default:
        return false;
    }
}

/*
 * End-of-life admission for the command at the head of @sq, before it
 * changes anything (FemuCtrl.eol_admit). Write, Write Zeroes, Write
 * Uncorrectable, Copy and a deallocating Dataset Management take credits for
 * the pages they may program; the rest take none. Returns what
 * ssd_eol_admit() says, with *pages held when admitted, or -1 when the
 * command is not one of those.
 */
static int nvme_eol_peek(FemuCtrl *n, NvmeSQueue *sq, NvmeCmd *cmd,
                         uint32_t *pages)
{
    uint32_t cdw12 = le32_to_cpu(cmd->cdw12);
    uint64_t nlb = (cdw12 & 0xffff) + 1;
    NvmeNamespace *ns;
    uint64_t bytes;

    *pages = 0;
    /*
     * A command an Abort marked completes without running. The mark must
     * name this command, as nvme_take_abort() asks; another would let it
     * run without credits.
     */
    if (sq->nr_aborts && sq->abort_cid[sq->head] &&
        (sq->abort_cid[sq->head] & 0xffff) == cmd->cid) {
        return -1;
    }
    ns = nvme_ns(n, le32_to_cpu(cmd->nsid));
    if (!ns || !ns->ssd || !(NS_BBSSD(ns) || NS_CSD(ns))) {
        return -1;
    }
    switch (cmd->opcode) {
    case NVME_CMD_WRITE:
        bytes = nlb << ns->lbaf.lbads;
        break;
    case NVME_CMD_WRITE_ZEROES:
        bytes = (cdw12 >> 16) & NVME_WZ_DEAC ? 0 : nlb << ns->lbaf.lbads;
        break;
    case NVME_CMD_COPY:
        /* its ranges are in host memory: charge the most it may write */
        bytes = (uint64_t)femu_copy_mcl(n) << ns->lbaf.lbads;
        break;
    case NVME_CMD_WRITE_UNCOR:
        bytes = 0;
        break;
    case NVME_CMD_DSM:
        if (!(le32_to_cpu(cmd->cdw11) & NVME_DSMGMT_AD)) {
            return -1;
        }
        bytes = 0;
        break;
    default:
        return -1;
    }
    *pages = ssd_eol_cost(ns->ssd, bytes);
    return ssd_eol_admit(ns->ssd, *pages);
}

/*
 * The Arbitration Burst of feature 01h: the most commands one submission
 * queue gives in a sweep before the poller moves on. AB 7 is no limit.
 */
static uint32_t nvme_arb_burst(FemuCtrl *n)
{
    uint32_t ab = NVME_ARB_AB(qatomic_read(&n->features.arbitration));

    return ab == 7 ? UINT32_MAX : 1u << ab;
}

/*
 * The ring to the FTL took no request. The ring holds every request of
 * the poller's queues (nvme_init_poller()), so this means a broken device
 * model. The host still gets its completion: the FTL does not run the
 * command, and it ends with Internal Device Error through the backlog.
 */
static void nvme_handoff_failed(FemuCtrl *n, NvmeRequest *req,
                                int index_poller)
{
    int64_t now = femu_io_now(n);

    femu_err("to_ftl[%d] is full: command %u ends with an error\n",
             index_poller, (unsigned)le16_to_cpu(req->cqe.cid));
    /* a fused pair: its Write ends with it, as a request of its own */
    if (unlikely(req->fused)) {
        NvmeRequest *w = femu_fused_drop(n, req);

        w->reqlat = 0;
        w->expire_time = MIN(w->expire_time, now);
        w->status = NVME_CMD_ABORT_FAILED_FUSE;
        nvme_backlog_push(w);
    }
    nvme_req_release_ranges(req);
    nvme_eol_release(req);
    g_clear_pointer(&req->write_data, g_free);
    /* it completes now, as an immediate abort does (femu-cancel.c) */
    req->reqlat = 0;
    req->expire_time = MIN(req->expire_time, now);
    if (n->stage_sets) {
        req->t_return = now;
    }
    if (req->status == NVME_SUCCESS) {
        req->status = NVME_INTERNAL_DEV_ERROR;
        req->cqe.res64 = 0;
        /* a write may have changed data that the FTL does not map */
        n->persist_torn = true;
    }
    nvme_backlog_push(req);
}

/*
 * Set up @req for command @cmd, fetched from @sq at @fetched. @eol and
 * @eol_pages are what nvme_eol_peek() gave, or -1 and 0.
 */
static inline void nvme_req_start(FemuCtrl *n, NvmeRequest *req,
                                  NvmeCmd *cmd, int64_t fetched, int eol,
                                  uint32_t eol_pages)
{
    /*
     * Only res64 (the result+rsvd union) is left unset per command: cid is
     * assigned below, and sq_head/sq_id/status are written by nvme_post_cqe
     * before the CQE is copied to the guest. res64 defaults to 0 (the NVMe
     * result for ordinary I/O); handlers that produce a result overwrite it.
     */
    req->cqe.res64 = 0;
    req->ns = NULL;
    /* Early failures and commands without a range still reach the trace. */
    req->slba = 0;
    req->nlb = 0;
    req->is_write = false;
    req->xfer_bytes = 0;
    /* KV, CSD and scheduled delays add to the current command's latency. */
    req->reqlat = 0;
    /* io_causes: no wait carries over from the last use of the slot */
    req->wait_covered = false;
    if (unlikely(n->io_causes)) {
        FemuReqCause *rc = nvme_req_cause(req);

        if (rc) {
            memset(&rc->wait, 0, sizeof(rc->wait));
        }
    }
    req->wz_deac = false;
    req->cancel = false;
    req->dsm_ranges = NULL;
    req->dsm_nr_ranges = 0;
    req->dsm_attributes = 0;
    req->zone_resets.nr = 0;
    req->zone_finishes.nr = 0;
    req->fdp_pids = NULL;
    req->nr_fdp_pids = 0;
    req->fdp_dtype = 0;
    req->fdp_dspec = 0;
    req->cxl_seq = 0;
    req->defer = NULL;
    /* wb-fail: a report left by a lost CQE is pending again */
    if (unlikely(req->wbf_tok)) {
        femu_wbf_dropped(n, req);
    }
    req->fs_lie = 0;
    req->fs_hang = 0;
    req->fs_wbf = 0;
    req->fs_delay_ms = 0;
    /* every path that frees a request slot released this first */
    assert(!req->csd_use);
    assert(!req->eol_held);
    req->eol_held = eol == FEMU_EOL_ADMITTED;
    req->eol_pages = req->eol_held ? eol_pages : 0;
    /* a failed protection in ROM mode refuses writes the same way */
    req->eol_ro = eol == FEMU_EOL_READ_ONLY ||
                  (unlikely(qatomic_read(&n->plp_ro)) &&
                   nvme_media_write_class(cmd));
    /* Coperd: record req->stime at earliest convenience */
    req->expire_time = req->stime = req->t_submit = fetched;
    /* a controller in PS3 wakes first: the command starts EXLAT later */
    req->wake_ns = 0;
    if (unlikely(n->power_states)) {
        req->wake_ns = femu_power_io(n, fetched);
        req->expire_time = req->stime = fetched + req->wake_ns;
    }
    req->link_early = false;
    req->opal_synth = false;
    req->kpio_kid = 0;
    req->t_handoff = 0;
    req->t_return = 0;
    req->cqe.cid = cmd->cid;
    req->cmd_opcode = cmd->opcode;
    memcpy(&req->cmd, cmd, sizeof(NvmeCmd));

    if (n->print_log) {
        femu_debug("%s,cid:%d\n", __func__, cmd->cid);
    }

    req->write_data = NULL;
    req->fused = NULL;
    req->fused_ran = false;
    req->fused_log = false;
    req->fused_eloc = 0;
    req->fused_bytes = 0;
    qatomic_set(&req->dsa_pending, false);
    if (unlikely(req->sq && req->sq->req_timing)) {
        FemuReqTiming *rt = nvme_req_timing(req);

        memset(rt, 0, sizeof(*rt));
        rt->arrival_ns = fetched;
        rt->media_ready_ns = req->stime;
    }
}

static void nvme_submit_resources_book(FemuCtrl *n, NvmeRequest *req,
                                       const NvmeCmd *cmd);
static void nvme_complete_resources_book(FemuCtrl *n, int index_poller,
                                         NvmeRequest *req);

/*
 * ftl_inline: run the FTL step of a domain read on this poller and
 * queue it back to this poller's own return ring, where the completion
 * pass finds it exactly as if a worker had returned it. The ring holds a
 * slot for every request, so the enqueue does not fail on a correct
 * device; if it does, the request goes straight to the deadline queue.
 * Writes stay with the workers: their FTL step (allocation, GC) is
 * longer and moving it between pollers cost more than it saved.
 */
static inline bool nvme_ftl_inline(FemuCtrl *n, NvmeRequest *req,
                                   int index_poller)
{
    if (!n->ftl_inline_cfg || req->is_write ||
        !femu_ftl_try_inline(n, index_poller, req)) {
        return false;
    }
    if (unlikely(femu_ring_enqueue(n->to_poller[index_poller],
                                   (void *)&req, 1) != 1)) {
        nvme_complete_resources_book(n, index_poller, req);
        femu_cplq_insert_mode(n->pq[index_poller], req, req->expire_time,
                              femu_io_exact_clock(n));
    }
    return true;
}

/* Batch consecutive FTL ring enqueues from one SQ burst. */
typedef struct NvmeFtlBatch {
    struct rte_ring *ring;
    unsigned slot;
    bool is_domain;
    unsigned count;
    void *reqs[32];
} NvmeFtlBatch;

static void nvme_ftl_batch_flush(FemuCtrl *n, NvmeFtlBatch *fb,
                                 int index_poller)
{
    unsigned done;

    if (!fb->count) {
        return;
    }
    done = femu_ring_enqueue(fb->ring, fb->reqs, fb->count);
    if (unlikely(done < fb->count)) {
        for (unsigned i = done; i < fb->count; i++) {
            nvme_handoff_failed(n, fb->reqs[i], index_poller);
        }
    }
    if (done && n->use_ftl_thread) {
        if (fb->is_domain) {
            femu_wake_ftl_slot(n, fb->slot, false);
        } else {
            femu_wake_ftl(n, false);
        }
    }
    fb->count = 0;
}

static inline void nvme_ftl_batch_push(FemuCtrl *n, NvmeFtlBatch *fb,
                                       struct rte_ring *ring, unsigned slot,
                                       bool is_domain, NvmeRequest *req,
                                       int index_poller)
{
    if (fb->count && (fb->ring != ring || fb->count == ARRAY_SIZE(fb->reqs))) {
        nvme_ftl_batch_flush(n, fb, index_poller);
    }
    fb->ring = ring;
    fb->slot = slot;
    fb->is_domain = is_domain;
    fb->reqs[fb->count++] = req;
}

/*
 * Pass @req, which nvme_io_cmd() or the fused path has run, on to its
 * completion: inline on NoSSD, a mode's own route, or the ring to the FTL.
 * *@did_isr is set when an inline completion was posted.
 */
static inline void nvme_req_handoff(FemuCtrl *n, NvmeSQueue *sq,
                                    NvmeRequest *req, int index_poller,
                                    bool inline_mode, bool *did_isr,
                                    NvmeFtlBatch *fb)
{
    if (req->status != NVME_SUCCESS) {
        /* Clean up DSM ranges on error */
        nvme_req_release_dsm(req);
    }

    /*
     * The host-link, encryption engine and controller-CPU models are
     * applied on the ring path, so a request that should pay them
     * cannot complete inline. Queued replay also needs the booking event.
     */
    if (inline_mode && !n->replay_queued && !n->pcie_enabled &&
        !n->fw_enabled && !n->dram_mbps && !n->dram_banks &&
        !n->crypto_mbps && req->ns && NS_NOSSD(req->ns)) {
        /*
         * Inline completion: NoSSD has zero latency, so the request is
         * ready now. Post the CQE directly here instead of bouncing it
         * through the to_ftl ring + per-poller pqueue in
         * nvme_process_cq_cpl, then return it to the SQ free list (mirrors
         * the cq_cpl path). The interrupt is fired once at sweep end.
         * Failed requests carry their error status in the same CQE, so the
         * leak hazard that the FTL-ring path guards against does not arise.
         */
        NvmeCQueue *cq = n->cq[sq->cqid];

        nvme_req_release_ranges(req);
        /*
         * The check at the top of the loop is taken without the queue
         * lock, so another poller sharing the queue may have filled it
         * since: hold the completion for the next sweep then.
         */
        if (cq && cq->is_active) {
            if (!nvme_post_ready(n, index_poller, cq, req)) {
                return;
            }
            *did_isr = true;
            nvme_account_post(n, index_poller, req);
        }
        QTAILQ_INSERT_HEAD(&sq->req_list, req, entry);
    } else if (req->defer) {
        req->defer(n, req, index_poller);
    } else {
        /*
         * Always enqueue to FTL ring for completion. Failed requests
         * will hit the FTL default case (lat=0) and get completed
         * immediately with the error status. Without this, failed
         * requests would leak from the request list and never be
         * completed back to the guest, eventually causing the NVMe
         * driver to timeout and crash.
         */
        struct rte_ring *ring;
        unsigned slot = 0;
        bool is_domain = false;

        if (n->stage_sets) {
            req->t_handoff = femu_io_now(n);
        }
        if (n->n_ftl_workers > 1 && n->to_ftl_w && req->ns &&
            req->ns->nr_ssd_shards > 1) {
            NvmeNamespace *sns = req->ns;
            bool is_rw = (req->cmd_opcode == NVME_CMD_READ ||
                          req->cmd_opcode == NVME_CMD_WRITE ||
                          req->cmd_opcode == NVME_CMD_WRITE_ZEROES ||
                          req->cmd_opcode == NVME_CMD_COMPARE ||
                          req->cmd_opcode == NVME_CMD_VERIFY);

            req->poller_idx = (uint16_t)index_poller;
            if (is_rw && req->nlb > 0) {
                uint64_t off0 = req->slba << sns->lbaf.lbads;
                uint64_t off1 = ((req->slba + req->nlb) << sns->lbaf.lbads) - 1;
                uint64_t st0 = off0 >> sns->shard_stripe_shift;
                uint64_t st1 = off1 >> sns->shard_stripe_shift;

                if (st0 == st1) {
                    slot = (unsigned)(st0 & (sns->nr_ssd_shards - 1U));
                    req->ftl_shard = (uint16_t)slot;
                    req->ftl_multi_shard = false;
                    ring = n->to_ftl_w[slot];
                    is_domain = true;
                } else {
                    req->ftl_multi_shard = true;
                }
            } else {
                req->ftl_multi_shard = true;
            }
            if (!is_domain) {
                ring = n->to_ftl[index_poller];
                if (fb) {
                    nvme_ftl_batch_flush(n, fb, index_poller);
                }
                qatomic_inc(&n->ftl_copy_pending);
                if (unlikely(femu_ring_enqueue(ring, (void *)&req, 1) != 1)) {
                    qatomic_dec(&n->ftl_copy_pending);
                    nvme_handoff_failed(n, req, index_poller);
                } else if (n->use_ftl_thread) {
                    femu_wake_ftl(n, false);
                }
                return;
            }
        } else if (n->n_ftl_workers > 1 && n->to_ftl_w &&
                   req->cmd_opcode != NVME_CMD_COPY) {
            slot = (req->ns && req->ns->id) ?
                   ((req->ns->id - 1) % n->n_ftl_workers) : 0;
            req->poller_idx = (uint16_t)index_poller;
            ring = n->to_ftl_w[slot];
            is_domain = true;
        } else {
            ring = n->to_ftl[index_poller];
            if (unlikely(n->n_ftl_workers > 1 && n->to_ftl_w)) {
                if (fb) {
                    nvme_ftl_batch_flush(n, fb, index_poller);
                }
                qatomic_inc(&n->ftl_copy_pending);
                if (unlikely(femu_ring_enqueue(ring, (void *)&req, 1) != 1)) {
                    qatomic_dec(&n->ftl_copy_pending);
                    nvme_handoff_failed(n, req, index_poller);
                } else if (n->use_ftl_thread) {
                    femu_wake_ftl(n, false);
                }
                return;
            }
        }
        if (fb) {
            if (is_domain && nvme_ftl_inline(n, req, index_poller)) {
                return;
            }
            nvme_ftl_batch_push(n, fb, ring, slot, is_domain, req,
                                index_poller);
        } else {
            int rc;

            if (is_domain && nvme_ftl_inline(n, req, index_poller)) {
                return;
            }
            rc = femu_ring_enqueue(ring, (void *)&req, 1);

            if (unlikely(rc != 1)) {
                nvme_handoff_failed(n, req, index_poller);
            } else if (n->use_ftl_thread) {
                if (is_domain) {
                    femu_wake_ftl_slot(n, slot, false);
                } else {
                    femu_wake_ftl(n, false);
                }
            }
        }
    }
}

/* the command in slot @slot of @sq, as the fetch reads it */
static void nvme_sq_slot(FemuCtrl *n, NvmeSQueue *sq, uint32_t slot,
                         NvmeCmd *cmd)
{
    if (sq->phys_contig) {
        nvme_copy_cmd(cmd, (void *)&(((NvmeCmd *)sq->dma_addr_hva)[slot]));
    } else {
        nvme_addr_read(n, nvme_discontig(sq->prp_list, slot, n->page_size,
                                         n->sqe_size),
                       (void *)cmd, sizeof(*cmd));
    }
}

/* the status an Abort or Sanitize Namespace mark at @slot gives @cid */
static uint16_t nvme_mark_status(NvmeSQueue *sq, uint32_t slot, uint16_t cid)
{
    uint32_t mark = sq->nr_aborts ? sq->abort_cid[slot] : 0;

    if (!mark || (mark & 0xffff) != cid) {
        return 0;
    }
    return (mark & ~0xffffu) == NVME_SANNS_MARKED ?
           NVME_SANITIZE_NS_IN_PROGRESS : NVME_CMD_ABORT_REQ;
}

static void nvme_drop_mark(NvmeSQueue *sq, uint32_t slot)
{
    if (sq->nr_aborts && sq->abort_cid[slot]) {
        sq->abort_cid[slot] = 0;
        sq->nr_aborts--;
    }
}

/*
 * The end-of-life admission of a pair's Write, as nvme_eol_peek() gives
 * it for a Write alone. Returns -1 when the namespace takes no credits.
 */
static int nvme_fused_eol(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                          uint32_t *pages)
{
    uint64_t nlb = (le32_to_cpu(cmd->cdw12) & 0xffff) + 1;

    *pages = 0;
    if (!n->eol_admit || !ns->ssd || !NS_BBSSD(ns)) {
        return -1;
    }
    *pages = ssd_eol_cost(ns->ssd, nlb << ns->lbaf.lbads);
    return ssd_eol_admit(ns->ssd, *pages);
}

/*
 * Fused Compare and Write: @first, at the head of @sq, has FUSE 01b.
 * Returns the SQEs it took (1 or 2), or 0 to leave both in the queue for
 * a later sweep. Nothing changes before the pair is taken whole:
 *
 *   1 slots      next SQE missing or not FUSE 10b --> first: 0Ah alone
 *   2 structure  opcodes, NSID, SLBA, NLB         --> both 02h
 *   3 ACWU                                         --> 0014h, Write 09h
 *   4 marks, then the access checks of each command
 *   5 Compare fails --> Write 09h; Write fails --> Compare runs alone
 *   6 EOL of the Write: WAIT --> take nothing; read-only --> Write 82h
 *   7 two free requests and a staging slot, else take nothing
 */
static uint32_t nvme_fused_take(FemuCtrl *n, NvmeSQueue *sq, NvmeCmd *first,
                                int index_poller, int64_t fetched,
                                bool inline_mode, bool *did_isr,
                                bool *admit_wait)
{
    uint32_t next = sq->head + 1 == sq->size ? 0 : sq->head + 1;
    NvmeRwCmd *r1 = (NvmeRwCmd *)first;
    NvmeRwCmd *r2;
    NvmeCmd second;
    NvmeNamespace *ns = NULL;
    NvmeNamespace *ns2 = NULL;
    NvmeRequest *c;
    NvmeRequest *w;
    uint16_t sc = 0;
    uint16_t sw = 0;
    uint32_t pages = 0;
    int eol = -1;

    if (next == qatomic_read(&sq->tail)) {
        goto alone;
    }
    nvme_sq_slot(n, sq, next, &second);
    if (second.fuse != FEMU_FUSE_SECOND) {
        goto alone;
    }
    /* the pair needs two requests; one alone is not enough */
    c = QTAILQ_FIRST(&sq->req_list);
    if (!c || !QTAILQ_NEXT(c, entry)) {
        return 0;
    }
    r2 = (NvmeRwCmd *)&second;
    if (first->opcode != NVME_CMD_COMPARE || second.opcode != NVME_CMD_WRITE ||
        first->nsid != second.nsid || r1->slba != r2->slba ||
        r1->nlb != r2->nlb) {
        sc = sw = NVME_INVALID_FIELD | NVME_DNR;
    } else if (le16_to_cpu(r1->nlb) > n->fused_acwu) {
        sc = NVME_ATOMIC_WRITE_UNIT_EXCEEDED | NVME_DNR;
        sw = NVME_CMD_ABORT_FAILED_FUSE;
    } else {
        sc = nvme_mark_status(sq, sq->head, first->cid);
        if (!sc) {
            sc = femu_fused_check_cmd(n, first, &ns);
        }
        if (sc) {
            /* a Compare that does not run fails its Write (2.1.3.1) */
            sw = NVME_CMD_ABORT_FAILED_FUSE;
        } else {
            sw = nvme_mark_status(sq, next, second.cid);
            if (!sw) {
                sw = femu_fused_check_cmd(n, &second, &ns2);
            }
            if (!sw) {
                eol = nvme_fused_eol(n, ns, &second, &pages);
                if (eol == FEMU_EOL_WAIT) {
                    *admit_wait = true;
                    return 0;
                }
                if (eol == FEMU_EOL_READ_ONLY) {
                    sw = NVME_WRITE_TO_RO | NVME_DNR;
                }
            }
            /* the Compare stages its data: it takes a slot */
            if (qatomic_fetch_inc(&n->fused_inflight) >= FEMU_FUSED_MAX) {
                qatomic_dec(&n->fused_inflight);
                if (eol == FEMU_EOL_ADMITTED) {
                    ssd_eol_release(ns->ssd, pages);
                }
                return 0;
            }
        }
    }

    /* take both */
    nvme_drop_mark(sq, sq->head);
    nvme_drop_mark(sq, next);
    nvme_inc_sq_head(sq);
    nvme_inc_sq_head(sq);
    c = QTAILQ_FIRST(&sq->req_list);
    QTAILQ_REMOVE(&sq->req_list, c, entry);
    w = QTAILQ_FIRST(&sq->req_list);
    QTAILQ_REMOVE(&sq->req_list, w, entry);
    nvme_req_start(n, c, first, fetched, -1, 0);
    nvme_req_start(n, w, &second, fetched, eol, pages);
    c->ns = nvme_ns(n, le32_to_cpu(first->nsid));
    w->ns = nvme_ns(n, le32_to_cpu(second.nsid));
    w->status = sw;

    if (!sc) {
        /*
         * The Compare runs. A Write that failed its checks keeps its
         * status only if the Compare then succeeds (femu_fused_run()).
         */
        c->status = NVME_SUCCESS;
        sc = femu_fused_stage(n, c, w);
        if (!sc) {
            /* logged once its status is final (femu_fused_account()) */
            w->fused_log = w->status != NVME_SUCCESS;
            c->fused = w;
            if (NS_NOSSD(c->ns)) {
                femu_fused_run(n, c, false);
                femu_fused_account(n, index_poller, w);
                nvme_req_handoff(n, sq, c, index_poller, inline_mode,
                                 did_isr, NULL);
                nvme_req_handoff(n, sq, w, index_poller, inline_mode,
                                 did_isr, NULL);
            } else {
                /* the Write rides on the Compare to the FTL thread */
                nvme_req_handoff(n, sq, c, index_poller, inline_mode,
                                 did_isr, NULL);
            }
            return 2;
        }
        nvme_eol_release(w);
        qatomic_dec(&n->fused_inflight);
        w->status = NVME_CMD_ABORT_FAILED_FUSE;
    }
    c->status = sc;
    femu_fused_log(n, c);
    femu_fused_log(n, w);
    nvme_req_handoff(n, sq, c, index_poller, inline_mode, did_isr, NULL);
    nvme_req_handoff(n, sq, w, index_poller, inline_mode, did_isr, NULL);
    return 2;

alone:
    /* FIRST with no SECOND after it fails alone (NVM 1.2, 2.1.3.1) */
    sc = nvme_mark_status(sq, sq->head, first->cid);
    nvme_drop_mark(sq, sq->head);
    nvme_inc_sq_head(sq);
    c = QTAILQ_FIRST(&sq->req_list);
    QTAILQ_REMOVE(&sq->req_list, c, entry);
    nvme_req_start(n, c, first, fetched, -1, 0);
    c->ns = nvme_ns(n, le32_to_cpu(first->nsid));
    c->fused = NULL;
    c->status = sc ? sc : NVME_CMD_ABORT_MISSING_FUSE | NVME_DNR;
    nvme_req_handoff(n, sq, c, index_poller, inline_mode, did_isr, NULL);
    return 1;
}

/* A stalled inline CQ must not hold the controller's next rate grant. */
static inline bool nvme_inline_blocked(FemuCtrl *n, int index, NvmeSQueue *sq)
{
    NvmeCQueue *cq = n->cq[sq->cqid];

    if (cq && cq->is_active &&
        (nvme_cq_waiting(n, index, sq) || nvme_cq_may_be_full(cq))) {
        femu_rate_withdraw(n, sq->sqid);
        return true;
    }
    return false;
}

/* Take at most @burst commands of one queue; returns how many it took. */
static inline uint8_t *hiops_gpa_hva(const FemuCtrl *n, uint64_t gpa,
                                     uint64_t len)
{
    for (int i = 0; i < n->hiops_nram; i++) {
        const struct HiopsRamEnt *e = &n->hiops_ram[i];

        if (gpa >= e->gpa_base && len <= e->size &&
            gpa - e->gpa_base <= e->size - len) {
            return e->hva_base + (gpa - e->gpa_base);
        }
    }
    return NULL;
}

/*
 * Out-of-line lookup across hiops_ram[0..hiops_nram) when the per-SQ cached
 * RAM section missed (e.g. first I/O on a non-node-0 vNUMA queue, or cross-node
 * PRP). Updates sq->hiops_ram_hint directly so callers keep their local ram0
 * copy purely in registers without taking its address.
 */
static __attribute__((noinline)) uint8_t *
hiops_gpa_hva_miss(const FemuCtrl *n, NvmeSQueue *sq, uint64_t gpa,
                   uint64_t len)
{
    for (int i = 0; i < n->hiops_nram; i++) {
        const struct HiopsRamEnt *e = &n->hiops_ram[i];

        if (gpa >= e->gpa_base && len <= e->size &&
            gpa - e->gpa_base <= e->size - len) {
            sq->hiops_ram_hint = (uint8_t)i;
            return e->hva_base + (gpa - e->gpa_base);
        }
    }
    return NULL;
}

static inline void nvme_prefetch_512_tail(const uint8_t *mb)
{
    __builtin_prefetch(mb + 128, 0, 0);
    __builtin_prefetch(mb + 192, 0, 0);
    __builtin_prefetch(mb + 320, 0, 0);
    __builtin_prefetch(mb + 384, 0, 0);
    __builtin_prefetch(mb + 448, 0, 0);
}

/*
 * Cross-I/O software-pipelined read tile for nvme_nossd_inline_burst().
 * Random 512 B / 4 KiB reads miss L3 on the DRAM backend; decoding up to
 * 16 consecutive reads and issuing NTA source + write-intent destination
 * prefetches across all of them overlaps independent DRAM misses (MLP)
 * before running memcpy. Any write flushes pending reads first so intra-SQ
 * ordering is strictly preserved.
 */
#define NVME_FAST_RD_TILE 4

typedef struct NvmeFastRd {
    uint8_t *h0;
    uint8_t *h1;
    const uint8_t *mb;
    uint32_t len0;
    uint32_t rem;
    uint16_t cid;
    uint16_t next_head;
} NvmeFastRd;

static inline void nvme_fast_rd_flush(NvmeFastRd *tile, uint32_t *nt_p,
                                      NvmeCqe *cqes, uint32_t *cq_tail_p,
                                      uint32_t cq_size, uint8_t *cq_phase_p,
                                      uint32_t sqid_hi)
{
    uint32_t nt = *nt_p;
    uint32_t cq_tail = *cq_tail_p;
    uint8_t cq_phase = *cq_phase_p;

    for (uint32_t k = 0; k < nt; k++) {
        const NvmeFastRd *r = &tile[k];
        NvmeCqe *dst;
        uint32_t dw3;

        if (k + 2 < nt) {
            const NvmeFastRd *p = &tile[k + 2];

            if (p->len0 >= 512) {
                nvme_prefetch_512_tail(p->mb);
            }
        } else if (nt == 2 && k == 0 && tile[1].len0 >= 512) {
            nvme_prefetch_512_tail(tile[1].mb);
        }
        memcpy(r->h0, r->mb, r->len0);
        if (unlikely(r->rem)) {
            memcpy(r->h1, r->mb + r->len0, r->rem);
        }
        dst = &cqes[cq_tail];
        dw3 = (uint32_t)r->cid | ((uint32_t)cpu_to_le16(cq_phase) << 16);
        dst->res64 = 0;
        stl_le_p(&dst->sq_head, (uint32_t)r->next_head | sqid_hi);
        /* Publish payload and dwords 0-2 before flipping the phase tag. */
        smp_wmb();
        qatomic_set((uint32_t *)&dst->cid, dw3);
        if (++cq_tail == cq_size) {
            cq_tail = 0;
            cq_phase = !cq_phase;
        }
    }
    *cq_tail_p = cq_tail;
    *cq_phase_p = cq_phase;
    *nt_p = 0;
}

static inline uint32_t
nvme_nossd_inline_burst(FemuCtrl *n, NvmeSQueue *sq, NvmeCQueue *cq,
                        int index_poller, uint32_t burst)
{
    const NvmeCmd *sqes = (const NvmeCmd *)sq->dma_addr_hva;
    NvmeCqe *cqes = (NvmeCqe *)cq->dma_addr_hva;
    uint32_t sq_head = sq->head;
    uint32_t sq_tail = qatomic_read(&sq->tail);
    uint32_t sq_size = sq->size;
    uint32_t cq_tail = cq->tail;
    uint32_t cq_size = cq->size;
    uint32_t cq_head = nvme_cq_read_head(cq);
    uint8_t cq_phase = cq->phase;
    uint32_t sq_avail, cq_free, limit;
    uint32_t cached_nsid = 0;
    NvmeNamespace *cached_ns = NULL;
    uint64_t cached_nsze = 0;
    uint64_t cached_be_off = 0;
    uint8_t cached_shift = 0;
    bool cached_rd_ok = false;
    uint64_t page_mask = n->page_size - 1;
    uint64_t mbe_size = (uint64_t)n->mbe->size;
    uint8_t *mbe_base = (uint8_t *)n->mbe->logical_space;
    const struct HiopsRamEnt ram0 =
        n->hiops_ram[sq->hiops_ram_hint < n->hiops_nram ?
                     sq->hiops_ram_hint : 0];
    uint64_t mdts_max = n->mdts_max_bytes;
    uint64_t rd_cmds = 0, rd_bytes = 0;
    uint64_t wr_cmds = 0, wr_bytes = 0;
    uint32_t done = 0;
    uint32_t sqid_hi = (uint32_t)sq->sqid << 16;
    NvmeFastRd tile[NVME_FAST_RD_TILE];
    uint32_t nt = 0;

    if (cq->db_addr || cq->db_addr_hva) {
        qatomic_set(&cq->head, cq_head);
    }
    sq_avail = sq_tail >= sq_head ? sq_tail - sq_head :
               sq_size - sq_head + sq_tail;
    cq_free = cq_head > cq_tail ? cq_head - cq_tail - 1 :
              cq_size - 1 - cq_tail + cq_head;
    limit = MIN(burst, MIN(sq_avail, cq_free));
    if (!limit) {
        return 0;
    }

    for (uint32_t i = 0; i < limit; i++) {
        const NvmeCmd *cmd = &sqes[sq_head];
        const NvmeRwCmd *rw = (const NvmeRwCmd *)cmd;
        uint32_t next_head = sq_head + 1 == sq_size ? 0 : sq_head + 1;
        uint32_t pf_head = likely(sq_size > 3) ?
                           (sq_head + 3 >= sq_size ?
                            sq_head + 3 - sq_size : sq_head + 3) : next_head;
        bool is_write = (cmd->opcode == NVME_CMD_WRITE);
        uint32_t nsid, nlb, data_size, dw3;
        uint64_t slba, data_offset, prp1, prp2, off1, len0, rem;
        uint8_t *h0, *h1, *mb;
        NvmeCqe *dst;

        __builtin_prefetch(&sqes[pf_head], 0, 3);
        if ((cmd->opcode != NVME_CMD_READ && !is_write) ||
            cmd->psdt || cmd->fuse) {
            break;
        }
        nsid = le32_to_cpu(cmd->nsid);
        if (unlikely(nsid != cached_nsid)) {
            NvmeNamespace *ns = nvme_ns(n, nsid);
            uint8_t lba_idx;

            if (!ns || !NS_NOSSD(ns) || ns->id_ns.nsze == 0 ||
                unlikely(qatomic_read(&ns->san_busy))) {
                break;
            }
            lba_idx = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
            if (ns->id_ns.lbaf[lba_idx].ms) {
                break;
            }
            cached_nsid = nsid;
            cached_ns = ns;
            cached_shift = ns->id_ns.lbaf[lba_idx].lbads;
            cached_nsze = le64_to_cpu(ns->id_ns.nsze);
            cached_be_off = ns->backend_offset;
            cached_rd_ok = !qatomic_read(&ns->lsi_nr_unc) &&
                           !NVME_ERR_REC_DULBE(ns->err_rec);
        }
        if (is_write) {
            if (unlikely(le16_to_cpu(rw->control) >> 4)) {
                break;
            }
        } else if (unlikely(!cached_rd_ok)) {
            break;
        }
        nlb = le16_to_cpu(rw->nlb) + 1;
        slba = le64_to_cpu(rw->slba);
        data_size = nlb << cached_shift;
        if (unlikely(slba > cached_nsze || nlb > cached_nsze - slba ||
                     data_size > mdts_max)) {
            break;
        }
        data_offset = cached_be_off + (slba << cached_shift);
        if (unlikely(data_offset > mbe_size ||
                     data_size > mbe_size - data_offset)) {
            break;
        }
        prp1 = le64_to_cpu(cmd->dptr.prp1);
        prp2 = le64_to_cpu(cmd->dptr.prp2);
        off1 = prp1 & page_mask;
        len0 = MIN((uint64_t)data_size, n->page_size - off1);
        rem = data_size - len0;
        if (unlikely(!prp1 || (prp1 & 0x3) || rem > n->page_size ||
                     (rem && (!prp2 || (prp2 & page_mask))))) {
            break;
        }
        if (likely(prp1 >= ram0.gpa_base && len0 <= ram0.size &&
                   prp1 - ram0.gpa_base <= ram0.size - len0)) {
            h0 = ram0.hva_base + (prp1 - ram0.gpa_base);
        } else {
            h0 = hiops_gpa_hva_miss(n, sq, prp1, len0);
        }
        if (!rem) {
            h1 = (uint8_t *)1;
        } else if (likely(prp2 >= ram0.gpa_base && rem <= ram0.size &&
                          prp2 - ram0.gpa_base <= ram0.size - rem)) {
            h1 = ram0.hva_base + (prp2 - ram0.gpa_base);
        } else {
            h1 = hiops_gpa_hva_miss(n, sq, prp2, rem);
        }
        if (unlikely(!h0 || !h1)) {
            break;
        }

        mb = mbe_base + data_offset;
        sq_head = next_head;
        done++;
        if (is_write) {
            if (nt) {
                nvme_fast_rd_flush(tile, &nt, cqes, &cq_tail, cq_size,
                                   &cq_phase, sqid_hi);
            }
            backend_mark_dirty(n->mbe, data_offset, data_size);
            memcpy(mb, h0, len0);
            if (rem) {
                memcpy(mb + len0, h1, rem);
            }
            nvme_mark_written(cached_ns, slba, nlb);
            wr_cmds++;
            wr_bytes += data_size;
            dst = &cqes[cq_tail];
            dw3 = (uint32_t)cmd->cid |
                  ((uint32_t)cpu_to_le16(cq_phase) << 16);
            dst->res64 = 0;
            stl_le_p(&dst->sq_head, (uint32_t)sq_head | sqid_hi);
            /* Publish payload and dwords 0-2 before flipping the phase tag. */
            smp_wmb();
            qatomic_set((uint32_t *)&dst->cid, dw3);
            if (++cq_tail == cq_size) {
                cq_tail = 0;
                cq_phase = !cq_phase;
            }
        } else if (len0 <= 512) {
            __builtin_prefetch(mb, 0, 0);
            if (len0 > 64) {
                __builtin_prefetch(mb + 64, 0, 0);
            }
            if (len0 > 256) {
                __builtin_prefetch(mb + 256, 0, 0);
            }
            if (nt >= 2 && tile[nt - 2].len0 >= 512) {
                nvme_prefetch_512_tail(tile[nt - 2].mb);
            }
            __builtin_prefetch(h0, 1, 3);
            tile[nt++] = (NvmeFastRd) {
                .h0 = h0, .h1 = h1, .mb = mb,
                .len0 = (uint32_t)len0, .rem = (uint32_t)rem,
                .cid = cmd->cid, .next_head = (uint16_t)sq_head,
            };
            rd_cmds++;
            rd_bytes += data_size;
            if (nt == NVME_FAST_RD_TILE) {
                nvme_fast_rd_flush(tile, &nt, cqes, &cq_tail, cq_size,
                                   &cq_phase, sqid_hi);
            }
        } else {
            if (nt) {
                nvme_fast_rd_flush(tile, &nt, cqes, &cq_tail, cq_size,
                                   &cq_phase, sqid_hi);
            }
            memcpy(h0, mb, len0);
            if (rem) {
                memcpy(h1, mb + len0, rem);
            }
            rd_cmds++;
            rd_bytes += data_size;
            dst = &cqes[cq_tail];
            dw3 = (uint32_t)cmd->cid |
                  ((uint32_t)cpu_to_le16(cq_phase) << 16);
            dst->res64 = 0;
            stl_le_p(&dst->sq_head, (uint32_t)sq_head | sqid_hi);
            /* Publish payload and dwords 0-2 before flipping the phase tag. */
            smp_wmb();
            qatomic_set((uint32_t *)&dst->cid, dw3);
            if (++cq_tail == cq_size) {
                cq_tail = 0;
                cq_phase = !cq_phase;
            }
        }
    }
    if (nt) {
        nvme_fast_rd_flush(tile, &nt, cqes, &cq_tail, cq_size, &cq_phase,
                           sqid_hi);
    }

    if (done) {
        FemuPollerCtr *ctr = &n->poller_ctr[index_poller];

        sq->head = sq_head;
        qatomic_set(&cq->tail, cq_tail);
        cq->phase = cq_phase;
        ctr->nr_tt_ios += done;
        ctr->nr_host_rd_cmds += rd_cmds;
        ctr->nr_host_rd_bytes += rd_bytes;
        ctr->nr_host_wr_cmds += wr_cmds;
        ctr->nr_host_wr_bytes += wr_bytes;
    }
    return done;
}

#define NVME_BB_DOM_MAX 16
#define NVME_BB_DOM_BURST 32

typedef struct NvmeBbDomBatch {
    uint32_t mask;
    uint8_t cnt[NVME_BB_DOM_MAX];
    void *reqs[NVME_BB_DOM_MAX][NVME_BB_DOM_BURST];
} NvmeBbDomBatch;

typedef struct NvmeBbRd {
    NvmeRequest *req;
    struct rte_ring *ring;
    uint8_t *h0;
    uint8_t *h1;
    const uint8_t *mb;
    uint32_t len0;
    uint32_t rem;
    unsigned slot;
    bool is_domain;
} NvmeBbRd;

static inline void nvme_bb_dom_flush_slot(FemuCtrl *n, NvmeBbDomBatch *db,
                                          unsigned slot, int index_poller)
{
    unsigned cnt = db->cnt[slot];
    unsigned done;

    if (!cnt) {
        return;
    }
    done = femu_ring_enqueue(n->to_ftl_w[slot], db->reqs[slot], cnt);
    if (unlikely(done < cnt)) {
        for (unsigned i = done; i < cnt; i++) {
            nvme_handoff_failed(n, db->reqs[slot][i], index_poller);
        }
    }
    if (done && n->use_ftl_thread) {
        femu_wake_ftl_slot(n, slot, false);
    }
    db->cnt[slot] = 0;
    db->mask &= ~(1U << slot);
}

static inline void nvme_bb_dom_push(FemuCtrl *n, NvmeBbDomBatch *db,
                                    NvmeFtlBatch *fb, struct rte_ring *ring,
                                    unsigned slot, bool is_domain,
                                    NvmeRequest *req, int index_poller)
{
    if (likely(is_domain && slot < NVME_BB_DOM_MAX)) {
        uint8_t c;

        if (nvme_ftl_inline(n, req, index_poller)) {
            return;
        }
        c = db->cnt[slot];

        db->reqs[slot][c++] = req;
        db->cnt[slot] = c;
        db->mask |= 1U << slot;
        if (c == NVME_BB_DOM_BURST) {
            nvme_bb_dom_flush_slot(n, db, slot, index_poller);
        }
        return;
    }
    nvme_ftl_batch_push(n, fb, ring, slot, is_domain, req, index_poller);
}

static inline void nvme_bb_rd_flush(FemuCtrl *n, NvmeBbRd *tile,
                                    uint32_t *nt_p, NvmeBbDomBatch *db,
                                    NvmeFtlBatch *fb, int index_poller)
{
    uint32_t nt = *nt_p;

    for (uint32_t k = 0; k < nt; k++) {
        const NvmeBbRd *r = &tile[k];

        if (k + 2 < nt) {
            const NvmeBbRd *p = &tile[k + 2];

            if (p->len0 >= 512) {
                nvme_prefetch_512_tail(p->mb);
            }
        } else if (nt == 2 && k == 0 && tile[1].len0 >= 512) {
            nvme_prefetch_512_tail(tile[1].mb);
        }
        memcpy(r->h0, r->mb, r->len0);
        if (unlikely(r->rem)) {
            memcpy(r->h1, r->mb + r->len0, r->rem);
        }
        nvme_bb_dom_push(n, db, fb, r->ring, r->slot, r->is_domain,
                         r->req, index_poller);
    }
    *nt_p = 0;
}

static __attribute__((noinline)) uint32_t
nvme_bbssd_submit_burst(FemuCtrl *n, NvmeSQueue *sq, int index_poller,
                        uint32_t burst, int64_t sweep_now)
{
    const NvmeCmd *sqes = (const NvmeCmd *)sq->dma_addr_hva;
    uint32_t sq_head = sq->head;
    uint32_t sq_tail = qatomic_read(&sq->tail);
    uint32_t sq_size = sq->size;
    uint32_t sq_avail = sq_tail >= sq_head ? sq_tail - sq_head :
                        sq_size - sq_head + sq_tail;
    uint32_t limit = MIN(burst, sq_avail);
    uint32_t cached_nsid = 0;
    NvmeNamespace *cached_ns = NULL;
    uint64_t cached_nsze = 0;
    uint64_t cached_be_off = 0;
    uint8_t cached_shift = 0;
    bool cached_rd_ok = false;
    struct rte_ring *cached_ring = NULL;
    unsigned cached_slot = 0;
    bool cached_is_domain = false;
    uint64_t page_mask = n->page_size - 1;
    uint64_t mbe_size = (uint64_t)n->mbe->size;
    uint8_t *mbe_base = (uint8_t *)n->mbe->logical_space;
    const struct HiopsRamEnt ram0 =
        n->hiops_ram[sq->hiops_ram_hint < n->hiops_nram ?
                     sq->hiops_ram_hint : 0];
    uint64_t mdts_max = n->mdts_max_bytes;
    uint64_t rd_cmds = 0, rd_bytes = 0;
    uint64_t wr_cmds = 0, wr_bytes = 0;
    uint32_t done = 0;
    NvmeFtlBatch fb;
    NvmeBbDomBatch db;
    NvmeBbRd tile[NVME_FAST_RD_TILE];
    uint32_t nt = 0;

    if (!limit) {
        return 0;
    }
    fb.count = 0;
    db.mask = 0;
    memset(db.cnt, 0, sizeof(db.cnt));

    for (uint32_t i = 0; i < limit; i++) {
        NvmeRequest *req = QTAILQ_FIRST(&sq->req_list);
        const NvmeCmd *cmd;
        const NvmeRwCmd *rw;
        uint32_t next_head, pf_head;
        bool is_write;
        uint32_t nsid, nlb, data_size;
        uint16_t ctrl;
        uint64_t slba, data_offset, prp1, prp2, off1, len0, rem;
        uint8_t *h0, *h1, *mb;

        if (unlikely(!req)) {
            break;
        }
        cmd = &sqes[sq_head];
        rw = (const NvmeRwCmd *)cmd;
        next_head = sq_head + 1 == sq_size ? 0 : sq_head + 1;
        pf_head = likely(sq_size > 3) ?
                  (sq_head + 3 >= sq_size ?
                   sq_head + 3 - sq_size : sq_head + 3) : next_head;
        __builtin_prefetch(&sqes[pf_head], 0, 3);
        if (QTAILQ_NEXT(req, entry)) {
            __builtin_prefetch(QTAILQ_NEXT(req, entry), 1, 3);
        }

        is_write = (cmd->opcode == NVME_CMD_WRITE);
        if ((cmd->opcode != NVME_CMD_READ && !is_write) ||
            cmd->psdt || cmd->fuse) {
            break;
        }
        nsid = le32_to_cpu(cmd->nsid);
        if (nsid != cached_nsid) {
            NvmeNamespace *ns = nvme_ns(n, nsid);
            uint8_t lba_idx;

            if (!ns || !NS_BBSSD(ns) || ns->id_ns.nsze == 0 ||
                unlikely(qatomic_read(&ns->san_busy))) {
                break;
            }
            lba_idx = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
            if (ns->id_ns.lbaf[lba_idx].ms) {
                break;
            }
            cached_nsid = nsid;
            cached_ns = ns;
            cached_shift = ns->id_ns.lbaf[lba_idx].lbads;
            cached_nsze = le64_to_cpu(ns->id_ns.nsze);
            cached_be_off = ns->backend_offset;
            cached_rd_ok = !qatomic_read(&ns->lsi_nr_unc) &&
                           !NVME_ERR_REC_DULBE(ns->err_rec);
            if (n->n_ftl_workers > 1 && n->to_ftl_w) {
                cached_slot = ns->id ? ((ns->id - 1) % n->n_ftl_workers) : 0;
                cached_ring = n->to_ftl_w[cached_slot];
                cached_is_domain = true;
            } else {
                cached_slot = 0;
                cached_ring = n->to_ftl[index_poller];
                cached_is_domain = false;
            }
        }
        ctrl = le16_to_cpu(rw->control);
        if (is_write) {
            if (unlikely(ctrl >> 4)) {
                break;
            }
        } else if (unlikely(!cached_rd_ok)) {
            break;
        }
        nlb = le16_to_cpu(rw->nlb) + 1;
        slba = le64_to_cpu(rw->slba);
        data_size = nlb << cached_shift;
        if (unlikely(slba > cached_nsze || nlb > cached_nsze - slba ||
                     data_size > mdts_max)) {
            break;
        }
        data_offset = cached_be_off + (slba << cached_shift);
        if (unlikely(data_offset > mbe_size ||
                     data_size > mbe_size - data_offset)) {
            break;
        }
        prp1 = le64_to_cpu(cmd->dptr.prp1);
        prp2 = le64_to_cpu(cmd->dptr.prp2);
        off1 = prp1 & page_mask;
        len0 = MIN((uint64_t)data_size, n->page_size - off1);
        rem = data_size - len0;
        if (unlikely(!prp1 || (prp1 & 0x3) || rem > n->page_size ||
                     (rem && (!prp2 || (prp2 & page_mask))))) {
            break;
        }
        if (likely(prp1 >= ram0.gpa_base && len0 <= ram0.size &&
                   prp1 - ram0.gpa_base <= ram0.size - len0)) {
            h0 = ram0.hva_base + (prp1 - ram0.gpa_base);
        } else {
            h0 = hiops_gpa_hva_miss(n, sq, prp1, len0);
        }
        if (!rem) {
            h1 = (uint8_t *)1;
        } else if (likely(prp2 >= ram0.gpa_base && rem <= ram0.size &&
                          prp2 - ram0.gpa_base <= ram0.size - rem)) {
            h1 = ram0.hva_base + (prp2 - ram0.gpa_base);
        } else {
            h1 = hiops_gpa_hva_miss(n, sq, prp2, rem);
        }
        if (unlikely(!h0 || !h1)) {
            break;
        }
        if (unlikely(cached_ns->nr_ssd_shards > 1)) {
            uint64_t off0 = slba << cached_shift;
            uint64_t st0 = off0 >> cached_ns->shard_stripe_shift;
            uint64_t st1 = (off0 + data_size - 1ULL) >>
                           cached_ns->shard_stripe_shift;

            if (unlikely(st0 != st1)) {
                break;
            }
            cached_slot = (unsigned)(st0 & (cached_ns->nr_ssd_shards - 1U));
            cached_ring = n->to_ftl_w[cached_slot];
            cached_is_domain = true;
            req->ftl_shard = (uint16_t)cached_slot;
            req->ftl_multi_shard = false;
        }

        QTAILQ_REMOVE(&sq->req_list, req, entry);
        sq_head = next_head;
        done++;

        req->ns = cached_ns;
        req->slba = slba;
        req->stime = sweep_now;
        req->expire_time = sweep_now;
        req->reqlat = 0;
        req->cqe.res64 = 0;
        req->cqe.cid = cmd->cid;
        req->nlb = nlb;
        req->status = NVME_SUCCESS;
        req->is_write = is_write;
        req->ctrl = ctrl;
        req->poller_idx = (uint16_t)index_poller;
        req->cmd_opcode = cmd->opcode;
        req->wz_deac = false;
        req->cancel = false;
        req->t_submit = sweep_now;
        req->xfer_bytes = 0;
        req->cmd.opcode = cmd->opcode;
        req->cmd.cid = cmd->cid;
        req->cmd.cdw12 = cmd->cdw12;
        req->cmd.cdw13 = cmd->cdw13;

        mb = mbe_base + data_offset;
        if (is_write) {
            if (nt) {
                nvme_bb_rd_flush(n, tile, &nt, &db, &fb, index_poller);
            }
            backend_mark_dirty(n->mbe, data_offset, data_size);
            memcpy(mb, h0, len0);
            if (rem) {
                memcpy(mb + len0, h1, rem);
            }
            nvme_mark_written(cached_ns, slba, nlb);
            wr_cmds++;
            wr_bytes += data_size;
            nvme_bb_dom_push(n, &db, &fb, cached_ring, cached_slot,
                             cached_is_domain, req, index_poller);
        } else if (len0 <= 512) {
            __builtin_prefetch(mb, 0, 0);
            if (len0 > 64) {
                __builtin_prefetch(mb + 64, 0, 0);
            }
            if (len0 > 256) {
                __builtin_prefetch(mb + 256, 0, 0);
            }
            if (nt >= 2 && tile[nt - 2].len0 >= 512) {
                nvme_prefetch_512_tail(tile[nt - 2].mb);
            }
            __builtin_prefetch(h0, 1, 3);
            tile[nt++] = (NvmeBbRd) {
                .req = req, .ring = cached_ring,
                .h0 = h0, .h1 = h1, .mb = mb,
                .len0 = (uint32_t)len0, .rem = (uint32_t)rem,
                .slot = cached_slot, .is_domain = cached_is_domain,
            };
            rd_cmds++;
            rd_bytes += data_size;
            if (nt == NVME_FAST_RD_TILE) {
                nvme_bb_rd_flush(n, tile, &nt, &db, &fb, index_poller);
            }
        } else {
            if (nt) {
                nvme_bb_rd_flush(n, tile, &nt, &db, &fb, index_poller);
            }
            memcpy(h0, mb, len0);
            if (rem) {
                memcpy(h1, mb + len0, rem);
            }
            rd_cmds++;
            rd_bytes += data_size;
            nvme_bb_dom_push(n, &db, &fb, cached_ring, cached_slot,
                             cached_is_domain, req, index_poller);
        }
    }
    if (nt) {
        nvme_bb_rd_flush(n, tile, &nt, &db, &fb, index_poller);
    }
    while (db.mask) {
        unsigned slot = ctz32(db.mask);

        nvme_bb_dom_flush_slot(n, &db, slot, index_poller);
    }
    nvme_ftl_batch_flush(n, &fb, index_poller);

    if (done) {
        FemuPollerCtr *ctr = &n->poller_ctr[index_poller];

        sq->head = sq_head;
        if (rd_cmds) {
            qatomic_set(&ctr->nr_host_rd_cmds,
                        ctr->nr_host_rd_cmds + rd_cmds);
            qatomic_set(&ctr->nr_host_rd_bytes,
                        ctr->nr_host_rd_bytes + rd_bytes);
        }
        if (wr_cmds) {
            nvme_note_user_write(n);
            qatomic_set(&ctr->nr_host_wr_cmds,
                        ctr->nr_host_wr_cmds + wr_cmds);
            qatomic_set(&ctr->nr_host_wr_bytes,
                        ctr->nr_host_wr_bytes + wr_bytes);
        }
    }
    return done;
}

static __attribute__((noinline)) uint32_t
nvme_process_sq_io_general(FemuCtrl *n, NvmeSQueue *sq, int index_poller,
                           uint32_t burst, uint32_t taken, uint32_t left,
                           bool inline_mode, bool skip_clock,
                           bool batch_clock, int64_t sweep_now,
                           bool *did_isr, bool *admit_wait)
{
    uint16_t status;
    hwaddr addr;
    NvmeCmd cmd;
    NvmeRequest *req;
    bool aborted;
    uint32_t mark;
    int eol = -1;
    uint32_t eol_pages = 0;
    int64_t fetched = 0;
    NvmeFtlBatch ftl_batch;

    ftl_batch.count = 0;

    /*
     * One request per ring slot, handed to the FTL and only returned on
     * completion, so a guest that keeps submitting without waiting empties the
     * free list. Leave the rest of the burst unconsumed for the next sweep
     * rather than taking a request that is not there.
     */
    while (!nvme_sq_empty(sq) && !QTAILQ_EMPTY(&sq->req_list) &&
           taken < burst) {
        /*
         * Inline mode completes into the CQ within this same sweep, so unlike
         * the FTL path (which is latency-throttled and drip-feeds completions
         * across many sweeps) it can drain a whole SQ burst at once. Stop if the
         * paired CQ has no free slot, leaving the SQE unconsumed (head not yet
         * advanced, command not yet executed) to retry next sweep; otherwise a
         * deep SQ feeding a smaller, slowly-drained CQ would overwrite CQEs the
         * guest has not read and flip the phase tag early.
         */
        if (inline_mode && nvme_inline_blocked(n, index_poller, sq)) {
            break;
        }
        if (unlikely(n->rate) && femu_rate_waiting(n, sq)) {
            *admit_wait = true;
            break;
        }
        if (sq->phys_contig) {
            const NvmeCmd *slot =
                &((const NvmeCmd *)sq->dma_addr_hva)[sq->head];
            uint32_t nh = nvme_ring_next(sq->head, sq->size);

            __builtin_prefetch(&((NvmeCmd *)sq->dma_addr_hva)[nh], 0, 3);
            addr = sq->dma_addr + sq->head * n->sqe_size;
            nvme_copy_cmd(&cmd, (void *)slot);
        } else {
            addr = nvme_discontig(sq->prp_list, sq->head, n->page_size,
                                  n->sqe_size);
            nvme_addr_read(n, addr, (void *)&cmd, sizeof(cmd));
        }
        /* the SQ fetch: the start of the latency a host sees */
        fetched = skip_clock ? 0 :
                  (batch_clock ? sweep_now : femu_io_now(n));
        if (unlikely(n->fused_cw) && cmd.fuse == FEMU_FUSE_FIRST) {
            uint32_t got;

            femu_rate_withdraw(n, sq->sqid);
            got = nvme_fused_take(n, sq, &cmd, index_poller, fetched,
                                  inline_mode, did_isr, admit_wait);

            if (!got) {
                break;
            }
            /* a pair is one unit of the Arbitration Burst */
            taken++;
            continue;
        }
        /*
         * A write that finds no room in the end-of-life reserve stays in the
         * queue, untouched, until the FTL gives credits back.
         */
        if (unlikely(n->eol_admit)) {
            eol = nvme_eol_peek(n, sq, &cmd, &eol_pages);
            if (eol == FEMU_EOL_WAIT) {
                femu_rate_withdraw(n, sq->sqid);
                *admit_wait = true;
                break;
            }
        }
        if (unlikely(n->rate)) {
            if (eol == FEMU_EOL_READ_ONLY ||
                nvme_mark_status(sq, sq->head, cmd.cid)) {
                femu_rate_withdraw(n, sq->sqid);
            } else if (!femu_rate_admit(n, sq, &cmd, fetched)) {
                /* Leave the SQE untouched and return any media reserve. */
                if (eol == FEMU_EOL_ADMITTED) {
                    NvmeNamespace *ns = nvme_ns(n, le32_to_cpu(cmd.nsid));

                    ssd_eol_release(ns->ssd, eol_pages);
                }
                *admit_wait = true;
                break;
            }
        }
        mark = sq->nr_aborts ? nvme_take_mark(sq, cmd.cid) : 0;
        aborted = mark != 0;
        nvme_inc_sq_head(sq);
        taken++;

        req = QTAILQ_FIRST(&sq->req_list);
        QTAILQ_REMOVE(&sq->req_list, req, entry);
        nvme_req_start(n, req, &cmd, fetched, eol, eol_pages);
        eol = -1;
        if (n->power_loss && !aborted) {
            req->ns = nvme_ns(n, le32_to_cpu(cmd.nsid));
        }
        if (aborted) {
            /*
             * An Abort found it queued, or a Sanitize Namespace of its
             * namespace started with it queued: it completes without running.
             */
            status = mark == NVME_SANNS_MARKED ?
                     NVME_SANITIZE_NS_IN_PROGRESS : NVME_CMD_ABORT_REQ;
        } else {
            if (unlikely(n->fw_enabled || n->pcie_enabled)) {
                nvme_submit_resources_book(n, req, &cmd);
            }
            if (n->power_loss && req->ns) {
                status = NVME_SUCCESS;
            } else {
                if (nvme_ns_shared(n)) {
                    qemu_mutex_lock(&n->subsys->ns_lock);
                }
                status = nvme_io_cmd(n, &cmd, req);
                if (nvme_ns_shared(n)) {
                    qemu_mutex_unlock(&n->subsys->ns_lock);
                }
            }
        }
        req->status = status;
        /* a Cancel completes without the FTL (femu-cancel.c) */
        if (unlikely(req->cmd_opcode == NVME_CMD_CANCEL) && n->cancel) {
            femu_cancel_fetched(n, req);
            continue;
        }

        if (!n->power_loss) {
            nvme_account_host_io(n, index_poller, req);
        }

        /*
         * A write's data crosses the host link before the media can program
         * it, so with the link model on it books the transfer now and the
         * FTL starts at its end, where nvme_link_write_first() allows it.
         * Only a command that passed its checks moves data.
         */
        if (unlikely(n->pcie_enabled) && n->pcie_write_first &&
            status == NVME_SUCCESS && nvme_link_write_first(n, req)) {
            FemuReqTiming *rt = nvme_req_timing(req);
            int64_t shift = nvme_link_book(n, true, nvme_payload_bytes(req),
                                           req->stime) - req->stime;

            req->stime += shift;
            req->expire_time += shift;
            req->link_early = true;
            if (rt) {
                rt->ingress_done_ns = req->stime;
                rt->media_ready_ns = req->stime;
                rt->booked_mask |= FEMU_TIM_BOOKED_PAYLOAD_IN;
            }
        }

        /*
         * Bound large transfers without splitting a command or rereading
         * an SQE. The handoff may immediately recycle the request.
         */
        if (unlikely(left && !n->power_loss)) {
            uint64_t bytes = nvme_media_payload(req);

            if (bytes >= left) {
                burst = taken;
            } else {
                left -= bytes;
            }
        }
        nvme_req_handoff(n, sq, req, index_poller, inline_mode, did_isr,
                         &ftl_batch);
    }
    nvme_ftl_batch_flush(n, &ftl_batch, index_poller);
    return taken;
}

static uint32_t nvme_process_sq_io(NvmeSQueue *sq, int index_poller,
                                   uint32_t burst, bool *admit_wait)
{
    FemuCtrl *n = sq->ctrl;
    uint32_t left = qatomic_read(&n->grant_bytes);
    uint32_t taken = 0;
    /*
     * Inline completion fast path (NoSSD only). NoSSD has a no-op timing model
     * (expire_time == stime), so bouncing each request through the to_ftl ring
     * + per-poller pqueue + nvme_process_cq_cpl is pure overhead and the
     * dominant serialization point. When enabled, complete each request
     * directly in this sweep and batch one interrupt at the end. Only ever
     * true for NoSSD; every other mode keeps the FTL-thread completion path
     * untouched. A namespace of another mode on a NoSSD controller is
     * checked per request below and takes the FTL path.
     */
    bool skip_clock = n->fast_skip_clock_cfg && !n->replay_clock;
    bool batch_clock = !skip_clock && n->fast_batch_clock_cfg &&
                       !n->replay_clock;
    bool fast_inline = n->fast_nossd_cfg && !n->replay_clock &&
                       !n->print_log && !qatomic_read(&n->iotrace_on) &&
                       !qatomic_read(&n->test_copy_hold) &&
                       !unlikely(nvme_sanitize_busy(n)) &&
                       !sq->nr_aborts && !left;
    int64_t sweep_now = batch_clock ? femu_io_now(n) : 0;
    bool did_isr = false;
    bool inline_mode;

    if (likely(fast_inline) && sq->phys_contig &&
        !nvme_cq_waiting(n, index_poller, sq)) {
        NvmeCQueue *cq = n->cq[sq->cqid];

        if (likely(cq && cq->is_active && cq->phys_contig &&
                   cq->dma_addr_hva &&
                   (n->nr_pollers == 1 ||
                    (QTAILQ_FIRST(&cq->sq_list) == sq &&
                     !QTAILQ_NEXT(sq, entry))))) {
            uint32_t fast_taken = nvme_nossd_inline_burst(n, sq, cq,
                                                          index_poller, burst);

            if (fast_taken) {
                taken = fast_taken;
                did_isr = true;
                if (unlikely(n->features.int_coalescing) &&
                    cq->cqid && cq->irq_enabled) {
                    NvmeIcVector *v = &n->features.ic_vec[cq->vector];

                    qemu_spin_lock(&v->lock);
                    if (!v->pending) {
                        qatomic_set(&v->first_ns, femu_dev_now(n));
                    }
                    v->pending += fast_taken;
                    qatomic_set(&v->cq, cq);
                    qemu_spin_unlock(&v->lock);
                }
            }
        }
    } else if (n->fast_bbssd_cfg && batch_clock && !n->print_log &&
               !qatomic_read(&n->iotrace_on) &&
               !qatomic_read(&n->test_copy_hold) &&
               !unlikely(nvme_sanitize_busy(n)) &&
               !sq->nr_aborts && !left && sq->phys_contig) {
        taken = nvme_bbssd_submit_burst(n, sq, index_poller, burst, sweep_now);
    }

    inline_mode = NOSSD(n) && n->hiops_inline;
    if (unlikely(taken < burst && !nvme_sq_empty(sq) &&
                 !QTAILQ_EMPTY(&sq->req_list))) {
        taken = nvme_process_sq_io_general(n, sq, index_poller, burst, taken,
                                           left, inline_mode, skip_clock,
                                           batch_clock, sweep_now, &did_isr,
                                           admit_wait);
    }

    /*
     * Inline mode batches the interrupt: one fire per sweep for this SQ's CQ,
     * plus the CQ head/eventidx publish so the guest suppresses its CQ-head
     * doorbell MMIO (see nvme_update_cq_eventidx). The FTL-ring path fires its
     * interrupt from nvme_process_cq_cpl instead.
     */
    if (inline_mode && did_isr) {
        NvmeCQueue *cq = n->cq[sq->cqid];

        if (cq && cq->is_active) {
            nvme_update_cq_eventidx(cq);
            nvme_cq_notify(n, cq);
        }
    }

    nvme_update_sq_eventidx(sq);
    return taken;
}

static void nvme_post_cqe(NvmeCQueue *cq, NvmeRequest *req)
{
    FemuCtrl *n = cq->ctrl;
    NvmeSQueue *sq = req->sq;
    NvmeCqe *cqe = &req->cqe;
    uint8_t phase = cq->phase;

    if (n->print_log) {
        femu_debug("%s,req,lba:%lu,lat:%lu\n", n->devname, req->slba, req->reqlat);
    }
    if (unlikely(n->reservations) && req->ns && nvme_resv_ns(n, req->ns) &&
        req->status == NVME_SUCCESS && !nvme_resv_opcode(req->cmd_opcode) &&
        req->resv_gen != qatomic_read(&req->ns->resv->preempt_gen) &&
        nvme_resv_cmd_check(n, req->ns, req->cmd_opcode) ==
        NVME_NS_RESV_CONFLICT) {
        req->status = NVME_CMD_ABORT_REQ;
    }
    trace_femu_cqe(cq->cqid, req->cqe.cid, req->cmd_opcode, req->slba,
                   req->nlb, req->status, req->reqlat);
    cqe->status = cpu_to_le16((req->status << 1) | phase);
    cqe->sq_id = cpu_to_le16(sq->sqid);
    cqe->sq_head = cpu_to_le16(sq->head);

    /*
     * An Execute keeps its program and range set in use until it completes.
     * The completion is written with the CSD lock held and the use released
     * under it, so an admin command sees either both or neither.
     */
    /*
     * One time for the CQE write, taken before any bookkeeping: the trace,
     * the OCP latency monitor and the stage histograms all count to it, so
     * none of them counts the work of another.
     */
    if (unlikely(req->csd_use)) {
        femu_csd_post_cqe(n, cq, req);
    } else {
        nvme_write_cqe(n, cq, cqe);
        femu_note_cqe_time(n, req);
    }
    nvme_inc_cq_tail(cq);
    /* wb-fail: the host now has the error, so report=once is spent */
    if (unlikely(req->wbf_tok)) {
        femu_wbf_posted(n, req);
    }
    if (unlikely(qatomic_read(&n->iotrace_on)) && cq->cqid) {
        femu_iotrace_note(n, req, req->t_cqe);
    }
    if (unlikely(req->cmd_opcode == NVME_CMD_ZONE_MGMT_SEND) && cq->cqid &&
        req->ns && req->ns->csi == NVME_CSI_ZONED) {
        const NvmeCmd *cmd = &req->cmd;
        uint32_t dw13 = le32_to_cpu(cmd->cdw13);

        trace_femu_zms_cqe(sq->sqid, le16_to_cpu(cqe->cid),
                           le32_to_cpu(cmd->nsid), ldq_le_p(&cmd->cdw10),
                           dw13 & 0xff, !!(dw13 & 0x100), req->status);
    }
    /* OCP latency monitor: SQ fetch to CQE write, I/O queues only */
    if (unlikely(n->ocp) && cq->cqid) {
        femu_ocp_lat_note(n, req, req->t_cqe);
    }
    /*
     * OCP event injection: a pending event counts the NVM Read commands
     * that complete, with any status (ERRIEDP-4).
     */
    if (unlikely(qatomic_read(&n->ocp_inj_reads)) &&
        req->cmd_opcode == NVME_CMD_READ && req->ns &&
        (req->ns->csi == NVME_CSI_NVM || req->ns->csi == NVME_CSI_ZONED)) {
        nvme_ocp_inj_read_done(n);
    }

    /*
     * Nothing to count with coalescing off, on the admin queue, or on a
     * queue that never interrupts.
     */
    if (cq->cqid && cq->irq_enabled && n->features.int_coalescing) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        qemu_spin_lock(&v->lock);
        if (!v->pending) {
            qatomic_set(&v->first_ns, femu_dev_now(n));
        }
        v->pending++;
        /* the spec recommends no coalescing for a completion with an error */
        if (req->status) {
            v->urgent = true;
        }
        qatomic_set(&v->cq, cq);
        qemu_spin_unlock(&v->lock);
    }
}

/*
 * Interrupt Coalescing (Feature 08h) for @cq: the entries and the delay that
 * may wait for one interrupt. It is off for the Admin Completion Queue, when
 * the threshold or the time is 0h, and for a vector with Coalescing Disable
 * set in Feature 09h.
 */
static bool nvme_cq_coalesces(FemuCtrl *n, NvmeCQueue *cq, uint32_t *thr,
                              int64_t *time_ns)
{
    uint32_t ic = n->features.int_coalescing;
    PCIDevice *pci = &n->parent_obj;

    if (!cq->cqid || !NVME_INTC_THR(ic) || !NVME_INTC_TIME(ic)) {
        return false;
    }
    /*
     * The pin is a level the controller recomputes from the queues, so it
     * cannot hold one; the threshold is only a recommendation.
     */
    if (!msix_enabled(pci) && !msi_enabled(pci)) {
        return false;
    }
    if (cq->vector <= n->nr_io_queues &&
        (n->features.int_vector_config[cq->vector] & (1 << 16))) {
        return false;
    }
    *thr = NVME_INTC_THR(ic) + 1;
    *time_ns = (int64_t)NVME_INTC_TIME(ic) * 100 * SCALE_US;
    return true;
}

/*
 * Interrupt the host for the entries posted to @cq, unless coalescing holds
 * them: fewer than the threshold, none with an error, and the first posted
 * less than the aggregation time ago. Without coalescing every call with an
 * entry posted interrupts, as before.
 */
static void nvme_cq_notify(FemuCtrl *n, NvmeCQueue *cq)
{
    NvmeIcVector *v;
    uint32_t thr;
    int64_t time_ns;
    bool fire = false;
    bool armed = false;

    if (!cq->cqid || !n->features.int_coalescing) {
        nvme_isr_notify_io(cq);
        return;
    }
    /* it counted nothing, and must not send what other queues hold */
    if (!cq->irq_enabled) {
        return;
    }
    v = &n->features.ic_vec[cq->vector];
    qemu_spin_lock(&v->lock);
    /* another queue on the vector may have sent its interrupt already */
    if (v->pending &&
        (!nvme_cq_coalesces(n, cq, &thr, &time_ns) || v->urgent ||
         v->pending >= thr ||
         femu_dev_now(n) - v->first_ns >= time_ns)) {
        nvme_ic_clear(n, v);
        fire = true;
    } else if (v->pending && !v->held) {
        /* Other pollers may arm different vectors in this same word. */
        v->held = true;
        qatomic_or(&n->ic_held[v->held_word], BIT_MASK(v->held_bit));
        armed = true;
    }
    qemu_spin_unlock(&v->lock);
    if (fire) {
        nvme_isr_notify_io(cq);
    } else if (armed && n->nr_pollers > 0) {
        unsigned rem = cq->vector % n->nr_pollers;
        int owner_idx = rem ? (int)rem : n->nr_pollers;

        /* Wake the poller that owns this IC vector so it arms its deadline. */
        nvme_wake_poller(n, owner_idx);
    }
}

/*
 * Posts check threshold and urgency themselves. Between posts only the
 * deadline needs polling. Read the clock once for all nonempty words and
 * leave the queue and vector lock alone until a deadline is due.
 */
static void nvme_ic_poll(FemuCtrl *n, unsigned index)
{
    unsigned first = index == n->nr_pollers ? 0 : index;
    unsigned long *held = n->ic_held + first * n->ic_words;
    int64_t delay = NVME_INTC_TIME(n->features.int_coalescing) * 100 * SCALE_US;
    int64_t now = -1;

    for (unsigned w = 0; w < n->ic_words; w++) {
        unsigned long bits = qatomic_load_acquire(&held[w]);

        if (!bits) {
            continue;
        }
        if (now < 0) {
            now = femu_dev_now(n);
        }
        while (bits) {
            unsigned slot = w * BITS_PER_LONG + ctzl(bits);
            unsigned i = first + slot * n->nr_pollers;
            NvmeIcVector *v = &n->features.ic_vec[i];
            NvmeCQueue *cq;

            bits &= bits - 1;
            if (now - qatomic_read(&v->first_ns) < delay) {
                continue;
            }
            /* A concurrent send can clear the bit. Recheck under lock. */
            cq = qatomic_read(&v->cq);
            if (cq && cq->is_active) {
                nvme_update_cq_eventidx(cq);
                nvme_cq_notify(n, cq);
            }
        }
    }
}

/* Interrupt for @cq now, and drop what its vector held. */
void nvme_cq_notify_now(FemuCtrl *n, NvmeCQueue *cq)
{
    if (!cq->irq_enabled) {
        return;
    }
    if (n->features.ic_vec && cq->vector <= n->nr_io_queues) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        qemu_spin_lock(&v->lock);
        nvme_ic_clear(n, v);
        qemu_spin_unlock(&v->lock);
    }
    nvme_isr_notify_io(cq);
}

/*
 * Send what every vector holds: Feature 08h or 09h is changing, so the
 * held entries no longer follow the rules they were held under. The
 * caller holds the BQL and has paused the pollers.
 */
void nvme_ic_flush(FemuCtrl *n)
{
    for (uint32_t i = 0; n->features.ic_vec && i <= n->nr_io_queues; i++) {
        NvmeIcVector *v = &n->features.ic_vec[i];

        if (v->pending && v->cq) {
            nvme_isr_notify_now(v->cq);
        }
        nvme_ic_clear(n, v);
    }
}


/*
 * Firmware time for one I/O command: the per-opcode figure when it is set,
 * otherwise fw_cpu_ns. fw_cpu_ns alone covers Read, Write and Zone Append, as
 * it always has; other commands pay only fw_other_ns.
 */
static uint64_t nvme_fw_cost(FemuCtrl *n, uint8_t opcode)
{
    switch (opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_OC_READ:
        return n->fw_read_ns ? n->fw_read_ns : n->fw_cpu_ns;
    case NVME_CMD_WRITE:
    case NVME_CMD_ZONE_APPEND:
    case NVME_CMD_OC_WRITE:
        return n->fw_write_ns ? n->fw_write_ns : n->fw_cpu_ns;
    default:
        return n->fw_other_ns;
    }
}

static uint64_t nvme_core_pool_book(uint64_t *times, uint32_t ncores,
                                    uint64_t ready, uint64_t cost)
{
    uint64_t done;
    uint32_t pos = 0;

    if (ncores <= 4) {
        uint64_t *core = times;

        for (uint32_t i = 1; i < ncores; i++) {
            if (times[i] < *core) {
                core = &times[i];
            }
        }
        *core = MAX(*core, ready) + cost;
        return *core;
    }

    done = MAX(times[0], ready) + cost;
    while (pos < ncores / 2) {
        uint32_t child = 2 * pos + 1;

        if (child + 1 < ncores && times[child + 1] < times[child]) {
            child++;
        }
        if (times[child] >= done) {
            break;
        }
        times[pos] = times[child];
        pos = child;
    }
    times[pos] = done;
    return done;
}

static uint64_t nvme_core_pool_peek(const uint64_t *times, uint32_t ncores,
                                    uint64_t ready, uint64_t cost)
{
    uint64_t best = times[0];

    if (ncores <= 4) {
        for (uint32_t i = 1; i < ncores; i++) {
            if (times[i] < best) {
                best = times[i];
            }
        }
    }
    return MAX(best, ready) + cost;
}

uint64_t nvme_fw_gc_slot(FemuCtrl *n, uint64_t ready, uint64_t now,
                         uint64_t cost)
{
    uint64_t end;

    if (!cost || !n->fw_core_avail) {
        return MAX(ready, now);
    }
    nvme_resource_lock(n, &n->fw_cpu_lock);
    end = nvme_core_pool_peek(n->fw_core_avail, n->fw_cores,
                              MAX(ready, now), cost);
    nvme_resource_unlock(n, &n->fw_cpu_lock);
    return end;
}

void nvme_fw_gc_take(FemuCtrl *n, uint64_t slot_end, uint64_t cost)
{
    uint64_t ready;

    if (!cost || !n->fw_core_avail) {
        return;
    }
    ready = slot_end > cost ? slot_end - cost : 0;
    nvme_resource_lock(n, &n->fw_cpu_lock);
    (void)nvme_core_pool_book(n->fw_core_avail, n->fw_cores, ready, cost);
    nvme_resource_unlock(n, &n->fw_cpu_lock);
}

static void nvme_cmd_work_counts(FemuCtrl *n, const NvmeCmd *cmd,
                                 uint64_t *n_map_out, uint64_t *n_desc_out,
                                 uint64_t *n_ranges_out,
                                 uint64_t *cmd_in_bytes_out)
{
    uint64_t n_map = 0;
    uint64_t n_desc = 0;
    uint64_t n_ranges = 0;
    uint64_t cmd_in = sizeof(NvmeCmd);
    NvmeNamespace *ns = nvme_ns(n, le32_to_cpu(cmd->nsid));
    uint8_t lbads = ns ? ns->lbaf.lbads : 9;

    switch (cmd->opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_WRITE:
    case NVME_CMD_ZONE_APPEND:
    case NVME_CMD_COMPARE:
    case NVME_CMD_VERIFY:
    case NVME_CMD_WRITE_ZEROES: {
        const NvmeRwCmd *rw = (const NvmeRwCmd *)cmd;
        uint64_t slba = le64_to_cpu(rw->slba);
        uint64_t nlb = (uint64_t)le16_to_cpu(rw->nlb) + 1;
        bool deac = (cmd->opcode == NVME_CMD_WRITE_ZEROES) &&
                    ((le16_to_cpu(rw->control) << 16) & NVME_WZ_DEAC);
        uint64_t off = slba << lbads;
        uint64_t len = deac ? 0 : (nlb << lbads);

        if (len) {
            uint64_t page_sz = MAX((uint64_t)n->page_size, 4096ULL);
            uint64_t p_off = le64_to_cpu(cmd->dptr.prp1) & (page_sz - 1);

            n_map = ((off + len - 1) >> 12) - (off >> 12) + 1;
            if (cmd->opcode != NVME_CMD_VERIFY &&
                cmd->opcode != NVME_CMD_WRITE_ZEROES) {
                n_desc = (p_off + len + page_sz - 1) / page_sz;
            }
        }
        break;
    }
    case NVME_CMD_DSM:
        n_ranges = (le32_to_cpu(cmd->cdw10) & 0xff) + 1;
        n_desc = 1;
        cmd_in += n_ranges * 16;
        break;
    case NVME_CMD_COPY:
        n_ranges = (le32_to_cpu(cmd->cdw12) & 0xff) + 1;
        n_desc = 1;
        cmd_in += n_ranges * 32;
        break;
    default:
        break;
    }
    *n_map_out = n_map;
    *n_desc_out = n_desc;
    *n_ranges_out = n_ranges;
    *cmd_in_bytes_out = cmd_in;
}

static uint64_t nvme_fw_extra_cost(FemuCtrl *n, const NvmeCmd *cmd)
{
    uint64_t n_map, n_desc, n_ranges, cmd_in;

    if (!n->fw_page_ns && !n->fw_desc_ns && !n->fw_range_ns) {
        return 0;
    }
    nvme_cmd_work_counts(n, cmd, &n_map, &n_desc, &n_ranges, &cmd_in);
    return n_map * n->fw_page_ns + n_desc * n->fw_desc_ns +
           n_ranges * n->fw_range_ns;
}

static void nvme_submit_resources_book(FemuCtrl *n, NvmeRequest *req,
                                       const NvmeCmd *cmd)
{
    FemuReqTiming *rt = nvme_req_timing(req);
    int64_t t = req->stime;
    uint64_t n_map = 0, n_desc = 0, n_ranges = 0, cmd_in = sizeof(NvmeCmd);
    bool have_counts = false;

    if (unlikely(n->pcie_enabled && n->fabric_cmd_framing)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_CMD_IN)) {
            nvme_cmd_work_counts(n, cmd, &n_map, &n_desc, &n_ranges, &cmd_in);
            have_counts = true;
            t = nvme_link_book(n, true, cmd_in, t);
            if (rt) {
                rt->ingress_done_ns = t;
                rt->booked_mask |= FEMU_TIM_BOOKED_CMD_IN;
            }
        }
    }
    if (unlikely(n->fw_enabled &&
                 n->fw_stage_mode != FEMU_FW_STAGE_COMPLETE)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_FW_SUBMIT)) {
            uint64_t base = (n->fw_stage_mode == FEMU_FW_STAGE_SUBMIT) ?
                (n->fw_submit_ns ? n->fw_submit_ns :
                                   nvme_fw_cost(n, cmd->opcode)) :
                n->fw_submit_ns;
            uint64_t cost = base + nvme_fw_extra_cost(n, cmd);

            if (cost) {
                nvme_resource_lock(n, &n->fw_cpu_lock);
                t = (int64_t)nvme_core_pool_book(n->fw_core_avail,
                                                 n->fw_cores,
                                                 (uint64_t)t, cost);
                nvme_resource_unlock(n, &n->fw_cpu_lock);
            }
            if (rt) {
                rt->submit_fw_done_ns = t;
                rt->booked_mask |= FEMU_TIM_BOOKED_FW_SUBMIT;
            }
        }
    }
    if (unlikely(n->fabric && n->fabric->dpu_cores &&
                 n->fabric->dpu_page_ns)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_DPU)) {
            uint64_t units;
            FemuFabric *f = n->fabric;

            if (!have_counts) {
                nvme_cmd_work_counts(n, cmd, &n_map, &n_desc, &n_ranges,
                                     &cmd_in);
            }
            units = MAX(n_map, 1ULL);
            qemu_spin_lock(&f->lock);
            t = (int64_t)nvme_core_pool_book(f->dpu_avail, f->dpu_cores,
                                             (uint64_t)t,
                                             units * f->dpu_page_ns);
            qemu_spin_unlock(&f->lock);
            if (rt) {
                rt->booked_mask |= FEMU_TIM_BOOKED_DPU;
            }
        }
    }
    req->stime = t;
    req->expire_time = t;
    if (rt) {
        rt->media_ready_ns = t;
    }
}

static inline void nvme_ic_flush_run(FemuCtrl *n, NvmeCQueue **ic_cq,
                                     uint32_t *ic_cnt, bool *ic_urgent)
{
    NvmeCQueue *cq = *ic_cq;
    uint32_t cnt = *ic_cnt;

    if (!cq || !cnt) {
        return;
    }
    if (cq->cqid && cq->irq_enabled && n->features.int_coalescing) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        qemu_spin_lock(&v->lock);
        if (!v->pending) {
            qatomic_set(&v->first_ns, femu_dev_now(n));
        }
        v->pending += cnt;
        if (*ic_urgent) {
            v->urgent = true;
        }
        qatomic_set(&v->cq, cq);
        qemu_spin_unlock(&v->lock);
    }
    *ic_cq = NULL;
    *ic_cnt = 0;
    *ic_urgent = false;
}

static inline bool nvme_fast_cpl_can(FemuCtrl *n, int index_poller,
                                     const NvmeRequest *req,
                                     NvmeCQueue **cq_out)
{
    NvmeSQueue *sq = req->sq;
    NvmeCQueue *cq = n->cq[sq->cqid];

    if (unlikely(!cq || !cq->is_active || !cq->phys_contig ||
                 !cq->dma_addr_hva || req->csd_use || req->wbf_tok ||
                 (req->cmd_opcode == NVME_CMD_ZONE_MGMT_SEND &&
                  req->ns && req->ns->csi == NVME_CSI_ZONED) ||
                 (n->nr_pollers > 1 &&
                  !(QTAILQ_FIRST(&cq->sq_list) == sq &&
                    !QTAILQ_NEXT(sq, entry))) ||
                 nvme_cq_waiting(n, index_poller, sq) ||
                 nvme_cq_full(cq))) {
        return false;
    }
    *cq_out = cq;
    return true;
}

static inline void nvme_fast_cpl_post(FemuCtrl *n, int index_poller,
                                      NvmeCQueue *cq, NvmeRequest *req,
                                      uint64_t now, NvmeCqBatch *batch,
                                      NvmeCQueue **last_cq, NvmeCQueue **ic_cq,
                                      uint32_t *ic_cnt, bool *ic_urgent)
{
    NvmeSQueue *sq = req->sq;
    FemuPollerCtr *ctr;
    NvmeCqe *dst;
    uint16_t status_field;
    uint32_t dw3;

    if (unlikely(req->dsm_ranges || req->fdp_pids ||
                 req->zone_resets.nr || req->zone_finishes.nr)) {
        nvme_req_release_ranges(req);
    }
    status_field = (req->status << 1) | cq->phase;
    if (unlikely(req->status)) {
        req->cqe.status = cpu_to_le16(status_field);
        req->cqe.sq_id = cpu_to_le16(sq->sqid);
        req->cqe.sq_head = cpu_to_le16(sq->head);
        nvme_write_cqe(n, cq, &req->cqe);
    } else {
        dst = (NvmeCqe *)((uint8_t *)cq->dma_addr_hva +
                          cq->tail * sizeof(NvmeCqe));
        dw3 = (uint32_t)req->cqe.cid |
              ((uint32_t)cpu_to_le16(status_field) << 16);
        dst->res64 = req->cqe.res64;
        stl_le_p(&dst->sq_head,
                 (uint32_t)sq->head | ((uint32_t)sq->sqid << 16));
        smp_wmb(); /* dwords 0-2 visible before the phase flips */
        qatomic_set((uint32_t *)&dst->cid, dw3);
    }
    nvme_inc_cq_tail(cq);

    if (n->features.int_coalescing && cq->cqid && cq->irq_enabled) {
        if (*ic_cq != cq) {
            nvme_ic_flush_run(n, ic_cq, ic_cnt, ic_urgent);
            *ic_cq = cq;
        }
        (*ic_cnt)++;
        if (unlikely(req->status)) {
            *ic_urgent = true;
        }
    }

    ctr = &n->poller_ctr[index_poller];
    ctr->nr_tt_ios++;
    ctr->nr_model_ns += req->reqlat;
    if (now - req->expire_time >= 20000) {
        ctr->nr_tt_late_ios++;
    }
    QTAILQ_INSERT_HEAD(&sq->req_list, req, entry);
    if (*last_cq != cq) {
        nvme_batch_add(batch, cq);
        *last_cq = cq;
    }
}

static inline bool nvme_fast_cpl_try(FemuCtrl *n, int index_poller,
                                     NvmeRequest *req, uint64_t now,
                                     NvmeCqBatch *batch, NvmeCQueue **last_cq,
                                     NvmeCQueue **ic_cq, uint32_t *ic_cnt,
                                     bool *ic_urgent)
{
    NvmeCQueue *cq;

    if (unlikely(!nvme_fast_cpl_can(n, index_poller, req, &cq))) {
        return false;
    }
    nvme_fast_cpl_post(n, index_poller, cq, req, now, batch, last_cq,
                       ic_cq, ic_cnt, ic_urgent);
    return true;
}

static void nvme_complete_resources_book(FemuCtrl *n, int index_poller,
                                         NvmeRequest *req)
{
    FemuReqTiming *rt = nvme_req_timing(req);

    if (n->stage_sets) {
        req->t_return = femu_io_now(n);
    }
    if (rt) {
        rt->media_done_ns = req->expire_time;
    }
    /* a bbssd fused Write ran on the FTL thread: settle it here */
    if (unlikely(n->fused_cw) && n->use_ftl_thread &&
        req->cmd.fuse == FEMU_FUSE_SECOND) {
        femu_fused_account(n, index_poller, req);
    }

    /*
     * Optional host-link model: a read's data crosses the link after the
     * media, before the completion is posted. A write booked its
     * transfer at submit, unless pcie_write_first=off keeps the old
     * order.
     */
    if (unlikely(n->pcie_enabled) && !req->link_early &&
        nvme_link_applies(req)) {
        uint32_t bit = req->is_write ? FEMU_TIM_BOOKED_PAYLOAD_IN :
                                       FEMU_TIM_BOOKED_PAYLOAD_OUT;

        if (!rt || !(rt->booked_mask & bit)) {
            req->expire_time = nvme_link_book(n, req->is_write,
                                              nvme_payload_bytes(req),
                                              req->expire_time);
            if (rt) {
                rt->egress_done_ns = req->expire_time;
                rt->booked_mask |= bit;
            }
        }
    }

    /* Book each shared resource once, after media and link timing. */
    if (unlikely(n->dram_mbps || n->dram_banks || n->crypto_mbps)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_DRAM_CRYPTO)) {
            uint64_t bytes = nvme_media_payload(req);

            if ((n->dram_mbps || n->dram_banks) && bytes) {
                nvme_dram_book(n, req, bytes);
            }
            if (n->crypto_mbps && bytes) {
                uint64_t ns = bytes * 1000 / n->crypto_mbps;
                uint64_t start;

                nvme_resource_lock(n, &n->crypto_lock);
                start = MAX(n->crypto_next_avail_time,
                            (uint64_t)req->expire_time);
                n->crypto_next_avail_time = start + ns;
                req->expire_time = (int64_t)n->crypto_next_avail_time;
                nvme_resource_unlock(n, &n->crypto_lock);
            }
            if (rt) {
                rt->booked_mask |= FEMU_TIM_BOOKED_DRAM_CRYPTO;
            }
        }
    }

    /*
     * Optional controller-CPU model: charge completion firmware time on the
     * core that is free soonest.
     */
    if (unlikely(n->fw_enabled)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_FW_COMPLETE)) {
            uint64_t cost = 0;

            if (n->fw_stage_mode == FEMU_FW_STAGE_COMPLETE) {
                cost = (n->fw_complete_ns ? n->fw_complete_ns :
                        nvme_fw_cost(n, req->cmd_opcode)) +
                       nvme_fw_extra_cost(n, &req->cmd);
            } else if (n->fw_stage_mode == FEMU_FW_STAGE_SUBMIT) {
                cost = n->fw_complete_ns;
            } else {
                cost = n->fw_complete_ns ? n->fw_complete_ns :
                       nvme_fw_cost(n, req->cmd_opcode);
            }
            if (cost) {
                nvme_resource_lock(n, &n->fw_cpu_lock);
                req->expire_time = (int64_t)nvme_core_pool_book(
                    n->fw_core_avail, n->fw_cores,
                    (uint64_t)req->expire_time, cost);
                nvme_resource_unlock(n, &n->fw_cpu_lock);
            }
            if (rt) {
                rt->complete_fw_done_ns = req->expire_time;
                rt->booked_mask |= FEMU_TIM_BOOKED_FW_COMPLETE;
            }
        }
    }

    /* Optional 16 B CQE egress framing across the host link / fabric. */
    if (unlikely(n->pcie_enabled && n->fabric_cmd_framing)) {
        if (!rt || !(rt->booked_mask & FEMU_TIM_BOOKED_CMD_OUT)) {
            req->expire_time = nvme_link_book(n, false, sizeof(NvmeCqe),
                                              req->expire_time);
            if (rt) {
                rt->egress_done_ns = req->expire_time;
                rt->booked_mask |= FEMU_TIM_BOOKED_CMD_OUT;
            }
        }
    }
}

static bool nvme_process_cq_cpl(void *arg, int index_poller,
                                NvmeCqBatch *batch, unsigned limit)
{
    FemuCtrl *n = (FemuCtrl *)arg;
    NvmeCQueue *cq = NULL;
    NvmeRequest *req = NULL;
    struct rte_ring *rp = n->to_ftl[index_poller];
    FemuCplQueue *pq = n->pq[index_poller];
    int64_t exp = 0;
    uint32_t hold = qatomic_read(&n->test_cpl_hold);
    bool fs = unlikely(n->fsched != NULL);
    bool posted = false;
    uint64_t now = 0;
    bool now_valid = false;
    void *returned[64];
    unsigned deq_lim = MIN(limit * 2, (unsigned)ARRAY_SIZE(returned));
    bool received = false;
    size_t next = 0;
    size_t count = 0;
    NvmeCQueue *last_cq = NULL;
    NvmeCQueue *ic_cq = NULL;
    uint32_t ic_cnt = 0;
    bool ic_urgent = false;
    bool exact_clk = femu_io_exact_clock(n);
    bool fast_cpl;

    if (n->use_ftl_thread) {
        rp = n->to_poller[index_poller];
    }

    /*
     * events_file: a cfs or power-loss holds a command before it runs.
     * From the fence on, this poller posts no I/O CQE: the ack tells the
     * BH that no CQE after the parked command can reach the host.
     * x-cpl-hold 3 makes the last poller skip this check. Read the hook
     * after the fence: a pass that read it before the hook was set must
     * not ack a fence that came after the hook.
     */
    if (fs) {
        uint32_t fence = qatomic_load_acquire(&n->fs_fence);

        if (fence && !(index_poller == n->nr_pollers &&
                       unlikely(qatomic_read(&n->test_cpl_hold) == 3))) {
            qatomic_store_release(&n->fs_fence_ack[index_poller].val, fence);
            return true;
        }
    }
    /* x-cpl-hold 3 holds nothing more: the checks in the pass decide */
    if (unlikely(hold == 3)) {
        hold = 0;
    }
    fast_cpl = n->fast_cpl_cfg && !hold && !fs && !n->replay_clock &&
               !n->replay_queued && !n->print_log &&
               !qatomic_read(&n->iotrace_on) &&
               !qatomic_read(&n->ocp_inj_reads);

    /*
     * Take up to one burst of ready requests per ring synchronization.
     * The dequeue returns a short batch immediately, including zero when
     * idle. Keep FIFO order for link and firmware resource accounting.
     */
    while (hold != 1) {
        if (next == count) {
            count = femu_ring_dequeue(rp, returned, deq_lim);
            if (!count) {
                break;
            }
            received = true;
            next = 0;
        }
        req = returned[next++];
        if (next + 3 < count) {
            NvmeRequest *pf = returned[next + 3];

            __builtin_prefetch(pf, 0, 3);
            __builtin_prefetch((const char *)pf + 64, 0, 3);
        }
        assert(req);
        if (likely(fast_cpl)) {
            /*
             * A request that is already due posts now, even with others
             * still waiting in pq: the pass below posts every due one in
             * this same sweep anyway. NVMe does not order the completions
             * of independent commands, so this only skips an insert and
             * a pop; no completion moves past its deadline.
             */
            if (QTAILQ_EMPTY(&n->cpl_backlog[index_poller])) {
                if (!now_valid) {
                    now = femu_io_now(n);
                    now_valid = true;
                }
                if ((int64_t)now >= req->expire_time &&
                    nvme_fast_cpl_try(n, index_poller, req, now, batch,
                                      &last_cq, &ic_cq, &ic_cnt, &ic_urgent)) {
                    posted = true;
                    continue;
                }
            }
            femu_cplq_insert_mode(pq, req, req->expire_time, exact_clk);
            continue;
        }
        nvme_complete_resources_book(n, index_poller, req);

        /*
         * events_file delay: after the shared bookings above, so only this
         * CQE moves. nr_model_ns counts it, as the host waits for it.
         */
        if (unlikely(req->fs_delay_ms)) {
            int64_t d = (int64_t)req->fs_delay_ms * SCALE_MS;

            req->expire_time += d;
            req->reqlat += d;
        }

        /* a Cancel found it before its FTL step: a deferred abort */
        if (unlikely(req->cancel)) {
            req->cancel = false;
            if (req->status == NVME_SUCCESS) {
                req->status = NVME_CMD_ABORT_REQ;
                req->cqe.res64 = 0;
            }
        }
        /* events_file hang: held with no CQE until a reclaim */
        if (unlikely(req->fs_hang)) {
            femu_fsched_hang(n, index_poller, req);
            continue;
        }
        /*
         * Fast path for ultra-low-latency requests (e.g. ZNAND) that arrive
         * back already due with an empty heap and empty backlog: post directly
         * without bouncing through pqueue_insert + pqueue_pop.
         */
        if (!hold && !fs && !n->replay_clock && !n->replay_queued &&
            !req->cxl_seq && !qatomic_load_acquire(&req->dsa_pending) &&
            !femu_cplq_size(pq) &&
            QTAILQ_EMPTY(&n->cpl_backlog[index_poller])) {
            if (!now_valid) {
                now = femu_io_now(n);
                now_valid = true;
            }
            if ((int64_t)now >= req->expire_time) {
                cq = n->cq[req->sq->cqid];
                nvme_req_release_ranges(req);
                if (!cq->is_active) {
                    if (req->csd_use) {
                        femu_csd_req_done(n, req);
                    }
                    if (unlikely(req->wbf_tok)) {
                        femu_wbf_dropped(n, req);
                    }
                    QTAILQ_INSERT_HEAD(&req->sq->req_list, req, entry);
                    continue;
                }
                if (!nvme_post_ready(n, index_poller, cq, req)) {
                    continue;
                }
                nvme_account_post(n, index_poller, req);
                QTAILQ_INSERT_HEAD(&req->sq->req_list, req, entry);
                if (now - req->expire_time >= 20000) {
                    n->poller_ctr[index_poller].nr_tt_late_ios++;
                }
                nvme_batch_add(batch, cq);
                posted = true;
                continue;
            }
        }
        femu_cplq_insert_mode(pq, req, req->expire_time, exact_clk);
        if (unlikely(n->replay_queued)) {
            qatomic_set(&n->replay_deadline, req->expire_time);
            qatomic_store_release(&n->replay_booked, n->replay_booked + 1);
        }
    }

    if (!QTAILQ_EMPTY(&n->cpl_backlog[index_poller])) {
        posted = nvme_post_backlog(n, index_poller, batch);
    }

    if (!hold && !n->replay_clock && femu_cplq_size(pq)) {
        if (!now_valid) {
            now = femu_io_now(n);
        }
    } else {
        now = 0;
    }
    while (!hold && femu_cplq_peek_expire(pq, &exp)) {
        /* a fence set during this pass: at most the CQE in hand posted */
        if (fs && qatomic_read(&n->fs_fence)) {
            break;
        }
        if (unlikely(n->replay_clock)) {
            now = femu_io_now(n);
        }
        if ((int64_t)now < exp) {
            if (likely(!n->replay_clock) || n->replay_queued) {
                break;
            }
            /* Single poller, qtest serial replay. Advance to this deadline. */
            now = exp;
            qatomic_set(&n->replay_done, now);
        }
        req = femu_cplq_peek(pq);
        /*
         * A linked CXL medium still caches what this command replaced. Hold
         * it, and what is due after it, until the main loop has dropped that.
         */
        if (req->cxl_seq) {
            const uint64_t *done = qatomic_read(&n->cxl_done);

            if (done && qatomic_load_acquire(done) < req->cxl_seq) {
                break;
            }
        }

        if (unlikely(qatomic_load_acquire(&req->dsa_pending))) {
            break;
        }
        if (likely(fast_cpl)) {
            NvmeCQueue *fcq;

            if (likely(nvme_fast_cpl_can(n, index_poller, req, &fcq))) {
                femu_cplq_pop(pq);
                nvme_fast_cpl_post(n, index_poller, fcq, req, now, batch,
                                   &last_cq, &ic_cq, &ic_cnt, &ic_urgent);
                posted = true;
                continue;
            }
        }
        femu_cplq_pop(pq);
        /*
         * A submission queue names the completion queue it reports to, and the
         * two need not share a number. Indexing by the submission queue's own
         * id sends the completion to whichever queue happens to carry that
         * number -- the wrong one, with its phase tag and its interrupt -- or
         * to none at all when no such queue exists.
         */
        cq = n->cq[req->sq->cqid];
        nvme_req_release_ranges(req);
        if (!cq->is_active) {
            /* CQ inactive: return request to SQ free list to avoid leak */
            if (req->csd_use) {
                femu_csd_req_done(n, req);
            }
            /* wb-fail: the host never sees this report */
            if (unlikely(req->wbf_tok)) {
                femu_wbf_dropped(n, req);
            }
            QTAILQ_INSERT_HEAD(&req->sq->req_list, req, entry);
            continue;
        }
        if (!nvme_post_ready(n, index_poller, cq, req)) {
            continue;
        }
        nvme_account_post(n, index_poller, req);
        QTAILQ_INSERT_HEAD(&req->sq->req_list, req, entry);
        if (now - req->expire_time >= 20000) {
            n->poller_ctr[index_poller].nr_tt_late_ios++;
            if (n->print_log) {
                femu_debug("%s,diff,pq.count=%lu,%" PRId64 ", %ld/%ld\n",
                           n->devname, femu_cplq_size(pq),
                           now - req->expire_time,
                           n->poller_ctr[index_poller].nr_tt_late_ios,
                           n->poller_ctr[index_poller].nr_tt_ios);
            }
        }
        nvme_batch_add(batch, cq);
        posted = true;
    }

    nvme_ic_flush_run(n, &ic_cq, &ic_cnt, &ic_urgent);
    if (n->features.int_coalescing) {
        nvme_ic_poll(n, index_poller);
    }

    /*
     * One interrupt per completion queue this sweep posted to, with the CQ
     * eventidx published alongside so the guest can skip its CQ-head doorbell
     * (see nvme_update_cq_eventidx). The queue a completion went to is the one
     * its submission queue names, which need not be in this poller's shard.
     * Interrupt coalescing may hold the interrupt back.
     */
    if (posted) {
        nvme_batch_notify(n, batch);
    }
    if (received && n->use_ftl_thread && n->poll_adaptive) {
        femu_wake_ftl(n, false);
    }
    return received || posted || femu_cplq_size(pq) ||
           !QTAILQ_EMPTY(&n->cpl_backlog[index_poller]);
}

/* the active I/O queue @q with its completion queue, or NULL */
static inline NvmeSQueue *nvme_active_sq(FemuCtrl *n, uint32_t q)
{
    NvmeSQueue *sq = qatomic_load_acquire(&n->sq[q]);
    NvmeCQueue *cq;

    /* Acquire the SQ before using its CQ ID, including for shared CQs. */
    if (!sq) {
        return NULL;
    }
    cq = n->cq[sq->cqid];
    return cq && cq->is_active ? sq : NULL;
}

/*
 * After a missing SQ, skip to the next installed one in this shard.
 * The final word may also contain bits from another poller. Clamp the
 * result to this sweep's bounds, including during concurrent creation.
 */
static uint32_t nvme_sq_after_gap(NvmePollerThreadArgument *owner,
                                  uint32_t q, uint32_t last)
{
    FemuCtrl *n = owner->n;
    uint32_t stride = n->nr_pollers;
    uint32_t bit = owner->sq_base + (q - 1) / stride + 1;
    uint32_t end = owner->sq_base + (last - 1) / stride;
    uint32_t mask = UINT32_MAX << (bit % 32);

    for (uint32_t w = bit / 32; w <= end / 32; w++) {
        uint32_t live = qatomic_read(&n->sq_live[w]) & mask;

        if (live) {
            uint32_t next = w * 32 + ctz32(live);

            if (next <= end) {
                return owner->index + (next - owner->sq_base) * stride;
            }
            break;
        }
        mask = UINT32_MAX;
    }
    return last + 1;
}

static uint32_t nvme_sq_avail(NvmeSQueue *sq)
{
    uint32_t tail = qatomic_read(&sq->tail);
    uint32_t head = sq->head;

    return tail >= head ? tail - head : sq->size - head + tail;
}

/*
 * Nonempty SQs in ascending ID order. Queue deletion waits for this
 * sweep to finish. Rebuild the list before following any pointer on
 * the next sweep. Commands arriving on idle SQs wait for that sweep.
 */
typedef struct NvmeWrrReady {
    uint32_t count;
    uint32_t prefix;
    NvmeSQueue *sq[];
} NvmeWrrReady;

/* Find the first ready ID after the last winner, wrapping at the end. */
static uint32_t nvme_wrr_start(const NvmeWrrReady *r, uint32_t cursor)
{
    uint32_t lo = r->prefix, hi = r->count;

    /* Ready IDs 1 through prefix need no scratch entries. */
    if (cursor < lo) {
        return cursor;
    }
    if (lo == hi || cursor >= r->sq[hi - 1]->sqid) {
        return 0;
    }
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;

        if (r->sq[mid]->sqid <= cursor) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

/* A blocked queue consumes neither credit nor a cursor turn. */
static bool nvme_wrr_try_class(FemuCtrl *n, const NvmeWrrReady *r, int index,
                               uint8_t cls, uint32_t budget, bool *admit_wait)
{
    uint32_t start = nvme_wrr_start(r, n->wrr_cursor[cls]);
    uint32_t pos = start;

    do {
        NvmeSQueue *sq = pos < r->prefix ? qatomic_read(&n->sq[pos + 1]) :
                                          r->sq[pos];

        if (sq->qprio == cls) {
            uint32_t avail = nvme_sq_avail(sq);
            uint32_t taken = nvme_process_sq_io(sq, index,
                                                MIN(budget, avail),
                                                admit_wait);

            if (taken) {
                if (cls != NVME_Q_PRIO_URGENT) {
                    n->wrr_credit[cls] -= taken;
                }
                n->wrr_cursor[cls] = sq->sqid;
                return true;
            }
        }
        pos = nvme_ring_next(pos, r->count);
    } while (pos != start);
    return false;
}

/*
 * Leave rate waiters out of every class scan. Admission still checks the
 * head at fetch time, since another SQ can change the order in this sweep.
 */
static inline bool nvme_wrr_ready(FemuCtrl *n, NvmeSQueue *sq, int index,
                                  bool *admit_wait)
{
    nvme_poll_sq_tail(sq);
    if (nvme_sq_empty(sq)) {
        if (unlikely(qatomic_read(&sq->last_eventidx) == UINT32_MAX &&
                     (qatomic_read(&sq->eventidx_addr_hva) ||
                      qatomic_read(&sq->eventidx_addr)))) {
            nvme_update_sq_eventidx(sq);
        }
        return false;
    }
    if (unlikely(n->rate) && femu_rate_waiting(n, sq)) {
        if (NOSSD(n) && n->hiops_inline) {
            nvme_inline_blocked(n, index, sq);
        }
        if (femu_rate_waiting(n, sq)) {
            *admit_wait = true;
        }
        nvme_update_sq_eventidx(sq);
        return false;
    }
    return true;
}

/*
 * One weighted round robin grant (CC.AMS 001b, one poller). Urgent queues
 * go first; then high, medium and low by their credits, HPW + 1, MPW + 1
 * and LPW + 1, refilled when no class with commands has credit. A grant
 * takes at most 2^AB commands and at most what the queue held at its
 * start. A queue that takes none (no free request, a full completion
 * queue, admission) is passed over without a charge and tried again in
 * the next grant.
 */
static bool nvme_wrr_grant(FemuCtrl *n, NvmeWrrReady *r, int index,
                           uint32_t burst, uint32_t first, uint32_t last,
                           bool *admit_wait)
{
    uint32_t pending = 0, q;

    /* The admin queue goes before any I/O. */
    if (qatomic_read(&n->admin_busy)) {
        *admit_wait = true;
        return false;
    }
    /* A busy prefix already has an ordered index in n->sq. */
    for (q = 1; first == 1 && q <= last; q++) {
        NvmeSQueue *sq = nvme_active_sq(n, q);

        if (!sq || !nvme_wrr_ready(n, sq, index, admit_wait)) {
            break;
        }
        pending |= 1u << sq->qprio;
    }
    r->count = r->prefix = q - 1;
    for (q = first == 1 ? q + 1 : first; q <= last; ) {
        NvmeSQueue *sq = nvme_active_sq(n, q);

        if (!sq) {
            q = nvme_sq_after_gap(&n->poller_args[index], q, last);
            continue;
        }
        q++;
        if (nvme_wrr_ready(n, sq, index, admit_wait)) {
            r->sq[r->count++] = sq;
            pending |= 1u << sq->qprio;
        }
    }
    if (pending & (1u << NVME_Q_PRIO_URGENT)) {
        if (nvme_wrr_try_class(n, r, index, NVME_Q_PRIO_URGENT, burst,
                               admit_wait)) {
            return true;
        }
        pending &= ~(1u << NVME_Q_PRIO_URGENT);
    }
    while (pending) {
        uint32_t arb;

        for (uint8_t c = NVME_Q_PRIO_HIGH; c <= NVME_Q_PRIO_LOW; c++) {
            if ((pending & (1u << c)) && n->wrr_credit[c]) {
                if (nvme_wrr_try_class(n, r, index, c,
                                       MIN(burst, n->wrr_credit[c]),
                                       admit_wait)) {
                    return true;
                }
                pending &= ~(1u << c);
            }
        }
        /* Only classes that started without credit can remain. */
        if (!pending) {
            return false;
        }
        arb = qatomic_read(&n->features.arbitration);
        n->wrr_credit[NVME_Q_PRIO_HIGH] = NVME_ARB_HPW(arb) + 1;
        n->wrr_credit[NVME_Q_PRIO_NORMAL] = NVME_ARB_MPW(arb) + 1;
        n->wrr_credit[NVME_Q_PRIO_LOW] = NVME_ARB_LPW(arb) + 1;
    }
    return false;
}

/* Clear the credits and cursors; the pollers must be paused. */
void nvme_wrr_reset(FemuCtrl *n)
{
    memset(n->wrr_credit, 0, sizeof(n->wrr_credit));
    memset(n->wrr_cursor, 0, sizeof(n->wrr_cursor));
}

static bool nvme_wrr_on(FemuCtrl *n)
{
    return n->wrr && NVME_CC_AMS(n->bar.cc) == 1;
}

static bool nvme_ic_has_held(FemuCtrl *n, unsigned index)
{
    unsigned first;
    unsigned long *held;

    if (!n->ic_held) {
        return false;
    }
    first = index == n->nr_pollers ? 0 : index;
    held = n->ic_held + first * n->ic_words;
    for (unsigned w = 0; w < n->ic_words; w++) {
        if (qatomic_load_acquire(&held[w])) {
            return true;
        }
    }
    return false;
}

static int64_t nvme_ic_earliest_deadline(FemuCtrl *n, unsigned index)
{
    unsigned first;
    unsigned long *held;
    int64_t delay;
    int64_t earliest = INT64_MAX;

    if (!n->ic_held || !n->features.int_coalescing) {
        return INT64_MAX;
    }
    first = index == n->nr_pollers ? 0 : index;
    held = n->ic_held + first * n->ic_words;
    delay = (int64_t)NVME_INTC_TIME(n->features.int_coalescing) *
            100 * SCALE_US;
    for (unsigned w = 0; w < n->ic_words; w++) {
        unsigned long bits = qatomic_load_acquire(&held[w]);

        while (bits) {
            unsigned slot = w * BITS_PER_LONG + ctzl(bits);
            unsigned i = first + slot * n->nr_pollers;
            NvmeIcVector *v = &n->features.ic_vec[i];
            int64_t due = qatomic_read(&v->first_ns) + delay;

            bits &= bits - 1;
            if (due < earliest) {
                earliest = due;
            }
        }
    }
    return earliest;
}

static bool nvme_to_poller_pending(FemuCtrl *n, int index)
{
    if (n->to_poller && n->to_poller[index] &&
        femu_ring_count(n->to_poller[index])) {
        return true;
    }
    if (!n->use_ftl_thread && n->to_ftl && n->to_ftl[index] &&
        femu_ring_count(n->to_ftl[index])) {
        return true;
    }
    return false;
}

/*
 * Adaptive polling timing bounds (R5): spin briefly for back-to-back QD1
 * arrivals before arming a futex park, and wake early before modeled
 * completion or IC deadlines so host wake jitter stays off the critical path.
 */
#define FEMU_ADAPTIVE_IDLE_SPIN_NS   (50 * SCALE_US)
#define FEMU_ADAPTIVE_SPIN_MARGIN_NS (15 * SCALE_US)

static bool nvme_poller_try_park(NvmePollerThreadArgument *owner,
                                 FemuPollSleep *ps, int index,
                                 int64_t next_deadline, int64_t now)
{
    FemuCtrl *n = owner->n;
    uint32_t gen = qatomic_load_acquire(&ps->wake_gen);
    uint32_t topo = qatomic_load_acquire(&ps->topo_gen);
    uint32_t ids = qatomic_load_acquire(&owner->sq_ids);
    uint32_t first = (uint16_t)ids;
    uint32_t last = ids >> 16;
    int64_t timeout_ns = 0;
    NvmeCplGroup *bl;

    if (next_deadline != INT64_MAX) {
        if (next_deadline <= now + FEMU_ADAPTIVE_SPIN_MARGIN_NS) {
            return false;
        }
        timeout_ns = next_deadline - now - FEMU_ADAPTIVE_SPIN_MARGIN_NS;
    }

    /* Transition ACTIVE -> ARMING and echo SQ/CQ EventIdx (R1, R3). */
    qatomic_store_release(&ps->state, FEMU_POLL_ARMING);
    if (ids) {
        for (uint32_t q = first; q <= last; ) {
            NvmeSQueue *sq = nvme_active_sq(n, q);

            if (!sq) {
                q = nvme_sq_after_gap(owner, q, last);
                continue;
            }
            q += n->nr_pollers;
            nvme_arm_sq_eventidx(sq);
        }
    }
    QTAILQ_FOREACH(bl, &n->cpl_backlog[index], entry) {
        if (bl->cq && bl->cq->is_active) {
            nvme_arm_cq_eventidx(bl->cq);
        }
    }

    /* qtest hook: hold inside ARMING to force race interleavings. */
    if (unlikely(qatomic_read(&n->test_poll_arm_hold))) {
        while (qatomic_read(&n->test_poll_arm_hold) &&
               !qatomic_read(&n->poller_stopping) &&
               n->dataplane_started) {
            g_usleep(100);
        }
    }

    /* Pair with producers' work-store + wake_gen++ + smp_mb() + state read. */
    smp_mb();

    /* Final re-check of every work source before parking. */
    if (qatomic_load_acquire(&ps->wake_gen) != gen ||
        qatomic_load_acquire(&ps->topo_gen) != topo ||
        qatomic_read(&n->poller_stopping) || !n->dataplane_started ||
        qatomic_load_acquire(&n->adm_freeze) ||
        nvme_to_poller_pending(n, index)) {
        qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
        qatomic_inc(&ps->aborted_arms);
        return false;
    }
    if (ids) {
        for (uint32_t q = first; q <= last; ) {
            NvmeSQueue *sq = nvme_active_sq(n, q);

            if (!sq) {
                q = nvme_sq_after_gap(owner, q, last);
                continue;
            }
            q += n->nr_pollers;
            nvme_poll_sq_tail(sq);
            if (!nvme_sq_empty(sq)) {
                qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                qatomic_inc(&ps->aborted_arms);
                return false;
            }
        }
    }
    QTAILQ_FOREACH(bl, &n->cpl_backlog[index], entry) {
        if (bl->cq && bl->cq->is_active && !nvme_cq_full(bl->cq)) {
            qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
            qatomic_inc(&ps->aborted_arms);
            return false;
        }
    }
    {
        int64_t ic_dl = nvme_ic_earliest_deadline(n, index);

        if (ic_dl < next_deadline) {
            next_deadline = ic_dl;
        }
        if (next_deadline != INT64_MAX) {
            int64_t cur = femu_dev_now(n);

            if (next_deadline <= cur + FEMU_ADAPTIVE_SPIN_MARGIN_NS) {
                qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                qatomic_inc(&ps->aborted_arms);
                return false;
            }
            timeout_ns = next_deadline - cur - FEMU_ADAPTIVE_SPIN_MARGIN_NS;
        }
    }

    /* End active sweep before blocking so nvme_pause_pollers() never waits. */
    qatomic_store_release(&ps->state, FEMU_POLL_PARKED);
    smp_mb(); /* publish PARKED before clearing poller_in_sweep */
    qatomic_set(&n->poller_in_sweep[index].active, false);

    femu_poll_wait(ps, gen, timeout_ns);
    qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
    return true;
}

void *nvme_poller(void *arg)
{
    NvmePollerThreadArgument *owner = arg;
    FemuCtrl *n = owner->n;
    int index = owner->index;
    FemuPollSleep *ps = n->poll_adaptive && n->poller_sleep ?
                        &n->poller_sleep[index] : NULL;
    g_autofree NvmeWrrReady *ready = n->wrr ?
        g_malloc(sizeof(*ready) + n->nr_io_queues * sizeof(*ready->sq)) : NULL;
    NvmeCqBatch batch = { 0 };
    unsigned limit = n->adaptive_batch ? 4 : 32;
    unsigned idle = 0;
    int64_t idle_since = 0;
    bool in_sweep = false;
    bool amortize_quiesce = !ps && !n->idle_backoff;
    uint32_t burst;
    uint32_t fz;

    femu_place_worker(n, index - 1 + n->use_ftl_thread);
#ifdef CONFIG_LINUX
    if (ps) {
        prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);
    }
#endif
    /* the log trace backend reads its file under RCU */
    rcu_register_thread();
    while (!qatomic_read(&n->poller_stopping)) {
        uint32_t ids, first, last;
        uint64_t fetched = 0;
        bool admit_wait = false;
        bool hold_idle;
        bool busy;

        if (!qatomic_read(&n->dataplane_started)) {
            if (n->dsa_ctx && n->dsa_ctx[index]) {
                dsa_copy_abandon(n->dsa_ctx[index]);
            }
            if (in_sweep) {
                /* Publish queue and EventIdx writes before dropping active. */
                smp_mb();
                qatomic_set(&n->poller_in_sweep[index].active, false);
                in_sweep = false;
            } else {
                qatomic_set(&n->poller_in_sweep[index].active, false);
            }
            if (ps) {
                uint32_t gen = qatomic_load_acquire(&ps->wake_gen);

                qatomic_store_release(&ps->state, FEMU_POLL_QUIESCED);
                smp_mb(); /* publish QUIESCED before rechecking dataplane */
                if (!n->dataplane_started &&
                    !qatomic_read(&n->poller_stopping)) {
                    femu_poll_wait(ps, gen, 0);
                }
                qatomic_store_release(&ps->state, FEMU_POLL_ACTIVE);
                idle_since = 0;
            } else {
                usleep(1000);
            }
            continue;
        }

        /*
         * Pair with the pause in nvme_clear_ctrl(). Either we see the
         * stop before touching queue memory or the pausing thread sees
         * this sweep and waits for us before freeing it. In default busy
         * mode (amortize_quiesce), hold active true across sweeps and pay
         * the full barrier only on the pause/resume edge.
         */
        if (!in_sweep) {
            qatomic_set(&n->poller_in_sweep[index].active, true);
            smp_mb(); /* publish before rechecking dataplane_started */
            if (!qatomic_read(&n->dataplane_started)) {
                qatomic_set(&n->poller_in_sweep[index].active, false);
                if (!ps) {
                    usleep(1000);
                }
                continue;
            }
            in_sweep = true;
            if (n->hiops_dsa && n->dsa_ctx && !n->dsa_ctx[index] &&
                n->mbe && n->mbe->logical_space) {
                n->dsa_ctx[index] = dsa_copy_open(index, n->nr_pollers);
                if (n->dsa_ctx[index]) {
                    bool ok = dsa_copy_map_region(n->mbe->logical_space,
                                                  (uint64_t)n->mbe->size);

                    for (int r = 0; ok && r < n->hiops_nram; r++) {
                        ok = dsa_copy_map_region(n->hiops_ram[r].hva_base,
                                                 n->hiops_ram[r].size);
                    }
                    if (!ok) {
                        dsa_copy_close(n->dsa_ctx[index]);
                        n->dsa_ctx[index] = NULL;
                    }
                }
            }
        }

        fz = qatomic_load_acquire(&n->adm_freeze);
        ids = qatomic_load_acquire(&owner->sq_ids);
        first = (uint16_t)ids;
        last = ids >> 16;
        burst = !ids || fz || qatomic_read(&n->test_fetch_hold) ? 0 :
                nvme_arb_burst(n);
        if (burst && nvme_wrr_on(n)) {
            fetched = nvme_wrr_grant(n, ready, index, burst, first, last,
                                     &admit_wait);
        } else if (burst) {
            if (n->adaptive_batch && first != last) {
                burst = MIN(burst, limit);
            }
            /*
             * With one poller the stride is one. All SQs in a shard
             * share the poller's rings and priority queue, so pass the
             * poller index to the submission and completion paths.
             */
            for (uint32_t q = first; q <= last; ) {
                NvmeSQueue *sq = nvme_active_sq(n, q);

                if (!sq) {
                    q = nvme_sq_after_gap(owner, q, last);
                    continue;
                }
                q += n->nr_pollers;
                nvme_poll_sq_tail(sq);
                if (nvme_sq_empty(sq)) {
                    /* A new shadow buffer can still need its first hint. */
                    if (unlikely(qatomic_read(&sq->last_eventidx) ==
                                 UINT32_MAX &&
                                 (qatomic_read(&sq->eventidx_addr_hva) ||
                                  qatomic_read(&sq->eventidx_addr)))) {
                        nvme_update_sq_eventidx(sq);
                    }
                    continue;
                }
                fetched += nvme_process_sq_io(sq, index, burst, &admit_wait);
            }
        }
        if (n->dsa_ctx && n->dsa_ctx[index]) {
            dsa_copy_flush(n->dsa_ctx[index]);
            nvme_dsa_reap(n->dsa_ctx[index]);
        }
        if (NOSSD(n) && n->hiops_inline && !n->use_ftl_thread &&
            !n->features.int_coalescing && !n->fsched &&
            !qatomic_read(&n->test_cpl_hold) &&
            !femu_ring_count(n->to_ftl[index]) &&
            !femu_cplq_size(n->pq[index]) &&
            QTAILQ_EMPTY(&n->cpl_backlog[index])) {
            busy = false;
        } else {
            busy = nvme_process_cq_cpl(n, index, &batch, limit);
        }
        hold_idle = admit_wait;
        if (n->idle_backoff && !busy && !fetched && !hold_idle &&
            !fz && !n->fsched) {
            hold_idle = nvme_to_poller_pending(n, index) ||
                        nvme_ic_has_held(n, index);
        }
        if (unlikely(fz)) {
            /* this sweep took no SQE: the drain may count on it */
            qatomic_store_release(&n->adm_freeze_ack[index].val, fz);
        }

        if (ps) {
            bool can_park = !fetched && !admit_wait && !fz &&
                            !nvme_to_poller_pending(n, index);

            if (!can_park) {
                idle_since = 0;
            } else {
                int64_t now = femu_io_now(n);
                int64_t pq_due = INT64_MAX;
                int64_t ic_due = nvme_ic_earliest_deadline(n, index);
                int64_t next_due;

                (void)femu_cplq_peek_expire(n->pq[index], &pq_due);
                next_due = MIN(pq_due, ic_due);
                if (busy && next_due == INT64_MAX &&
                    QTAILQ_EMPTY(&n->cpl_backlog[index])) {
                    /* Just posted/received work on this sweep; spin fresh. */
                    idle_since = 0;
                } else {
                    if (!idle_since) {
                        idle_since = now;
                    }
                    if (now - idle_since >= FEMU_ADAPTIVE_IDLE_SPIN_NS ||
                        (next_due != INT64_MAX &&
                         next_due > now + FEMU_ADAPTIVE_SPIN_MARGIN_NS)) {
                        if (nvme_poller_try_park(owner, ps, index,
                                                 next_due, now)) {
                            in_sweep = false;
                            idle_since = 0;
                            continue;
                        }
                    }
                }
            }
        }

        if (!amortize_quiesce) {
            /* Publish queue and EventIdx writes before ending this sweep. */
            smp_mb();
            qatomic_set(&n->poller_in_sweep[index].active, false);
            in_sweep = false;
        }

        /* Never sleep holding queue references or during an admin drain. */
        if (n->adaptive_batch) {
            if (fetched >= limit && limit < 32) {
                limit *= 2;
            } else if (!busy && !fetched && limit > 4) {
                limit /= 2;
            }
        }
        if (n->idle_backoff) {
            if (busy || fetched || hold_idle || fz || n->fsched) {
                idle = 0;
            } else if (++idle >= 256) {
                idle = MIN(idle, 261u);
                g_usleep(1u << (idle - 256));
            }
        }
    }
    if (in_sweep) {
        /* Publish final queue/EventIdx writes before exit. */
        smp_mb();
    }
    qatomic_set(&n->poller_in_sweep[index].active, false);

    rcu_unregister_thread();
    return NULL;
}

static bool nvme_rw_rawmap(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           NvmeRequest *req, uint64_t slba, uint32_t nlb,
                           uint64_t data_offset, uint32_t data_size)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);
    uint64_t prp2 = le64_to_cpu(cmd->dptr.prp2);
    uint64_t off1 = prp1 & (n->page_size - 1);
    uint64_t len0 = MIN((uint64_t)data_size, n->page_size - off1);
    uint64_t rem = data_size - len0;
    uint8_t *h0, *h1;
    bool need_lock;

    if (!prp1 || (prp1 & 0x3) || rem > n->page_size ||
        (rem && (!prp2 || (prp2 & (n->page_size - 1))))) {
        return false;
    }
    h0 = hiops_gpa_hva(n, prp1, len0);
    h1 = rem ? hiops_gpa_hva(n, prp2, rem) : (uint8_t *)1;
    if (!h0 || !h1) {
        return false;
    }
    need_lock = !((NOSSD(n) || BBSSD(n)) && !n->cxl_dev &&
                  !n->sriov_max_vfs && !n->sriov_is_vf &&
                  !nvme_ns_shared(n) && !n->persist_file &&
                  !n->fused_cw && !n->migratable) &&
                (n->nr_pollers > 1 || n->cxl_dev || n->sriov_max_vfs ||
                 n->sriov_is_vf || nvme_ns_shared(n));
    if (unlikely(n->hiops_dsa) && !req->is_write && BBSSD(n) && n->dsa_ctx &&
        n->mbe && n->mbe->logical_space &&
        !need_lock &&
        (!n->dsa_min_copy || data_size >= n->dsa_min_copy)) {
        int pidx = (req->sq->sqid - 1) % n->nr_pollers + 1;
        DsaCopyCtx *dc = n->dsa_ctx[pidx];
        int nseg = rem ? 2 : 1;

        if (dc && dsa_copy_avail(dc) && hiops_dsa_take(pidx) &&
            dsa_copy_begin(dc, nseg)) {
            uint8_t *mb = (uint8_t *)n->mbe->logical_space + data_offset;

            qatomic_set(&req->dsa_pending, true);
            dsa_copy_add(dc, h0, mb, (uint32_t)len0);
            if (rem) {
                dsa_copy_add(dc, h1, mb + len0, (uint32_t)rem);
            }
            dsa_copy_attach_req(dc, req);
            req->slba = slba;
            req->nlb = nlb;
            req->status = NVME_SUCCESS;
            return true;
        }
    }
    if (backend_rw_raw(n->mbe, data_offset, h0, len0, h1, rem,
                       req->is_write, need_lock)) {
        return false;
    }
    req->slba = slba;
    req->nlb = nlb;
    req->status = NVME_SUCCESS;
    if (req->is_write) {
        nvme_mark_written(ns, slba, nlb);
        if (unlikely(n->nvme_mig.udmq_active)) {
            femu_nvme_mig_record_write(n, ns->id, slba, nlb);
        }
        if (n->subsys && n->subsys->endgrp.fdp.enabled) {
            req->fdp_dspec = le16_to_cpu(rw->dspec);
            req->fdp_dtype = (le16_to_cpu(rw->control) >> 4) & 0xF;
            nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec,
                                nlb, true);
        }
    }
    return true;
}

static uint16_t nvme_rw_map(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                            NvmeRequest *req, FemuBlockMap *map, uint32_t len)
{
    uint16_t status = femu_map_blocks(n, cmd, map, len);

    if (status) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, status & ~NVME_DNR,
                            offsetof(NvmeRwCmd, prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
    }
    return status;
}

/*
 * Extended LBAs (NVM 1.2, 2.1.4.1): each block's metadata follows its data in
 * the host buffer, so the transfer is nlb * (block + ms) bytes, split between
 * the two stores. A write takes the whole buffer before storing any of it,
 * and both directions hold the metadata lock so a block's pair stays together.
 */
static uint16_t nvme_rw_extended(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req, uint64_t slba, uint32_t nlb,
                                 uint64_t data_offset)
{
    uint16_t ms = nvme_ns_ms(ns);
    uint64_t ds = 1ULL << NVME_ID_NS_LBADS(ns);
    uint64_t unit = ds + ms;
    uint64_t len = (uint64_t)nlb * unit;
    uint8_t *data = (uint8_t *)n->mbe->logical_space + data_offset;
    g_autofree uint8_t *buf = NULL;
    uint16_t status;
    uint32_t i;

    /*
     * The data pointer is walked with a 32-bit length; without MDTS the
     * interleaved total can pass it where the data alone does not.
     */
    if (len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    buf = g_malloc(len);
    if (req->is_write) {
        status = dma_write_cmd_exact(n, cmd, buf, len);
        if (status) {
            return status;
        }
        qemu_mutex_lock(&ns->mdata_lock);
        backend_lock_range(n->mbe, data_offset, nlb * ds);
        for (i = 0; i < nlb; i++) {
            memcpy(data + i * ds, buf + i * unit, ds);
            memcpy(ns->mdata + (slba + i) * ms, buf + i * unit + ds, ms);
        }
        nvme_mark_written(ns, slba, nlb);
        backend_unlock_range(n->mbe, data_offset, nlb * ds);
        qemu_mutex_unlock(&ns->mdata_lock);
    } else {
        qemu_mutex_lock(&ns->mdata_lock);
        backend_lock_range_ro(n->mbe, data_offset, nlb * ds);
        for (i = 0; i < nlb; i++) {
            memcpy(buf + i * unit, data + i * ds, ds);
            memcpy(buf + i * unit + ds, ns->mdata + (slba + i) * ms, ms);
        }
        backend_unlock_range_ro(n->mbe, data_offset, nlb * ds);
        qemu_mutex_unlock(&ns->mdata_lock);
        status = dma_read_cmd_exact(n, cmd, buf, len);
        if (status) {
            return status;
        }
    }

    req->slba = slba;
    req->nlb = nlb;
    req->status = NVME_SUCCESS;
    return NVME_SUCCESS;
}

uint16_t nvme_rw(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd, NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    FemuBlockMap map;
    uint16_t ctrl = le16_to_cpu(rw->control);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint64_t slba = le64_to_cpu(rw->slba);
    const uint8_t lba_index = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    const uint16_t ms = le16_to_cpu(ns->id_ns.lbaf[lba_index].ms);
    const uint8_t data_shift = ns->id_ns.lbaf[lba_index].lbads;
    uint64_t data_size = (uint64_t)nlb << data_shift;
    /*
     * Address the backend within this namespace's slice. backend_offset is 0 for
     * the first namespace, so single-namespace addressing is unchanged; without it
     * every namespace would start at backend offset 0 and alias the others.
     */
    uint64_t data_offset = ns->backend_offset + (slba << data_shift);
    uint64_t meta_size = nlb * ms;
    /* interleaved metadata counts towards the transfer, and so MDTS */
    bool extended = meta_size && NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas);
    uint64_t mptr = le64_to_cpu(rw->mptr);
    g_autofree uint8_t *mbuf = NULL;
    uint64_t elba = slba + nlb;
    uint16_t err;
    int ret;

    req->is_write = (rw->opcode == NVME_CMD_WRITE) ? 1 : 0;
    if (req->is_write) {
        nvme_note_user_write(n);
    }

    if (n->streams && ns->streams_enabled && req->is_write &&
        ((ctrl >> 4) & 15) > 1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (req->is_write && nvme_dp_dtype_invalid(ns, (ctrl >> 4) & 15)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (femu_pi_type(ns) && ms == femu_pi_size(ns) &&
        (ctrl & NVME_RW_PRINFO_PRACT)) {
        extended = false;
    }
    err = femu_nvme_rw_check_req(n, ns, cmd, req, slba, elba, nlb, ctrl,
                                 extended ? data_size + meta_size : data_size,
                                 meta_size);
    if (err)
        return err;

    if (n->power_loss && req->is_write) {
        uint8_t *data = g_malloc(data_size);

        err = dma_write_cmd_exact(n, cmd, data, data_size);
        if (err) {
            g_free(data);
            return err;
        }
        req->write_data = data;
        req->slba = slba;
        req->nlb = nlb;
        return NVME_SUCCESS;
    }

    if (n->power_loss) {
        req->slba = slba;
        req->nlb = nlb;
        backend_lock_range_ro(n->mbe, data_offset, data_size);
        err = dma_read_cmd_exact(n, cmd,
                                 (uint8_t *)n->mbe->logical_space + data_offset,
                                 data_size);
        backend_unlock_range_ro(n->mbe, data_offset, data_size);
        return err;
    }

    if (femu_pi_type(ns)) {
        return femu_pi_rw(n, ns, cmd, req);
    }
    if (extended) {
        return nvme_rw_extended(n, ns, cmd, req, slba, nlb, data_offset);
    }

    /*
     * Separate metadata travels through one contiguous, dword aligned buffer
     * at MPTR, whichever way the data does; only PSDT 10b would make MPTR an
     * SGL descriptor, and that is not offered. A write's metadata is taken
     * before any data moves and stored only once the data is, so a bad MPTR
     * leaves the blocks as they were rather than new data with old metadata.
     */
    if (meta_size) {
        if (cmd->psdt == NVME_PSDT_SGL_MPTR_SGL || (mptr & 0x3)) {
            nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                                offsetof(NvmeRwCmd, mptr), 0, ns->id,
                                cmd->opcode, ns->csi);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (req->is_write) {
            /*
             * Take all of both before storing either: a transfer that fails
             * part way must leave the blocks as they were, data and metadata.
             */
            g_autofree uint8_t *dbuf = g_malloc(data_size);

            mbuf = g_malloc(meta_size);
            if (femu_dma_read(n, mptr, mbuf, meta_size)) {
                return NVME_DATA_TRAS_ERROR | NVME_DNR;
            }
            err = dma_write_cmd_exact(n, cmd, dbuf, data_size);
            if (err) {
                return err;
            }
            nvme_store_with_metadata(ns, slba, nlb, dbuf, mbuf);
            req->slba = slba;
            req->nlb = nlb;
            req->status = NVME_SUCCESS;
            return NVME_SUCCESS;
        }
    }

    if (!meta_size && n->hiops_nram && !cmd->psdt &&
        !qatomic_read(&n->test_copy_hold) &&
        nvme_rw_rawmap(n, ns, cmd, req, slba, nlb, data_offset, data_size)) {
        return NVME_SUCCESS;
    }

    err = nvme_rw_map(n, ns, cmd, req, &map, data_size);
    if (err) {
        return err;
    }

    req->slba = slba;
    req->status = NVME_SUCCESS;
    req->nlb = nlb;

    /* FDP: extract placement info from write commands.
     * DTYPE is in CDW12 bits [23:20] = control bits [7:4] (fio: dtype<<20).
     * DSPEC is in CDW13 bits [31:16] = rw->dspec (fio: dspec<<16).
     */
    if (req->is_write && n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (le16_to_cpu(rw->control) >> 4) & 0xF;
    }

    /* a read takes a block's data and metadata as one snapshot */
    if (meta_size) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    ret = backend_rw(n, req, &map, data_offset);
    if (!ret && meta_size &&
        femu_dma_write(n, mptr, ns->mdata + slba * ms, meta_size)) {
        ret = -EIO;
    }
    if (meta_size) {
        qemu_mutex_unlock(&ns->mdata_lock);
    }
    if (!ret && req->is_write) {
        if (unlikely(n->nvme_mig.udmq_active)) {
            femu_nvme_mig_record_write(n, ns->id, slba, nlb);
        }
        nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb, true);
    }
    if (!ret) {
        return NVME_SUCCESS;
    }

    /* a bare DNR has a status code of zero, which the host reads as success */
    return nvme_backend_status(ret);
}

/*
 * Verify (NVM 1.2, 3.3.4) checks that a range could be read, moving no data: it
 * reports the blocks a Read would fail on, uncorrectable ones and, with DULBE
 * set, unwritten ones. A zoned namespace applies its read rules first.
 */
/*
 * A read-type command found block @lba of @ns unreadable (femu_lba_bad()):
 * one Error Information entry names it, and the command fails with 81h.
 */
static uint16_t nvme_read_fail(FemuCtrl *n, NvmeRequest *req, NvmeCmd *cmd,
                               NvmeNamespace *ns, uint64_t lba)
{
    nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_UNRECOVERED_READ,
                        offsetof(NvmeRwCmd, slba), lba, ns->id, cmd->opcode,
                        ns->csi);
    return NVME_UNRECOVERED_READ | NVME_DNR;
}

static uint16_t nvme_verify(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                            NvmeRequest *req)
{
    uint64_t bad;
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb = le16_to_cpu(rw->nlb) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t elba = slba + nlb;
    uint16_t status;

    if (slba > nsze || nlb > nsze - slba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /* the FTL charges the media read, as for a Read */
    req->slba = slba;
    req->nlb = nlb;
    if (NS_ZNSSD(ns)) {
        status = zns_check_compare(ns, cmd);
        if (status) {
            return status;
        }
    }
    if (femu_lba_bad(ns, slba, elba, &bad)) {
        return nvme_read_fail(n, req, cmd, ns, bad);
    }

    status = nvme_check_dulbe(n, ns, slba, elba);
    if (!status && femu_pi_type(ns)) {
        uint16_t control = le16_to_cpu(rw->control);
        g_autofree uint8_t *data = NULL;
        g_autofree uint8_t *meta = NULL;

        if (control & NVME_RW_PRINFO_PRACT) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        data = g_malloc((size_t)nlb << NVME_ID_NS_LBADS(ns));
        meta = g_malloc((size_t)nlb * nvme_ns_ms(ns));
        femu_pi_snapshot(ns, slba, nlb, data, meta);
        status = femu_pi_check(ns, data, meta, nlb, control, slba,
                               femu_pi_ref(ns, rw),
                               le16_to_cpu(rw->apptag),
                               le16_to_cpu(rw->appmask));
    }
    return status;
}

static int nvme_dsm_compare(const void *a, const void *b)
{
    const NvmeDsmRange *ra = a, *rb = b;
    uint64_t x = le64_to_cpu(ra->slba);
    uint64_t y = le64_to_cpu(rb->slba);

    return (x > y) - (x < y);
}

static uint16_t nvme_dsm(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                         NvmeRequest *req)
{
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint32_t cdw11 = le32_to_cpu(cmd->cdw11);
    int nr_ranges = (cdw10 & 0xff) + 1;
    NvmeDsmRange *ranges;
    size_t ranges_size = sizeof(*ranges) * nr_ranges;
    uint64_t ns_size = le64_to_cpu(ns->id_ns.nsze);
    uint64_t total_blocks = 0;
    uint64_t start, left;
    bool ordered = true;
    int i;
    uint16_t status;

    if (!(cdw11 & NVME_DSMGMT_AD)) {
        return NVME_SUCCESS;
    }

    ranges = g_new(NvmeDsmRange, nr_ranges);
    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, ranges_size);
    if (status) {
        status = n->power_loss ? status : NVME_INVALID_FIELD | NVME_DNR;
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, status & ~NVME_DNR,
                            offsetof(NvmeCmd, dptr.prp1), 0, ns->id,
                            cmd->opcode, ns->csi);
        g_free(ranges);
        return status;
    }

    /*
     * Validate every range before mutating anything. Deallocate zeroes the
     * backing store, so it must be all-or-nothing: a later invalid range must
     * not leave earlier ranges already destroyed while the command completes
     * with an error. The bound test avoids slba + nlb overflowing past UINT64.
     */
    for (i = 0; i < nr_ranges; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le32_to_cpu(ranges[i].nlb);

        /* Validate LBA range against namespace size */
        if (slba >= ns_size || nlb > ns_size - slba) {
            femu_err("DSM: Range %d [%lu,+%u) exceeds namespace size %lu\n",
                     i, slba, nlb, ns_size);
            nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                                offsetof(NvmeCmd, cdw10), slba, ns->id,
                                cmd->opcode, ns->csi);
            g_free(ranges);
            return NVME_LBA_RANGE | NVME_DNR;
        }

        if (i && slba < le64_to_cpu(ranges[i - 1].slba)) {
            ordered = false;
        }
        /* At most 256 descriptors of UINT32_MAX blocks each. */
        total_blocks += nlb;
    }
    /* x-opal: a write-locked range refuses the whole command */
    for (i = 0; n->opal_tper && i < nr_ranges; i++) {
        uint32_t nlb = le32_to_cpu(ranges[i].nlb);

        if (nlb && femu_opal_access(n->opal_view, FEMU_OPAL_OP_WRITE,
                                    le64_to_cpu(ranges[i].slba), nlb) ==
                   FEMU_OPAL_DENY) {
            g_free(ranges);
            return NVME_ACCESS_DENIED | NVME_DNR;
        }
    }

    if (n->power_loss && !total_blocks) {
        g_free(ranges);
        return NVME_SUCCESS;
    }
    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        g_free(ranges);
        return status;
    }

    /* Preserve host order through validation, then clear each block once. */
    if (!ordered) {
        qsort(ranges, nr_ranges, sizeof(*ranges), nvme_dsm_compare);
    }
    i = 0;
    while (nvme_dsm_next(ranges, nr_ranges, &i, &start, &left)) {
        while (left) {
            uint32_t blocks = MIN(left, UINT32_MAX);

            nvme_deallocate_range(n, ns, start, blocks);
            bbssd_durable_patch(ns, start, blocks, FEMU_DURABLE_DEALLOC);
            start += blocks;
            left -= blocks;
        }
    }

    femu_debug("DSM: Total blocks to deallocate: %lu\n", total_blocks);

    /* Store ranges in request for FTL processing */
    req->dsm_ranges = ranges;
    req->dsm_nr_ranges = nr_ranges;
    req->dsm_attributes = cdw11;
    req->cmd_opcode = NVME_CMD_DSM;

    /* Don't free ranges here - FTL will handle them */
    req->status = NVME_SUCCESS;
    return NVME_SUCCESS;
}

/*
 * Copy (NVM 1.2, 3.3.2), descriptor format 0: read the source ranges in order
 * and write them as one run at the destination. The data moves through a
 * staging buffer, then the ranges go on the request so the FTL reads the
 * sources and programs the destination like a write, which is what keeps its
 * mapping, garbage collection and write amplification right.
 */
/*
 * The namespace a Copy range reads from: the command's own for descriptor
 * format 0, or the one the SNSID of a format 2 range names. Format 2 reads
 * logical blocks, so both ends have to be block namespaces; and they have to
 * have matching or corresponding PI formats (NVM 1.2, 3.3.2). A range in the
 * command's own namespace is a format 0 range, so it is allowed in every mode
 * that accepts Copy.
 */
static uint16_t nvme_copy_source(FemuCtrl *n, NvmeNamespace *ns, uint8_t fmt,
                                 const NvmeCopyRange *r, NvmeNamespace **out)
{
    uint32_t snsid = le32_to_cpu(r->snsid);
    NvmeNamespace *s;

    if (fmt == 0) {
        *out = ns;
        return NVME_SUCCESS;
    }
    s = nvme_ns(n, snsid);
    if (!s) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    if (s != ns && (!(NS_BBSSD(s) || NS_NOSSD(s)) ||
                    !(NS_BBSSD(ns) || NS_NOSSD(ns)))) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /* a source being sanitized reads nothing (8.1.26.5) */
    if (qatomic_read(&s->san_busy)) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    /* a source is read: its reservation is checked as a read (Figure 703) */
    if (s != ns && nvme_resv_check(n, s, false)) {
        return NVME_NS_RESV_CONFLICT;
    }
    *out = s;
    return NVME_SUCCESS;
}

/*
 * The source of a Copy with descriptor format 4h: byte ranges of the memory
 * namespace, staged into one buffer of whole destination blocks (NVM 1.2,
 * 3.3.2). The SNSID rules are the NVM ones, which differ from Memory Copy.
 * The memory has no media, so the FTL charges only the write.
 */
static uint16_t nvme_copy_slm_source(FemuCtrl *n, NvmeNamespace *ns,
                                     NvmeCmd *cmd, uint32_t nr, uint64_t sdlba,
                                     uint8_t **out, uint64_t *blocks)
{
    uint8_t lbads = ns->id_ns.lbaf[NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas)].lbads;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    g_autofree NvmeSlmCopyRange *ranges = NULL;
    g_autofree uint8_t *data = NULL;
    uint64_t total = 0;
    uint64_t done = 0;
    uint16_t status;
    uint32_t i;

    if (nr > FEMU_COPY_MSRC + 1) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }
    /* format 4h carries no protection information (NVM Figure 38) */
    if (femu_pi_type(ns)) {
        return NVME_INVALID_NSID | NVME_DNR;
    }
    ranges = g_new(NvmeSlmCopyRange, nr);
    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, nr * sizeof(*ranges));
    if (status) {
        return status;
    }
    for (i = 0; i < nr; i++) {
        uint32_t snsid = le32_to_cpu(ranges[i].snsid);
        uint64_t saddr = le64_to_cpu(ranges[i].saddr);
        uint32_t nbyte = le32_to_cpu(ranges[i].nbyte);
        NvmeNamespace *s;

        if (le16_to_cpu(ranges[i].sopt) & (1 << 15)) {
            return NVME_SLM_FAST_COPY_NOT_POSSIBLE | NVME_DNR;
        }
        if (!snsid || snsid == NVME_NSID_BROADCAST ||
            !nvme_nsid_valid(n, snsid)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        s = nvme_ns(n, snsid);
        if (!s) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (!NS_SLM(s)) {
            return NVME_INVALID_NSID | NVME_DNR;
        }
        if ((saddr | nbyte) & 3) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (nbyte > (uint64_t)femu_copy_mssrl(n) << lbads) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        total += nbyte;
    }
    if (total & ((1ULL << lbads) - 1)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (total >> lbads > femu_copy_mcl(n)) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }
    if (sdlba >= nsze || total >> lbads > nsze - sdlba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    data = g_malloc(total);
    for (i = 0; i < nr; i++) {
        uint32_t nbyte = le32_to_cpu(ranges[i].nbyte);

        status = femu_csd_slm_read(n, le32_to_cpu(ranges[i].snsid),
                                   le64_to_cpu(ranges[i].saddr), nbyte,
                                   data + done);
        if (status) {
            return status;
        }
        done += nbyte;
    }
    *out = g_steal_pointer(&data);
    *blocks = total >> lbads;
    return NVME_SUCCESS;
}

static uint16_t nvme_copy(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                          NvmeRequest *req)
{
    uint64_t bad;
    uint32_t dw12 = le32_to_cpu(cmd->cdw12);
    uint64_t sdlba = ((uint64_t)le32_to_cpu(cmd->cdw11) << 32) |
                     le32_to_cpu(cmd->cdw10);
    uint32_t nr = (dw12 & 0xff) + 1;
    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint8_t lbaf = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t lbads = ns->id_ns.lbaf[lbaf].lbads;
    uint8_t fmt = (dw12 >> 8) & 0xf;
    uint16_t read_control = ((dw12 >> 12) & 0xf) << 10;
    uint16_t write_control = ((dw12 >> 26) & 0xf) << 10;
    uint32_t ref = le32_to_cpu(cmd->cdw14);
    uint16_t app = le32_to_cpu(cmd->cdw15);
    uint16_t mask = le32_to_cpu(cmd->cdw15) >> 16;
    g_autofree NvmeCopyRange *ranges = NULL;
    g_autofree NvmeNamespace **sns = NULL;
    g_autofree uint8_t *data = NULL;
    g_autofree uint8_t *mstage = NULL;
    uint16_t ms;
    g_autofree NvmeDsmRange *src = NULL;
    g_autofree bool *shadow = NULL;
    uint8_t *base;
    uint64_t total = 0;
    uint64_t done = 0;
    uint16_t status;
    uint32_t i;

    if (nvme_dp_dtype_invalid(ns, (dw12 >> 20) & 0xf)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!n->mbe || !n->mbe->logical_space) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    base = (uint8_t *)n->mbe->logical_space + ns->backend_offset;
    ms = nvme_ns_ms(ns);
    /* durable_at_done keeps the before-images of data bytes only */
    if (n->durable_at_done && (ms || femu_pi_type(ns))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* x-opal: formats 0h only (OCFS), one namespace */
    if (n->opal_tper && fmt) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* format 4h reads the memory namespace, once the host enabled it */
    if (fmt == 4 && CSD_SLM(n) && (n->features.host_behavior[4] & (1 << 4))) {
        status = nvme_copy_slm_source(n, ns, cmd, nr, sdlba, &data, &total);
        if (status) {
            return status;
        }
        if (ns->mdata) {
            mstage = g_malloc0(total * ms);
        }
        nr = 0;
        /* no bytes: nothing to write, and the FTL gets no block either */
        if (!total) {
            req->slba = sdlba;
            req->nlb = 0;
            return NVME_SUCCESS;
        }
        goto write;
    }
    /* format 2 works only once the host has enabled it (Figure 426) */
    if ((fmt != 0 && fmt != 2) ||
        (fmt == 2 && !(n->features.host_behavior[4] & (1 << 2)))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (nr > FEMU_COPY_MSRC + 1) {
        return NVME_CMD_SIZE_LIMIT | NVME_DNR;
    }

    ranges = g_new(NvmeCopyRange, nr);
    status = dma_write_cmd(n, cmd, (uint8_t *)ranges, nr * sizeof(*ranges));
    if (status) {
        return status;
    }

    /* every range is checked before anything moves */
    sns = g_new(NvmeNamespace *, nr);
    for (i = 0; i < nr; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint64_t snsze;

        status = nvme_copy_source(n, ns, fmt, &ranges[i], &sns[i]);
        if (status) {
            return status;
        }
        if (i && !!femu_pi_type(sns[i]) != !!femu_pi_type(sns[0])) {
            return NVME_NS_INCOMPATIBLE | NVME_DNR;
        }
        status = femu_pi_copy_compatible(sns[i], ns, read_control,
                                         write_control);
        if (status) {
            return status;
        }
        snsze = le64_to_cpu(sns[i]->id_ns.nsze);
        if (nlb > femu_copy_mssrl(n)) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        total += nlb;
        if (total > femu_copy_mcl(n)) {
            return NVME_CMD_SIZE_LIMIT | NVME_DNR;
        }
        if (slba >= snsze || nlb > snsze - slba) {
            return NVME_LBA_RANGE | NVME_DNR;
        }
    }
    if (sdlba >= nsze || total > nsze - sdlba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /*
     * x-opal: the destination is written and each source is read (SIIS
     * 6.7.11), checked before any media check. A source in the MBR shadow
     * reads the MBR bytes.
     */
    if (n->opal_tper) {
        if (femu_opal_access(n->opal_view, FEMU_OPAL_OP_WRITE, sdlba,
                             total) == FEMU_OPAL_DENY) {
            return NVME_ACCESS_DENIED | NVME_DNR;
        }
        shadow = g_new0(bool, nr);
        for (i = 0; i < nr; i++) {
            FemuOpalAccess a;

            a = femu_opal_access(n->opal_view, FEMU_OPAL_OP_COPY_SRC,
                                 le64_to_cpu(ranges[i].slba),
                                 le16_to_cpu(ranges[i].nlb) + 1);
            if (a == FEMU_OPAL_DENY) {
                req->cqe.n.result = cpu_to_le32(i);
                return NVME_ACCESS_DENIED | NVME_DNR;
            }
            shadow[i] = a == FEMU_OPAL_SHADOW;
        }
    }
    for (i = 0; i < nr; i++) {
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint64_t elba = slba + nlb;

        /* only a range in the destination namespace can overlap it */
        if (sns[i] == ns && slba < sdlba + total && sdlba < elba) {
            return NVME_CMD_OVERLAP_IO_RANGE | NVME_DNR;
        }
        if (shadow && shadow[i]) {
            continue;
        }
        /* Dword 0 names the source range that failed */
        if (femu_lba_bad(sns[i], slba, elba, &bad)) {
            req->cqe.n.result = cpu_to_le32(i);
            return nvme_read_fail(n, req, cmd, sns[i], bad);
        }
        status = nvme_check_dulbe(n, sns[i], slba, elba);
        if (status) {
            return status;
        }
    }

    data = g_malloc(total << lbads);
    /* the blocks' metadata moves with them, staged the same way */
    if (ns->mdata) {
        mstage = g_malloc(total * ms);
    }
    src = g_new(NvmeDsmRange, nr);
    for (i = 0; i < nr; i++) {
        NvmeNamespace *s = sns[i];
        uint8_t *sbase = (uint8_t *)n->mbe->logical_space + s->backend_offset;
        uint64_t slba = le64_to_cpu(ranges[i].slba);
        uint32_t nlb = le16_to_cpu(ranges[i].nlb) + 1;
        uint16_t sms = nvme_ns_ms(s);
        uint8_t *dbuf = data + (done << lbads);
        uint8_t *mbuf = mstage ? mstage + done * ms : NULL;
        uint32_t dref = femu_pi_type(ns) == DPS_TYPE_3 ? ref : ref + done;

        if (femu_pi_type(s)) {
            g_autofree uint8_t *smeta = g_malloc((size_t)nlb * sms);

            femu_pi_snapshot(s, slba, nlb, dbuf, smeta);
            status = femu_pi_check(s, dbuf, smeta, nlb, read_control, slba,
                                   le32_to_cpu(ranges[i].eilbrt),
                                   le16_to_cpu(ranges[i].elbat),
                                   le16_to_cpu(ranges[i].elbatm));
            if (status) {
                return status;
            }
            if (mbuf) {
                memcpy(mbuf, smeta, (size_t)nlb * ms);
            }
        } else if (shadow && shadow[i]) {
            femu_opal_mbr_read(n->opal_tper, slba << lbads, dbuf,
                               (uint64_t)nlb << lbads);
        } else {
            if (sms) {
                qemu_mutex_lock(&s->mdata_lock);
            }
            backend_lock_range_ro(n->mbe, s->backend_offset + (slba << lbads),
                                  (uint64_t)nlb << lbads);
            memcpy(dbuf, sbase + (slba << lbads), (uint64_t)nlb << lbads);
            backend_unlock_range_ro(n->mbe, s->backend_offset + (slba << lbads),
                                    (uint64_t)nlb << lbads);
            if (sms) {
                memcpy(mbuf, s->mdata + slba * ms, (size_t)nlb * ms);
                qemu_mutex_unlock(&s->mdata_lock);
            } else if (mbuf) {
                memset(mbuf, 0, (size_t)nlb * ms);
            }
        }
        if (femu_pi_type(ns)) {
            if (write_control & NVME_RW_PRINFO_PRACT) {
                femu_pi_generate(ns, dbuf, mbuf, nlb, dref, app);
            } else {
                status = femu_pi_check(ns, dbuf, mbuf, nlb, write_control,
                                       sdlba + done, dref, app, mask);
                if (status) {
                    return status;
                }
            }
        }
        done += nlb;
        /*
         * The FTL charges each read to the namespace it comes from. A
         * source from the MBR shadow reads no NAND, so it gets no blocks.
         */
        src[i].cattr = cpu_to_le32(s->id);
        src[i].slba = cpu_to_le64(slba);
        src[i].nlb = cpu_to_le32(shadow && shadow[i] ? 0 : nlb);
    }
write:
    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }
    /*
     * durable_at_done: the gathered bytes go to the FTL as a write's
     * payload, so it takes each destination page's before-image first.
     * awupf_lbas: a short Copy is then one transaction there.
     */
    if (n->durable_at_done || n->awupf_lbas || n->sdc) {
        req->write_data = g_steal_pointer(&data);
        goto staged;
    }
    if (mstage) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    backend_lock_range(n->mbe, ns->backend_offset + (sdlba << lbads),
                       total << lbads);
    if (unlikely(qatomic_read(&n->test_copy_hold))) {
        /* as for a write: a qtest stops the copy halfway */
        uint64_t half = (total << lbads) / 2;

        memcpy(base + (sdlba << lbads), data, half);
        femu_test_copy_hold(n);
        memcpy(base + (sdlba << lbads) + half, data + half,
               (total << lbads) - half);
    } else {
        memcpy(base + (sdlba << lbads), data, total << lbads);
    }
    nvme_mark_written(ns, sdlba, total);
    backend_unlock_range(n->mbe, ns->backend_offset + (sdlba << lbads),
                         total << lbads);
    if (mstage) {
        memcpy(ns->mdata + sdlba * ms, mstage, total * ms);
    }
    if (mstage) {
        qemu_mutex_unlock(&ns->mdata_lock);
    }
staged:
    nvme_note_user_write(n);

    req->dsm_ranges = g_steal_pointer(&src);
    req->dsm_nr_ranges = nr;
    req->slba = sdlba;
    req->nlb = total;
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dtype = (dw12 >> 20) & 0xf;
        req->fdp_dspec = le32_to_cpu(cmd->cdw13) >> 16;
        nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, total,
                            true);
    }

    return NVME_SUCCESS;
}

/* Compare with extended LBAs: the interleaved buffer against both stores. */
static uint16_t nvme_compare_extended(FemuCtrl *n, NvmeNamespace *ns,
                                      NvmeCmd *cmd, uint64_t slba,
                                      uint32_t nlb, uint64_t data_offset)
{
    uint64_t bad;
    uint16_t ms = nvme_ns_ms(ns);
    uint64_t ds = 1ULL << NVME_ID_NS_LBADS(ns);
    uint64_t unit = ds + ms;
    uint64_t len = (uint64_t)nlb * unit;
    const uint8_t *data = (uint8_t *)n->mbe->logical_space + data_offset;
    g_autofree uint8_t *host = NULL;
    uint16_t status = NVME_SUCCESS;
    uint32_t i;

    /* as for Read and Write, the data pointer takes a 32-bit length */
    if (nvme_check_mdts(n, len) || len > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (femu_lba_bad(ns, slba, slba + nlb, &bad)) {
        return NVME_UNRECOVERED_READ | NVME_DNR;
    }
    host = g_malloc(len);
    status = dma_write_cmd_exact(n, cmd, host, len);
    if (status) {
        return status;
    }
    qemu_mutex_lock(&ns->mdata_lock);
    backend_lock_range_ro(n->mbe, data_offset, nlb * ds);
    for (i = 0; i < nlb && status == NVME_SUCCESS; i++) {
        if (memcmp(host + i * unit, data + i * ds, ds) ||
            memcmp(host + i * unit + ds, ns->mdata + (slba + i) * ms, ms)) {
            status = NVME_CMP_FAILURE | NVME_DNR;
        }
    }
    backend_unlock_range_ro(n->mbe, data_offset, nlb * ds);
    qemu_mutex_unlock(&ns->mdata_lock);
    return status;
}

static uint16_t nvme_compare(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                             NvmeRequest *req)
{
    FemuBlockMap map;
    uint64_t bad;
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint16_t sc;
    int i;

    uint64_t elba = slba + nlb;
    uint8_t lba_index = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
    uint8_t data_shift = ns->id_ns.lbaf[lba_index].lbads;
    uint64_t data_size = (uint64_t)nlb << data_shift;
    /* address the media within this namespace's slice, as nvme_rw() does */
    uint64_t offset  = ns->backend_offset + (slba << data_shift);
    uint64_t lock_off;

    if (slba > le64_to_cpu(ns->id_ns.nsze) ||
        nlb > le64_to_cpu(ns->id_ns.nsze) - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), elba, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /* the FTL charges the media read, as for a Read */
    req->slba = slba;
    req->nlb = nlb;
    uint16_t dulbe = nvme_check_dulbe(n, ns, slba, elba);
    if (dulbe) {
        return dulbe;
    }
    if (femu_pi_type(ns)) {
        return femu_pi_compare(n, ns, cmd);
    }
    if (ns->mdata && NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas)) {
        return nvme_compare_extended(n, ns, cmd, slba, nlb, offset);
    }
    /* as for Read and Write, the data pointer takes a 32-bit length */
    if (nvme_check_mdts(n, data_size) || data_size > UINT32_MAX) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                            offsetof(NvmeRwCmd, nlb), nlb, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* metadata is compared too, from the buffer at MPTR as a Write takes it */
    if (ns->mdata && (cmd->psdt == NVME_PSDT_SGL_MPTR_SGL ||
                      (le64_to_cpu(rw->mptr) & 0x3))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!n->mbe || !n->mbe->logical_space) {
        if (n->mbe && n->mbe->mode == FEMU_STORE_METAONLY) {
            return NVME_INVALID_OPCODE | NVME_DNR;
        }
        if (n->mbe && n->mbe->mode == FEMU_STORE_SPARSE_FILE) {
            g_autofree uint8_t *host = g_malloc(data_size);
            g_autofree uint8_t *dev = g_malloc(data_size);
            uint16_t status;

            if (femu_lba_bad(ns, slba, elba, &bad)) {
                return nvme_read_fail(n, req, cmd, ns, bad);
            }
            status = dma_write_cmd_exact(n, cmd, host, data_size);
            if (status) {
                return status;
            }
            if (backend_rw_raw(n->mbe, offset, dev, data_size, NULL, 0,
                               false, true)) {
                return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
            }
            return memcmp(dev, host, data_size) ?
                   NVME_CMP_FAILURE | NVME_DNR : NVME_SUCCESS;
        }
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    if (n->power_loss) {
        g_autofree uint8_t *host = g_malloc(data_size);
        uint16_t status;

        if (femu_lba_bad(ns, slba, elba, &bad)) {
            return nvme_read_fail(n, req, cmd, ns, bad);
        }
        status = dma_write_cmd_exact(n, cmd, host, data_size);
        if (status) {
            return status;
        }
        backend_lock_range_ro(n->mbe, offset, data_size);
        status = memcmp((uint8_t *)n->mbe->logical_space + offset, host,
                        data_size) ? NVME_CMP_FAILURE | NVME_DNR :
                                     NVME_SUCCESS;
        backend_unlock_range_ro(n->mbe, offset, data_size);
        return status;
    }
    sc = nvme_rw_map(n, ns, cmd, req, &map, data_size);
    if (sc) {
        return sc;
    }
    if (femu_lba_bad(ns, slba, elba, &bad)) {
        femu_unmap_blocks(&map);
        return nvme_read_fail(n, req, cmd, ns, bad);
    }

    /* data and metadata are compared against one snapshot of the blocks */
    if (ns->mdata) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    lock_off = offset;
    backend_lock_range_ro(n->mbe, lock_off, data_size);
    for (i = 0; i < map.sg.nsg; i++) {
        const ScatterGatherEntry *sg = &map.sg.sg[i];
        const uint8_t *dev = (const uint8_t *)n->mbe->logical_space + offset;

        sc = femu_dma_compare(n, sg->base, dev, sg->len);
        if (sc) {
            break;
        }
        offset += sg->len;
    }
    backend_unlock_range_ro(n->mbe, lock_off, data_size);
    femu_unmap_blocks(&map);

    if (ns->mdata) {
        if (!sc) {
            uint16_t ms = nvme_ns_ms(ns);

            sc = femu_dma_compare(n, le64_to_cpu(rw->mptr),
                                  ns->mdata + slba * ms, (uint64_t)nlb * ms);
        }
        qemu_mutex_unlock(&ns->mdata_lock);
    }
    return sc;
}

static uint16_t nvme_flush(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           NvmeRequest *req)
{
    /* a KV namespace programs the open page of packed values */
    if (NS_KVSSD(ns)) {
        return kvssd_flush(n, ns, req);
    }
    return NVME_SUCCESS;
}

static uint16_t nvme_write_zeros(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint16_t control = le16_to_cpu(rw->control);
    bool deac = (control & NVME_WZ_DEAC) != 0;
    uint16_t status;

    /* the encryption engine charges what a programming Write Zeroes writes */
    req->wz_deac = deac;
    req->slba = slba;
    req->nlb = nlb;
    nvme_note_user_write(n);

    /* DTYPE is bits 22:20 here; bit 23 is NSZ (NVM 1.2, Figure 82) */
    if (nvme_dp_dtype_invalid(ns, (control >> 4) & 0x7)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /*
     * End-of-life admission makes WZSL (= MDTS) a hard limit. It counts the
     * metadata too when it is interleaved with the data (NVM 1.2, Figure
     * 120): FEMU does not report CTRATT.MEM.
     */
    if (n->eol_admit) {
        uint64_t bytes = (uint64_t)nlb << ns->lbaf.lbads;

        if (NVME_ID_NS_FLBAS_EXTENDED(ns->id_ns.flbas)) {
            bytes += (uint64_t)nlb * le16_to_cpu(ns->lbaf.ms);
        }
        if (nvme_check_mdts(n, bytes)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    /* Non-wrapping bound test: nvme_deallocate_range zeroes the backing store,
     * so slba + nlb must not overflow past the namespace and drive an
     * out-of-range memset. */
    if (slba >= ns->id_ns.nsze || nlb > ns->id_ns.nsze - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), slba, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }

    /*
     * durable_at_done keeps the before-images of data bytes only, so a
     * namespace with metadata cannot take a programming Write Zeroes.
     */
    if (!deac && n->durable_at_done && (femu_pi_type(ns) || nvme_ns_ms(ns))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (femu_pi_type(ns)) {
        return femu_pi_zeroes(n, ns, cmd);
    }

    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }

    /* Write Zeroes carries directives as Write does, with a 3-bit DTYPE */
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (control >> 4) & 0x7;
    }

    /*
     * Zero the backing store for the range either way. With the Deallocate bit
     * (and WZDS advertised) the blocks become deallocated -- clear the util bits
     * so DULBE applies and the device may reclaim them. Without it, the blocks
     * hold written zeros, so mark them allocated. nvme_deallocate_range already
     * zeroes the backend; for the non-deallocate case zero then mark written.
     */
    if (deac) {
        /*
         * The blocks read back zeros now, also ones Write Uncorrectable
         * marked (OCP NVMe-IO-6): a Write Zeroes modifies them.
         */
        nvme_zero_range(n, ns, slba, nlb, FEMU_ZERO_CLEAR_LSI);
        /* a write of zeros: the namespace no longer reads as erased */
        nvme_note_ns_write(ns);
        bbssd_durable_patch(ns, slba, nlb, FEMU_DURABLE_ZEROES_DEAC);
    } else if (n->durable_at_done || n->awupf_lbas || n->sdc) {
        /*
         * The zeros go to the FTL as a write's payload: it takes each
         * page's before-image there, before the bytes change, and
         * awupf_lbas makes a short one one transaction.
         */
        req->write_data = g_malloc0((size_t)nlb << ns->lbaf.lbads);
        req->slba = slba;
    } else {
        /* kpio: the key id the admission took (femu_kpio_io) */
        nvme_zero_range_kid(n, ns, slba, nlb, FEMU_ZERO_WRITTEN,
                            req->kpio_kid);
    }
    /* HBMW counts every Write Zeroes, the Deallocate bit or not (4.1.4.6) */
    nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb, !deac);

    return NVME_SUCCESS;
}

static uint16_t nvme_write_uncor(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req)
{
    NvmeRwCmd *rw = (NvmeRwCmd *)cmd;
    uint64_t slba = le64_to_cpu(rw->slba);
    uint32_t nlb  = le16_to_cpu(rw->nlb) + 1;
    uint16_t control = le16_to_cpu(rw->control);
    uint16_t status;

    /* DTYPE is CDW12 bits 23:20 and DSPEC CDW13 31:16 (NVM 1.2, Fig 77, 78) */
    if (nvme_dp_dtype_invalid(ns, (control >> 4) & 0xf)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (slba > le64_to_cpu(ns->id_ns.nsze) ||
        nlb > le64_to_cpu(ns->id_ns.nsze) - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), slba + nlb, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }

    status = bbssd_drain_namespace(ns, req->stime, &req->reqlat);
    if (status) {
        return status;
    }
    nvme_mark_uncorrectable(ns, slba, nlb);
    bbssd_durable_patch(ns, slba, nlb, FEMU_DURABLE_UNCOR);

    /* HBMW counts it (NVM 1.2, 4.1.4.6); bbssd counts in the FTL thread */
    req->slba = slba;
    req->nlb = nlb;
    if (n->subsys && n->subsys->endgrp.fdp.enabled) {
        req->fdp_dspec = le16_to_cpu(rw->dspec);
        req->fdp_dtype = (control >> 4) & 0xf;
        nvme_fdp_host_write(n, ns, req->fdp_dtype, req->fdp_dspec, nlb,
                            false);
    }

    return NVME_SUCCESS;
}

/* ========== FDP IO Command Helpers ========== */

/* PHNDL is bits (15 - RGIF):0 of a placement identifier (Base 2.3, Fig 290) */
uint16_t nvme_pid2ph(NvmeNamespace *ns, uint16_t pid)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return pid;
    }

    return pid & ((1 << (16 - rgif)) - 1);
}

uint16_t nvme_pid2rg(NvmeNamespace *ns, uint16_t pid)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return 0;
    }

    return pid >> (16 - rgif);
}

static inline bool nvme_ph_valid(NvmeNamespace *ns, uint16_t ph)
{
    return ph < ns->fdp.nphs;
}

static inline bool nvme_rg_valid(NvmeEnduranceGroup *endgrp, uint16_t rg)
{
    return rg < endgrp->fdp.nrg;
}

static inline uint16_t nvme_make_pid(NvmeNamespace *ns, uint16_t rg,
                                     uint16_t ph)
{
    uint16_t rgif = ns->endgrp->fdp.rgif;

    if (!rgif) {
        return ph;
    }

    return (rg << (16 - rgif)) | ph;
}

bool nvme_parse_pid(NvmeNamespace *ns, uint16_t pid,
                    uint16_t *ph, uint16_t *rg)
{
    *rg = nvme_pid2rg(ns, pid);
    *ph = nvme_pid2ph(ns, pid);

    return nvme_ph_valid(ns, *ph) && nvme_rg_valid(ns->endgrp, *rg);
}

/*
 * Whether handle @ruh has event @type enabled. The FTL thread and the pollers
 * ask while Set Features may change the filter; a 64-bit atomic is not on
 * every host, so the ring's lock guards the filter too.
 */
bool nvme_fdp_event_enabled(NvmeEnduranceGroup *eg, NvmeRuHandle *ruh,
                            uint8_t type)
{
    bool on;

    qemu_mutex_lock(&eg->fdp.events_lock);
    on = (ruh->event_filter >> nvme_fdp_evf_shifts[type]) & 0x1;
    qemu_mutex_unlock(&eg->fdp.events_lock);
    return on;
}

/* turn the event types in @mask on or off for handle @ruh */
void nvme_fdp_event_filter_set(NvmeEnduranceGroup *eg, NvmeRuHandle *ruh,
                               uint64_t mask, bool on)
{
    qemu_mutex_lock(&eg->fdp.events_lock);
    if (on) {
        ruh->event_filter |= mask;
    } else {
        ruh->event_filter &= ~mask;
    }
    qemu_mutex_unlock(&eg->fdp.events_lock);
}

/*
 * Append one event to a ring of the endurance group. A poller and the FTL
 * thread both append and the admin path reads, and each append used to run the
 * index arithmetic unlocked: between the increment and the wrap the next index
 * briefly held the ring's length, so a second writer that read it then wrote a
 * whole event past the end of the array. The caller builds the event first, so
 * the copy under the lock never leaves a half-filled entry for the reader.
 */
void nvme_fdp_record_event(FemuCtrl *n, NvmeEnduranceGroup *eg, bool host,
                           const NvmeFdpEvent *ev)
{
    NvmeFdpEventBuffer *ebuf = host ? &eg->fdp.host_events :
                                      &eg->fdp.ctrl_events;
    unsigned int slot;

    qemu_mutex_lock(&eg->fdp.events_lock);
    slot = ebuf->next;
    ebuf->events[slot] = *ev;
    /* the Timestamp feature's current value (Base 2.3, Figure 296) */
    ebuf->events[slot].timestamp = cpu_to_le64(nvme_timestamp(n));
    ebuf->next = (slot + 1) % NVME_FDP_MAX_EVENTS;
    if (ebuf->nelems == NVME_FDP_MAX_EVENTS) {
        ebuf->start = ebuf->next;   /* full: the oldest is overwritten */
    } else {
        ebuf->nelems++;
    }
    qemu_mutex_unlock(&eg->fdp.events_lock);
}

/* Report that the unit a handle is leaving still had room for writes */
void nvme_fdp_note_ru_left(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid,
                           const NvmeReclaimUnit *ru)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;
    uint16_t ph, rg, ruhid;

    if (!ru->ruamw || !nvme_parse_pid(ns, pid, &ph, &rg)) {
        return;
    }
    ruhid = ns->fdp.phs[ph];
    if (nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                               FDP_EVT_RU_NOT_FULLY_WRITTEN)) {
        NvmeFdpEvent e = {
            .type = FDP_EVT_RU_NOT_FULLY_WRITTEN,
            .flags = FDPEF_PIV | FDPEF_NSIDV | FDPEF_LV,
            .pid = cpu_to_le16(pid),
            .nsid = cpu_to_le32(ns->id),
            .rgid = cpu_to_le16(rg),
            .ruhid = cpu_to_le16(ruhid),
        };

        nvme_fdp_record_event(n, endgrp, true, &e);
    }
}

/*
 * A write named placement identifier @pid, which @ns does not have. The
 * controller placed it through placement handle 0 in group @rg, and the
 * event names that group and handle (Base 2.3, Figure 296).
 */
void nvme_fdp_note_invalid_pid(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid,
                               uint16_t rg)
{
    NvmeEnduranceGroup *endgrp = ns->endgrp;
    uint16_t ruhid = ns->fdp.phs[0];
    NvmeFdpEvent e = {
        .type = FDP_EVT_INVALID_PID,
        .flags = FDPEF_PIV | FDPEF_NSIDV | FDPEF_LV,
        .pid = cpu_to_le16(pid),
        .nsid = cpu_to_le32(ns->id),
        .rgid = cpu_to_le16(rg),
        .ruhid = cpu_to_le16(ruhid),
    };

    if (nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                               FDP_EVT_INVALID_PID)) {
        nvme_fdp_record_event(n, endgrp, true, &e);
    }
}

/* the placement handle through which @ns reaches handle @ruhid, or -1 */
int nvme_ns_ruh_ph(NvmeNamespace *ns, uint16_t ruhid)
{
    for (uint16_t ph = 0; ns->fdp.phs && ph < ns->fdp.nphs; ph++) {
        if (ns->fdp.phs[ph] == ruhid) {
            return ph;
        }
    }
    return -1;
}

/*
 * The namespace an event about handle @ruhid names. Namespaces may share a
 * handle, so the FTL passes the one whose data the event is about, @ns, when
 * it has one. Else, or when @ns does not use the handle, the first namespace
 * that does; with none, @ns.
 */
static NvmeNamespace *nvme_fdp_event_ns(FemuCtrl *n, NvmeNamespace *ns,
                                        uint16_t ruhid)
{
    if (ns && nvme_ns_ruh_ph(ns, ruhid) >= 0) {
        return ns;
    }
    for (uint32_t i = 1; i <= n->namespace_limit; i++) {
        NvmeNamespace *o = nvme_ns(n, i);

        if (o && nvme_ns_ruh_ph(o, ruhid) >= 0) {
            return o;
        }
    }
    return ns;
}

/*
 * Fill the location of a controller event about handle @ruhid in group @rg.
 * The handle is always known; the namespace when nvme_fdp_event_ns() finds
 * one, and the placement identifier when that namespace reaches the handle
 * through one of its placement handles. Returns the namespace named.
 */
static NvmeNamespace *nvme_fdp_ctrl_event_loc(FemuCtrl *n, NvmeNamespace *ns,
                                              uint16_t rg, uint16_t ruhid,
                                              NvmeFdpEvent *e)
{
    e->flags = FDPEF_LV;
    e->rgid = cpu_to_le16(rg);
    e->ruhid = cpu_to_le16(ruhid);
    ns = nvme_fdp_event_ns(n, ns, ruhid);
    if (!ns) {
        return NULL;
    }
    e->flags |= FDPEF_NSIDV;
    e->nsid = cpu_to_le32(ns->id);
    if (nvme_ns_ruh_ph(ns, ruhid) >= 0) {
        e->flags |= FDPEF_PIV;
        e->pid = cpu_to_le16(nvme_make_pid(ns, rg, nvme_ns_ruh_ph(ns, ruhid)));
    }
    return ns;
}

/*
 * Report that collection or a refresh moved @nlb written blocks of Initially
 * Isolated data out of a unit of handle @ruhid; with @lbav, @lba is one of
 * them, in @ns. A count of 0 means none is reported.
 */
void nvme_fdp_note_media_realloc(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                 uint16_t ruhid, uint64_t nlb, bool lbav,
                                 uint64_t lba)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEventRealloc r = {
        .nlbam = cpu_to_le16(MIN(nlb, UINT16_MAX)),
    };
    NvmeFdpEvent e = { .type = FDP_EVT_MEDIA_REALLOC };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_MEDIA_REALLOC)) {
        return;
    }
    /* the LBA is one of @ns's, so only when the event names @ns */
    if (nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e) == ns && ns && lbav) {
        r.sef = FDP_REALLOC_LBAV;
        r.lba = cpu_to_le64(lba);
    }
    memcpy(e.type_specific, &r, sizeof(r));
    nvme_fdp_record_event(n, endgrp, false, &e);
}

/*
 * Report that a move, not the host, changed the unit handle @ruhid references
 * in group @rg.
 */
void nvme_fdp_note_ruh_modified(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                uint16_t ruhid)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEvent e = { .type = FDP_EVT_RUH_IMPLICIT_RU_CHANGE };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_RUH_IMPLICIT_RU_CHANGE)) {
        return;
    }
    nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e);
    nvme_fdp_record_event(n, endgrp, false, &e);
}

/*
 * Report that the controller moved handle @ruhid in group @rg to a new unit
 * because its unit stayed open too long (pd_open_close_sec): host event
 * 01h, Reclaim Unit Active Time Limit Exceeded.
 */
void nvme_fdp_note_ru_time_limit(FemuCtrl *n, NvmeNamespace *ns, uint16_t rg,
                                 uint16_t ruhid)
{
    NvmeEnduranceGroup *endgrp = &n->subsys->endgrp;
    NvmeFdpEvent e = { .type = FDP_EVT_RU_ATL_EXCEEDED };

    if (!nvme_fdp_event_enabled(endgrp, &endgrp->fdp.ruhs[ruhid],
                                FDP_EVT_RU_ATL_EXCEEDED)) {
        return;
    }
    nvme_fdp_ctrl_event_loc(n, ns, rg, ruhid, &e);
    nvme_fdp_record_event(n, endgrp, true, &e);
}

/*
 * A handle with no media behind it leaves a written unit by starting a fresh
 * one. An empty unit may stay (Base 2.3, 7.4.1.1), and the handle then does
 * not move, so no event. The caller holds stats_lock.
 */
bool nvme_update_ruh(FemuCtrl *n, NvmeNamespace *ns, uint16_t pid)
{
    NvmeRuHandle *ruh;
    NvmeReclaimUnit *ru;
    uint16_t ph, rg;

    if (!nvme_parse_pid(ns, pid, &ph, &rg)) {
        return false;
    }

    ruh = &ns->endgrp->fdp.ruhs[ns->fdp.phs[ph]];
    ru = ruh->rus[rg];
    if (ru->ruamw != ruh->ruamw) {
        nvme_fdp_note_ru_left(n, ns, pid, ru);
        ru->ruamw = ruh->ruamw;
    }

    return true;
}

/*
 * Count a host write of @nlb blocks to NoSSD namespace @ns, placed by
 * @dtype and @dspec. HBMW counts what the host asked to write (NVM 1.2,
 * 4.1.4.6). NoSSD has no NAND model: with @media the backend keeps each
 * byte once and no controller write exists, so MBMW adds the same (Base
 * 2.3, Figure 293) and the unit of the handle fills by the blocks; a full
 * unit gives the handle a fresh one. Without @media (Write Zeroes with
 * Deallocate, Write Uncorrectable) no user data is stored, as on bbssd.
 * Nothing is erased. bbssd counts its writes in the FTL.
 */
void nvme_fdp_host_write(FemuCtrl *n, NvmeNamespace *ns, uint8_t dtype,
                         uint16_t dspec, uint64_t nlb, bool media)
{
    NvmeEnduranceGroup *eg = ns->endgrp;
    uint64_t bytes = nlb << ns->lbaf.lbads;
    NvmeRuHandle *ruh;
    NvmeReclaimUnit *ru;
    uint64_t full;
    uint16_t ph, rg;
    bool placed;

    if (!eg || !eg->fdp.enabled || !NS_NOSSD(ns) || !ns->fdp.phs || !nlb) {
        return;
    }

    qemu_mutex_lock(&eg->fdp.stats_lock);
    placed = dtype == NVME_DIRECTIVE_DATA_PLACEMENT &&
             nvme_parse_pid(ns, dspec, &ph, &rg);
    if (!placed) {
        /* placement handle 0, in a group the controller selects (8.1.11) */
        ph = 0;
        rg = eg->fdp.rg_next;
        eg->fdp.rg_next = (rg + 1) % eg->fdp.nrg;
        if (dtype == NVME_DIRECTIVE_DATA_PLACEMENT) {
            nvme_fdp_note_invalid_pid(n, ns, dspec, rg);
        }
    }
    ruh = &eg->fdp.ruhs[ns->fdp.phs[ph]];
    nvme_fdp_stat_add128(eg->fdp.hbmw, bytes);
    nvme_fdp_stat_inc(&ruh->hbmw, bytes);
    if (media) {
        nvme_fdp_stat_add128(eg->fdp.mbmw, bytes);
        nvme_fdp_stat_inc(&ruh->mbmw, bytes);

        /* realize and Format keep a unit at one block or more */
        ru = ruh->rus[rg];
        full = ruh->ruamw;
        if (nlb < ru->ruamw) {
            ru->ruamw -= nlb;
        } else {
            ru->ruamw = full - (nlb - ru->ruamw) % full;
        }
    }
    qemu_mutex_unlock(&eg->fdp.stats_lock);
}

static uint16_t nvme_io_mgmt_recv_ruhs(FemuCtrl *n, NvmeRequest *req,
                                       size_t len)
{
    NvmeNamespace *ns = req->ns;
    NvmeEnduranceGroup *endgrp;
    NvmeRuhStatus *hdr;
    NvmeRuhStatusDescr *ruhsd;
    unsigned int nruhsd;
    uint16_t rg, ph, *ruhid;
    size_t trans_len;
    g_autofree uint8_t *buf = NULL;
    NvmeCmd *cmd = &req->cmd;

    if (!n->subsys) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (ns->id == 0 || ns->id == 0xffffffff) {
        return NVME_INVALID_NSID | NVME_DNR;
    }

    if (!n->subsys->endgrp.fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    if (!ns->endgrp) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    endgrp = ns->endgrp;
    nruhsd = ns->fdp.nphs * endgrp->fdp.nrg;
    trans_len = sizeof(NvmeRuhStatus) + nruhsd * sizeof(NvmeRuhStatusDescr);
    buf = g_malloc0(trans_len);
    trans_len = MIN(trans_len, len);

    hdr = (NvmeRuhStatus *)buf;
    ruhsd = (NvmeRuhStatusDescr *)(buf + sizeof(NvmeRuhStatus));
    hdr->nruhsd = cpu_to_le16(nruhsd);

    /* NoSSD writes change RUAMW on the pollers under this lock */
    qemu_mutex_lock(&endgrp->fdp.stats_lock);
    ruhid = ns->fdp.phs;
    for (ph = 0; ph < ns->fdp.nphs; ph++, ruhid++) {
        NvmeRuHandle *ruh = &endgrp->fdp.ruhs[*ruhid];

        for (rg = 0; rg < endgrp->fdp.nrg; rg++, ruhsd++) {
            uint16_t pid = nvme_make_pid(ns, rg, ph);
            /* the FTL thread publishes a handle's unit with qatomic_set */
            NvmeReclaimUnit *ru = qatomic_read(&ruh->rus[rg]);
            ruhsd->pid = cpu_to_le16(pid);
            ruhsd->ruhid = cpu_to_le16(*ruhid);
            ruhsd->earutr = 0;
            ruhsd->ruamw = cpu_to_le64(ru->ruamw);
        }
    }
    qemu_mutex_unlock(&endgrp->fdp.stats_lock);

    /* zeroes past the report (Base 2.3, 7.3.1.1) */
    return dma_read_cmd_fill(n, cmd, (uint8_t *)buf, trans_len, len);
}

static uint16_t nvme_io_mgmt_recv(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint32_t numd = le32_to_cpu(cmd->cdw11);
    uint8_t mo = (cdw10 & 0xff);
    uint64_t len = ((uint64_t)numd + 1) << 2;

    switch (mo) {
    case NVME_IOMR_MO_NOP:
        return NVME_SUCCESS;
    case NVME_IOMR_MO_RUH_STATUS:
        if (len > UINT32_MAX || nvme_check_mdts(n, len)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        return nvme_io_mgmt_recv_ruhs(n, req, len);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

static uint16_t nvme_io_mgmt_send_ruh_update(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    NvmeNamespace *ns = req->ns;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    /*
     * The count of placement identifiers is the field at bits 31:16; the
     * management operation occupies bits 7:0 of the same dword, so shifting by
     * one mixed the operation into the count and every update naming more than
     * one identifier was refused.
     */
    uint32_t npid = (cdw10 >> 16) + 1;
    unsigned int i;
    g_autofree uint16_t *pids = NULL;
    uint32_t maxnpid;
    uint16_t ph, rg;
    uint16_t ret;

    if (!n->subsys || !n->subsys->endgrp.fdp.enabled) {
        return NVME_FDP_DISABLED | NVME_DNR;
    }

    maxnpid = n->subsys->endgrp.fdp.nrg * n->subsys->endgrp.fdp.nruh;
    /* MAXPIDS is 0's based in the log, and naming every handle is allowed */
    if (unlikely(npid > MIN(NVME_FDP_MAXPIDS, maxnpid))) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    pids = g_new(uint16_t, npid);
    ret = dma_write_cmd(n, cmd, (uint8_t *)pids, npid * sizeof(uint16_t));
    if (ret) {
        return ret;
    }

    /* nothing changes unless every identifier is valid */
    for (i = 0; i < npid; i++) {
        pids[i] = le16_to_cpu(pids[i]);
        if (!nvme_parse_pid(ns, pids[i], &ph, &rg)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    /* units with media behind them belong to the FTL thread, CSD's too */
    if (NS_BBSSD(ns) || NS_CSD(ns)) {
        req->nr_fdp_pids = npid;
        req->fdp_pids = g_steal_pointer(&pids);
        return NVME_SUCCESS;
    }

    /* no NoSSD write of this group comes between two of the updates */
    qemu_mutex_lock(&ns->endgrp->fdp.stats_lock);
    for (i = 0; i < npid; i++) {
        nvme_update_ruh(n, ns, pids[i]);
    }
    qemu_mutex_unlock(&ns->endgrp->fdp.stats_lock);

    return NVME_SUCCESS;
}

static uint16_t nvme_io_mgmt_send(FemuCtrl *n, NvmeRequest *req)
{
    NvmeCmd *cmd = &req->cmd;
    uint32_t cdw10 = le32_to_cpu(cmd->cdw10);
    uint8_t mo = (cdw10 & 0xff);

    switch (mo) {
    case NVME_IOMS_MO_NOP:
        return NVME_SUCCESS;
    case NVME_IOMS_MO_RUH_UPDATE:
        return nvme_io_mgmt_send_ruh_update(n, req);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/* ========== End FDP IO Commands ========== */

static uint16_t nvme_io_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req)
{
    NvmeNamespace *ns;
    uint32_t nsid = le32_to_cpu(cmd->nsid);

    trace_femu_io_cmd(cmd->cid, nsid, cmd->opcode);
    /* Cancel names FFFFFFFFh or an NSID it checks itself (Figure 591) */
    if (unlikely(cmd->opcode == NVME_CMD_CANCEL) && n->cancel) {
        return femu_cancel_cmd(n, cmd, req);
    }
    req->ns = ns = nvme_ns(n, nsid);
    if (!ns) {
        if (nvme_ns_mgmt_cmds(n) && nsid && nsid <= n->namespace_limit) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        femu_err("%s, NVME_INVALID_NSID %" PRIu32 "\n", __func__, nsid);
        return NVME_INVALID_NSID | NVME_DNR;
    }
    /*
     * FUSES is 0: no fused operation is supported, so a command that names
     * one fails (Base 2.3, 3.4.2) and does not run alone. A Compare and
     * Write pair run as two commands would write after a miscompare.
     */
    if (unlikely(cmd->fuse)) {
        /* a SECOND that no FIRST took (fused_cw); 11b is reserved */
        if (n->fused_cw && cmd->fuse == FEMU_FUSE_SECOND) {
            return NVME_CMD_ABORT_MISSING_FUSE | NVME_DNR;
        }
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /* a path that cannot reach the namespace fails its I/O (8.1.1) */
    if (unlikely(n->ana)) {
        uint16_t status = nvme_ana_io_check(n, ns);

        if (status) {
            return status;
        }
    }
    /*
     * The memory and compute command sets reuse NVM opcodes (Memory Fill is
     * 04h, Memory Write 05h), so their namespaces are served before the NVM
     * commands below are matched.
     */
    if (NS_SLM(ns) || NS_CP(ns)) {
        return ns->ext_ops.io_cmd(n, ns, cmd, req);
    }
    /*
     * CC.CSS 000b selects the NVM command set for every I/O queue, so the
     * key-value set runs only when 110b enables all sets (Base 2.3,
     * Figure 41). FEMU's one I/O Command Set combination holds KV.
     */
    if (NS_KVSSD(ns) && NVME_CC_CSS(n->bar.cc) != NVME_CC_CSS_CSI) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    /*
     * The media went read-only at its end of life, or after a failed
     * power-loss protection, before this write-class command was
     * admitted: it fails with nothing changed. Status 82h is the
     * one for media that is read-only; Namespace Is Write Protected is only
     * for the namespace write protection state (Base 2.3, Figure 102).
     */
    if (unlikely(req->eol_ro) &&
        (cmd->opcode == NVME_CMD_WRITE ||
         nvme_ns_io_effects(n, ns, cmd->opcode))) {
        return NVME_WRITE_TO_RO | NVME_DNR;
    }
    /* Namespace Write Protection (Figure 671) */
    if (unlikely(n->ns_wp)) {
        bool noop;
        uint16_t status = femu_wp_io(ns, cmd, &noop);

        if (status || noop) {
            return status;
        }
    }
    /* a Sanitize Namespace in progress on it: all but Flush (8.1.26.5) */
    if (unlikely(qatomic_read(&ns->san_busy)) &&
        cmd->opcode != NVME_CMD_FLUSH) {
        return NVME_SANITIZE_NS_IN_PROGRESS;
    }
    /* a sanitize in progress refuses every I/O command but Flush */
    if (unlikely(nvme_sanitize_busy(n)) && cmd->opcode != NVME_CMD_FLUSH) {
        return NVME_SANITIZE_IN_PROGRESS;
    }
    /* Reservations (Base 2.3, Figure 703): the read and write groups */
    if (unlikely(n->reservations) && nvme_resv_ns(n, ns)) {
        uint16_t status;

        if (nvme_resv_opcode(cmd->opcode)) {
            return nvme_resv_io(n, ns, cmd);
        }
        status = nvme_resv_cmd_check(n, ns, cmd->opcode);
        if (status) {
            return status;
        }
        req->resv_gen = qatomic_read(&ns->resv->preempt_gen);
    }
    /* x-opal: the locking ranges and the MBR shadow (SIIS 6.7) */
    if (unlikely(n->opal)) {
        uint16_t status;

        if (femu_opal_io(n, ns, cmd, req, &status)) {
            return status;
        }
    }
    /* kpio: the key tag of each I/O (Base 8.1.14) */
    if (unlikely(n->kpio_view)) {
        uint16_t status;

        if (femu_kpio_io(n, ns, cmd, req, &status)) {
            return status;
        }
    }

    switch (cmd->opcode) {
    case NVME_CMD_FLUSH:
        if ((!n->vwc || !n->features.volatile_wc) &&
            !(n->bb_params.prog_mode &&
              !strncmp(n->bb_params.prog_mode, "oneshot-", 8))) {
            return NVME_SUCCESS;
        }
        return nvme_flush(n, ns, cmd, req);
    /*
     * The optional commands run where the registry lists them, which is also
     * what the Commands Supported and Effects log and ONCS report.
     */
    case NVME_CMD_DSM:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_dsm(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_COMPARE:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            if (NS_ZNSSD(ns)) {
                uint16_t status = zns_check_compare(ns, cmd);

                if (status) {
                    return status;
                }
            }
            return nvme_compare(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_WRITE_ZEROES:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_write_zeros(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_COPY:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_copy(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_VERIFY:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_verify(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_WRITE_UNCOR:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_write_uncor(n, ns, cmd, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_IO_MGMT_RECV:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_io_mgmt_recv(n, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    case NVME_CMD_IO_MGMT_SEND:
        if (nvme_ns_io_effects(n, ns, cmd->opcode)) {
            return nvme_io_mgmt_send(n, req);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    default: {
        uint16_t ext_rc = NVME_INVALID_OPCODE | NVME_DNR;

        /* dispatch on the namespace's mode, not the controller's */
        if (ns->ext_ops.io_cmd) {
            ext_rc = ns->ext_ops.io_cmd(n, ns, cmd, req);
            if ((ext_rc & 0x7ff) != NVME_INVALID_OPCODE) {
                return ext_rc;
            }
        }
        if (unlikely(n->policy_plugin_inst != NULL) &&
            cmd->opcode >= 0xc0 &&
            n->policy_plugin_inst->desc->handle_vendor_cmd) {
            FemuVendorCmd vcmd;
            uint8_t kbuf[4096];
            uint32_t xfer = 0;
            uint8_t dir = cmd->opcode & 0x3;
            uint64_t prp1 = le64_to_cpu(cmd->dptr.prp1);

            memset(&vcmd, 0, sizeof(vcmd));
            vcmd.opcode = cmd->opcode;
            vcmd.flags = cmd->fuse;
            vcmd.cid = le16_to_cpu(cmd->cid);
            vcmd.nsid = le32_to_cpu(cmd->nsid);
            vcmd.cdw10 = le32_to_cpu(cmd->cdw10);
            vcmd.cdw11 = le32_to_cpu(cmd->cdw11);
            vcmd.cdw12 = le32_to_cpu(cmd->cdw12);
            vcmd.cdw13 = le32_to_cpu(cmd->cdw13);
            vcmd.cdw14 = le32_to_cpu(cmd->cdw14);
            vcmd.cdw15 = le32_to_cpu(cmd->cdw15);
            vcmd.now_ns = req->stime;
            if (dir && prp1 && vcmd.cdw10 > 0) {
                uint64_t pg_off = prp1 & (n->page_size - 1);

                xfer = MIN(vcmd.cdw10, (uint32_t)sizeof(kbuf));
                if (pg_off + xfer > n->page_size) {
                    return NVME_INVALID_FIELD | NVME_DNR;
                }
                vcmd.data = kbuf;
                vcmd.data_len = xfer;
                if (dir & 0x1) {
                    if (pci_dma_read(&n->parent_obj, prp1, kbuf,
                                     xfer) != MEMTX_OK) {
                        return NVME_DATA_TRAS_ERROR | NVME_DNR;
                    }
                } else {
                    memset(kbuf, 0, xfer);
                }
            }
            if (femu_plugin_handle_vendor_cmd(n->policy_plugin_inst, &vcmd)) {
                if ((dir & 0x2) && xfer && prp1) {
                    if (pci_dma_write(&n->parent_obj, prp1, kbuf,
                                      xfer) != MEMTX_OK) {
                        return NVME_DATA_TRAS_ERROR | NVME_DNR;
                    }
                }
                req->cqe.n.result = cpu_to_le32(vcmd.cqe_dw0);
                req->reqlat = vcmd.modeled_lat_ns;
                return vcmd.status;
            }
        }
        if (ns->ext_ops.io_cmd) {
            return ext_rc;
        }

        femu_err("%s, NVME_INVALID_OPCODE\n", __func__);
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
    }
}

void nvme_post_cqes_io(void *opaque)
{
    NvmeCQueue *cq = opaque;
    NvmeRequest *req, *next;
    int64_t cur_time, ntt = 0;
    int processed = 0;

    QTAILQ_FOREACH_SAFE(req, &cq->req_list, entry, next) {
        if (nvme_cq_full(cq)) {
            break;
        }

        cur_time = femu_dev_now(cq->ctrl);
        if (cq->cqid != 0 && cur_time < req->expire_time) {
            ntt = req->expire_time;
            break;
        }

        nvme_post_cqe(cq, req);
        processed++;
    }

    if (ntt == 0) {
        ntt = femu_dev_now(cq->ctrl) + CQ_POLLING_PERIOD_NS;
    }

    /* Only interrupt guest when we "do" complete some I/Os */
    if (processed > 0) {
        nvme_cq_notify(cq->ctrl, cq);
    }
}

/* The opt-in model accesses payloads on the same thread as its write buffer. */
uint16_t nvme_power_io(FemuCtrl *n, NvmeRequest *req)
{
    return nvme_io_cmd(n, &req->cmd, req);
}
