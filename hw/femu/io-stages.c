/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Per-poller stage histograms and latency attribution */
#include "qemu/osdep.h"
#include "nvme.h"
#include "trace.h"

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

void nvme_stages_note(FemuCtrl *n, int index_poller, NvmeRequest *req,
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
