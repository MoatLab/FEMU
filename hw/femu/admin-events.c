/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Asynchronous events and changed namespace notices */
#include "qemu/osdep.h"
#include "nvme.h"
#include "trace.h"
#include "admin-internal.h"

static bool nvme_is_ns_notice(const NvmeAsyncEvent *event)
{
    return event->result.event_type == NVME_AER_TYPE_NOTICE &&
           event->result.event_info == 0 &&
           event->result.log_page == NVME_LOG_CHANGED_NS_LIST;
}

/*
 * The OCP 2.7 Media Ready event (DSSD-AEN-2): vendor type, information
 * 01h, log 00h. It is a One-Shot event, so posting it masks nothing.
 */
static bool nvme_is_one_shot(const NvmeAsyncEvent *event)
{
    return event->result.event_type == NVME_AER_TYPE_VENDOR_SPECIFIC &&
           event->result.event_info == 0x01 && event->result.log_page == 0;
}

void nvme_ns_changed(FemuCtrl *n, uint32_t nsid, bool notify)
{
    uint32_t i;

    /* NVMe-MI NAC: any condition that can cause the event (Figure 97) */
    femu_mi_latch(n, FEMU_MI_NAC);
    if (!nvme_ns_mgmt_cmds(n)) {
        return;
    }
    if (n->changed_nsids[0] != NVME_NSID_BROADCAST) {
        for (i = 0; i < n->changed_ns_count; i++) {
            if (n->changed_nsids[i] >= nsid) {
                break;
            }
        }
        if (i == n->changed_ns_count || n->changed_nsids[i] != nsid) {
            if (n->changed_ns_count == ARRAY_SIZE(n->changed_nsids)) {
                memset(n->changed_nsids, 0, sizeof(n->changed_nsids));
                n->changed_nsids[0] = NVME_NSID_BROADCAST;
                n->changed_ns_count = 1;
            } else {
                memmove(&n->changed_nsids[i + 1], &n->changed_nsids[i],
                        (n->changed_ns_count - i) * sizeof(uint32_t));
                n->changed_nsids[i] = nsid;
                n->changed_ns_count++;
            }
        }
    }
    if (notify && (n->features.async_config & NVME_AEC_NS_ATTR) &&
        !n->ns_notice_pending) {
        n->ns_notice_pending = true;
        nvme_enqueue_event(n, NVME_AER_TYPE_NOTICE, 0,
                            NVME_LOG_CHANGED_NS_LIST);
    }
}

static void nvme_clear_ns_notice(FemuCtrl *n)
{
    NvmeAsyncEvent *event;
    NvmeAsyncEvent *next;

    n->ns_notice_pending = false;
    n->ns_notice_masked = false;
    qemu_mutex_lock(&n->aer_lock);
    QSIMPLEQ_FOREACH_SAFE(event, &n->aer_queue, entry, next) {
        if (nvme_is_ns_notice(event)) {
            QSIMPLEQ_REMOVE(&n->aer_queue, event, NvmeAsyncEvent, entry);
            n->aer_queued--;
            g_free(event);
        }
    }
    qemu_mutex_unlock(&n->aer_lock);
    femu_lsi_room(n);
}

uint16_t nvme_changed_ns_log(FemuCtrl *n, NvmeCmd *cmd, uint32_t len,
                             uint64_t off, bool rae)
{
    uint32_t list[1024] = { 0 };
    uint16_t status;

    if (!nvme_ns_mgmt_cmds(n)) {
        return NVME_INVALID_LOG_ID | NVME_DNR;
    }
    if (off >= sizeof(list)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    for (uint32_t i = 0; i < n->changed_ns_count; i++) {
        list[i] = cpu_to_le32(n->changed_nsids[i]);
    }
    status = dma_read_prp(n, (uint8_t *)list + off,
                          MIN(len, sizeof(list) - off),
                          le64_to_cpu(cmd->dptr.prp1),
                          le64_to_cpu(cmd->dptr.prp2));
    if (!status) {
        /* The list is since the last successful read; RAE retains the event. */
        memset(n->changed_nsids, 0, sizeof(n->changed_nsids));
        n->changed_ns_count = 0;
        if (!rae) {
            nvme_clear_ns_notice(n);
        }
    }
    return status;
}

/*
 * Controller events past this many queued are dropped, so the queue stays
 * bounded. An event about a namespace is not counted against it: identical
 * events coalesce, so each namespace holds at most one entry per kind of
 * event, and the only such event today is Zone Descriptor Changed. Dropping
 * one lost that namespace's notice for good, as nothing raises it again.
 * FEMU_AER_MAX_NS_QUEUED still caps the whole queue against a new caller.
 */
#define FEMU_AER_MAX_QUEUED     16
#define FEMU_AER_MAX_NS_QUEUED  (FEMU_AER_MAX_QUEUED + NVME_MAX_NAMESPACES)

/*
 * Post one admin completion, with @status, for an entry the controller had
 * been holding.
 */
void nvme_post_held_cqe(FemuCtrl *n, const NvmeAerHold *hold,
                        const NvmeAerResult *result, uint32_t nsid,
                        uint16_t status)
{
    NvmeCQueue *cq = n->cq[hold->cqid];
    NvmeSQueue *sq = n->sq[hold->sqid];
    NvmeCqe cqe;

    /*
     * is_active is not checked here: it marks a queue brought up by Create I/O
     * Completion Queue, and the admin queue an Async Event Request arrives on
     * is built at controller enable instead, so it never carries the flag.
     */
    if (!cq) {
        return;
    }

    memset(&cqe, 0, sizeof(cqe));
    memcpy(&cqe.n.result, result, sizeof(*result));
    cqe.n.rsvd = cpu_to_le32(nsid);
    cqe.cid = hold->cid;
    cqe.status = cpu_to_le16(status << 1 | cq->phase);
    cqe.sq_id = cpu_to_le16(hold->sqid);
    /* where the queue head is now, not where it was when the request came */
    cqe.sq_head = cpu_to_le16(sq ? sq->head : hold->sq_head);

    nvme_write_cqe(n, cq, &cqe);
    nvme_inc_cq_tail(cq);
    nvme_isr_notify_admin(cq);
}

/*
 * Hand queued events to the Async Event Requests the host has outstanding.
 *
 * One event of a given type is reported at a time: posting sets that type in
 * aer_mask, and the mask is only cleared when the host reads the log page the
 * event pointed at. Until then further events of that type stay queued, so the
 * host is not told the same thing twice before it has looked.
 */
/*
 * Post queued events. Only ever called from the vCPU thread or from the
 * aer_bh bottom half, both of which hold the BQL, so outstanding_aers,
 * aer_mask and aer_held need no lock of their own. aer_lock covers just the
 * queue and its count, which a poller thread also appends to.
 */
void nvme_process_aers(FemuCtrl *n)
{
    /* an events_file cfs stopped the controller: no AER until a reset */
    if (unlikely(n->fs_cfs)) {
        return;
    }
    for (;;) {
        NvmeAsyncEvent *event = NULL, *cand, *next;

        /* a full completion queue takes the event once the host makes room */
        if (n->outstanding_aers) {
            NvmeCQueue *cq = n->cq[n->aer_held[n->outstanding_aers - 1].cqid];

            if (cq && nvme_cq_full(cq)) {
                return;
            }
        }

        qemu_mutex_lock(&n->aer_lock);
        QSIMPLEQ_FOREACH_SAFE(cand, &n->aer_queue, entry, next) {
            if (!n->outstanding_aers) {
                break;          /* nothing to complete it with */
            }
            if (nvme_is_ns_notice(cand) ? n->ns_notice_masked :
                !nvme_is_one_shot(cand) &&
                n->aer_mask & (1 << cand->result.event_type)) {
                continue;       /* already reported, awaiting the log read */
            }
            QSIMPLEQ_REMOVE(&n->aer_queue, cand, NvmeAsyncEvent, entry);
            n->aer_queued--;
            event = cand;
            break;
        }
        qemu_mutex_unlock(&n->aer_lock);

        if (!event) {
            return;
        }
        /* an alert is checked against the page it announces */
        if (femu_lsi_is_alert(event) && !femu_lsi_post(n)) {
            g_free(event);
            continue;
        }

        if (nvme_is_ns_notice(event)) {
            n->ns_notice_masked = true;
        } else if (!nvme_is_one_shot(event)) {
            n->aer_mask |= 1 << event->result.event_type;
            n->aer_shown[event->result.event_type].log_page =
                event->result.log_page;
            n->aer_shown[event->result.event_type].nsid = event->nsid;
        }
        n->outstanding_aers--;

        nvme_post_held_cqe(n, &n->aer_held[n->outstanding_aers],
                           &event->result, event->nsid, NVME_SUCCESS);
        g_free(event);
        femu_lsi_room(n);
    }
}

/*
 * Raise an asynchronous event, reporting it as soon as an AER is available. An
 * event about one namespace names it in dword 1 of the completion.
 */
bool nvme_enqueue_ns_event(FemuCtrl *n, uint8_t event_type, uint8_t event_info,
                           uint8_t log_page, uint32_t nsid)
{
    NvmeAsyncEvent *event;
    NvmeAsyncEvent *dup;
    uint32_t ctrl_queued = 0;

    trace_femu_aer_enqueue(event_type, event_info, log_page, nsid);
    event = g_new0(NvmeAsyncEvent, 1);
    event->result.event_type = event_type;
    event->result.event_info = event_info;
    event->result.log_page = log_page;
    event->nsid = nsid;

    qemu_mutex_lock(&n->aer_lock);
    /*
     * One queued copy of an event says all a second would, and copies would
     * fill the queue and push out other namespaces' events.
     */
    QSIMPLEQ_FOREACH(dup, &n->aer_queue, entry) {
        if (dup->result.event_type == event_type &&
            dup->result.event_info == event_info &&
            dup->result.log_page == log_page && dup->nsid == nsid) {
            qemu_mutex_unlock(&n->aer_lock);
            g_free(event);
            return true;
        }
        ctrl_queued += !dup->nsid;
    }
    if (nsid ? n->aer_queued >= FEMU_AER_MAX_NS_QUEUED :
               ctrl_queued >= FEMU_AER_MAX_QUEUED) {
        qemu_mutex_unlock(&n->aer_lock);
        g_free(event);
        return false;
    }
    QSIMPLEQ_INSERT_TAIL(&n->aer_queue, event, entry);
    n->aer_queued++;
    qemu_mutex_unlock(&n->aer_lock);

    /*
     * Posting happens in the bottom half. A zoned namespace raises events from
     * its I/O handler, which runs on a poller thread, and that thread must not
     * touch the admin completion queue the vCPU thread is serving.
     */
    qemu_bh_schedule(n->aer_bh);
    return true;
}

bool nvme_enqueue_event(FemuCtrl *n, uint8_t event_type, uint8_t event_info,
                        uint8_t log_page)
{
    return nvme_enqueue_ns_event(n, event_type, event_info, log_page, 0);
}

/*
 * The host has read, without Retain Asynchronous Event, the log page
 * @log_page of namespace @nsid. With @drop, queued events of the type for
 * that log go: the host has seen the state they describe. Without it they
 * stay, for a change the read did not include. The type stays masked until
 * the host reads the log of the event reported last (Base 2.3, 5.2.2), so a
 * read of another namespace's log leaves it masked. The caller posts what
 * this frees with nvme_process_aers(), outside its own locks.
 */
void nvme_clear_ns_events(FemuCtrl *n, uint8_t event_type, uint8_t log_page,
                          uint32_t nsid, bool drop)
{
    NvmeAsyncEvent *event, *next;

    if (n->aer_shown[event_type].log_page == log_page &&
        n->aer_shown[event_type].nsid == nsid) {
        n->aer_mask &= ~(1 << event_type);
    }

    if (!drop) {
        return;
    }
    qemu_mutex_lock(&n->aer_lock);
    QSIMPLEQ_FOREACH_SAFE(event, &n->aer_queue, entry, next) {
        if (event->result.event_type == event_type &&
            event->result.log_page == log_page && event->nsid == nsid) {
            QSIMPLEQ_REMOVE(&n->aer_queue, event, NvmeAsyncEvent, entry);
            n->aer_queued--;
            g_free(event);
        }
    }
    qemu_mutex_unlock(&n->aer_lock);
    femu_lsi_room(n);
}

void nvme_clear_events(FemuCtrl *n, uint8_t event_type)
{
    NvmeAsyncEvent *event, *next;

    n->aer_mask &= ~(1 << event_type);

    /*
     * Every other place that touches the queue holds this, because a poller
     * can be appending to it: the zoned mode reports a zone taken read only
     * from there. Walking it unlocked can free an entry the bottom half is
     * about to post and leaves the count out of step with the list.
     */
    qemu_mutex_lock(&n->aer_lock);
    QSIMPLEQ_FOREACH_SAFE(event, &n->aer_queue, entry, next) {
        if (event->result.event_type == event_type) {
            QSIMPLEQ_REMOVE(&n->aer_queue, event, NvmeAsyncEvent, entry);
            n->aer_queued--;
            g_free(event);
        }
    }
    qemu_mutex_unlock(&n->aer_lock);
    femu_lsi_room(n);
}
