/* SPDX-License-Identifier: GPL-2.0-or-later */
/* NVMe admin commands for the lifetime of I/O queue pairs. */
#include "qemu/osdep.h"
#include "nvme.h"
#include "femu-sriov.h"
#include "femu-fsched.h"
#include "admin-internal.h"

uint16_t nvme_del_sq(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeDeleteQ *c = (NvmeDeleteQ *)cmd;
    NvmeRequest *req, *next;
    NvmeSQueue *sq;
    NvmeCQueue *cq;
    uint16_t qid = le16_to_cpu(c->qid);
    bool resume;

    if (!qid || nvme_check_sqid(n, qid)) {
        return NVME_INVALID_QID | NVME_DNR;
    }

    sq = n->sq[qid];

    /*
     * Stop the dataplane before taking the queue apart. The request array
     * about to be freed is reachable from the rings and from the poller's
     * pending completions, and the FTL thread may be holding one of its
     * requests right now.
     */
    resume = nvme_pause_pollers(n);
    if (!nvme_check_cqid(n, sq->cqid)) {
        cq = n->cq[sq->cqid];
        QTAILQ_REMOVE(&cq->sq_list, sq, entry);

        nvme_post_cqes_io(cq);
        QTAILQ_FOREACH_SAFE(req, &cq->req_list, entry, next) {
            if (req->sq == sq) {
                QTAILQ_REMOVE(&cq->req_list, req, entry);
                QTAILQ_INSERT_TAIL(&sq->req_list, req, entry);
            }
        }
    }

    /* a hung or parked command of the queue is in no ring */
    if (unlikely(n->fsched)) {
        femu_fsched_reclaim(n, sq, FEMU_FS_WHY_SQ_DELETED);
    }
    nvme_drain_sq(n, sq);
    nvme_free_sq(sq, n);
    nvme_resume_pollers(n, resume);

    return NVME_SUCCESS;
}

uint16_t nvme_create_sq(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeSQueue *sq;
    NvmeCreateSq *c = (NvmeCreateSq *)cmd;

    uint16_t cqid = le16_to_cpu(c->cqid);
    uint16_t sqid = le16_to_cpu(c->sqid);
    uint16_t qsize = le16_to_cpu(c->qsize);
    uint16_t qflags = le16_to_cpu(c->sq_flags);
    uint64_t prp1 = le64_to_cpu(c->prp1);

    if (!cqid || nvme_check_cqid(n, cqid)) {
        return NVME_INVALID_CQID | NVME_DNR;
    }
    /*
     * n->sq is sized nr_io_queues + 1. nvme_check_sqid() returns nonzero both
     * for an out-of-range id and for an id with no live queue, so it cannot by
     * itself reject an out-of-range id here; bound sqid explicitly before it is
     * used to index n->sq in nvme_init_sq().
     */
    if (!sqid || sqid > femu_io_queue_limit(n) || !nvme_check_sqid(n, sqid)) {
        return NVME_INVALID_QID | NVME_DNR;
    }
    /* also before the host has set the entry size (Base 2.3, Figure 510) */
    if (!qsize || qsize > NVME_CAP_MQES(n->bar.cap) ||
        !NVME_CC_IOSQES(n->bar.cc)) {
        return NVME_MAX_QSIZE_EXCEEDED | NVME_DNR;
    }
    if (!prp1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* the ring or its list starts on a page (Base 2.3, Figure 506) */
    if (prp1 & (n->page_size - 1)) {
        return NVME_INVALID_PRP_OFFSET | NVME_DNR;
    }
    if (!(NVME_SQ_FLAGS_PC(qflags)) && NVME_CAP_CQR(n->bar.cap)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    sq = qemu_memalign(64, sizeof(*sq));
    memset(sq, 0, sizeof(*sq));
    if (nvme_init_sq(sq, n, prp1, sqid, cqid, qsize + 1,
                NVME_SQ_FLAGS_QPRIO(qflags),
                NVME_SQ_FLAGS_PC(qflags))) {
        qemu_vfree(sq);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    nvme_wake_all_pollers(n, true);
    return NVME_SUCCESS;
}

uint16_t nvme_create_cq(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeCQueue *cq;
    NvmeCreateCq *c = (NvmeCreateCq *)cmd;
    uint16_t cqid = le16_to_cpu(c->cqid);
    uint16_t vector = le16_to_cpu(c->irq_vector);
    uint16_t qsize = le16_to_cpu(c->qsize);
    uint16_t qflags = le16_to_cpu(c->cq_flags);
    uint64_t prp1 = le64_to_cpu(c->prp1);

    /*
     * Bound cqid before it indexes n->cq (sized nr_io_queues + 1); see the
     * matching note in nvme_create_sq(). nvme_check_cqid() returns 0 when the
     * queue already exists, so this also rejects a duplicate identifier, and
     * the slot is guaranteed free below.
     */
    if (!cqid || cqid > femu_io_queue_limit(n) || !nvme_check_cqid(n, cqid)) {
        return NVME_INVALID_QID | NVME_DNR;
    }
    if (!qsize || qsize > NVME_CAP_MQES(n->bar.cap) ||
        !NVME_CC_IOCQES(n->bar.cc)) {
        return NVME_MAX_QSIZE_EXCEEDED | NVME_DNR;
    }
    if (!prp1) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (prp1 & (n->page_size - 1)) {
        return NVME_INVALID_PRP_OFFSET | NVME_DNR;
    }
    if (vector >= femu_vector_limit(n)) {
        return NVME_INVALID_IRQ_VECTOR | NVME_DNR;
    }
    /*
     * MSI is limited to the number of vectors the guest has enabled (at most
     * 32). If MSI is active, a completion-queue vector at or beyond that count
     * has no MSI vector and would make msi_notify() assert when the queue
     * fires; reject it as an invalid interrupt vector instead.
     */
    if (msi_enabled(&n->parent_obj) &&
        vector >= msi_nr_vectors_allocated(&n->parent_obj)) {
        return NVME_INVALID_IRQ_VECTOR | NVME_DNR;
    }
    if (msix_enabled(&n->parent_obj) &&
        vector >= msix_nr_vectors_allocated(&n->parent_obj)) {
        return NVME_INVALID_IRQ_VECTOR | NVME_DNR;
    }
    if (!(NVME_CQ_FLAGS_PC(qflags)) && NVME_CAP_CQR(n->bar.cap)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    cq = qemu_memalign(64, sizeof(*cq));
    assert(cq != NULL);
    memset(cq, 0, sizeof(*cq));
    if (nvme_init_cq(cq, n, prp1, cqid, vector, qsize + 1,
                     NVME_CQ_FLAGS_IEN(qflags), NVME_CQ_FLAGS_PC(qflags))) {
        qemu_vfree(cq);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    /*
     * A failure here means no interrupt route of its own: without KVM there is
     * none to take, and the completion path then notifies through MSI-X
     * directly. The queue is still usable, so the command is not refused.
     */
    nvme_setup_virq(n, cq);

    assert(cq->is_active == false);
    cq->is_active = true;

    return NVME_SUCCESS;
}

uint16_t nvme_del_cq(FemuCtrl *n, NvmeCmd *cmd)
{
    NvmeDeleteQ *c = (NvmeDeleteQ *)cmd;
    NvmeCQueue *cq;
    uint16_t qid = le16_to_cpu(c->qid);
    bool resume;

    if (!qid || nvme_check_cqid(n, qid)) {
        return NVME_INVALID_QID | NVME_DNR;
    }

    cq = n->cq[qid];
    assert(cq->is_active == true);
    /* refused while a submission queue still uses it, and then left as it was */
    if (!QTAILQ_EMPTY(&cq->sq_list)) {
        return NVME_INVALID_QUEUE_DEL;
    }
    /*
     * The pollers reach this queue through n->cq[], so take the dataplane down
     * before it goes, exactly as deleting a submission queue does. Without it
     * a poller can load the pointer and read through it after the free.
     */
    resume = nvme_pause_pollers(n);
    cq->is_active = false;
    nvme_free_cq(cq, n);
    nvme_resume_pollers(n, resume);

    return NVME_SUCCESS;
}
