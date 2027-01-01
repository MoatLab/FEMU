/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Preserve guest-admin migration queues across a QEMU VMState transfer. */
#include "qemu/osdep.h"
#include "migration/qemu-file-types.h"
#include "nvme.h"

static bool tracking_needed(void *opaque)
{
    FemuCtrl *n = opaque;

    return n->mig_hdr.feature_mask & FEMU_MIG_TRACKING;
}

void femu_mig_discard_tracking(FemuCtrl *n)
{
    if (n->mig_tracking) {
        for (unsigned i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
            g_free(n->mig_tracking->cdqs[i].pages);
        }
        g_clear_pointer(&n->mig_tracking, g_free);
    }
}

/*
 * The queue memory itself travels in guest RAM. The PRP list used at
 * creation may already be gone, so keep the resolved page addresses.
 */
void femu_mig_capture_tracking(FemuCtrl *n)
{
    FemuNvmeMigState *copy = g_new(FemuNvmeMigState, 1);

    QEMU_LOCK_GUARD(&n->nvme_mig_lock);
    femu_cdq_drain_locked(n);
    *copy = n->nvme_mig;
    for (unsigned i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
        FemuCdq *q = &copy->cdqs[i];

        q->pages = q->active ?
            g_memdup2(q->pages, q->nr_pages * sizeof(*q->pages)) : NULL;
    }
    n->mig_tracking = copy;
}

void femu_mig_install_tracking(FemuCtrl *n)
{
    /* Workers are paused. Transfer ownership of every decoded page list. */
    QEMU_LOCK_GUARD(&n->nvme_mig_lock);
    femu_cdq_drain_locked(n);
    for (unsigned i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
        g_free(n->nvme_mig.cdqs[i].pages);
    }
    n->nvme_mig = *n->mig_tracking;
    g_clear_pointer(&n->mig_tracking, g_free);
}

static bool tracking_save(QEMUFile *f, void *pv, size_t size,
                          const VMStateField *field, JSONWriter *vmdesc,
                          Error **errp)
{
    FemuCtrl *n = pv;
    FemuNvmeMigState *ms = n->mig_tracking;

    qemu_put_byte(f, ms->suspended);
    qemu_put_byte(f, ms->suspended_resume_pollers);
    qemu_put_be16(f, ms->active_udmq_id);
    qemu_put_be16(f, ms->next_cdq_id);
    qemu_put_be64(f, ms->udmq_seq);
    qemu_put_be64(f, ms->suspend_cnt);
    qemu_put_be64(f, ms->resume_cnt);
    qemu_put_be64(f, ms->state_saves);
    qemu_put_be64(f, ms->state_loads);
    for (unsigned i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
        FemuCdq *q = &ms->cdqs[i];

        qemu_put_be16(f, q->active ? q->cdqid : 0);
        if (!q->active) {
            continue;
        }
        qemu_put_byte(f, q->cdq_type);
        qemu_put_be32(f, q->size_bytes);
        qemu_put_be32(f, q->head);
        qemu_put_be32(f, q->tail);
        qemu_put_be64(f, q->posted);
        qemu_put_be64(f, q->dropped);
        qemu_put_be32(f, q->nr_pages);
        for (uint32_t j = 0; j < q->nr_pages; j++) {
            qemu_put_be64(f, q->pages[j]);
        }
    }
    if (qemu_file_get_error(f)) {
        error_setg(errp, "femu: cannot send guest migration queues");
        return false;
    }
    return true;
}

static bool tracking_load(QEMUFile *f, void *pv, size_t size,
                          const VMStateField *field, Error **errp)
{
    FemuCtrl *n = pv;
    FemuNvmeMigState *ms;
    unsigned suspended, resume;
    uint32_t page_size = 1u << (12 + NVME_CC_MPS(n->mig_bar.cc));

    if (!tracking_needed(n) || !n->nvme_live_mig || !n->mig_was_enabled ||
        n->mig_tracking) {
        error_setg(errp, "femu: unexpected guest migration queue section");
        return false;
    }
    ms = n->mig_tracking = g_new0(FemuNvmeMigState, 1);
    suspended = qemu_get_byte(f);
    resume = qemu_get_byte(f);
    if (suspended > 1 || resume > suspended) {
        goto invalid;
    }
    ms->suspended = suspended;
    ms->suspended_resume_pollers = resume;
    ms->active_udmq_id = qemu_get_be16(f);
    ms->next_cdq_id = qemu_get_be16(f);
    ms->udmq_seq = qemu_get_be64(f);
    ms->suspend_cnt = qemu_get_be64(f);
    ms->resume_cnt = qemu_get_be64(f);
    ms->state_saves = qemu_get_be64(f);
    ms->state_loads = qemu_get_be64(f);
    for (unsigned i = 0; i < FEMU_NVME_MAX_CDQ; i++) {
        FemuCdq *q = &ms->cdqs[i];

        q->cdqid = qemu_get_be16(f);
        if (!q->cdqid) {
            continue;
        }
        for (unsigned j = 0; j < i; j++) {
            if (ms->cdqs[j].cdqid == q->cdqid) {
                goto invalid;
            }
        }
        q->active = true;
        q->cdq_type = qemu_get_byte(f);
        q->size_bytes = qemu_get_be32(f);
        q->head = qemu_get_be32(f);
        q->tail = qemu_get_be32(f);
        q->posted = qemu_get_be64(f);
        q->dropped = qemu_get_be64(f);
        q->nr_pages = qemu_get_be32(f);
        q->page_size = page_size;
        q->cap_entries = q->size_bytes / sizeof(FemuUdmqEntry);
        if (q->size_bytes % 4 || q->size_bytes > FEMU_CDQ_MAX_BYTES ||
            q->cap_entries < 2 || q->head >= q->cap_entries ||
            q->tail >= q->cap_entries || femu_cdq_pending(q) > q->posted ||
            q->nr_pages != DIV_ROUND_UP(q->size_bytes, page_size)) {
            goto invalid;
        }
        q->pages = g_new(uint64_t, q->nr_pages);
        for (uint32_t j = 0; j < q->nr_pages; j++) {
            q->pages[j] = qemu_get_be64(f);
            if (!q->pages[j] || (q->pages[j] & (page_size - 1))) {
                goto invalid;
            }
        }
        q->dma_addr = q->pages[0];
        if (q->cdqid == ms->active_udmq_id) {
            ms->udmq_active = true;
        }
    }
    if (qemu_file_get_error(f) || (ms->active_udmq_id && !ms->udmq_active)) {
        goto invalid;
    }
    return true;

invalid:
    femu_mig_discard_tracking(n);
    error_setg(errp, "femu: invalid or truncated guest migration queues");
    return false;
}

static const VMStateInfo tracking_info = {
    .name = "femu-tracking",
    .save = tracking_save,
    .load = tracking_load,
};

const VMStateDescription femu_vmstate_tracking = {
    .name = "femu/tracking",
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = tracking_needed,
    .fields = (const VMStateField[]) {
        {
            .name = "controller-data-queues",
            .info = &tracking_info,
            .flags = VMS_SINGLE,
        },
        VMSTATE_END_OF_LIST()
    },
};
