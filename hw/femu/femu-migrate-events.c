/* SPDX-License-Identifier: GPL-2.0-or-later */
/* NVMe asynchronous event state, independent of the FTL wire version. */
#include "qemu/osdep.h"
#include "migration/qemu-file-types.h"
#include "nvme.h"

/*
 * Controller events may still arrive after namespace events fill the
 * combined queue. Reserve room for the entire controller allowance.
 */
#define MIG_EVENT_LIMIT (FEMU_AER_MAX_NS_QUEUED + FEMU_AER_MAX_QUEUED)

enum {
    MIG_NOTICE_PENDING = 1u << 0,
    MIG_NOTICE_MASKED = 1u << 1,
    MIG_TEMP_ISSUED = 1u << 2,
};

typedef struct FemuMigEvent {
    uint32_t nsid;
    NvmeAerResult result;
} FemuMigEvent;

struct FemuMigEvents {
    uint16_t held;
    uint16_t queued;
    uint16_t changed;
    uint8_t mask;
    uint8_t notices;
    uint32_t health;
    uint32_t nsids[1024];
    NvmeAerHold holds[256];
    FemuMigEvent shown[8];
    FemuMigEvent events[MIG_EVENT_LIMIT];
};

static bool mig_events_needed(void *opaque)
{
    FemuCtrl *n = opaque;

    return n->mig_hdr.feature_mask & FEMU_MIG_ASYNC_EVENTS;
}

bool femu_mig_snapshot_events(FemuCtrl *n)
{
    g_autofree FemuMigEvents *state = g_new0(FemuMigEvents, 1);
    NvmeAsyncEvent *event;

    /*
     * The BQL protects holds and acknowledgement state. Never hold the
     * event queue lock across potentially blocking migration writes.
     */
    state->held = n->outstanding_aers;
    state->changed = n->changed_ns_count;
    if (state->held > n->aerl + 1 ||
        state->changed > ARRAY_SIZE(state->nsids)) {
        return false;
    }
    memcpy(state->holds, n->aer_held, state->held * sizeof(*state->holds));
    memcpy(state->nsids, n->changed_nsids, state->changed * sizeof(uint32_t));
    state->mask = n->aer_mask;
    state->notices = (n->ns_notice_pending ? MIG_NOTICE_PENDING : 0) |
                     (n->ns_notice_masked ? MIG_NOTICE_MASKED : 0) |
                     (n->temp_warn_issued ? MIG_TEMP_ISSUED : 0);
    state->health = qatomic_read(&n->health_pending);
    for (unsigned i = 0; i < ARRAY_SIZE(state->shown); i++) {
        if (state->mask & (1u << i)) {
            state->shown[i].nsid = n->aer_shown[i].nsid;
            state->shown[i].result.log_page = n->aer_shown[i].log_page;
        }
    }
    QEMU_LOCK_GUARD(&n->aer_lock);
    QSIMPLEQ_FOREACH(event, &n->aer_queue, entry) {
        if (state->queued == ARRAY_SIZE(state->events)) {
            return false;
        }
        state->events[state->queued++] = (FemuMigEvent) {
            .nsid = event->nsid, .result = event->result,
        };
    }
    if (state->queued != n->aer_queued) {
        return false;
    }
    n->mig_events = g_steal_pointer(&state);
    return true;
}

static bool mig_events_save(QEMUFile *f, void *pv, size_t size,
                            const VMStateField *field, JSONWriter *vmdesc,
                            Error **errp)
{
    FemuCtrl *n = pv;
    const FemuMigEvents *s = n->mig_events;

    qemu_put_be16(f, s->held);
    qemu_put_be16(f, s->queued);
    qemu_put_be16(f, s->changed);
    qemu_put_byte(f, s->mask);
    qemu_put_byte(f, s->notices);
    qemu_put_be32(f, s->health);
    for (unsigned i = 0; i < ARRAY_SIZE(s->shown); i++) {
        qemu_put_byte(f, s->shown[i].result.log_page);
        qemu_put_be32(f, s->shown[i].nsid);
    }
    for (unsigned i = 0; i < s->changed; i++) {
        qemu_put_be32(f, s->nsids[i]);
    }
    for (unsigned i = 0; i < s->held; i++) {
        /*
         * AERs always use admin SQ/CQ zero. CID retains NVMe byte order
         * in the live record. SQ head is already in host order.
         */
        qemu_put_be16(f, le16_to_cpu(s->holds[i].cid));
        qemu_put_be16(f, s->holds[i].sq_head);
    }
    for (unsigned i = 0; i < s->queued; i++) {
        const FemuMigEvent *event = &s->events[i];

        qemu_put_byte(f, event->result.event_type);
        qemu_put_byte(f, event->result.event_info);
        qemu_put_byte(f, event->result.log_page);
        qemu_put_be32(f, event->nsid);
    }
    if (qemu_file_get_error(f)) {
        error_setg(errp, "femu: failed to write asynchronous event state");
        return false;
    }
    return true;
}

/* Only Sanitize Namespace produces a namespaced event on migratable BBSSD. */
static bool mig_event_target(FemuCtrl *n, uint8_t type, uint8_t log,
                             uint32_t nsid)
{
    return !nsid || (n->sanitize_ns && nsid <= n->namespace_limit &&
                     type == NVME_AER_TYPE_IO_SPECIFIC &&
                     log == NVME_LOG_SANITIZE);
}

static bool mig_events_load(QEMUFile *f, void *pv, size_t size,
                            const VMStateField *field, Error **errp)
{
    FemuCtrl *n = pv;
    g_autofree FemuMigEvents *s = g_new0(FemuMigEvents, 1);
    unsigned controller_events = 0;

    if (!mig_events_needed(n) || n->mig_events) {
        error_setg(errp, "femu: unexpected asynchronous event section");
        return false;
    }
    s->held = qemu_get_be16(f);
    s->queued = qemu_get_be16(f);
    s->changed = qemu_get_be16(f);
    s->mask = qemu_get_byte(f);
    s->notices = qemu_get_byte(f);
    s->health = qemu_get_be32(f);
    if (s->held > n->aerl + 1 || (s->held && !n->mig_was_enabled) ||
        s->queued > ARRAY_SIZE(s->events) ||
        s->changed > ARRAY_SIZE(s->nsids) ||
        (s->health & ~(NVME_SMART_SPARE | NVME_SMART_RELIABILITY |
                       NVME_SMART_MEDIA_READ_ONLY |
                       NVME_SMART_FAILED_VOLATILE_MEDIA)) ||
        (s->notices & ~(MIG_NOTICE_PENDING | MIG_NOTICE_MASKED |
                        MIG_TEMP_ISSUED))) {
        goto invalid;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(s->shown); i++) {
        s->shown[i].result.log_page = qemu_get_byte(f);
        s->shown[i].nsid = qemu_get_be32(f);
        if (!mig_event_target(n, i, s->shown[i].result.log_page,
                              s->shown[i].nsid)) {
            goto invalid;
        }
    }
    for (unsigned i = 0; i < s->changed; i++) {
        uint32_t id = qemu_get_be32(f);

        if (!id || (id > n->namespace_limit &&
                    !(id == NVME_NSID_BROADCAST && s->changed == 1)) ||
            (i && id <= s->nsids[i - 1])) {
            goto invalid;
        }
        s->nsids[i] = id;
    }
    for (unsigned i = 0; i < s->held; i++) {
        s->holds[i].cid = cpu_to_le16(qemu_get_be16(f));
        s->holds[i].sq_head = qemu_get_be16(f);
        if (s->holds[i].sq_head >= n->mig_sq[0].size) {
            goto invalid;
        }
    }
    for (unsigned i = 0; i < s->queued; i++) {
        FemuMigEvent *event = &s->events[i];

        event->result.event_type = qemu_get_byte(f);
        event->result.event_info = qemu_get_byte(f);
        event->result.log_page = qemu_get_byte(f);
        event->nsid = qemu_get_be32(f);
        if (event->result.event_type >= ARRAY_SIZE(s->shown) ||
            !mig_event_target(n, event->result.event_type,
                              event->result.log_page, event->nsid) ||
            (event->nsid ? i >= FEMU_AER_MAX_NS_QUEUED :
             ++controller_events > FEMU_AER_MAX_QUEUED)) {
            goto invalid;
        }
        for (unsigned j = 0; j < i; j++) {
            if (event->nsid == s->events[j].nsid &&
                !memcmp(&event->result, &s->events[j].result,
                        sizeof(event->result))) {
                goto invalid;
            }
        }
    }
    if (qemu_file_get_error(f)) {
        goto invalid;
    }
    n->mig_events = g_steal_pointer(&s);
    return true;

invalid:
    error_setg(errp, "femu: invalid or truncated asynchronous event state");
    return false;
}

void femu_mig_install_events(FemuCtrl *n)
{
    const FemuMigEvents *s = n->mig_events;
    NvmeAsyncEvent *event;

    n->outstanding_aers = s->held;
    memcpy(n->aer_held, s->holds, s->held * sizeof(*s->holds));
    n->changed_ns_count = s->changed;
    memcpy(n->changed_nsids, s->nsids, sizeof(s->nsids));
    n->aer_mask = s->mask;
    n->ns_notice_pending = s->notices & MIG_NOTICE_PENDING;
    n->ns_notice_masked = s->notices & MIG_NOTICE_MASKED;
    n->temp_warn_issued = !!(s->notices & MIG_TEMP_ISSUED);
    qatomic_set(&n->health_pending, s->health);
    for (unsigned i = 0; i < ARRAY_SIZE(s->shown); i++) {
        n->aer_shown[i].log_page = s->shown[i].result.log_page;
        n->aer_shown[i].nsid = s->shown[i].nsid;
    }
    QEMU_LOCK_GUARD(&n->aer_lock);
    while ((event = QSIMPLEQ_FIRST(&n->aer_queue)) != NULL) {
        QSIMPLEQ_REMOVE_HEAD(&n->aer_queue, entry);
        g_free(event);
    }
    for (unsigned i = 0; i < s->queued; i++) {
        event = g_new0(NvmeAsyncEvent, 1);
        event->result = s->events[i].result;
        event->nsid = s->events[i].nsid;
        QSIMPLEQ_INSERT_TAIL(&n->aer_queue, event, entry);
    }
    n->aer_queued = s->queued;
}

static const VMStateInfo mig_events_info = {
    .name = "femu-async-events",
    .save = mig_events_save,
    .load = mig_events_load,
};

const VMStateDescription femu_vmstate_events = {
    .name = "femu/async-events",
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = mig_events_needed,
    .fields = (const VMStateField[]) {
        {
            .name = "events",
            .info = &mig_events_info,
            .flags = VMS_SINGLE,
        },
        VMSTATE_END_OF_LIST()
    },
};
