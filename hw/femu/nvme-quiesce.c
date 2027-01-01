/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Controller group pauses, admission freeze and FTL drain under the BQL. */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "hw/pci/pcie_sriov.h"
#include "nvme.h"

/*
 * Hold the pollers off the queues and the namespace bookkeeping.
 *
 * A poller checks dataplane_started at the top of every sweep and publishes
 * poller_in_sweep while it is inside one, so clearing the flag and then waiting
 * for every sweep to end leaves a window in which no poller is in flight. That
 * is what an admin command needs before it frees or replaces state the I/O path
 * indexes on each request -- the per-LBA bitmaps of a namespace being
 * formatted, or a queue being deleted.
 *
 * Wait until no poller and no FTL pass is in flight. False when the
 * host monotonic clock passes @deadline (us; 0 waits for ever).
 */
static bool nvme_pause_wait(FemuCtrl *n, int64_t deadline)
{
    int p;
    bool busy;
    uint32_t spins = 0;

    do {
        busy = false;
        if (n->poller_on && n->poller_in_sweep) {
            for (p = 1; p <= (int)n->nr_pollers; p++) {
                if (qatomic_load_acquire(&n->poller_in_sweep[p].active)) {
                    busy = true;
                    break;
                }
            }
        }
        /*
         * The FTL thread holds requests too, and for longer than a poller
         * does, so waiting only for the pollers leaves it free to touch state
         * the caller is about to release.
         */
        if (n->ftl_thread_running && qatomic_load_acquire(&n->ftl_in_sweep)) {
            busy = true;
        }
        if (!busy && n->ftl_thread_running && n->ftl_w_in_sweep) {
            for (uint32_t s = 1; s < n->n_ftl_workers; s++) {
                if (qatomic_load_acquire(&n->ftl_w_in_sweep[s].active)) {
                    busy = true;
                    break;
                }
            }
        }
        if (busy) {
            if (deadline && g_get_monotonic_time() > deadline) {
                return false;
            }
            if (spins < 64) {
                spins++;
                g_thread_yield();
            } else if (spins < 128) {
                spins++;
                g_usleep(5);
            } else {
                g_usleep(50);
            }
        }
    } while (busy);
    return true;
}

static void nvme_resume_controller(FemuCtrl *n, bool was_started)
{
    if (!was_started) {
        return;
    }

    if (n->hiops_ram_dirty) {
        n->hiops_ram_dirty = false;
        hiops_rammap_rescan(n);
    }
    /* the FTL thread publishes the query-stats copies again */
    qatomic_inc(&n->stats_epoch);
    smp_mb();   /* land every change before a poller can observe the flag */
    n->dataplane_started = true;
    nvme_wake_all_workers(n, true);
}

/*
 * The first slots correspond to subsystem IDs, or just the local PF.
 * Keep VF indices stable even if a function is absent during hotplug.
 */
#define GROUP_SLOTS (NVME_MAX_CONTROLLERS + \
                     ARRAY_SIZE(((FemuCtrl *)0)->sriov_vf_resume))

static FemuCtrl *pause_owner(FemuCtrl *n)
{
    return n->sriov_is_vf && n->sriov_pf ? n->sriov_pf : n;
}

static bool group_paused(FemuCtrl *n)
{
    return (nvme_ns_shared(n) && n->subsys->ns_paused) || n->sriov_vf_paused;
}

/*
 * A peer can be enabled during a guest's long-lived migration suspend.
 * Record that enable in the resume mask without admitting any I/O yet.
 */
bool nvme_defer_start(FemuCtrl *n)
{
    FemuCtrl *owner = pause_owner(n);

    if (!group_paused(owner)) {
        return false;
    }
    if (n->sriov_is_vf) {
        owner->sriov_vf_resume[pcie_sriov_vf_number(&n->parent_obj)] = true;
    } else if (nvme_ns_shared(n)) {
        n->subsys->ns_resume[n->cntlid] = true;
    } else {
        owner->sriov_pf_resume = true;
    }
    return true;
}

static int group_members(FemuCtrl *n, FemuCtrl **members)
{
    int count = 0;

    if (nvme_ns_shared(n)) {
        for (int i = 0; i < NVME_MAX_CONTROLLERS; i++) {
            members[count++] = nvme_subsys_ctrl(n->subsys, i);
        }
    } else {
        members[count++] = n;
    }
    if (n->sriov_max_vfs) {
        uint16_t nvfs = pcie_sriov_num_vfs(&n->parent_obj);

        for (uint16_t i = 0; i < nvfs && i < ARRAY_SIZE(n->sriov_vf_resume);
             i++) {
            PCIDevice *vf = pcie_sriov_get_vf_at_index(&n->parent_obj, i);

            members[count++] = vf ? FEMU(vf) : NULL;
        }
    }
    return count;
}

/*
 * Publish every stop before waiting for any sweep. On timeout, restore
 * exactly the running members and leave no group ownership behind.
 */
static bool pause_members(FemuCtrl *n, FemuCtrl **c, int nc,
                          int64_t deadline, bool *resume)
{
    bool paused[GROUP_SLOTS] = { false };
    bool shared = nvme_ns_shared(n);
    int base = shared ? NVME_MAX_CONTROLLERS : 1;

    for (int i = 0; i < nc; i++) {
        if (c[i] && c[i]->dataplane_started) {
            c[i]->dataplane_started = false;
            paused[i] = true;
        }
    }
    /* Publish all pause flags before waking any worker. */
    smp_mb();
    for (int i = 0; i < nc; i++) {
        if (paused[i]) {
            nvme_wake_all_workers(c[i], true);
        }
    }
    for (int i = 0; i < nc; i++) {
        if (paused[i] && !nvme_pause_wait(c[i], deadline)) {
            for (int j = 0; j < nc; j++) {
                if (paused[j]) {
                    nvme_resume_controller(c[j], true);
                }
            }
            return false;
        }
    }
    if (shared) {
        memcpy(n->subsys->ns_resume, paused, sizeof(n->subsys->ns_resume));
        n->subsys->ns_paused = true;
    }
    *resume = shared || paused[0];
    if (n->sriov_max_vfs) {
        n->sriov_pf_resume = *resume;
        for (int i = base; i < nc; i++) {
            n->sriov_vf_resume[i - base] = paused[i];
            *resume |= paused[i];
        }
        n->sriov_vf_paused = *resume;
    }
    return true;
}

/* A nested pause has no matching resume. Zero means no deadline. */
bool nvme_pause_by(FemuCtrl *n, int64_t deadline, bool *resume)
{
    FemuCtrl *members[GROUP_SLOTS];
    int count;

    n = pause_owner(n);
    *resume = false;
    if (group_paused(n)) {
        return true;
    }
    count = group_members(n, members);
    return pause_members(n, members, count, deadline, resume);
}

bool nvme_pause_pollers(FemuCtrl *n)
{
    bool resume;

    nvme_pause_by(n, 0, &resume);
    return resume;
}

/*
 * Change x-ftl-hold. Each change takes a new request number, which the
 * FTL thread stores back once a pass reads the new value. Under BQL.
 */
uint32_t femu_ftl_hold_put(FemuCtrl *n, uint32_t hold)
{
    uint32_t req = n->test_ftl_hold_req + 1;

    qatomic_set(&n->test_ftl_hold, hold);
    qatomic_store_release(&n->test_ftl_hold_req, req);
    femu_wake_ftl(n, false);
    return req;
}

/* BQL serializes generation allocation. Zero always means admission open. */
uint32_t nvme_freeze_begin(FemuCtrl *n)
{
    uint32_t seq = ++n->adm_freeze_seq;

    if (!seq) {
        seq = ++n->adm_freeze_seq;
        /*
         * A poller may not have drained on every admin freeze. Do not
         * accept a stale completion acknowledgement after wraparound.
         */
        for (uint32_t p = 1; p <= n->nr_pollers; p++) {
            qatomic_set(&n->adm_freeze_ack[p].drained, 0);
            qatomic_set(&n->adm_freeze_ack[p].val, 0);
        }
    }
    qatomic_store_release(&n->adm_freeze, seq);
    nvme_wake_all_workers(n, true);
    return seq;
}

bool nvme_freeze_wait(FemuCtrl *n, uint32_t seq, bool completions,
                      int64_t deadline)
{
    for (uint32_t p = 1; p <= n->nr_pollers; p++) {
        FemuPollerAck *ack = &n->adm_freeze_ack[p];
        uint32_t *value = completions ? &ack->drained : &ack->val;
        uint32_t spins = 0;

        while (qatomic_load_acquire(value) != seq) {
            if (g_get_monotonic_time() >= deadline) {
                return false;
            }
            if (spins < 64) {
                spins++;
                g_thread_yield();
            } else {
                g_usleep(spins++ < 128 ? 5 : 50);
            }
        }
    }
    return true;
}

/*
 * Admission freeze, then drain, then pause, under the caller's deadline
 * (us, host monotonic clock), so a change after it sees every request
 * the frontend took already done by the FTL. The pollers keep posting
 * completions, so the drain never waits on the guest. A mode-2
 * x-ftl-hold ends once no poller takes an SQE. All controllers sharing
 * storage participate, including the PF and VFs. On timeout each change is
 * undone, the hold comes back, and the caller changes nothing.
 *
 *   freeze each --> each poller acks --> to_ftl rings empty --> pause each
 *
 * A subsystem that is paused already is not drained, so the call fails
 * then: every caller is outermost.
 */
bool nvme_freeze_drain(FemuCtrl *n, int64_t deadline, bool *resume,
                       Error **errp)
{
    FemuCtrl *c[GROUP_SLOTS];
    bool held[GROUP_SLOTS] = { false };
    uint32_t seq[GROUP_SLOTS] = { 0 };
    int nc, i;

    n = pause_owner(n);
    *resume = false;
    if (group_paused(n)) {
        error_setg(errp, "the controller group is paused already");
        return false;
    }
    nc = group_members(n, c);

    /* 1: no poller takes a new SQE; a controller not running has none */
    for (i = 0; i < nc; i++) {
        if (!c[i] || !c[i]->dataplane_started || !c[i]->poller_on ||
            !c[i]->adm_freeze_ack) {
            continue;
        }
        seq[i] = nvme_freeze_begin(c[i]);
    }
    for (i = 0; i < nc; i++) {
        if (seq[i] && !nvme_freeze_wait(c[i], seq[i], false, deadline)) {
            goto undo;
        }
    }
    for (i = 0; i < nc; i++) {
        held[i] = c[i] && qatomic_read(&c[i]->test_ftl_hold) == 2;
        if (held[i]) {
            femu_ftl_hold_put(c[i], 0);
        }
    }

    /* 2: the FTL has done every request the frontend took */
    for (i = 0; i < nc; i++) {
        for (int p = 1; seq[i] && p <= (int)c[i]->nr_pollers; p++) {
            while (c[i]->to_ftl && c[i]->to_ftl[p] &&
                   femu_ring_count(c[i]->to_ftl[p])) {
                if (g_get_monotonic_time() > deadline) {
                    goto undo;
                }
                usleep(100);
            }
        }
        for (uint32_t s = 0; seq[i] && c[i]->to_ftl_w &&
             s < c[i]->n_ftl_workers; s++) {
            while (c[i]->to_ftl_w[s] && femu_ring_count(c[i]->to_ftl_w[s])) {
                if (g_get_monotonic_time() > deadline) {
                    goto undo;
                }
                usleep(100);
            }
        }
    }

    if (pause_members(n, c, nc, deadline, resume)) {
        return true;
    }

undo:
    for (i = 0; i < nc; i++) {
        if (held[i]) {
            femu_ftl_hold_put(c[i], 2);
        }
        if (seq[i]) {
            qatomic_store_release(&c[i]->adm_freeze, 0);
            nvme_wake_all_pollers(c[i], true);
        }
    }
    error_setg(errp, "controller group drain deadline expired");
    return false;
}

/*
 * End an admission freeze: the pollers take SQEs again. With shared
 * namespaces the freeze covered every controller of the subsystem.
 */
void nvme_thaw(FemuCtrl *n)
{
    FemuCtrl *c[GROUP_SLOTS];
    int count = group_members(pause_owner(n), c);

    for (int i = 0; i < count; i++) {
        if (c[i]) {
            qatomic_store_release(&c[i]->adm_freeze, 0);
            nvme_wake_all_pollers(c[i], true);
        }
    }
}

void nvme_resume_pollers(FemuCtrl *n, bool was_started)
{
    NvmeSubsystem *subsys;
    bool pf_resume;

    if (!was_started) {
        return;
    }
    n = pause_owner(n);
    subsys = n->subsys;
    pf_resume = was_started;

    if (n->sriov_max_vfs > 0 && !n->sriov_is_vf && n->sriov_vf_paused) {
        uint16_t nvfs = pcie_sriov_num_vfs(&n->parent_obj);

        pf_resume = n->sriov_pf_resume;
        for (uint16_t i = 0;
             i < nvfs && i < ARRAY_SIZE(n->sriov_vf_resume); i++) {
            PCIDevice *vf_dev =
                pcie_sriov_get_vf_at_index(&n->parent_obj, i);

            if (vf_dev && n->sriov_vf_resume[i]) {
                nvme_resume_controller(FEMU(vf_dev), true);
            }
        }
        memset(n->sriov_vf_resume, 0, sizeof(n->sriov_vf_resume));
        n->sriov_pf_resume = false;
        n->sriov_vf_paused = false;
    }
    if (!nvme_ns_shared(n)) {
        nvme_resume_controller(n, pf_resume);
    } else if (pf_resume) {
        for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
            FemuCtrl *ctrl = nvme_subsys_ctrl(subsys, i);

            if (ctrl) {
                nvme_resume_controller(ctrl, subsys->ns_resume[i]);
            }
        }
        subsys->ns_paused = false;
    }
}
