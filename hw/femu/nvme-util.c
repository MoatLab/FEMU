#include "qemu/osdep.h"
#include "hw/pci/pci.h"
#include "hw/pci/pcie_sriov.h"
#include "./nvme.h"
#ifdef CONFIG_LINUX
#include <linux/futex.h>
#include <sys/syscall.h>
#include <time.h>
#endif

void femu_poll_sleep_init(FemuPollSleep *ps)
{
    memset(ps, 0, sizeof(*ps));
    qemu_mutex_init(&ps->lock);
    qemu_cond_init(&ps->cond);
    ps->state = FEMU_POLL_ACTIVE;
}

void femu_poll_sleep_destroy(FemuPollSleep *ps)
{
    qemu_cond_destroy(&ps->cond);
    qemu_mutex_destroy(&ps->lock);
}

static void femu_poll_wake_slow(FemuPollSleep *ps)
{
    qatomic_inc(&ps->wakes);
#ifdef CONFIG_LINUX
    syscall(SYS_futex, &ps->wake_gen, FUTEX_WAKE_PRIVATE, INT_MAX,
            NULL, NULL, 0);
#else
    qemu_mutex_lock(&ps->lock);
    qemu_cond_broadcast(&ps->cond);
    qemu_mutex_unlock(&ps->lock);
#endif
}

void femu_poll_wake(FemuPollSleep *ps, bool bump_topo)
{
    if (!ps) {
        return;
    }
    if (bump_topo) {
        qatomic_inc(&ps->topo_gen);
    }
    qatomic_inc(&ps->wake_gen);
    smp_mb(); /* publish wake_gen before reading sleeper state */
    if (unlikely(qatomic_read(&ps->state) >= FEMU_POLL_ARMING)) {
        femu_poll_wake_slow(ps);
    }
}

void femu_poll_wait(FemuPollSleep *ps, uint32_t seen_gen, int64_t timeout_ns)
{
    qatomic_inc(&ps->parks);
#ifdef CONFIG_LINUX
    if (timeout_ns > 0) {
        struct timespec ts;

        clock_gettime(CLOCK_MONOTONIC, &ts);
        ts.tv_sec += timeout_ns / 1000000000LL;
        ts.tv_nsec += timeout_ns % 1000000000LL;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        syscall(SYS_futex, &ps->wake_gen, FUTEX_WAIT_BITSET_PRIVATE,
                seen_gen, &ts, NULL, FUTEX_BITSET_MATCH_ANY);
    } else {
        syscall(SYS_futex, &ps->wake_gen, FUTEX_WAIT_BITSET_PRIVATE,
                seen_gen, NULL, NULL, FUTEX_BITSET_MATCH_ANY);
    }
#else
    qemu_mutex_lock(&ps->lock);
    if (qatomic_load_acquire(&ps->wake_gen) == seen_gen) {
        if (timeout_ns > 0) {
            int ms = (int)MAX(1LL, (timeout_ns + 999999LL) / 1000000LL);

            qemu_cond_timedwait(&ps->cond, &ps->lock, ms);
        } else {
            qemu_cond_wait(&ps->cond, &ps->lock);
        }
    }
    qemu_mutex_unlock(&ps->lock);
#endif
}

void nvme_wake_poller(FemuCtrl *n, int index)
{
    if (!n || !n->poll_adaptive || !n->poller_sleep) {
        return;
    }
    if (index >= 1 && index <= (int)n->nr_pollers) {
        femu_poll_wake(&n->poller_sleep[index], false);
    }
}

void nvme_wake_poller_for_sq(FemuCtrl *n, uint32_t qid)
{
    int index;

    if (!n || !n->poll_adaptive || !n->poller_sleep || !qid || !n->nr_pollers) {
        return;
    }
    index = (int)(((qid - 1) % n->nr_pollers) + 1);
    femu_poll_wake(&n->poller_sleep[index], false);
}

void nvme_wake_all_pollers(FemuCtrl *n, bool bump_topo)
{
    if (!n || !n->poll_adaptive || !n->poller_sleep) {
        return;
    }
    for (uint32_t p = 1; p <= n->nr_pollers; p++) {
        femu_poll_wake(&n->poller_sleep[p], bump_topo);
    }
}

void femu_wake_ftl_slot(FemuCtrl *n, unsigned slot, bool bump_topo)
{
    if (!n || !n->poll_adaptive) {
        return;
    }
    if (slot == 0) {
        if (n->ftl_sleep) {
            femu_poll_wake(n->ftl_sleep, bump_topo);
        }
        return;
    }
    if (n->ftl_w_sleep && slot < n->n_ftl_workers) {
        femu_poll_wake(&n->ftl_w_sleep[slot], bump_topo);
    }
}

void femu_wake_ftl(FemuCtrl *n, bool bump_topo)
{
    if (!n || !n->poll_adaptive) {
        return;
    }
    if (n->ftl_sleep) {
        femu_poll_wake(n->ftl_sleep, bump_topo);
    }
    if (n->ftl_w_sleep) {
        for (uint32_t s = 1; s < n->n_ftl_workers; s++) {
            femu_poll_wake(&n->ftl_w_sleep[s], bump_topo);
        }
    }
}

void nvme_wake_all_workers(FemuCtrl *n, bool bump_topo)
{
    nvme_wake_all_pollers(n, bump_topo);
    femu_wake_ftl(n, bump_topo);
}

/*
 * Deallocation-state tracking (TRIM / Write Zeroes Deallocate / DULBE).
 *
 * ns->util is the per-LBA "has valid data" bitmap: a set bit means the logical
 * block has been written (allocated); a clear bit means it is deallocated or
 * never-written. Writes set it (nvme_mark_written); deallocate clears it AND
 * zeroes the backing store for those LBAs (nvme_deallocate_range), so that a
 * subsequent read returns deterministic zeros straight from the backend -- which
 * is what DLFEAT DRB=001b promises (NVM Command Set, 3.3.3.2.1). Only the trimmed
 * range is zeroed (never the whole device), keeping the cost bounded.
 *
 * On read, nvme_check_dulbe enforces the Deallocated-or-Unwritten Logical Block
 * error when the host has enabled it via the Error Recovery feature (DULBE bit):
 * a read overlapping any deallocated block is aborted with NVME_DULB. When DULBE
 * is not enabled the read simply returns the zeros already in the backend.
 *
 * Several pollers can update one namespace's bitmaps at once, so they use
 * the atomic helpers.
 */

/* Mark written blocks allocated and clear their invalid status. */
/*
 * True when every bit of [@start, @start + @nr) is set. Reads only, so an
 * overwrite of written blocks leaves the bitmap lines shared between
 * pollers instead of taking them exclusive for a locked OR that changes
 * nothing. A range of up to two words, the common case, is two loads.
 */
static inline bool nvme_bm_range_full(const unsigned long *bm, uint64_t start,
                                      uint64_t nr)
{
    uint64_t w0 = start / BITS_PER_LONG;
    uint64_t w1 = (start + nr - 1) / BITS_PER_LONG;
    unsigned long m0 = BITMAP_FIRST_WORD_MASK(start);
    unsigned long m1 = BITMAP_LAST_WORD_MASK(start + nr);

    if (w0 == w1) {
        m0 &= m1;
        return (qatomic_read(&bm[w0]) & m0) == m0;
    }
    if ((qatomic_read(&bm[w0]) & m0) != m0 ||
        (qatomic_read(&bm[w1]) & m1) != m1) {
        return false;
    }
    for (uint64_t w = w0 + 1; w < w1; w++) {
        if (qatomic_read(&bm[w]) != ~0UL) {
            return false;
        }
    }
    return true;
}

void nvme_mark_written(NvmeNamespace *ns, uint64_t slba, uint32_t nlb)
{
    nvme_note_ns_write(ns);
    if (ns->util && nlb && !nvme_bm_range_full(ns->util, slba, nlb)) {
        bitmap_set_atomic(ns->util, slba, nlb);
        if (ns->util_pop) {
            uint64_t l0 = slba >> NVME_BM_LEAF_SHIFT;
            uint64_t l1 = (slba + nlb - 1) >> NVME_BM_LEAF_SHIFT;

            if (!(l0 == l1 && test_bit(l0, ns->util_pop))) {
                bitmap_set_atomic(ns->util_pop, l0, l1 - l0 + 1);
            }
        }
    }
    femu_lsi_clear(ns, slba, nlb);
    femu_sdc_clear(ns, slba, nlb);
}

/*
 * Both buffers have already been fetched and checked. Publish data,
 * metadata and allocation state before a competing write can enter.
 */
void nvme_store_with_metadata(NvmeNamespace *ns, uint64_t slba, uint32_t nlb,
                              const uint8_t *data, const uint8_t *meta)
{
    SsdDramBackend *b = ns->ctrl->mbe;
    uint8_t shift = NVME_ID_NS_LBADS(ns);
    uint16_t ms = nvme_ns_ms(ns);
    uint64_t off = ns->backend_offset + (slba << shift);
    uint64_t len = (uint64_t)nlb << shift;

    qemu_mutex_lock(&ns->mdata_lock);
    backend_lock_range(b, off, len);
    memcpy((uint8_t *)b->logical_space + off, data, len);
    memcpy(ns->mdata + slba * ms, meta, (size_t)nlb * ms);
    nvme_mark_written(ns, slba, nlb);
    backend_unlock_range(b, off, len);
    qemu_mutex_unlock(&ns->mdata_lock);
}

/*
 * Write Uncorrectable: as a write, but the blocks stay tracked. A block
 * already tracked is never cleared on the way, so a repeat on another
 * poller sees no new block.
 */
void nvme_mark_uncorrectable(NvmeNamespace *ns, uint64_t slba, uint32_t nlb)
{
    FemuCtrl *n = ns->ctrl;
    bool store = backend_has_payload(n->mbe);
    uint64_t off = ns->backend_offset + (slba << ns->lbaf.lbads);
    uint64_t len = (uint64_t)nlb << ns->lbaf.lbads;

    nvme_note_ns_write(ns);
    /* a test pause point: it sleeps, so it runs before the range lock */
    femu_lsi_wu_stop(ns);
    /* the bits change as one step against bytes a write publishes */
    if (store) {
        backend_lock_range(n->mbe, off, len);
    }
    if (ns->util && nlb) {
        bitmap_set_atomic(ns->util, slba, nlb);
        if (ns->util_pop) {
            uint64_t l0 = slba >> NVME_BM_LEAF_SHIFT;
            uint64_t l1 = (slba + nlb - 1) >> NVME_BM_LEAF_SHIFT;

            bitmap_set_atomic(ns->util_pop, l0, l1 - l0 + 1);
        }
    }
    femu_lost_clear(ns, slba, nlb);
    femu_lsi_mark(ns, slba, nlb);
    femu_sdc_clear(ns, slba, nlb);
    if (store) {
        backend_unlock_range(n->mbe, off, len);
    }
}

/*
 * Walk validated DSM descriptors sorted by SLBA. Join adjacent and
 * overlapping blocks before rounding to NAND pages. A run can exceed
 * the 32-bit length of one descriptor. Keep the original count for
 * trim_lat_ns. Copy uses the same storage but keeps its source order.
 */
bool nvme_dsm_next(const NvmeDsmRange *ranges, int count, int *index,
                   uint64_t *slba, uint64_t *nlb)
{
    uint64_t first = 0, past = 0;

    while (*index < count) {
        const NvmeDsmRange *r = &ranges[*index];
        uint64_t start = le64_to_cpu(r->slba);
        uint32_t len = le32_to_cpu(r->nlb);

        if (past && start > past) {
            break;
        }
        (*index)++;
        if (!len) {
            continue;
        }
        if (!past) {
            first = start;
        }
        past = MAX(past, start + len);
    }
    *slba = first;
    *nlb = past - first;
    return past != 0;
}

/*
 * Deallocate [slba, slba+nlb): clear the util bits and zero the backing store so
 * later reads return deterministic zeros. Bounded to the requested range.
 *
 * The backing store is one flat allocation shared by every namespace, so the
 * memset has to be addressed within this namespace's slice of it the same way
 * nvme_rw() addresses reads and writes. backend_offset is 0 for the first
 * namespace; without it a deallocate on any later namespace zeroes another
 * namespace's data.
 */
void nvme_deallocate_range(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                           uint32_t nlb)
{
    nvme_zero_range(n, ns, slba, nlb, 0);
}

void nvme_zero_range(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                     uint32_t nlb, unsigned flags)
{
    nvme_zero_range_kid(n, ns, slba, nlb, flags, 0);
}

/*
 * Zero [slba, slba+nlb) and set the block state in the same range lock
 * acquisition, so a command on an overlapping range sees the old bytes
 * and state or the new ones, never a mix. FEMU_ZERO_WRITTEN leaves the
 * blocks allocated (Write Zeroes without Deallocate) with key id @kid;
 * otherwise they are deallocated, key id 0. FEMU_ZERO_CLEAR_LSI also
 * drops Write Uncorrectable marks.
 */
void nvme_zero_range_kid(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                         uint32_t nlb, unsigned flags, uint64_t kid)
{
    uint64_t i;

    uint64_t off = 0;
    uint64_t len = 0;
    bool store = backend_has_payload(n->mbe);

    if (ns->mdata) {
        qemu_mutex_lock(&ns->mdata_lock);
    }
    if (store) {
        uint8_t lba_index = NVME_ID_NS_FLBAS_INDEX(ns->id_ns.flbas);
        uint8_t data_shift = ns->id_ns.lbaf[lba_index].lbads;
        bool trim_discard = !(flags & FEMU_ZERO_WRITTEN) && !n->opal &&
                            !n->kpio && (ns->id_ns.dlfeat & 0x7) == 0x1;

        off = ns->backend_offset + (slba << data_shift);
        len = (uint64_t)nlb << data_shift;
        backend_lock_zero_range(n->mbe, off, len);
        backend_zero_range(n->mbe, off, len, trim_discard);
    }
    if (flags & FEMU_ZERO_WRITTEN) {
        nvme_mark_written(ns, slba, nlb);
    } else {
        if (ns->util) {
            bitmap_test_and_clear_atomic(ns->util, slba, nlb);
        }
        femu_sdc_clear(ns, slba, nlb);
        if (flags & FEMU_ZERO_CLEAR_LSI) {
            femu_lsi_clear(ns, slba, nlb);
        }
    }
    for (i = 0; ns->kpio_kid && i < nlb; i++) {
        ns->kpio_kid[slba + i] = flags & FEMU_ZERO_WRITTEN ? kid : 0;
    }
    if (store) {
        backend_unlock_range(n->mbe, off, len);
    }
    /* deallocated and zeroed blocks read back zero metadata (DLFEAT) */
    if (ns->mdata) {
        uint16_t ms = nvme_ns_ms(ns);

        memset(ns->mdata + slba * ms, 0, (uint64_t)nlb * ms);
        qemu_mutex_unlock(&ns->mdata_lock);
    }
}

/*
 * Read-side DULBE check. Returns NVME_DULB if the Deallocated-or-Unwritten
 * Logical Block error is enabled for this namespace and the read range overlaps
 * any deallocated/unwritten block; 0 otherwise. find_next_zero_bit over util
 * finds the first non-allocated block in [slba, elba).
 */
uint16_t nvme_check_dulbe(FemuCtrl *n, NvmeNamespace *ns, uint64_t slba,
                          uint64_t elba)
{
    if (!ns->util || !NVME_ERR_REC_DULBE(ns->err_rec)) {
        return 0;
    }
    if (find_next_zero_bit(ns->util, elba, slba) < elba) {
        return NVME_DULB | NVME_DNR;
    }
    return 0;
}

int nvme_check_sqid(FemuCtrl *n, uint16_t sqid)
{
    return sqid <= n->nr_io_queues && n->sq[sqid] != NULL ? 0 : -1;
}

int nvme_check_cqid(FemuCtrl *n, uint16_t cqid)
{
    return cqid <= n->nr_io_queues && n->cq[cqid] != NULL ? 0 : -1;
}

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
 * Callers run on the vCPU thread, where the admin queue is processed. Returns
 * whether the data plane was running, which nvme_resume_pollers() takes back.
 */
/*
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

static bool nvme_pause_controller(FemuCtrl *n)
{
    bool was_started = n->dataplane_started;

    if (!was_started) {
        return false;
    }

    n->dataplane_started = false;
    smp_mb();   /* publish the flag before reading anyone's sweep state */
    nvme_wake_all_workers(n, true);
    nvme_pause_wait(n, 0);
    return was_started;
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

/* Under BQL, a nested pause must not resume its caller's work. */
bool nvme_pause_pollers(FemuCtrl *n)
{
    NvmeSubsystem *subsys;
    bool pf_resumed;

    if (n->sriov_is_vf && n->sriov_pf) {
        n = n->sriov_pf;
    }
    subsys = n->subsys;

    if (!nvme_ns_shared(n)) {
        pf_resumed = nvme_pause_controller(n);
    } else if (subsys->ns_paused) {
        return false;
    } else {
        subsys->ns_paused = true;
        for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
            FemuCtrl *ctrl = nvme_subsys_ctrl(subsys, i);

            subsys->ns_resume[i] = ctrl && nvme_pause_controller(ctrl);
        }
        pf_resumed = true;
    }

    if (n->sriov_max_vfs > 0 && !n->sriov_is_vf) {
        uint16_t nvfs;
        bool any_vf = false;

        if (n->sriov_vf_paused) {
            return false;
        }
        nvfs = pcie_sriov_num_vfs(&n->parent_obj);
        n->sriov_pf_resume = pf_resumed;
        for (uint16_t i = 0; i < nvfs && i < ARRAY_SIZE(n->sriov_vf_resume);
             i++) {
            PCIDevice *vf_dev = pcie_sriov_get_vf_at_index(&n->parent_obj, i);

            if (vf_dev) {
                n->sriov_vf_resume[i] = nvme_pause_controller(FEMU(vf_dev));
                any_vf |= n->sriov_vf_resume[i];
            } else {
                n->sriov_vf_resume[i] = false;
            }
        }
        /* An idle group has no matching resume call to clear this flag. */
        n->sriov_vf_paused = pf_resumed || any_vf;
        return n->sriov_vf_paused;
    }
    return pf_resumed;
}

/*
 * nvme_pause_pollers() with a deadline (us, host monotonic clock). On a
 * timeout the data plane runs again and the result is false. A controller
 * with shared namespaces pauses with no deadline.
 */
bool nvme_pause_by(FemuCtrl *n, int64_t deadline, bool *resume)
{
    if (nvme_ns_shared(n) || !n->dataplane_started) {
        *resume = nvme_pause_pollers(n);
        return true;
    }
    n->dataplane_started = false;
    smp_mb();   /* publish the flag before reading anyone's sweep state */
    nvme_wake_all_workers(n, true);
    if (!nvme_pause_wait(n, deadline)) {
        nvme_resume_controller(n, true);
        *resume = false;
        return false;
    }
    *resume = true;
    return true;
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

/*
 * Admission freeze, then drain, then pause, under the caller's deadline
 * (us, host monotonic clock), so a change after it sees every request
 * the frontend took already done by the FTL. The pollers keep posting
 * completions, so the drain never waits on the guest. A mode-2
 * x-ftl-hold ends once no poller takes an SQE. With shared
 * namespaces every controller of the subsystem takes part, since each
 * can reach the same data. On a timeout each change of this call is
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
    NvmeSubsystem *subsys = n->subsys;
    bool shared = nvme_ns_shared(n);
    FemuCtrl *c[NVME_MAX_CONTROLLERS] = { NULL };
    bool held[NVME_MAX_CONTROLLERS] = { false };
    uint32_t seq[NVME_MAX_CONTROLLERS] = { 0 };
    bool paused[NVME_MAX_CONTROLLERS] = { false };
    int nc = shared ? NVME_MAX_CONTROLLERS : 1;
    int i;

    *resume = false;
    if (shared && subsys->ns_paused) {
        error_setg(errp, "the subsystem is paused already");
        return false;
    }
    c[0] = n;
    for (i = 0; shared && i < nc; i++) {
        c[i] = nvme_subsys_ctrl(subsys, i);
    }

    /* 1: no poller takes a new SQE; a controller not running has none */
    for (i = 0; i < nc; i++) {
        if (!c[i] || !c[i]->dataplane_started || !c[i]->poller_on ||
            !c[i]->adm_freeze_ack) {
            continue;
        }
        seq[i] = ++c[i]->adm_freeze_seq;
        if (!seq[i]) {
            seq[i] = ++c[i]->adm_freeze_seq;
        }
        qatomic_store_release(&c[i]->adm_freeze, seq[i]);
        nvme_wake_all_workers(c[i], true);
    }
    for (i = 0; i < nc; i++) {
        for (int p = 1; seq[i] && p <= (int)c[i]->nr_pollers; p++) {
            uint32_t spins = 0;

            while (qatomic_load_acquire(&c[i]->adm_freeze_ack[p].val) !=
                   seq[i]) {
                if (g_get_monotonic_time() > deadline) {
                    goto undo;
                }
                if (spins < 64) {
                    spins++;
                    g_thread_yield();
                } else {
                    g_usleep(spins++ < 128 ? 5 : 50);
                }
            }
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

    /* 3: stop every poller, then wait for the sweeps in flight */
    for (i = 0; i < nc; i++) {
        if (c[i] && c[i]->dataplane_started) {
            c[i]->dataplane_started = false;
            paused[i] = true;
        }
    }
    smp_mb();   /* publish the flags before reading anyone's sweep state */
    for (i = 0; i < nc; i++) {
        if (paused[i]) {
            nvme_wake_all_workers(c[i], true);
        }
    }
    for (i = 0; i < nc; i++) {
        if (paused[i] && !nvme_pause_wait(c[i], deadline)) {
            goto undo;
        }
    }
    if (shared) {
        /* nvme_resume_pollers() resumes these and ends the pause */
        for (i = 0; i < nc; i++) {
            subsys->ns_resume[i] = paused[i];
        }
        subsys->ns_paused = true;
        *resume = true;
    } else {
        *resume = paused[0];
    }
    return true;

undo:
    for (i = 0; i < nc; i++) {
        if (paused[i]) {
            nvme_resume_controller(c[i], true);
        }
    }
    for (i = 0; i < nc; i++) {
        if (held[i]) {
            femu_ftl_hold_put(c[i], 2);
        }
        if (seq[i]) {
            qatomic_store_release(&c[i]->adm_freeze, 0);
        }
    }
    error_setg(errp, "the FTL queues did not drain in 10 s");
    return false;
}

/*
 * End an admission freeze: the pollers take SQEs again. With shared
 * namespaces the freeze covered every controller of the subsystem.
 */
void nvme_thaw(FemuCtrl *n)
{
    if (!nvme_ns_shared(n)) {
        qatomic_store_release(&n->adm_freeze, 0);
        nvme_wake_all_pollers(n, true);
        return;
    }
    for (uint32_t i = 0; i < NVME_MAX_CONTROLLERS; i++) {
        FemuCtrl *c = nvme_subsys_ctrl(n->subsys, i);

        if (c) {
            qatomic_store_release(&c->adm_freeze, 0);
            nvme_wake_all_pollers(c, true);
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
    if (n->sriov_is_vf && n->sriov_pf) {
        n = n->sriov_pf;
    }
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
            n->sriov_vf_resume[i] = false;
        }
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

/*
 * Write the completion entry at the queue's tail with the dword that holds the
 * phase tag last. A host polling the phase reads the rest of the entry as
 * soon as it flips, so on a host without strong store ordering a single copy
 * could show the new phase beside the previous command identifier.
 */
/* the guest reads the Timestamp as a clock, so it runs on the device clock */
int64_t nvme_timestamp_now_ms(FemuCtrl *n)
{
    return femu_dev_now(n) / SCALE_MS;
}

/*
 * The Timestamp feature (Base 2.3, 5.2.26.1.7) as Figure 415 lays it out:
 * milliseconds modulo 2^48, then Synch in bit 48 and the origin in 51:49.
 * The clock counts on continuously in the guest's time, so Synch is 0.
 */
uint64_t nvme_timestamp(FemuCtrl *n)
{
    int64_t now = nvme_timestamp_now_ms(n);
    uint64_t base, ms;
    int64_t anchor;
    uint8_t origin;
    unsigned seq;

    do {
        seq = seqlock_read_begin(&n->ts_seq);
        base = n->ts_base;
        anchor = n->ts_anchor;
        origin = n->ts_origin;
    } while (seqlock_read_retry(&n->ts_seq, seq));

    ms = (base + (now - anchor)) & ((1ULL << 48) - 1);
    return ms | (uint64_t)origin << 49;
}

/*
 * Origin 0 means a Controller Level Reset cleared it, 1 that the host set it.
 * Called only under the BQL, so there is one writer.
 */
void nvme_timestamp_set(FemuCtrl *n, uint64_t value, uint8_t origin)
{
    seqlock_write_begin(&n->ts_seq);
    n->ts_base = value & ((1ULL << 48) - 1);
    n->ts_anchor = nvme_timestamp_now_ms(n);
    n->ts_origin = origin;
    seqlock_write_end(&n->ts_seq);
}

void nvme_write_cqe(FemuCtrl *n, NvmeCQueue *cq, const NvmeCqe *cqe)
{
    const size_t body = offsetof(NvmeCqe, cid);     /* dwords 0 to 2 */
    uint16_t status_le = le16_to_cpu(cqe->status);
    uint32_t dw3 = (uint32_t)cqe->cid | ((uint32_t)cqe->status << 16);
    hwaddr addr;

    /*
     * Every completion is written here, so this is where a media error is
     * seen for the Persistent Event log: Status Code Type 2, other than 86h
     * (Access Denied) and 87h (Deallocated or Unwritten Logical Block).
     */
    if (unlikely(((status_le >> 9) & 0x7) == 0x2)) {
        uint8_t sc = (status_le >> 1) & 0xff;

        if (sc != 0x86 && sc != 0x87) {
            femu_pel_media_error(n, cqe);
        }
    }

    if (likely(cq->phys_contig && cq->dma_addr_hva)) {
        uint8_t *slot = (uint8_t *)cq->dma_addr_hva + cq->tail * n->cqe_size;

        if (likely(n->cqe_size == sizeof(NvmeCqe))) {
            NvmeCqe *dst = (NvmeCqe *)slot;

            dst->res64 = cqe->res64;
            dst->sq_head = cqe->sq_head;
            dst->sq_id = cqe->sq_id;
            smp_wmb();      /* dwords 0-2 visible before the phase flips */
            qatomic_set((uint32_t *)&dst->cid, dw3);
            return;
        }
        memcpy(slot, cqe, body);
        smp_wmb();      /* dwords 0-2 visible before the phase flips */
        qatomic_set((uint32_t *)(slot + body), dw3);
        return;
    }

    if (cq->phys_contig) {
        addr = cq->dma_addr + cq->tail * n->cqe_size;
    } else {
        addr = nvme_discontig(cq->prp_list, cq->tail, n->page_size,
                              n->cqe_size);
    }
    nvme_addr_write(n, addr, (void *)cqe, body);
    smp_wmb();          /* dwords 0-2 visible before the phase flips */
    nvme_addr_write(n, addr + body, &dw3, sizeof(dw3));
}

void nvme_inc_cq_tail(NvmeCQueue *cq)
{
    uint32_t tail = cq->tail + 1;

    if (tail >= cq->size) {
        tail = 0;
        cq->phase = !cq->phase;
    }
    /* Readers outside post_lock must never see size at wraparound. */
    qatomic_set(&cq->tail, tail);
}

/*
 * Inline admission, EventIdx and INTx can sample a shared CQ while another
 * poller posts. A late observer must not replace the posting path's cached
 * head with an older sample.
 */
uint32_t nvme_cq_read_head(NvmeCQueue *cq)
{
    uint32_t pos;

    if (cq->db_addr_hva) {
        pos = qatomic_read((uint32_t *)cq->db_addr_hva);
    } else if (!cq->db_addr ||
               nvme_addr_read(cq->ctrl, cq->db_addr, &pos,
                              sizeof(pos)) != MEMTX_OK) {
        return qatomic_read(&cq->head);
    }

    pos = le32_to_cpu(pos);
    return pos < cq->size ? pos : qatomic_read(&cq->head);
}

void nvme_update_cq_eventidx(NvmeCQueue *cq)
{
    /*
     * Same dbbuf contract as the SQ side (see nvme_update_sq_eventidx): the
     * eventidx is a pure CQ-head-doorbell MMIO-suppression hint. Publishing
     * ei == cq->head makes the guest cross it on its next CQ-head update and
     * take a doorbell exit every completion batch. FEMU reads the CQ head from
     * the shadow doorbell every poll (nvme_cq_read_head) and never blocks on
     * a guest notification, so publish one slot behind the current head to keep
     * need_event() false for all advances. The same busy-poll INVARIANT as the
     * SQ side applies: correct only while the poller sweeps unconditionally.
     *
     * Use a fresh sample here. The host may have consumed entries since
     * the last completion was posted.
     */
    if (!cq->size || (!cq->eventidx_addr_hva && !cq->eventidx_addr)) {
        return;
    }
    uint32_t head = nvme_cq_read_head(cq);
    uint32_t ei = nvme_ring_prev(head, cq->size);
    PCIDevice *pci = &cq->ctrl->parent_obj;

    /*
     * The pin is level triggered and is dropped only when the host has
     * consumed everything, which the controller learns from the head doorbell.
     * Suppressing that doorbell leaves the level up once the host has caught
     * up, the line storms, and the host disables it. On the pin, publish the
     * head itself so the host rings after every batch.
     */
    if (cq->irq_enabled && !msix_enabled(pci) && !msi_enabled(pci)) {
        ei = head;
    }
    ei = cpu_to_le32(ei);
    if (cq->eventidx_addr_hva) {
        if (cq->last_eventidx != ei) {
            qatomic_set((uint32_t *)cq->eventidx_addr_hva, ei);
            cq->last_eventidx = ei;
        }
        return;
    }
    if (cq->eventidx_addr) {
        nvme_addr_write(cq->ctrl, cq->eventidx_addr, (void *)&ei, sizeof(ei));
    }
}

/*
 * Adaptive-polling R3 arming: echo the current CQ head directly into EventIdx
 * so the guest rings the CQ head doorbell on its next consumer advance when
 * the poller is parked with a non-empty completion backlog.
 */
void nvme_arm_cq_eventidx(NvmeCQueue *cq)
{
    uint32_t head;
    uint32_t ei;

    if (!cq || !cq->size || (!cq->eventidx_addr_hva && !cq->eventidx_addr)) {
        return;
    }
    head = nvme_cq_read_head(cq);
    ei = cpu_to_le32(head);
    if (qatomic_load_acquire(&cq->eventidx_addr_hva)) {
        qatomic_store_release((uint32_t *)cq->eventidx_addr_hva, ei);
        cq->last_eventidx = UINT32_MAX;
        return;
    }
    if (qatomic_load_acquire(&cq->eventidx_addr)) {
        nvme_addr_write(cq->ctrl, cq->eventidx_addr, (void *)&ei, sizeof(ei));
    }
}

/* Advisory only. Recheck under post_lock before consuming a slot. */
bool nvme_cq_may_be_full(NvmeCQueue *cq)
{
    uint32_t tail = qatomic_read(&cq->tail);

    return nvme_ring_next(tail, cq->size) == nvme_cq_read_head(cq);
}

uint8_t nvme_cq_full(NvmeCQueue *cq)
{
    uint32_t next = nvme_ring_next(cq->tail, cq->size);
    uint32_t head;

    /*
     * Guest CQ head advances monotonically mod cq->size. If the cached head
     * already leaves room, skip reading the cross-core shadow doorbell line.
     */
    if (likely(cq->cqid && !cq->ctrl->migratable &&
               (cq->db_addr_hva || cq->db_addr))) {
        head = qatomic_read(&cq->head);
        if (likely(next != head)) {
            return 0;
        }
    }
    head = nvme_cq_read_head(cq);

    /* Only the serialized producer caches shadow updates. */
    if (cq->db_addr || cq->db_addr_hva) {
        qatomic_set(&cq->head, head);
    }
    return next == head;
}

uint64_t *nvme_setup_discontig(FemuCtrl *n, uint64_t prp_addr, uint16_t
                               queue_depth, uint16_t entry_size)
{
    uint32_t prps_per_page = n->page_size >> 3;
    uint64_t *prp;
    uint64_t total_prps;
    uint64_t *prp_list;
    uint64_t i;

    /* nvme_discontig() divides by the entries per page */
    if (!entry_size || entry_size > n->page_size) {
        return NULL;
    }
    total_prps = DIV_ROUND_UP((uint64_t)queue_depth * entry_size,
                              n->page_size);
    prp = g_malloc0(sizeof(uint64_t) * prps_per_page);
    prp_list = g_malloc0(total_prps * sizeof(*prp_list));

    /*
     * Each page of the list is read from guest memory and its entries are the
     * queue's pages. This wrote instead of read, and wrote the address of the
     * local pointer rather than the buffer behind it, so it put a host heap
     * address into guest memory and left the buffer empty -- which then failed
     * every entry's validity check, so a discontiguous queue never came up at
     * all. It also skipped the load for the final page, so a queue whose list
     * fits in one page never read anything.
     *
     * A list longer than one page chains through the last entry of each full
     * page. Reaching that needs a queue of more than prps_per_page pages, which
     * the entries property cannot currently reach, and it is not exercised.
     */
    for (i = 0; i < total_prps; i++) {
        if (i % prps_per_page == 0) {
            if (!prp_addr || prp_addr & (n->page_size - 1)) {
                g_free(prp);
                g_free(prp_list);
                return NULL;
            }
            nvme_addr_read(n, prp_addr, (uint8_t *)prp, n->page_size);
            prp_addr = le64_to_cpu(prp[prps_per_page - 1]);
        }
        prp_list[i] = le64_to_cpu(prp[i % prps_per_page]);
        if (!prp_list[i] || prp_list[i] & (n->page_size - 1)) {
            g_free(prp);
            g_free(prp_list);
            return NULL;
        }
    }

    g_free(prp);
    return prp_list;
}

/*
 * @opc and @csi are the opcode and the command set of the failed command,
 * bytes 31 and 30 of the entry (Base 2.1 Figure 205). An admin command
 * carries CSI 00h. OCSSD passes zero for both and keeps its 1.4 entry.
 */
void nvme_set_error_info(FemuCtrl *n, uint16_t sqid, uint16_t cid,
                         uint16_t status, uint16_t location, uint64_t lba,
                         uint32_t nsid, uint64_t info, uint8_t opc,
                         uint8_t csi)
{
    NvmeErrorLog *elp;

    qemu_spin_lock(&n->elp_lock);
    elp = &n->elpes[n->elp_index];
    memset(elp, 0, sizeof(*elp));
    /* an Error Count of 0 marks an empty entry, so the first error is 1 */
    elp->error_count = cpu_to_le64(++n->error_count);
    elp->sqid = cpu_to_le16(sqid);
    elp->cid = cid;
    /* bits 15:1 carry the status; bit 0 is the phase tag */
    elp->status_field = cpu_to_le16(status << 1);
    elp->param_error_location = cpu_to_le16(location);
    elp->lba = cpu_to_le64(lba);
    elp->nsid = cpu_to_le32(nsid);
    elp->csinfo = cpu_to_le64(info);
    elp->csi = csi;
    elp->opc = opc;
    n->elp_index = (n->elp_index + 1) % (n->elpe + 1);
    ++n->num_errors;
    qemu_spin_unlock(&n->elp_lock);
}

void nvme_set_error_page(FemuCtrl *n, uint16_t sqid, uint16_t cid,
                         uint16_t status, uint16_t location, uint64_t lba,
                         uint32_t nsid, uint8_t opc, uint8_t csi)
{
    nvme_set_error_info(n, sqid, cid, status, location, lba, nsid, 0, opc,
                        csi);
}

uint16_t femu_nvme_rw_check_req(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                                NvmeRequest *req, uint64_t slba, uint64_t elba,
                                uint32_t nlb, uint16_t ctrl, uint64_t data_size,
                                uint64_t meta_size)
{

    uint64_t nsze = le64_to_cpu(ns->id_ns.nsze);
    uint64_t bad;

    /* slba + nlb wraps for an slba near the top; test it in a form that cannot */
    if (slba > nsze || nlb > nsze - slba) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_LBA_RANGE,
                            offsetof(NvmeRwCmd, nlb), elba, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_LBA_RANGE | NVME_DNR;
    }
    /* the data pointer is walked with a 32-bit length */
    if (nvme_check_mdts(n, data_size) || data_size > UINT32_MAX) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                            offsetof(NvmeRwCmd, nlb), nlb, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    /* metadata is carried only where the namespace keeps a store for it */
    if (meta_size && !ns->mdata) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_INVALID_FIELD,
                            offsetof(NvmeRwCmd, control), ctrl, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (!req->is_write && femu_lba_bad(ns, slba, elba, &bad)) {
        nvme_set_error_page(n, req->sq->sqid, cmd->cid, NVME_UNRECOVERED_READ,
                            offsetof(NvmeRwCmd, slba), bad, ns->id,
                            cmd->opcode, ns->csi);
        return NVME_UNRECOVERED_READ | NVME_DNR;
    }
    if (!req->is_write) {
        uint16_t dulbe = nvme_check_dulbe(n, ns, slba, elba);
        if (dulbe) {
            return dulbe;
        }
    }

    return 0;
}

static int nvme_req_on_sq(void *item, void *sq)
{
    return ((NvmeRequest *)item)->sq == sq;
}

/* Rotate each original entry once, retaining the order of other SQs. */
static size_t nvme_drain_ring(FemuCtrl *n, struct rte_ring *ring,
                              NvmeSQueue *sq, bool to_ftl)
{
    void *batch[32];
    size_t left = femu_ring_count(ring);
    size_t dropped = 0;

    while (left) {
        size_t count = femu_ring_dequeue(ring, batch,
                                         MIN(left, ARRAY_SIZE(batch)));
        size_t kept = 0;

        assert(count);
        left -= count;
        for (size_t i = 0; i < count; i++) {
            NvmeRequest *req = batch[i];

            if (sq && req->sq != sq) {
                batch[kept++] = req;
            } else {
                dropped++;
                if (req->fused) {
                    /* Release staging and credits of a pair that never ran. */
                    femu_fused_drop(n, req);
                } else if (to_ftl) {
                    /* The backend saw the data but the FTL did not. */
                    n->persist_torn = true;
                }
            }
        }
        if (kept) {
            size_t sent = femu_ring_enqueue(ring, batch, kept);

            assert(sent == kept);
        }
    }
    return dropped;
}

/* The departing SQ releases its request payloads in nvme_free_sq(). */
static void nvme_drain_backlog(NvmeCplBacklog *backlog, NvmeSQueue *sq)
{
    NvmeCplGroup *group;
    NvmeRequest *req, *next;

    if (!sq) {
        while ((group = QTAILQ_FIRST(backlog))) {
            QTAILQ_REMOVE(backlog, group, entry);
            QTAILQ_INIT(&group->pending);
        }
        return;
    }
    group = sq->backlog;
    if (QTAILQ_EMPTY(&group->pending)) {
        return;
    }
    if (group->users == 1) {
        QTAILQ_INIT(&group->pending);
    } else {
        QTAILQ_FOREACH_SAFE(req, &group->pending, entry, next) {
            if (req->sq == sq) {
                QTAILQ_REMOVE(&group->pending, req, entry);
            }
        }
    }
    if (QTAILQ_EMPTY(&group->pending)) {
        QTAILQ_REMOVE(backlog, group, entry);
    }
}

/*
 * Drop requests of one I/O SQ, or all queues on reset (sq == NULL).
 *
 * Deleting a submission queue frees the request array that backs it, but
 * requests from it may still be sitting in the ring towards the FTL, the ring
 * back from it, or the poller's queue of completions waiting for their due
 * time. Freeing the array while any of those still point into it leaves the
 * next sweep reading memory that is gone.
 *
 * The caller must have paused the dataplane, so nothing is in flight and these
 * structures are stable while they are rewritten. The requests dropped here
 * are not completed: the host asked for the queue to go away, and the
 * specification lets their commands be lost with it.
 */
void nvme_drain_sq(FemuCtrl *n, NvmeSQueue *sq)
{
    int first = sq ? nvme_sq_poller(n, sq) : 1;
    int last = sq ? first : n->nr_pollers;

    /* Stop asynchronous producers before inspecting any pending requests. */
    if (sq) {
        femu_rate_withdraw(n, sq->sqid);
    }
    femu_csd_drain_sq(n, sq);
    femu_cancel_drop_sq(n, sq);

    for (int p = first; p <= last; p++) {
        if (n->to_ftl && n->to_ftl[p]) {
            size_t dropped = nvme_drain_ring(n, n->to_ftl[p], sq, true);

            if (dropped && n->n_ftl_workers > 1) {
                uint32_t prev = qatomic_read(&n->ftl_copy_pending);

                qatomic_set(&n->ftl_copy_pending,
                            prev > dropped ? prev - (uint32_t)dropped : 0);
            }
        }
        if (n->to_poller && n->to_poller[p]) {
            nvme_drain_ring(n, n->to_poller[p], sq, false);
        }
        if (n->cpl_backlog) {
            nvme_drain_backlog(&n->cpl_backlog[p], sq);
        }
        if (n->pq && n->pq[p]) {
            femu_cplq_remove_if(n->pq[p], sq ? nvme_req_on_sq : NULL, sq);
        }
    }
    if (n->n_ftl_workers > 1 && n->to_ftl_w) {
        for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
            if (n->to_ftl_w[s]) {
                nvme_drain_ring(n, n->to_ftl_w[s], sq, true);
            }
        }
    }
    if (!sq && n->n_ftl_workers > 1) {
        qatomic_set(&n->ftl_copy_pending, 0);
    }
}

static void nvme_retire_ns_request(NvmeRequest *req, bool completed,
                                   uint16_t status)
{
    nvme_req_release_ranges(req);
    /* a write the FTL will not run gives its end-of-life credits back */
    nvme_eol_release(req);
    /*
     * CQ pressure cannot undo finished work. Only unfinished commands take
     * @status: Invalid Field in Command for an inactive NSID (Base 2.3,
     * 8.1.16 and Figure 92), or Sanitize Namespace In Progress.
     */
    if (!completed) {
        req->status = status;
        req->cqe.res64 = 0;
    }
    req->ns = NULL;
    req->opaque = NULL;
    req->expire_time = 0;
    /* the retirement status wins over a deferred Cancel */
    req->cancel = false;
}

/**
 * femu_fused_retire - end the fused pairs that wait for the FTL thread
 * @n: the controller, with its dataplane paused
 * @ns: only the pairs on this namespace; NULL for all of them
 * @status: the status of each Compare
 *
 * A pair waits in to_ftl as its Compare, which carries the Write. Neither
 * ran, so nothing of the pair is in the backend. The Compare completes
 * with @status and its Write with 09h (NVM 1.2, 2.1.3.1). The staged bytes
 * and the Write's credits go back. A Format or Sanitize calls this before
 * it changes blocks, so no staged Write lands after it. Returns the number
 * of pairs.
 */
int femu_fused_retire(FemuCtrl *n, NvmeNamespace *ns, uint16_t status)
{
    NvmeRequest *req;
    NvmeRequest *w;
    size_t count;
    size_t i;
    int nr = 0;
    int p;
    int rc;

    assert(!n->dataplane_started);
    if (!n->fused_cw || !n->to_ftl || !qatomic_read(&n->fused_inflight)) {
        return 0;
    }
    for (p = 1; p <= n->nr_pollers; p++) {
        if (!n->to_ftl[p]) {
            continue;
        }
        /* one rotation keeps the order of the others */
        count = femu_ring_count(n->to_ftl[p]);
        for (i = 0; i < count; i++) {
            rc = femu_ring_dequeue(n->to_ftl[p], (void **)&req, 1);
            assert(rc == 1);
            if (!req->fused || (ns && req->ns != ns)) {
                rc = femu_ring_enqueue(n->to_ftl[p], (void **)&req, 1);
                assert(rc == 1);
                continue;
            }
            w = femu_fused_drop(n, req);
            nvme_retire_ns_request(req, false, status);
            nvme_retire_ns_request(w, false, NVME_CMD_ABORT_FAILED_FUSE);
            nvme_backlog_push(req);
            nvme_backlog_push(w);
            nr++;
        }
    }
    return nr;
}

/*
 * The caller holds the BQL and keeps the dataplane paused until namespace
 * teardown is complete. Retire processing, not CQ delivery: the host may leave
 * a CQ full indefinitely. Backlogs hold only namespace-independent completions
 * after this returns, and their normal pollers deliver them when space appears.
 */
void nvme_retire_ns_requests(FemuCtrl *n, NvmeNamespace *ns)
{
    nvme_retire_ns_requests_status(n, ns, NVME_INVALID_FIELD);
}

/* A broadcast targets all live namespaces, never a detached completion. */
static bool nvme_retiring(NvmeRequest *req, NvmeNamespace *ns)
{
    return req->ns && (!ns || req->ns == ns);
}

void nvme_retire_ns_requests_status(FemuCtrl *n, NvmeNamespace *ns,
                                    uint16_t status)
{
    NvmeRequest *req;
    NvmeRequest *next;
    NvmeRequest **kept;
    size_t count;
    size_t i;
    size_t nkept;
    int p;
    int q;

    assert(!n->dataplane_started);
    femu_rate_forget_ns(n, ns);
    femu_cancel_retire_ns(n, ns, status);
    femu_fused_retire(n, ns, status);
    for (p = 1; p <= n->nr_pollers; p++) {
        struct rte_ring *rings[2];
        int r;

        if (n->cpl_backlog) {
            NvmeCplGroup *group;

            QTAILQ_FOREACH(group, &n->cpl_backlog[p], entry) {
                QTAILQ_FOREACH(req, &group->pending, entry) {
                    if (nvme_retiring(req, ns)) {
                        nvme_retire_ns_request(req, true, status);
                    }
                }
            }
        }
        rings[0] = n->to_ftl ? n->to_ftl[p] : NULL;
        rings[1] = n->to_poller ? n->to_poller[p] : NULL;
        for (r = 0; r < ARRAY_SIZE(rings); r++) {
            if (!rings[r]) {
                continue;
            }
            /* One rotation preserves survivor order without a second buffer. */
            count = femu_ring_count(rings[r]);
            for (i = 0; i < count; i++) {
                int rc = femu_ring_dequeue(rings[r], (void **)&req, 1);

                assert(rc == 1);
                /* events_file hang: it ran, and it posts no CQE */
                if (r == 1 && unlikely(req->fs_hang) &&
                    nvme_retiring(req, ns)) {
                    femu_fsched_hang(n, p, req);
                    continue;
                }
                if (nvme_retiring(req, ns)) {
                    bool completed = req->status != NVME_SUCCESS ||
                        req->fused_ran ||
                        ((!n->use_ftl_thread || r == 1) &&
                         !n->pcie_enabled && !n->fw_enabled &&
                         !n->dram_mbps && !n->crypto_mbps &&
                         req->expire_time <= femu_dev_now(n));

                    /* a bbssd fused Write that ran: counted on return */
                    if (r == 1 && req->fused_ran &&
                        req->cmd.fuse == FEMU_FUSE_SECOND) {
                        femu_fused_account(n, p, req);
                    }
                    if (r == 0 && n->n_ftl_workers > 1) {
                        uint32_t prev = qatomic_read(&n->ftl_copy_pending);

                        if (prev > 0) {
                            qatomic_set(&n->ftl_copy_pending, prev - 1);
                        }
                    }
                    nvme_retire_ns_request(req, completed, status);
                    nvme_backlog_push(req);
                } else {
                    rc = femu_ring_enqueue(rings[r], (void **)&req, 1);
                    assert(rc == 1);
                }
            }
        }
        if (!n->pq || !n->pq[p]) {
            continue;
        }
        count = femu_cplq_size(n->pq[p]);
        kept = g_new(NvmeRequest *, count);
        nkept = 0;
        while ((req = femu_cplq_pop(n->pq[p]))) {
            if (nvme_retiring(req, ns)) {
                nvme_retire_ns_request(req, req->status != NVME_SUCCESS ||
                                        req->fused_ran ||
                                        req->expire_time <=
                                        femu_dev_now(n), status);
                nvme_backlog_push(req);
            } else {
                kept[nkept++] = req;
            }
        }
        for (i = 0; i < nkept; i++) {
            femu_cplq_insert_mode(n->pq[p], kept[i], kept[i]->expire_time,
                                  femu_io_exact_clock(n));
        }
        g_free(kept);
    }
    if (n->n_ftl_workers > 1 && n->to_ftl_w) {
        for (uint32_t s = 0; s < n->n_ftl_workers; s++) {
            struct rte_ring *wring = n->to_ftl_w[s];

            if (!wring) {
                continue;
            }
            count = femu_ring_count(wring);
            for (i = 0; i < count; i++) {
                int rc = femu_ring_dequeue(wring, (void **)&req, 1);

                assert(rc == 1);
                if (nvme_retiring(req, ns)) {
                    bool completed = req->status != NVME_SUCCESS ||
                        req->fused_ran;

                    nvme_retire_ns_request(req, completed, status);
                    nvme_backlog_push(req);
                } else {
                    rc = femu_ring_enqueue(wring, (void **)&req, 1);
                    assert(rc == 1);
                }
            }
        }
    }
    for (q = 1; n->cq && q <= n->nr_io_queues; q++) {
        if (!n->cq[q]) {
            continue;
        }
        QTAILQ_FOREACH_SAFE(req, &n->cq[q]->req_list, entry, next) {
            if (nvme_retiring(req, ns)) {
                QTAILQ_REMOVE(&n->cq[q]->req_list, req, entry);
                nvme_retire_ns_request(req, true, status);
                /* Only the SQ's owning poller may recycle its requests. */
                nvme_backlog_push(req);
            }
        }
    }
}

/*
 * Whether an Abort marked the command at @sq's head, which is being fetched.
 * The mark goes either way, since the slot is consumed now. Only the thread
 * fetching from @sq calls this; an Abort adds marks with the pollers held off.
 */
uint32_t nvme_take_mark(NvmeSQueue *sq, uint16_t cid)
{
    uint32_t mark = sq->abort_cid[sq->head];

    if (!mark) {
        return 0;
    }
    sq->abort_cid[sq->head] = 0;
    sq->nr_aborts--;
    /* the kind of mark, if it names this command */
    return (mark & 0xffff) == cid ? mark & ~0xffffu : 0;
}

bool nvme_take_abort(NvmeSQueue *sq, uint16_t cid)
{
    return nvme_take_mark(sq, cid) == NVME_ABORT_MARKED;
}

/*
 * Each poller owns a stride of 16-bit SQIDs. The admin path publishes
 * both ends in one word after installing a queue. Only deletion shrinks
 * the interval, with all pollers paused. Admin serializes bitmap updates.
 */
static void nvme_update_sq_bounds(FemuCtrl *n, NvmeSQueue *sq, bool add)
{
    NvmePollerThreadArgument *owner;
    uint32_t ids, first, last, bit, mask, *word, q = sq->sqid;

    if (!q || !n->poller_args) {
        return;
    }
    owner = &n->poller_args[nvme_sq_poller(n, sq)];
    bit = owner->sq_base + (q - 1) / n->nr_pollers;
    word = &n->sq_live[bit / 32];
    mask = 1u << (bit % 32);
    qatomic_set(word, add ? (*word | mask) : (*word & ~mask));
    ids = qatomic_read(&owner->sq_ids);
    first = (uint16_t)ids;
    last = ids >> 16;
    if (add) {
        first = first ? MIN(first, q) : q;
        last = MAX(last, q);
    } else if (first == last) {
        first = last = 0;
    } else if (q == first) {
        do {
            first += n->nr_pollers;
        } while (first < last && !n->sq[first]);
    } else if (q == last) {
        do {
            last -= n->nr_pollers;
        } while (last > first && !n->sq[last]);
    } else {
        return;
    }
    qatomic_store_release(&owner->sq_ids, (last << 16) | first);
}

void nvme_free_sq(NvmeSQueue *sq, FemuCtrl *n)
{
    n->sq[sq->sqid] = NULL;
    nvme_update_sq_bounds(n, sq, false);
    if (sq->dma_addr_hva) {
        dma_memory_unmap(pci_get_address_space(&n->parent_obj),
                         (void *)sq->dma_addr_hva, sq->dma_map_len, 0, 0);
        sq->dma_addr_hva = 0;
        sq->dma_map_len = 0;
    }
    /* commands dropped in flight still hold what the mode had not freed */
    for (int i = 0; sq->io_req && i < sq->size; i++) {
        nvme_req_release_ranges(&sq->io_req[i]);
        /* a write dropped before the FTL ran it programs nothing */
        nvme_eol_release(&sq->io_req[i]);
        g_clear_pointer(&sq->io_req[i].write_data, g_free);
        if (sq->io_req[i].csd_use) {
            femu_csd_req_done(n, &sq->io_req[i]);
        }
        /* wb-fail: a report that never reached the host is pending again */
        if (unlikely(sq->io_req[i].wbf_tok)) {
            femu_wbf_dropped(n, &sq->io_req[i]);
        }
    }
    qemu_vfree(sq->io_req);
    sq->io_req = NULL;
    g_clear_pointer(&sq->req_timing, g_free);
    g_clear_pointer(&sq->req_cause, g_free);
    g_free(sq->abort_cid);
    sq->abort_cid = NULL;
    sq->nr_aborts = 0;
    if (sq->prp_list) {
        g_free(sq->prp_list);
        sq->prp_list = NULL;
    }
    if (sq->sqid) {
        if (!--sq->backlog->users) {
            assert(QTAILQ_EMPTY(&sq->backlog->pending));
            g_free(sq->backlog);
        }
        qemu_vfree(sq);
    }
}

/* SQ creation is serialized. A shared CQ may span several pollers. */
static NvmeCplGroup *nvme_backlog_attach(FemuCtrl *n, NvmeSQueue *sq,
                                         NvmeCQueue *cq)
{
    NvmeCplBacklog *owner = &n->cpl_backlog[nvme_sq_poller(n, sq)];
    NvmeCplGroup *group;
    NvmeSQueue *peer;

    if (n->nr_pollers < n->nr_io_queues) {
        QTAILQ_FOREACH(peer, &cq->sq_list, entry) {
            if (peer->backlog->owner == owner) {
                peer->backlog->users++;
                return peer->backlog;
            }
        }
    }
    group = g_new0(NvmeCplGroup, 1);
    group->owner = owner;
    group->cq = cq;
    group->users = 1;
    QTAILQ_INIT(&group->pending);
    return group;
}

uint16_t nvme_init_sq(NvmeSQueue *sq, FemuCtrl *n, uint64_t dma_addr, uint16_t
                      sqid, uint16_t cqid, uint16_t size, enum NvmeQueueFlags
                      prio, int contig)
{
    uint8_t stride = n->db_stride;
    int dbbuf_entry_sz = 1 << (2 + stride);
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    dma_addr_t want = (dma_addr_t)size * n->sqe_size;
    dma_addr_t sqsz = want;
    NvmeCQueue *cq;

    sq->ctrl = n;
    sq->sqid = sqid;
    sq->size = size;
    sq->cqid = cqid;
    sq->head = sq->tail = 0;
    sq->nr_aborts = 0;
    sq->phys_contig = contig;
    if (sq->phys_contig) {
        void *hva = dma_memory_map(as, dma_addr, &sqsz, 0,
                                   MEMTXATTRS_UNSPECIFIED);

        /*
         * The length here is bytes, not entries, and the mapping may cover
         * less than was asked for -- a queue placed anywhere but plain memory
         * gets a bounce buffer of exactly what the call could take. Asking for
         * the entry count meant a queue of 2048 entries was mapped 2048 bytes
         * and the ring was then indexed by the full entry stride.
         */
        if (!hva || sqsz != want) {
            if (hva) {
                dma_memory_unmap(as, hva, sqsz, 0, 0);
            }
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        sq->dma_addr = dma_addr;
        if (unlikely(n->test_fuzz)) {
            femu_fuzz_touch(n, dma_addr, want);
        }
        sq->dma_addr_hva = (uint64_t)hva;
        sq->dma_map_len = want;
    } else {
        sq->prp_list = nvme_setup_discontig(n, dma_addr, size, n->sqe_size);
        if (!sq->prp_list) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    {
        size_t req_bytes = (size_t)sq->size * sizeof(*sq->io_req);

        sq->io_req = qemu_memalign(64, req_bytes);
        memset(sq->io_req, 0, req_bytes);
    }
    sq->req_timing = (n->fw_enabled || n->pcie_enabled || n->io_stages ||
                      n->dram_mbps || n->dram_banks || n->crypto_mbps) ?
                     g_new0(FemuReqTiming, sq->size) : NULL;
    sq->req_cause = n->io_causes ? g_new0(FemuReqCause, sq->size) : NULL;
    sq->abort_cid = g_new0(uint32_t, sq->size);
    QTAILQ_INIT(&sq->req_list);
    QTAILQ_INIT(&sq->out_req_list);
    for (int i = 0; i < sq->size; i++) {
        sq->io_req[i].sq = sq;
        QTAILQ_INSERT_TAIL(&(sq->req_list), &sq->io_req[i], entry);
    }

    /* the class under weighted round robin; round robin ignores it */
    sq->qprio = prio;

    /* the admin queue is rebuilt in place, so drop any buffer it had before */
    sq->db_addr = sq->db_addr_hva = 0;
    sq->eventidx_addr = sq->eventidx_addr_hva = 0;
    sq->last_eventidx = UINT32_MAX;
    if (sqid && n->dbs_addr && n->eis_addr) {
        sq->db_addr = n->dbs_addr + 2 * sqid * dbbuf_entry_sz;
        sq->db_addr_hva = n->dbs_addr_hva + 2 * sqid * dbbuf_entry_sz;
        sq->eventidx_addr = n->eis_addr + 2 * sqid * dbbuf_entry_sz;
        sq->eventidx_addr_hva = n->eis_addr_hva + 2 * sqid * dbbuf_entry_sz;
        femu_debug("SQ[%d],db=%" PRIu64 ",ei=%" PRIu64 "\n", sqid, sq->db_addr,
                sq->eventidx_addr);
    }

    assert(n->cq[cqid]);
    cq = n->cq[cqid];
    if (sqid) {
        sq->backlog = nvme_backlog_attach(n, sq, cq);
    }
    QTAILQ_INSERT_TAIL(&(cq->sq_list), sq, entry);
    /* Publish the complete SQ and its CQ link to nvme_active_sq(). */
    qatomic_store_release(&n->sq[sqid], sq);
    nvme_update_sq_bounds(n, sq, true);

    return NVME_SUCCESS;
}

uint16_t nvme_init_cq(NvmeCQueue *cq, FemuCtrl *n, uint64_t dma_addr, uint16_t
                      cqid, uint16_t vector, uint16_t size, uint16_t
                      irq_enabled, int contig)
{
    cq->ctrl = n;
    cq->cqid = cqid;
    cq->size = size;
    cq->phase = 1;
    cq->irq_enabled = irq_enabled;
    cq->vector = vector;
    cq->head = cq->tail = 0;
    cq->phys_contig = contig;
    cq->virq = -1;
    cq->irqfd_on = false;
    cq->irqfd_attached = false;
    cq->irqfd_users = 0;
    qemu_spin_init(&cq->post_lock);

    uint8_t stride = n->db_stride;
    int dbbuf_entry_sz = 1 << (2 + stride);
    AddressSpace *as = pci_get_address_space(&n->parent_obj);
    dma_addr_t want = (dma_addr_t)size * n->cqe_size;
    dma_addr_t cqsz = want;

    if (cq->phys_contig) {
        void *hva = dma_memory_map(as, dma_addr, &cqsz, 1,
                                   MEMTXATTRS_UNSPECIFIED);

        /* bytes, not entries, and the whole ring or nothing -- see the SQ */
        if (!hva || cqsz != want) {
            if (hva) {
                dma_memory_unmap(as, hva, cqsz, 1, 0);
            }
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        cq->dma_addr = dma_addr;
        if (unlikely(n->test_fuzz)) {
            femu_fuzz_touch(n, dma_addr, want);
        }
        cq->dma_addr_hva = (uint64_t)hva;
        cq->dma_map_len = want;
    } else {
        cq->prp_list = nvme_setup_discontig(n, dma_addr, size, n->cqe_size);
        if (!cq->prp_list) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    QTAILQ_INIT(&cq->req_list);
    QTAILQ_INIT(&cq->sq_list);
    cq->db_addr = cq->db_addr_hva = 0;
    cq->eventidx_addr = cq->eventidx_addr_hva = 0;
    cq->last_eventidx = UINT32_MAX;
    if (cqid && n->dbs_addr && n->eis_addr) {
        cq->db_addr = n->dbs_addr + (2 * cqid + 1) * dbbuf_entry_sz;
        cq->db_addr_hva = n->dbs_addr_hva + (2 * cqid + 1) * dbbuf_entry_sz;
        cq->eventidx_addr = n->eis_addr + (2 * cqid + 1) * dbbuf_entry_sz;
        cq->eventidx_addr_hva = n->eis_addr_hva + (2 * cqid + 1) * dbbuf_entry_sz;
        femu_debug("CQ, db_addr=%" PRIu64 ", eventidx_addr=%" PRIu64 "\n",
                    cq->db_addr, cq->eventidx_addr);
    }
    msix_vector_use(&n->parent_obj, cq->vector);
    nvme_cq_irq_init(cq);
    if (cqid && irq_enabled && vector <= n->nr_io_queues) {
        n->features.ic_vec[vector].io_users++;
    }
    n->cq[cqid] = cq;

    return NVME_SUCCESS;
}

void nvme_free_cq(NvmeCQueue *cq, FemuCtrl *n)
{
    n->cq[cq->cqid] = NULL;
    /*
     * Other queues on this vector may have entries whose interrupt is still
     * counted, or already handed to this queue's eventfd or bottom half,
     * which go with the queue. Signal the vector now, with the BQL held: an
     * early interrupt is allowed, a lost one is not. A controller reset
     * frees every queue, and the host reads none of them then.
     */
    if (cq->irq_enabled && n->features.ic_vec &&
        cq->vector <= n->nr_io_queues) {
        NvmeIcVector *v = &n->features.ic_vec[cq->vector];

        if (cq->cqid) {
            assert(v->io_users);
            v->io_users--;
        }
        if (!n->cq_teardown && (v->pending || v->io_users)) {
            nvme_isr_notify_now(cq);
        }
        nvme_ic_clear(n, v);
        if (v->cq == cq) {
            v->cq = NULL;
        }
    }
    /*
     * The route and its notifier belong to this queue, and only the controller
     * shutdown path used to give them back: a guest that created and deleted a
     * queue in a loop leaked one interrupt id and one file descriptor each time
     * until the host had neither left.
     */
    if (cq->irq_enabled && cq->virq > 0) {
        nvme_remove_kvm_msi_virq(cq);
    }
    if (cq->dma_addr_hva) {
        dma_memory_unmap(pci_get_address_space(&n->parent_obj),
                         (void *)cq->dma_addr_hva, cq->dma_map_len, 1,
                         cq->dma_map_len);
        cq->dma_addr_hva = 0;
        cq->dma_map_len = 0;
    }
    msix_vector_unuse(&n->parent_obj, cq->vector);
    nvme_cq_irq_cleanup(cq);
    if (cq->prp_list) {
        g_free(cq->prp_list);
        cq->prp_list = NULL;
    }
    if (cq->cqid) {
        qemu_vfree(cq);
    }
}

/*
 * Every namespace a mode brings up takes a serial from that mode's counter,
 * so serials stay where they were. Only a namespace of the controller's own
 * femu_mode, or no namespace at all, names the controller: with mixed modes
 * the last namespace brought up used to decide its model and serial.
 */
void nvme_set_ctrl_name(FemuCtrl *n, NvmeNamespace *ns, const char *mn,
                        const char *sn, int *dev_id)
{
    NvmeIdCtrl *id = &n->id_ctrl;
    char *subnqn;
    char serial[MN_MAX_LEN];

    /* the mode prefix and the device number, cut to fit */
    snprintf(serial, sizeof(serial), "%s%d", sn, *dev_id);
    (*dev_id)++;
    if (ns && ns->femu_mode != n->femu_mode) {
        return;
    }
    strpadcpy((char *)id->mn, sizeof(id->mn), mn, ' ');

    memset(n->devname, 0, MN_MAX_LEN);
    g_strlcpy(n->devname, serial, sizeof(serial));

    strpadcpy((char *)id->sn, sizeof(id->sn), serial, ' ');
    strpadcpy((char *)id->fr, sizeof(id->fr), "1.0", ' ');

    subnqn = g_strdup_printf("nqn.2021-05.org.femu:%s", serial);
    strpadcpy((char *)id->subnqn, sizeof(id->subnqn), subnqn, '\0');
    g_free(subnqn);
}

